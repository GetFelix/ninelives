//! One browser connection: requests read strictly, one at a time, each
//! answered with a file, a call's answer, or the gateway's own words.
//!
//! The log is behind [`Log`], so this is tested without Felix. The connection
//! is any `Read + Write`: TLS in the service, plain bytes in tests. Its read
//! timeout is the caller's, so a browser that sends slowly is dropped
//! (W5: a dropped connection loses nothing).

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::call::{self, Address, MOST_BODY, Reply};
use crate::files;
use crate::request::{self, Bad, Head};
use crate::site::Site;

/// What the gateway needs of the log.
pub trait Log: Sync {
    /// Publishes `record` to `program`'s input as the gateway. `Err` when it
    /// was refused or it is unsure whether it landed.
    fn publish(&self, program: &str, record: Vec<u8>) -> Result<(), String>;
    /// The answer under `key` in cache `views`, waiting for it until `until`.
    fn answer(&self, key: &str, until: Instant) -> Option<Vec<u8>>;
    /// The gateway's principal, as the broker records it.
    fn principal(&self) -> &str;
    /// A new call id: 1 to 64 printable characters.
    fn id(&self) -> String;
    /// Microseconds since the Unix epoch.
    fn now_micros(&self) -> u64;
}

/// How many calls wait for an answer at once, for the gateway. Past it, 503
/// at once, so one slow program doesn't hold up the gateway.
pub const WAITING: usize = 256;

/// Calls a second one client address may send to an address that says
/// nothing else, and in a burst.
pub const PER_CLIENT: (u32, u32) = (10, 40);

/// An address's bursts are this many seconds of its rate.
const BURST_S: u32 = 4;

/// The most requests one connection carries before it is closed.
const PER_CONNECTION: usize = 1000;

/// What every connection shares.
pub struct Gateway<'a, L> {
    pub log: &'a L,
    open: RwLock<BTreeMap<String, Arc<Served>>>,
    waiting: AtomicUsize,
}

/// One open address, with what it has served.
struct Served {
    address: Address,
    site: Option<Site>,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl<'a, L: Log> Gateway<'a, L> {
    /// A gateway with no address open: every request is 421 until one is.
    pub fn new(log: &'a L) -> Self {
        Gateway {
            log,
            open: RwLock::new(BTreeMap::new()),
            waiting: AtomicUsize::new(0),
        }
    }

    /// Opens `address`, or replaces it as it was, with its own new limits.
    /// A request already under way finishes as it began.
    pub fn open(&self, address: Address, site: Option<Site>) {
        let served = Arc::new(Served {
            address,
            site,
            buckets: Mutex::new(HashMap::new()),
        });
        let mut open = self.open.write().unwrap_or_else(|e| e.into_inner());
        open.insert(served.address.host.clone(), served);
    }

    pub fn close(&self, host: &str) {
        let mut open = self.open.write().unwrap_or_else(|e| e.into_inner());
        open.remove(host);
    }

    /// The host names open now.
    pub fn hosts(&self) -> Vec<String> {
        let open = self.open.read().unwrap_or_else(|e| e.into_inner());
        open.keys().cloned().collect()
    }

    pub fn is_open(&self, host: &str) -> bool {
        let open = self.open.read().unwrap_or_else(|e| e.into_inner());
        open.contains_key(host)
    }

    fn served(&self, host: &str) -> Option<Arc<Served>> {
        let open = self.open.read().unwrap_or_else(|e| e.into_inner());
        open.get(host).cloned()
    }

    /// Serves `connection` from `client` until it closes, errs or has carried
    /// enough.
    pub fn serve<C: Read + Write>(&self, connection: &mut C, client: IpAddr) -> io::Result<()> {
        let mut read = Vec::new();
        for _ in 0..PER_CONNECTION {
            let (head, taken) = loop {
                // The largest any address takes; its own is checked below,
                // once the head names it.
                match request::parse(&read, MOST_BODY) {
                    Ok(Some(found)) => break found,
                    Ok(None) => {}
                    Err(bad) => return refuse(connection, bad),
                }
                if !fill(connection, &mut read)? {
                    return Ok(());
                }
            };
            read.drain(..taken);
            // An address that isn't open is answered 421 below, its body
            // read as any other's.
            let most = self
                .served(&head.host)
                .map_or(MOST_BODY, |s| s.address.body);
            if head.length > most {
                return refuse(connection, Bad::TooLarge);
            }
            let length = usize::try_from(head.length).map_err(|_| io::ErrorKind::InvalidData)?;
            while read.len() < length {
                if !fill(connection, &mut read)? {
                    return Ok(());
                }
            }
            let body: Vec<u8> = read.drain(..length).collect();
            let reply = self.reply(&head, &body, client);
            write(connection, &reply, head.method == "HEAD", head.keep_alive)?;
            if !head.keep_alive {
                return Ok(());
            }
        }
        Ok(())
    }

    /// What `head` and `body` are answered with.
    pub fn reply(&self, head: &Head, body: &[u8], client: IpAddr) -> Reply {
        let Some(served) = self.served(&head.host) else {
            return Reply::own(421, &json!({"detail": "this address isn't served here"}));
        };
        if let Some(route) = served.address.route(&head.path) {
            if !served.allowed(client) {
                return Reply::own(429, &json!({"detail": "too many calls; wait a moment"}));
            }
            return self.call(&served.address, route, head, body);
        }
        let Some(site) = &served.site else {
            return Reply::own(404, &json!({"detail": "nothing is here"}));
        };
        let target = match &head.query {
            Some(query) => format!("{}?{query}", head.path),
            None => head.path.clone(),
        };
        let answer = files::answer(site, &head.method, &target, head.header("if-none-match"));
        Reply {
            status: answer.status,
            headers: answer
                .headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), v.clone()))
                .collect(),
            body: answer.body.to_vec(),
        }
    }

    fn call(&self, address: &Address, route: &call::Route, head: &Head, body: &[u8]) -> Reply {
        let id = self.log.id();
        let now = self.log.now_micros();
        let record = call::call(address, route, head, body, &id, now);
        let Some(_slot) = Slot::take(&self.waiting) else {
            return Reply::own(
                503,
                &json!({"detail": "too many calls are waiting; try again"}),
            );
        };
        if self.log.publish(&route.to, record).is_err() {
            return call::unavailable(&id);
        }
        let wait = Duration::from_secs(address.by_s.min(call::BY_S));
        let key = call::answer_key(&route.to, self.log.principal(), &id);
        let until = Instant::now()
            .checked_add(wait)
            .unwrap_or_else(Instant::now);
        match self.log.answer(&key, until) {
            Some(payload) => call::reply(&payload, &id),
            None => call::timed_out(&id),
        }
    }
}

impl Served {
    /// Whether `client` may send another call now: a bucket of the address's
    /// rate per client address, so one stranger can't fill the log.
    fn allowed(&self, client: IpAddr) -> bool {
        let rate = self.address.per_s.max(1);
        let burst = rate.saturating_mul(BURST_S);
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if buckets.len() > 100_000 {
            buckets.retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(60));
        }
        let (tokens, at) = buckets.entry(client).or_insert((f64::from(burst), now));
        let refilled = now.duration_since(*at).as_secs_f64() * f64::from(rate);
        *tokens = (*tokens + refilled).min(f64::from(burst));
        *at = now;
        if *tokens < 1.0 {
            return false;
        }
        *tokens -= 1.0;
        true
    }
}

/// A place among the calls that wait, given back when dropped.
struct Slot<'a>(&'a AtomicUsize);

impl<'a> Slot<'a> {
    fn take(waiting: &'a AtomicUsize) -> Option<Slot<'a>> {
        waiting
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < WAITING).then(|| n.saturating_add(1))
            })
            .ok()
            .map(|_| Slot(waiting))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Reads what has arrived onto `read`. `false` once the connection ended.
fn fill<C: Read>(connection: &mut C, read: &mut Vec<u8>) -> io::Result<bool> {
    let mut chunk = [0; 16 * 1024];
    let n = connection.read(&mut chunk)?;
    read.extend_from_slice(chunk.get(..n).unwrap_or_default());
    Ok(n > 0)
}

fn refuse<C: Write>(connection: &mut C, bad: Bad) -> io::Result<()> {
    let reply = Reply::own(bad.status(), &json!({"detail": bad.detail()}));
    write(connection, &reply, false, false)
}

fn write<C: Write>(
    connection: &mut C,
    reply: &Reply,
    head_only: bool,
    keep: bool,
) -> io::Result<()> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", reply.status, reason(reply.status));
    for (name, value) in &reply.headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    // A file's answer to HEAD names the length its GET has.
    if !reply.headers.iter().any(|(n, _)| n == "content-length") {
        out.push_str(&format!("content-length: {}\r\n", reply.body.len()));
    }
    if !keep {
        out.push_str("connection: close\r\n");
    }
    out.push_str("\r\n");
    connection.write_all(out.as_bytes())?;
    if !head_only {
        connection.write_all(&reply.body)?;
    }
    connection.flush()
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        414 => "URI Too Long",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}
