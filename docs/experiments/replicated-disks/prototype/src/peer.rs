//! The wire between two machines, and the side that keeps the second copy.
//! A frame is op, status, id, offset, length, then the payload. The keeper
//! applies a session's frames in order and answers each.

use std::collections::HashMap;
use std::io::{BufReader, BufWriter, Error, ErrorKind, Read, Result, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, RwLock, mpsc};
use std::time::{Duration, Instant};

use crate::Node;
use crate::store::Store;

pub const HELLO: u8 = 0;
pub const WRITE: u8 = 1;
pub const ZERO: u8 = 2;
pub const FLUSH: u8 = 3;
pub const HASH: u8 = 4;
const OK: u8 = 0;
const FENCED: u8 = 1;
const FAILED: u8 = 2;
/// One copy step, and the unit the dirty map counts in.
pub const REGION: usize = 64 << 10;
/// One comparison request: a hash for each of its regions comes back.
pub const CHUNK: usize = 1 << 20;

pub struct Frame {
    pub op: u8,
    pub status: u8,
    pub id: u64,
    pub off: u64,
    pub len: u32,
    pub body: Vec<u8>,
}

impl Frame {
    fn read(r: &mut impl Read) -> Result<Self> {
        let mut h = [0; 26];
        r.read_exact(&mut h)?;
        let n = |a: usize| u64::from_le_bytes(h[a..a + 8].try_into().unwrap());
        let body_len = u32::from_le_bytes(h[22..26].try_into().unwrap());
        let mut body = vec![0; body_len as usize];
        r.read_exact(&mut body)?;
        Ok(Self {
            op: h[0],
            status: h[1],
            id: n(2),
            off: n(10),
            len: u32::from_le_bytes(h[18..22].try_into().unwrap()),
            body,
        })
    }
}

fn send(
    w: &mut impl Write,
    op: u8,
    status: u8,
    id: u64,
    off: u64,
    len: u32,
    body: &[u8],
) -> Result<()> {
    let mut h = [0; 26];
    h[0] = op;
    h[1] = status;
    h[2..10].copy_from_slice(&id.to_le_bytes());
    h[10..18].copy_from_slice(&off.to_le_bytes());
    h[18..22].copy_from_slice(&len.to_le_bytes());
    h[22..26].copy_from_slice(&(body.len() as u32).to_le_bytes());
    w.write_all(&h)?;
    w.write_all(body)
}

/// One volume's copy on this machine, whether this machine serves it or keeps it for another.
pub struct Vol {
    pub store: Store,
    epoch_file: PathBuf,
    /// Every write to this copy passes here, the local disk's as well as the
    /// peer's: shared while one is applied, exclusive to raise the fence. So
    /// raising it waits for the writes in hand and refuses every later one.
    gate: RwLock<Gate>,
}

struct Gate {
    epoch: u64,
    session: u64,
    sock: Option<TcpStream>,
}

impl Vol {
    pub fn open(dir: &Path, name: &str, volatile: bool) -> Result<Self> {
        let epoch_file = dir.join(format!("{name}.epoch"));
        let epoch = std::fs::read_to_string(&epoch_file)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        Ok(Self {
            store: Store::open(&dir.join(format!("{name}.raw")), volatile)?,
            epoch_file,
            gate: RwLock::new(Gate {
                epoch,
                session: 0,
                sock: None,
            }),
        })
    }

    /// Raises the fence and ends whatever session was open. Returns the new session's number.
    pub fn fence(&self, epoch: u64, sock: Option<TcpStream>) -> std::result::Result<u64, u64> {
        let mut g = self.gate.write().unwrap();
        if epoch < g.epoch {
            return Err(g.epoch);
        }
        if epoch > g.epoch {
            let tmp = self.epoch_file.with_extension("tmp");
            let save = || -> Result<()> {
                let mut f = std::fs::File::create(&tmp)?;
                writeln!(f, "{epoch}")?;
                f.sync_all()?;
                std::fs::rename(&tmp, &self.epoch_file)?;
                std::fs::File::open(self.epoch_file.parent().unwrap())?.sync_all()
            };
            save().expect("saving the epoch");
            g.epoch = epoch;
        }
        if let Some(old) = g.sock.take()
            && !crate::broken("fence")
        {
            let _ = old.shutdown(Shutdown::Both);
        }
        g.session += 1;
        g.sock = sock;
        Ok(g.session)
    }

    /// Runs a write of this machine's own disk, unless a later session has the copy.
    pub fn local(&self, session: u64, f: impl FnOnce(&Store) -> Result<()>) -> Result<()> {
        let g = self.gate.read().unwrap();
        if g.session != session && !crate::broken("own gate") {
            return Err(Error::other("fenced"));
        }
        f(&self.store)
    }

    fn apply(&self, session: u64, f: &Frame) -> (u8, Vec<u8>) {
        let g = self.gate.read().unwrap();
        if g.session != session && !crate::broken("fence") {
            return (FENCED, vec![]);
        }
        let done = |r: Result<()>| (if r.is_ok() { OK } else { FAILED }, vec![]);
        match f.op {
            WRITE => done(self.store.write(f.off, &f.body)),
            ZERO => done(self.store.zero(f.off, f.len as usize)),
            FLUSH => done(self.store.flush()),
            HASH => match hashes(&self.store, f.off, f.len as usize) {
                Ok(h) => (OK, h.concat()),
                Err(_) => (FAILED, vec![]),
            },
            _ => (FAILED, vec![]),
        }
    }
}

/// A hash per region, or none at all when the whole range is a hole.
pub fn hashes(s: &Store, off: u64, len: usize) -> Result<Vec<[u8; 32]>> {
    if s.hole(off, len) {
        return Ok(vec![]);
    }
    let mut b = vec![0; len];
    s.read(off, &mut b)?;
    Ok(b.chunks(REGION)
        .map(|r| *blake3::hash(r).as_bytes())
        .collect())
}

pub fn serve(node: &Arc<Node>, l: TcpListener) {
    for c in l.incoming().flatten() {
        let node = node.clone();
        std::thread::spawn(move || keep(&node, c));
    }
}

fn keep(node: &Node, c: TcpStream) -> Result<()> {
    c.set_nodelay(true)?;
    let mut r = BufReader::with_capacity(1 << 20, c.try_clone()?);
    let hello = Frame::read(&mut r)?;
    let name = String::from_utf8(hello.body.clone()).map_err(|_| ErrorKind::InvalidData)?;
    let vol = node.vol(&name)?;
    let session = match vol.fence(hello.off, Some(c.try_clone()?)) {
        Ok(s) => s,
        Err(high) => return send(&mut &c, HELLO, FENCED, hello.id, high, 0, &[]),
    };
    // Answers go through a queue so a test can make the peer look further away.
    let (tx, rx) = mpsc::channel::<(Instant, u8, u8, u64, u64, Vec<u8>)>();
    let delay = node.ack_delay;
    std::thread::spawn(move || -> Result<()> {
        let mut w = BufWriter::new(c);
        while let Ok((at, op, st, id, v, body)) = rx.recv() {
            if !delay.is_zero() {
                while Instant::now() < at + delay {
                    std::thread::sleep(
                        (at + delay)
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_micros(20)),
                    );
                }
            }
            send(&mut w, op, st, id, v, 0, &body)?;
            w.flush()?;
        }
        Ok(())
    });
    let _ = tx.send((Instant::now(), HELLO, OK, hello.id, node.instance, vec![]));
    loop {
        let f = Frame::read(&mut r)?;
        let at = Instant::now();
        let (st, body) = vol.apply(session, &f);
        if tx.send((at, f.op, st, f.id, 0, body)).is_err() || st == FENCED {
            return Err(Error::other("session over"));
        }
    }
}

/// The holder's end of a session. Once a call fails or times out it is dead
/// for good: nothing sent on it is taken as done unless its answer came.
pub struct Session {
    w: Mutex<TcpStream>,
    waiting: Mutex<HashMap<u64, mpsc::SyncSender<Frame>>>,
    next: AtomicU64,
    dead: AtomicBool,
    timeout: Duration,
    pub instance: u64,
}

pub struct Pending(mpsc::Receiver<Frame>, Arc<Session>);

impl Pending {
    pub fn wait(self) -> Option<Frame> {
        match self.0.recv_timeout(self.1.timeout) {
            Ok(f) if f.status == OK => Some(f),
            _ => {
                self.1.kill();
                None
            }
        }
    }
}

impl Session {
    pub fn connect(at: SocketAddr, vol: &str, epoch: u64, timeout: Duration) -> Result<Arc<Self>> {
        let c = TcpStream::connect_timeout(&at, timeout)?;
        c.set_nodelay(true)?;
        c.set_read_timeout(Some(timeout))?;
        c.set_write_timeout(Some(timeout))?;
        send(&mut &c, HELLO, 0, 0, epoch, 0, vol.as_bytes())?;
        let mut r = BufReader::with_capacity(1 << 20, c.try_clone()?);
        let hi = Frame::read(&mut r)?;
        if hi.status != OK {
            return Err(Error::other(format!("fenced at {}", hi.off)));
        }
        c.set_read_timeout(None)?;
        let s = Arc::new(Self {
            w: Mutex::new(c),
            waiting: Mutex::default(),
            next: AtomicU64::new(1),
            dead: AtomicBool::new(false),
            timeout,
            instance: hi.off,
        });
        let me = s.clone();
        std::thread::spawn(move || {
            while let Ok(f) = Frame::read(&mut r) {
                let to = me.waiting.lock().unwrap().remove(&f.id);
                if let Some(to) = to {
                    let _ = to.send(f);
                }
            }
            me.kill();
        });
        Ok(s)
    }

    pub fn call(self: &Arc<Self>, op: u8, off: u64, len: u32, body: &[u8]) -> Pending {
        let id = self.next.fetch_add(1, SeqCst);
        let (tx, rx) = mpsc::sync_channel(1);
        self.waiting.lock().unwrap().insert(id, tx);
        let sent = send(&mut *self.w.lock().unwrap(), op, 0, id, off, len, body);
        if sent.is_err() || self.dead.load(SeqCst) {
            self.kill();
        }
        Pending(rx, self.clone())
    }

    pub fn kill(&self) {
        self.dead.store(true, SeqCst);
        // Dropping the senders wakes every waiter with no answer.
        self.waiting.lock().unwrap().clear();
        if let Ok(w) = self.w.lock() {
            let _ = w.shutdown(Shutdown::Both);
        }
    }

    pub fn alive(&self) -> bool {
        !self.dead.load(SeqCst)
    }
}
