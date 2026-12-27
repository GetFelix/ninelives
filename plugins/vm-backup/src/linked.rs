//! The repository in the bucket for a step that holds no key of the bucket's
//! (vm-backup.md, "Keys and credentials"): each request goes by a signed link,
//! which the step asks for over the descriptor that came with it
//! ([`crate::asks`]). Where the repository is and its key come with the first
//! link, the one for its `config`.
//!
//! `nl-links` signs only what the step on the log needs, so a request for
//! anything else ends here with its refusal.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use nl_vm_images::links::{Answer, Granted, Link, Opener};
use ring::rand::{SecureRandom, SystemRandom};
use rustix::io::Errno;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{RecvFlags, SendFlags, recv, send};

use crate::asks::{MAX_MESSAGE, NONE, SEALED};
use crate::format::{ChunkId, RepoKey};
use crate::http::Response;
use crate::https::{self, Tls};
use crate::image::link_target;
use crate::links::EXPIRES;
use crate::links::ask::Asked;
use crate::links::steps::{MOST, Want};
use crate::repo::{Listing, Next, REQUEST_LIMIT, Store, StoreError};
use crate::s3::{self, Endpoint, Method, Request, S3Error};

/// A link is used no later than this after it was asked for: it is good for
/// [`EXPIRES`] seconds, by the bucket's clock.
const FRESH: Duration = Duration::from_secs(EXPIRES as u64 * 2 / 3);
/// How long an answer may take. The service at the other end asks `nl-links`
/// again for a while, and says so when it gives up.
const ANSWER: Duration = Duration::from_secs(5 * 60);

/// Who gives the links.
pub trait Asks {
    fn ask(&self, wants: &[Want]) -> Result<Granted, StoreError>;
}

fn none(why: impl Into<String>) -> StoreError {
    StoreError::Links(why.into())
}

/// The descriptor that came with the step.
pub struct Service(OwnedFd);

impl Service {
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        set_socket_timeout(&fd, Timeout::Recv, Some(ANSWER))?;
        set_socket_timeout(&fd, Timeout::Send, Some(ANSWER))?;
        Ok(Self(fd))
    }

    fn message(&self) -> Result<Vec<u8>, Errno> {
        // One more than there is, so that a longer one shows.
        let mut bytes = vec![0; MAX_MESSAGE.saturating_add(1)];
        let n = loop {
            match recv(&self.0, bytes.as_mut_slice(), RecvFlags::empty()) {
                Ok((_, n)) => break n,
                Err(Errno::INTR) => {}
                Err(e) => return Err(e),
            }
        };
        bytes.truncate(n);
        Ok(bytes)
    }
}

impl Asks for Service {
    fn ask(&self, wants: &[Want]) -> Result<Granted, StoreError> {
        let rng = SystemRandom::new();
        let opener = Opener::new(&rng).map_err(|_| none("no key could be made"))?;
        let mut id = [0; crate::asks::ID];
        rng.fill(&mut id).map_err(|_| none("no id could be made"))?;
        let asked = Asked {
            id,
            key: opener.public(),
            wants: wants.to_vec(),
        };
        send(&self.0, &asked.encode(), SendFlags::NOSIGNAL)
            .map_err(|e| none(format!("whoever asked for the step is gone: {e}")))?;
        let answer = self
            .message()
            .map_err(|e| none(format!("no answer came: {e}")))?;
        let sealed = match answer.split_first() {
            None => return Err(none("whoever asked for the step is gone")),
            Some((&SEALED, sealed)) if answer.len() <= MAX_MESSAGE => sealed,
            Some((&NONE, why)) => return Err(none(String::from_utf8_lossy(why))),
            Some(_) => return Err(none("the answer doesn't read")),
        };
        match opener.open(&id, sealed) {
            Ok(Answer::Granted(granted)) => Ok(granted),
            Ok(Answer::Refused(why)) => Err(none(format!("nl-links refused: {why}"))),
            Err(_) => Err(none("the answer isn't for this step")),
        }
    }
}

/// What a link does, and with which object or, for a list, from where.
type Use = (&'static str, String);

struct Held {
    target: String,
    until: Instant,
}

/// The bucket by links.
pub struct LinkedStore<A> {
    asks: A,
    tls: Tls,
    endpoint: Endpoint,
    /// The repository's place in the bucket.
    prefix: String,
    /// Links that were asked for and not used yet.
    held: RefCell<BTreeMap<Use, Held>>,
}

impl<A: Asks> LinkedStore<A> {
    /// The repository's bucket and its key, as the first answer has them.
    pub fn begin(asks: A, tls: Tls) -> Result<(Self, RepoKey), StoreError> {
        let until = fresh();
        let first = asks.ask(&[Want::Config])?;
        let key = first
            .key
            .and_then(|key| RepoKey::new(&key).ok())
            .ok_or_else(|| none("the answer has no repository key"))?;
        let [link] = first.links.as_slice() else {
            return Err(none("the answer isn't one link"));
        };
        let unread = || none("the link isn't one for a repository");
        let endpoint = Endpoint::of_link(&link.url).ok_or_else(unread)?;
        let target = link_target(&link.url, &endpoint).map_err(|_| unread())?;
        let prefix = path_of(&target)
            .strip_prefix(&format!("/{}/", endpoint.bucket))
            .and_then(|key| key.strip_suffix("/config"))
            .filter(|prefix| !prefix.is_empty() && !prefix.contains('%'))
            .ok_or_else(unread)?
            .to_owned();
        let store = Self {
            asks,
            tls,
            endpoint,
            held: RefCell::default(),
            prefix,
        };
        let config = format!("{}/config", store.prefix);
        store.hold((Method::Get.as_str(), config), link, until)?;
        Ok((store, key))
    }

    /// Where the repository is in the bucket.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// What to ask for to do `method` with the object `key`.
    fn want(&self, method: Method, key: &str) -> Option<Want> {
        let rest = key.strip_prefix(&self.prefix)?.strip_prefix('/')?;
        if rest == "config" {
            return match method {
                Method::Get => Some(Want::Config),
                Method::Put => Some(Want::NewConfig),
                _ => None,
            };
        }
        if let Some(rest) = rest.strip_prefix("backups/") {
            let (vm, backup) = rest.split_once('/')?;
            let (vm, backup) = (vm.to_owned(), backup.to_owned());
            return match method {
                Method::Get => Some(Want::Manifest { vm, backup }),
                Method::Put => Some(Want::NewManifest { vm, backup }),
                Method::Delete => Some(Want::DropManifest { vm, backup }),
                _ => None,
            };
        }
        let id = rest.rsplit('/').next().and_then(ChunkId::from_hex)?;
        if id.object(&self.prefix) != key {
            return None;
        }
        match method {
            Method::Get => Some(Want::Chunk(id)),
            Method::Head | Method::Put => Some(Want::Send(id)),
            Method::Delete => Some(Want::DropChunk(id)),
            _ => None,
        }
    }

    /// Keeps `link` for `what`, if that is what it is for.
    fn hold(&self, what: Use, link: &Link, until: Instant) -> Result<(), StoreError> {
        let target = link_target(&link.url, &self.endpoint)
            .map_err(|_| none("a link is for another bucket"))?;
        let (method, key) = &what;
        let path = format!("/{}/{key}", self.endpoint.bucket);
        if link.method != *method || path_of(&target) != path {
            return Err(none("a link is for something else"));
        }
        self.held.borrow_mut().insert(what, Held { target, until });
        Ok(())
    }

    fn held(&self, what: &Use) -> Option<String> {
        let held = self.held.borrow_mut().remove(what)?;
        (Instant::now() < held.until).then_some(held.target)
    }

    /// Asks for links for each of `keys`, in as many asks as it takes.
    fn ask(&self, method: Method, keys: &[String]) -> Result<(), StoreError> {
        for keys in keys.chunks(MOST) {
            let wants = keys
                .iter()
                .map(|key| self.want(method, key))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| none("nothing in a repository is called that"))?;
            let until = fresh();
            let links = self.asks.ask(&wants)?.links;
            let mut links = links.iter();
            for (want, key) in wants.iter().zip(keys) {
                let both = [Method::Head, Method::Put];
                let of = match want {
                    Want::Send(_) => &both[..],
                    _ => &[method],
                };
                for method in of {
                    let link = links.next().ok_or_else(|| none("a link is missing"))?;
                    self.hold((method.as_str(), key.clone()), link, until)?;
                }
            }
        }
        Ok(())
    }

    /// What a list's link names, which is the bucket itself.
    fn list_target(&self, link: &Link) -> Option<String> {
        let rest = link.url.strip_prefix("https://")?;
        let rest = rest.strip_prefix(&self.endpoint.host_header())?;
        let query = rest.strip_prefix(&format!("/{}?", self.endpoint.bucket))?;
        let ok = link.method == Method::Get.as_str()
            && query.contains("X-Amz-Signature=")
            && query.bytes().all(|b| b.is_ascii_graphic() && b != b'#');
        ok.then(|| rest.to_owned())
    }

    fn send(
        &self,
        method: Method,
        target: String,
        body: &[u8],
        max: usize,
    ) -> Result<Response, StoreError> {
        let mut headers = vec![("host".to_owned(), self.endpoint.host_header())];
        if method == Method::Put {
            // Signed so: nothing that is there is written over.
            headers.push(("if-none-match".to_owned(), "*".to_owned()));
        }
        let request = Request {
            method,
            path: target,
            query: Vec::new(),
            headers,
            payload_sha256: String::new(),
            length: body.len(),
        };
        https::send(
            &self.tls,
            &self.endpoint,
            &request,
            body,
            max.max(s3::MAX_LIST_BODY),
            Instant::now()
                .checked_add(REQUEST_LIMIT)
                .unwrap_or_else(Instant::now),
        )
        .map_err(StoreError::Transport)
    }

    fn call(
        &self,
        method: Method,
        key: &str,
        body: &[u8],
        max: usize,
    ) -> Result<Response, StoreError> {
        let what = (method.as_str(), key.to_owned());
        let target = match self.held(&what) {
            Some(target) => target,
            None => {
                self.ask(method, std::slice::from_ref(&what.1))?;
                self.held(&what).ok_or_else(|| none("a link is missing"))?
            }
        };
        self.send(method, target, body, max)
    }

    /// Whether `body` was written: `false` if something was there.
    fn write(&self, key: &str, body: &[u8]) -> Result<bool, StoreError> {
        let r = self.call(Method::Put, key, body, 0)?;
        match r.status {
            412 => Ok(false),
            _ => expect_ok(&r).map(|()| true),
        }
    }
}

fn fresh() -> Instant {
    let now = Instant::now();
    now.checked_add(FRESH).unwrap_or(now)
}

fn path_of(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

fn expect_ok(r: &Response) -> Result<(), StoreError> {
    s3::check_status(r.status, &r.body).map_err(StoreError::S3)
}

impl<A: Asks> Store for LinkedStore<A> {
    fn put(&self, key: &str, body: &[u8]) -> Result<(), StoreError> {
        // A chunk that is there has these bytes under this name: another
        // backup sent it since this one looked. Another backup's manifest
        // isn't this one's.
        let chunk = matches!(self.want(Method::Put, key), Some(Want::Send(_)));
        match self.write(key, body)? || chunk {
            true => Ok(()),
            false => Err(none(format!("{key} is there already"))),
        }
    }

    fn put_new(&self, key: &str, body: &[u8]) -> Result<bool, StoreError> {
        self.write(key, body)
    }

    fn get(&self, key: &str, max: usize) -> Result<Option<Vec<u8>>, StoreError> {
        let r = self.call(Method::Get, key, &[], max)?;
        if r.status == 404 {
            return Ok(None);
        }
        expect_ok(&r)?;
        if r.body.len() > max {
            return Err(StoreError::S3(S3Error::Body("object too long")));
        }
        Ok(Some(r.body))
    }

    fn exists(&self, key: &str) -> Result<bool, StoreError> {
        let r = self.call(Method::Head, key, &[], 0)?;
        match r.status {
            404 => Ok(false),
            _ => expect_ok(&r).map(|()| true),
        }
    }

    fn delete(&self, key: &str) -> Result<(), StoreError> {
        let r = self.call(Method::Delete, key, &[], 0)?;
        match r.status {
            404 => Ok(()),
            _ => expect_ok(&r),
        }
    }

    fn list(&self, prefix: &str) -> Result<Listing, StoreError> {
        let of = prefix
            .strip_prefix(&self.prefix)
            .map(|rest| rest.trim_matches('/'));
        let mut listing = Listing::default();
        let mut after: Option<String> = None;
        loop {
            let from = after.clone();
            let want = match of {
                Some("backups") => Want::Backups { after: from },
                Some("chunks") => Want::Chunks { after: from },
                _ => return Err(none("a repository has no such list")),
            };
            let links = self.asks.ask(&[want])?.links;
            let [link] = links.as_slice() else {
                return Err(none("the answer isn't one link"));
            };
            let target = self
                .list_target(link)
                .ok_or_else(|| none("a link is for something else"))?;
            let r = self.send(Method::Get, target, &[], s3::MAX_LIST_BODY)?;
            expect_ok(&r)?;
            let page = s3::parse_list(&r.body).map_err(StoreError::S3)?;
            listing.objects.extend(page.objects);
            listing.now = r.header("date").and_then(s3::parse_http_date);
            match page.next {
                // A store that hands back the token it was given would loop.
                Some(next) if after.as_deref() != Some(next.as_str()) => after = Some(next),
                Some(_) => return Err(StoreError::S3(S3Error::Body("list token repeated"))),
                None => return Ok(listing),
            }
        }
    }

    fn ahead(&self, next: Next, keys: &[String]) -> Result<(), StoreError> {
        let method = match next {
            Next::Get => Method::Get,
            Next::Send => Method::Head,
            Next::Delete => Method::Delete,
        };
        self.ask(method, keys)
    }
}
