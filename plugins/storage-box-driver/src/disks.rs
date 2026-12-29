//! A VM's disk on a box, on the machine the VM runs on. The VM driver, or the
//! relay in front of it, asks for a volume's disk for one start of its VM, on
//! a local socket that answers its uid only, in the words that
//! nl-storage-replicated takes (storage-replicated.md, "To the VM driver").
//! The disk is offered on an NBD socket for that start alone, to that uid.
//!
//! It is offered only while the volume's entry names this machine and that
//! start, this machine holds the volume's claim, and the volume was found on
//! the box. It ends at the VM driver's `close`, or when nobody has been
//! connected for [`Disks::idle`]: a VM driver that restarted no longer knows
//! what it opened.

use std::collections::BTreeMap;
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nl_storage_box::held::{Held, Watch};
use nl_storage_replicated::nbd::{self, Disk as _};
use nl_storage_replicated::socket;
use serde::{Deserialize, Serialize};

use crate::book::{Book, Found};
use crate::boxes::{Boxes, To};

/// Where the VM driver asks, where `--attach` doesn't say.
pub const ATTACH: &str = "/run/ninelives/storage-box/attach";
/// Where the disks' NBD sockets are, where `--disks` doesn't say.
pub const DISKS: &str = "/run/ninelives/storage-box/disks";
const MAX_REQUEST: u64 = 4096;
const REQUEST_WITHIN: Duration = Duration::from_secs(5);
/// The most disks offered at once.
const MAX_OFFERED: usize = 1024;
/// How long a `close` waits for the last flush. The VM driver asks again.
const CLOSE_WITHIN: Duration = Duration::from_secs(20);
/// How long a disk with nobody connected stays offered.
pub const IDLE: Duration = Duration::from_secs(120);
/// How often an offer looks whether it is over.
const LOOK: Duration = Duration::from_millis(20);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    /// `volume`'s disk for start `start` of its VM, for `uid` to connect to.
    Open {
        volume: String,
        start: u64,
        uid: u32,
    },
    /// The VM's QEMU for that start has stopped: flush, and let go.
    Close { volume: String, start: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reply {
    Opened {
        socket: PathBuf,
        export: String,
        length: u64,
    },
    Closed,
    Refused {
        reason: Reason,
    },
}

/// Why not, in nl-storage-replicated's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// This machine isn't to see to such a volume, as last read.
    Unknown,
    /// The volume isn't for that start.
    NotNewestStart,
    /// Its claim isn't held here yet, or it wasn't found on the box yet.
    NotOpened,
    /// Another start's disk is offered, or it is being opened or closed, or
    /// too many disks are offered.
    Busy,
    /// The box refused, or isn't there; or this machine failed.
    Failed,
}

pub struct Disks<B> {
    pub host: String,
    pub book: Arc<Book>,
    pub boxes: Arc<B>,
    pub dir: PathBuf,
    pub idle: Duration,
    offered: Mutex<BTreeMap<String, Offer>>,
}

enum Offer {
    /// Being opened.
    Opening,
    Open(Open),
}

struct Open {
    start: u64,
    reply: Reply,
    over: Arc<Over>,
    watch: Arc<Watch>,
    /// Says how the last flush went, once the offer has ended.
    ended: Arc<Mutex<Receiver<()>>>,
}

/// The way to end an offer from another thread.
#[derive(Default)]
struct Over {
    is: AtomicBool,
    connection: Mutex<Option<UnixStream>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Over {
    fn end(&self) {
        self.is.store(true, Ordering::Release);
        if let Some(c) = lock(&self.connection).as_ref() {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    }

    fn is(&self) -> bool {
        self.is.load(Ordering::Acquire)
    }

    fn connected(&self, c: Option<UnixStream>) {
        *lock(&self.connection) = c;
        // One that came as the offer ended.
        if self.is() {
            self.end();
        }
    }
}

impl<B: Boxes> Disks<B> {
    pub fn new(host: String, book: Arc<Book>, boxes: Arc<B>, dir: PathBuf) -> Self {
        Self {
            host,
            book,
            boxes,
            dir,
            idle: IDLE,
            offered: Mutex::default(),
        }
    }

    /// Whether the volume's disk is offered here, and what it waits for.
    pub fn open_here(&self, volume: &str) -> (bool, Option<String>) {
        match lock(&self.offered).get(volume) {
            None => (false, None),
            Some(Offer::Opening) => (true, None),
            Some(Offer::Open(o)) => (true, o.watch.waits()),
        }
    }

    /// The volumes offered here.
    pub fn all(&self) -> Vec<String> {
        lock(&self.offered).keys().cloned().collect()
    }

    /// Stops offering the volume without a flush, since another machine holds
    /// it now: what this one would still write is not to be written.
    pub fn drop_now(&self, volume: &str) {
        if let Some(Offer::Open(o)) = lock(&self.offered).get(volume) {
            o.watch.stop();
            o.over.end();
        }
    }

    pub fn answer(self: &Arc<Self>, request: &Request) -> Reply {
        match request {
            Request::Open { volume, start, uid } => self.open(volume, *start, *uid),
            Request::Close { volume, start } => self.close(volume, *start),
        }
    }

    fn open(self: &Arc<Self>, volume: &str, start: u64, uid: u32) -> Reply {
        {
            let mut offered = lock(&self.offered);
            match offered.get(volume) {
                // Asked again, as the relay does after a restart.
                Some(Offer::Open(o)) if o.start == start && !o.over.is() => {
                    return o.reply.clone();
                }
                Some(_) => return refused(Reason::Busy),
                None if offered.len() >= MAX_OFFERED => return refused(Reason::Busy),
                None => {}
            }
            offered.insert(volume.to_owned(), Offer::Opening);
        }
        match self.opened(volume, start, uid) {
            Ok(open) => {
                let reply = open.reply.clone();
                // The offer may have ended already, which it can't have said.
                lock(&self.offered).insert(volume.to_owned(), Offer::Open(open));
                reply
            }
            Err(reason) => {
                lock(&self.offered).remove(volume);
                refused(reason)
            }
        }
    }

    fn opened(self: &Arc<Self>, volume: &str, start: u64, uid: u32) -> Result<Open, Reason> {
        let known = self.book.of(volume);
        let wanted = known.wanted.filter(|w| w.host == self.host && !w.deleting);
        let wanted = wanted.ok_or(Reason::Unknown)?;
        if wanted.vm.is_none() || wanted.start != start {
            return Err(Reason::NotNewestStart);
        }
        let there = matches!(known.found, Found::There(l) if l >= wanted.length);
        if !known.held || !there {
            return Err(Reason::NotOpened);
        }
        let to = To {
            boxes: self.boxes.clone(),
            at: wanted.at,
            length: wanted.length,
            epoch: start,
        };
        let held = Held::open(to, wanted.length).map_err(|e| {
            tracing::warn!(volume, error = %e, "opening the volume on its box");
            Reason::Failed
        })?;
        let path = socket::path(&self.dir, volume, start);
        let door = std::fs::create_dir_all(&self.dir)
            .and_then(|()| socket::door(&path))
            .and_then(|l| l.set_nonblocking(true).map(|()| l))
            .map_err(|e| {
                tracing::warn!(volume, error = %e, "the disk's socket");
                Reason::Failed
            })?;
        let (say, ended) = channel();
        let open = Open {
            start,
            reply: Reply::Opened {
                socket: path.clone(),
                export: volume.to_owned(),
                length: wanted.length,
            },
            over: Arc::default(),
            watch: held.watch(),
            ended: Arc::new(Mutex::new(ended)),
        };
        let (this, name, over) = (self.clone(), volume.to_owned(), open.over.clone());
        std::thread::spawn(move || {
            this.offer(&door, uid, &name, held, &over);
            let _ = std::fs::remove_file(&path);
            this.gone(&name, start, &say);
        });
        Ok(open)
    }

    /// Serves the disk until it is over, and flushes it.
    fn offer(
        &self,
        door: &UnixDatagram,
        uid: u32,
        volume: &str,
        mut disk: Held<To<B>>,
        over: &Over,
    ) {
        let mut since = Instant::now();
        while !over.is() && !disk.watch().fenced() {
            let mut conn = match socket::taken_from(door, uid) {
                Ok(Some(c)) => c,
                Ok(None) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if since.elapsed() >= self.idle {
                        tracing::info!(volume, "nobody is connected to the disk; letting go");
                        break;
                    }
                    std::thread::sleep(LOOK);
                    continue;
                }
                Err(e) => {
                    tracing::warn!(volume, error = %e, "the disk's socket");
                    std::thread::sleep(LOOK);
                    continue;
                }
            };
            over.connected(conn.try_clone().ok());
            let ended = match nbd::negotiate(&mut conn, volume, disk.length()) {
                Ok(()) => nbd::transmit(&mut conn, &mut disk),
                Err(e) => e,
            };
            tracing::debug!(volume, ?ended, "a connection to the disk ended");
            over.connected(None);
            if disk.watch().fenced() {
                tracing::warn!(volume, "the volume was fenced by another machine; dropping");
                return;
            }
            since = Instant::now();
        }
        // It waits for a box that is away, unless the disk is dropped or fenced.
        if !disk.watch().fenced()
            && let Err(e) = disk.flush()
        {
            tracing::warn!(volume, error = e, "the disk's last flush");
        }
    }

    fn gone(&self, volume: &str, start: u64, say: &Sender<()>) {
        loop {
            let mut offered = lock(&self.offered);
            match offered.get(volume) {
                // Not even written down yet.
                Some(Offer::Opening) => {
                    drop(offered);
                    std::thread::sleep(LOOK);
                }
                Some(Offer::Open(o)) if o.start == start => {
                    offered.remove(volume);
                    break;
                }
                _ => break,
            }
        }
        let _ = say.send(());
    }

    fn close(&self, volume: &str, start: u64) -> Reply {
        let ended = match lock(&self.offered).get(volume) {
            Some(Offer::Open(o)) if o.start == start => {
                o.over.end();
                o.ended.clone()
            }
            Some(Offer::Opening) => return refused(Reason::Busy),
            // Another start's, or none: that one is closed.
            _ => return Reply::Closed,
        };
        // An error is an offer that has ended and was waited for already.
        let _ = lock(&ended).recv_timeout(CLOSE_WITHIN);
        match lock(&self.offered).get(volume) {
            Some(Offer::Open(o)) if o.start == start => refused(Reason::Failed),
            _ => Reply::Closed,
        }
    }
}

fn refused(reason: Reason) -> Reply {
    Reply::Refused { reason }
}

/// Binds the socket that the VM driver asks on, through the disk relay.
pub fn door(path: &Path) -> io::Result<UnixDatagram> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    socket::door(path)
}

/// Answers `uid`'s requests on `door`, each on a thread of its own, since
/// a box may take long. Returns when the socket fails.
pub fn serve<B: Boxes>(door: &UnixDatagram, uid: u32, disks: &Arc<Disks<B>>) -> io::Error {
    loop {
        match socket::taken_from(door, uid) {
            Ok(Some(conn)) => {
                let disks = disks.clone();
                std::thread::spawn(move || {
                    if let Err(e) = one(conn, &disks) {
                        tracing::warn!(error = %e, "a request for a disk");
                    }
                });
            }
            Ok(None) => tracing::warn!("a request from another user was closed"),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return e,
        }
    }
}

fn one<B: Boxes>(mut conn: UnixStream, disks: &Arc<Disks<B>>) -> io::Result<()> {
    conn.set_read_timeout(Some(REQUEST_WITHIN))?;
    conn.set_write_timeout(Some(REQUEST_WITHIN))?;
    let mut line = String::new();
    BufReader::new((&conn).take(MAX_REQUEST)).read_line(&mut line)?;
    let request = serde_json::from_str(&line)?;
    let mut reply = serde_json::to_vec(&disks.answer(&request))?;
    reply.push(b'\n');
    conn.write_all(&reply)
}

#[cfg(test)]
mod tests;
