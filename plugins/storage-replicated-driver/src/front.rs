//! `nl-disk-relay`, a small program in front of nl-storage-replicated that
//! holds each VM's disk connection across a restart of the service
//! ([`nl_storage_replicated::relay`]). It takes the VM driver's requests in
//! the service's own form ([`crate::disks`]), passes each on as its own
//! uid, and offers each disk on a socket of its own for the same start, to
//! the uid the VM driver names. Behind that socket it relays to the
//! service's, and asks the service to open the volume again when the
//! service's socket is gone.
//!
//! It is a program of its own because the service restarts for its own
//! reasons, and so does the VM driver; QEMU's connection has to be held by
//! something that does neither.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read as _, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nl_storage_replicated::relay::relay;
use nl_storage_replicated::socket;

use crate::disks::{MAX_HELD, MAX_REQUEST, Reason, Reply, Request};

/// Where the VM driver asks the relay, where `--attach` doesn't say.
pub const ATTACH: &str = "/run/ninelives/disk-relay/attach";
/// Where the relay offers the disks, where `--disks` doesn't say.
pub const DISKS: &str = "/run/ninelives/disk-relay/disks";
/// How long the service has to answer a request: an open waits up to 30 s
/// for the record.
const SERVICE_WITHIN: Duration = Duration::from_secs(40);
/// How long the VM driver has to send its request.
const REQUEST_WITHIN: Duration = Duration::from_secs(5);
/// Between tries to reach the service again.
const AGAIN: Duration = Duration::from_millis(500);

pub struct Front {
    /// The service's socket for the VM driver's requests.
    pub service: PathBuf,
    /// Where this relay's sockets for the disks are.
    pub dir: PathBuf,
    /// This program's uid, which the service is told connects.
    pub uid: u32,
    /// The disks offered, by volume: the start, the answer, and the
    /// socket.
    held: Mutex<BTreeMap<String, Held>>,
}

#[derive(Clone)]
struct Held {
    start: u64,
    reply: Reply,
    socket: PathBuf,
}

impl Front {
    pub fn new(service: PathBuf, dir: PathBuf, uid: u32) -> Self {
        Front {
            service,
            dir,
            uid,
            held: Mutex::new(BTreeMap::new()),
        }
    }

    fn held(&self) -> MutexGuard<'_, BTreeMap<String, Held>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn answer(self: &Arc<Self>, request: &Request) -> Reply {
        match request {
            Request::Open { volume, start, uid } => self.open(volume, *start, *uid),
            Request::Close { volume, start } => self.close(volume, *start),
        }
    }

    fn open(self: &Arc<Self>, volume: &str, start: u64, uid: u32) -> Reply {
        match self.held().get(volume) {
            Some(h) if h.start == start => return h.reply.clone(),
            // The service says whether a newer start may have the disk, and
            // ends the older one, which nobody closed.
            Some(h) if h.start > start => return refused(Reason::Busy),
            _ => {}
        }
        if self.held().len() >= MAX_HELD {
            return refused(Reason::Busy);
        }
        let (service_socket, export, length) = match self.ask_open(volume, start) {
            Ok(Reply::Opened {
                socket,
                export,
                length,
            }) => (socket, export, length),
            Ok(other) => return other,
            Err(e) => {
                tracing::warn!(volume, error = %e, "asking nl-storage-replicated to open");
                return refused(Reason::Failed);
            }
        };
        if std::fs::create_dir_all(&self.dir).is_err() {
            return refused(Reason::Failed);
        }
        let path = socket::path(&self.dir, volume, start);
        // Held from here: the VM driver may ask again while it waits, and a
        // second listener would take the path from the first.
        let mut held = self.held();
        match held.get(volume) {
            Some(h) if h.start == start => return h.reply.clone(),
            Some(h) if h.start > start => return refused(Reason::Busy),
            _ => {}
        }
        let listener = match socket::listen(&path) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(volume, error = %e, "the disk's socket");
                return refused(Reason::Failed);
            }
        };
        let reply = Reply::Opened {
            socket: path.clone(),
            export: export.clone(),
            length,
        };
        let older = held.insert(
            volume.to_owned(),
            Held {
                start,
                reply: reply.clone(),
                socket: path,
            },
        );
        drop(held);
        if let Some(older) = older {
            end(&older.socket);
        }
        let (this, volume) = (self.clone(), volume.to_owned());
        std::thread::spawn(move || {
            this.offer(
                &listener,
                uid,
                &volume,
                start,
                (&service_socket, &export, length),
            );
        });
        reply
    }

    /// Offers the disk to the connecting QEMU, one connection at a time,
    /// each relayed to the service until it ends, until the volume is
    /// closed or over here.
    fn offer(
        self: &Arc<Self>,
        listener: &UnixListener,
        uid: u32,
        volume: &str,
        start: u64,
        (service_socket, export, length): (&Path, &str, u64),
    ) {
        loop {
            let conn = socket::accept_from(listener, uid);
            if !self.offers(volume, start) {
                return;
            }
            let conn = match conn {
                Ok(Some(c)) => c,
                Ok(None) => {
                    tracing::warn!(volume, uid, "closed a connection from another uid");
                    continue;
                }
                Err(e) => {
                    tracing::warn!(volume, error = %e, "the disk's socket failed");
                    self.forget(volume, start);
                    return;
                }
            };
            let mut socket_now = service_socket.to_owned();
            let ended = relay(conn, export, length, || {
                self.connect(volume, start, &mut socket_now)
            });
            tracing::info!(volume, ?ended, "a VM's connection ended");
        }
    }

    /// A connection to the service's socket for the disk: the one it last
    /// gave, else the one it gives when asked to open the volume again
    /// (after a restart). `None` once the volume is over here or closed.
    fn connect(&self, volume: &str, start: u64, socket_now: &mut PathBuf) -> Option<UnixStream> {
        loop {
            if !self.offers(volume, start) {
                return None;
            }
            if let Ok(s) = UnixStream::connect(&*socket_now) {
                return Some(s);
            }
            match self.ask_open(volume, start) {
                Ok(Reply::Opened { socket, .. }) => *socket_now = socket,
                Ok(Reply::Refused {
                    reason: Reason::Unknown | Reason::NotCurrent | Reason::NotNewestStart,
                }) => {
                    tracing::info!(volume, start, "the volume is over here");
                    self.forget(volume, start);
                    return None;
                }
                Ok(_) | Err(_) => std::thread::sleep(AGAIN),
            }
        }
    }

    fn offers(&self, volume: &str, start: u64) -> bool {
        self.held().get(volume).is_some_and(|h| h.start == start)
    }

    fn forget(&self, volume: &str, start: u64) {
        let mut held = self.held();
        if let Some(h) = held.get(volume)
            && h.start == start
        {
            let _ = std::fs::remove_file(&h.socket);
            held.remove(volume);
        }
    }

    fn ask_open(&self, volume: &str, start: u64) -> io::Result<Reply> {
        ask(
            &self.service,
            &Request::Open {
                volume: volume.to_owned(),
                start,
                uid: self.uid,
            },
        )
    }

    /// Passes the close on, and offers the disk no more. QEMU has stopped,
    /// so nothing waits on the relay.
    fn close(&self, volume: &str, start: u64) -> Reply {
        let reply = ask(
            &self.service,
            &Request::Close {
                volume: volume.to_owned(),
                start,
            },
        );
        let socket = self
            .held()
            .get(volume)
            .filter(|h| h.start == start)
            .map(|h| h.socket.clone());
        self.held().retain(|v, h| v != volume || h.start != start);
        if let Some(socket) = socket {
            end(&socket);
        }
        reply.unwrap_or_else(|e| {
            tracing::warn!(volume, error = %e, "passing a close on");
            refused(Reason::Failed)
        })
    }
}

/// Ends an offer no longer held: its thread sees that at its next
/// connection.
fn end(socket: &Path) {
    let _ = UnixStream::connect(socket);
    let _ = std::fs::remove_file(socket);
}

fn refused(reason: Reason) -> Reply {
    Reply::Refused { reason }
}

/// One request to the service, a line of JSON each way.
fn ask(service: &Path, request: &Request) -> io::Result<Reply> {
    let conn = UnixStream::connect(service)?;
    conn.set_read_timeout(Some(SERVICE_WITHIN))?;
    let mut line = serde_json::to_vec(request).map_err(io::Error::other)?;
    line.push(b'\n');
    (&conn).write_all(&line)?;
    let mut reply = String::new();
    BufReader::new((&conn).take(MAX_REQUEST)).read_line(&mut reply)?;
    serde_json::from_str(&reply).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The VM driver's socket, as the service's: each request on a thread of
/// its own, from the VM driver's uid only.
pub fn serve(listener: &UnixListener, vm_driver: u32, front: &Arc<Front>) -> io::Result<()> {
    loop {
        let Some(conn) = socket::accept_from(listener, vm_driver)? else {
            continue;
        };
        let front = front.clone();
        std::thread::spawn(move || {
            if let Err(e) = answer(conn, &front) {
                tracing::info!(error = %e, "a request from the VM driver");
            }
        });
    }
}

/// Reads one request, a line of JSON, and writes its reply.
pub fn answer(conn: UnixStream, front: &Arc<Front>) -> io::Result<()> {
    conn.set_read_timeout(Some(REQUEST_WITHIN))?;
    let mut line = String::new();
    BufReader::new((&conn).take(MAX_REQUEST)).read_line(&mut line)?;
    let request: Request =
        serde_json::from_str(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut out = serde_json::to_vec(&front.answer(&request)).map_err(io::Error::other)?;
    out.push(b'\n');
    (&conn).write_all(&out)
}

#[cfg(test)]
mod tests;
