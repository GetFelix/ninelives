//! A VM's disk of two copies, on the machine the VM runs on
//! (storage-replicated.md, "To the VM driver"). The VM driver asks, on a
//! local socket only its uid may use, for a volume's disk for one start of
//! its VM, and names the pool slot's uid. The service asks the record to
//! `open` the volume here for that start; once the record names this
//! machine holder at that start, it takes its own copy at the new epoch,
//! opens a session to the other copy's keeper if that copy counts, and
//! offers the volume on an NBD socket for that start alone, to that uid
//! (V8: never before the open is confirmed).
//!
//! A peer that doesn't answer when the volume opens, or later, is dropped
//! through the record before a write is answered; a record that names
//! another holder or a later epoch ends the volume here.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read as _, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nl_storage_replicated::disk::{Answer, Record as DiskRecord, VolumeDisk};
use nl_storage_replicated::gate::Ticket;
use nl_storage_replicated::holder::State;
use nl_storage_replicated::nbd;
use nl_storage_replicated::peer::{PeerError, PeerSession};
use nl_storage_replicated::socket;
use nl_storage_replicated::store::Store;
use nl_storage_replicated::volume::Volume;
use nl_volume_copies::{Ask, Start};
use serde::{Deserialize, Serialize};

use crate::book::{Book, Read};
use crate::plugin::Asks;

/// Where the VM driver asks, where `--attach` doesn't say.
pub const ATTACH: &str = "/run/ninelives/storage-replicated/attach";
/// Where the disks' NBD sockets are, where `--disks` doesn't say.
pub const DISKS: &str = "/run/ninelives/storage-replicated/disks";
/// The longest request read.
pub const MAX_REQUEST: u64 = 4096;
/// The most disks offered at once.
pub const MAX_HELD: usize = 1024;
/// How long the record has to accept an `open`.
pub const OPEN_WITHIN: Duration = Duration::from_secs(30);
/// How long a `drop` waits for the record before it is asked again.
pub const ASK_AGAIN: Duration = Duration::from_secs(5);
/// How long the VM driver has to send its request.
const REQUEST_WITHIN: Duration = Duration::from_secs(5);

/// The VM driver's request: `volume`'s disk for start `start` of its VM,
/// for the pool slot that runs as `uid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub volume: String,
    pub start: u64,
    pub uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reply {
    /// The disk is on `socket`, as `export`, of `length` bytes.
    Opened {
        socket: PathBuf,
        export: String,
        length: u64,
    },
    Refused {
        reason: Reason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// No such volume here, as last read.
    Unknown,
    /// This machine's copy isn't current, or there is none.
    NotCurrent,
    /// The start isn't the newest there is, or names another machine.
    NotNewestStart,
    /// The record didn't accept the open in time, or moved on before it did.
    NotOpened,
    /// Another request for the volume is being answered, or too many disks
    /// are offered.
    Busy,
    /// This machine failed to take its copy or offer the disk.
    Failed,
}

/// Opens a session to the keeper of a volume's other copy.
pub trait Keepers: Send + Sync + 'static {
    type Stream: io::Read + Write + Send + 'static;
    fn session(
        &self,
        machine: &str,
        address: &str,
        volume: &str,
        copy: &str,
        ticket: Ticket,
    ) -> Result<PeerSession<Self::Stream>, PeerError>;
}

pub struct Disks<A, K> {
    pub me: String,
    pub book: Arc<Book>,
    pub store: Arc<Store>,
    pub asks: Arc<A>,
    pub keepers: Arc<K>,
    pub runtime: tokio::runtime::Handle,
    /// Where the NBD sockets are.
    pub dir: PathBuf,
    /// How long the record has to accept an `open`.
    pub within: Duration,
    /// The disks offered, by volume and start, and those being opened.
    held: Mutex<BTreeMap<String, Held>>,
}

#[derive(Debug, Clone)]
enum Held {
    Opening,
    Offered { start: u64, reply: Reply },
}

impl<A: Asks + 'static, K: Keepers> Disks<A, K> {
    pub fn new(
        me: String,
        (book, store): (Arc<Book>, Arc<Store>),
        (asks, keepers): (Arc<A>, Arc<K>),
        runtime: tokio::runtime::Handle,
        dir: PathBuf,
    ) -> Self {
        Disks {
            me,
            book,
            store,
            asks,
            keepers,
            runtime,
            dir,
            within: OPEN_WITHIN,
            held: Mutex::new(BTreeMap::new()),
        }
    }

    fn held(&self) -> MutexGuard<'_, BTreeMap<String, Held>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers a request: the disk once the record has opened it here, or
    /// why not. The same start asked again gets the same socket.
    pub fn open(self: &Arc<Self>, request: &Request) -> Reply {
        let volume = request.volume.as_str();
        {
            let mut held = self.held();
            match held.get(volume) {
                Some(Held::Offered { start, reply }) if *start == request.start => {
                    return reply.clone();
                }
                Some(_) => return refused(Reason::Busy),
                None if held.len() >= MAX_HELD => return refused(Reason::Busy),
                None => {}
            }
            held.insert(volume.to_owned(), Held::Opening);
        }
        let reply = self.opened(request).unwrap_or_else(refused);
        let mut held = self.held();
        if let Reply::Opened { .. } = reply {
            held.insert(
                volume.to_owned(),
                Held::Offered {
                    start: request.start,
                    reply: reply.clone(),
                },
            );
        } else {
            held.remove(volume);
        }
        reply
    }

    fn opened(self: &Arc<Self>, request: &Request) -> Result<Reply, Reason> {
        let (volume, start) = (request.volume.as_str(), request.start);
        let ours = self
            .store
            .copy_id(volume)
            .ok()
            .flatten()
            .ok_or(Reason::NotCurrent)?;
        let read = self.book.get(volume).ok_or(Reason::Unknown)?;
        self.openable(&read.record, &ours, start)?;
        let was = read.record.epoch;
        let ask = Ask::Open {
            start,
            copy: ours.clone(),
        };
        self.runtime
            .block_on(self.asks.ask(volume, &ask, 0))
            .map_err(|e| {
                tracing::warn!(volume, error = %e, "asking the record to open");
                Reason::Failed
            })?;
        let read = self
            .book
            .wait_for(volume, self.within, |read| {
                let Some(read) = read else {
                    return Some(Err(Reason::Unknown));
                };
                let r = &read.record;
                if r.epoch > was
                    && r.holder.as_deref() == Some(&self.me)
                    && r.start.as_ref().map(|s| s.number) == Some(start)
                {
                    return Some(Ok(read.clone()));
                }
                // Moved on without this machine: another start, or the copy
                // dropped.
                self.openable(r, &ours, start).err().map(Err)
            })
            .ok_or(Reason::NotOpened)??;
        let epoch = read.record.epoch;
        let (gate, copy, ticket) = self.store.hold(volume, epoch).map_err(|e| {
            tracing::warn!(volume, error = %e, "taking the copy for its holder");
            Reason::Failed
        })?;
        let length = copy.length();
        let mut record = Answers {
            me: self.me.clone(),
            volume: volume.to_owned(),
            peer: None,
            epoch,
            book: self.book.clone(),
            asks: self.asks.clone(),
            runtime: self.runtime.clone(),
        };
        // The other copy, if it counts: the record leaves both current at an
        // open only when they are equal and flushed.
        let peer = read
            .record
            .current
            .iter()
            .filter(|c| **c != ours)
            .find_map(|c| Some((c.clone(), read.record.copies.get(c)?.clone())));
        let disk = match peer {
            None => Volume::one(gate, ticket, copy),
            Some((peer_copy, machine)) => {
                record.peer = Some(peer_copy.clone());
                match self.session(&read, &machine, volume, &peer_copy, ticket) {
                    Ok(session) => {
                        let (keepers, read, volume_id) =
                            (self.keepers.clone(), read.clone(), volume.to_owned());
                        let address = read.peers.get(&machine).cloned().unwrap_or_default();
                        Volume::both(gate, ticket, copy, session).with_reconnect(Box::new(
                            move |t| keepers.session(&machine, &address, &volume_id, &peer_copy, t),
                        ))
                    }
                    Err(e) => {
                        tracing::warn!(volume, %machine, error = ?e, "the other copy doesn't answer; dropping it");
                        match record.drop_peer() {
                            Answer::Dropped => Volume::one(gate, ticket, copy),
                            Answer::Replaced => return Err(Reason::NotOpened),
                        }
                    }
                }
            }
        };
        std::fs::create_dir_all(&self.dir).map_err(|_| Reason::Failed)?;
        let path = socket::path(&self.dir, volume, start);
        let listener = socket::listen(&path).map_err(|e| {
            tracing::warn!(volume, error = %e, "the disk's socket");
            Reason::Failed
        })?;
        let (this, volume_id, uid) = (self.clone(), volume.to_owned(), request.uid);
        let disk = VolumeDisk {
            volume: disk,
            record,
        };
        let served = path.clone();
        std::thread::spawn(move || {
            offer(&listener, uid, &volume_id, disk);
            let _ = std::fs::remove_file(&served);
            this.held().remove(&volume_id);
        });
        Ok(Reply::Opened {
            socket: path,
            export: volume.to_owned(),
            length,
        })
    }

    /// Whether the record lets this machine open `volume` for `start`.
    fn openable(&self, r: &nl_volume_copies::Record, ours: &str, start: u64) -> Result<(), Reason> {
        if !r.current.contains(ours) {
            return Err(Reason::NotCurrent);
        }
        let newest = Start {
            number: start,
            machine: self.me.clone(),
        };
        if r.newest.as_ref() != Some(&newest) {
            return Err(Reason::NotNewestStart);
        }
        Ok(())
    }

    fn session(
        &self,
        read: &Read,
        machine: &str,
        volume: &str,
        copy: &str,
        ticket: Ticket,
    ) -> Result<PeerSession<K::Stream>, PeerError> {
        let address = read.peers.get(machine).ok_or_else(|| {
            PeerError::Io(io::Error::other(format!("{machine}: no keeper's address")))
        })?;
        self.keepers.session(machine, address, volume, copy, ticket)
    }
}

fn refused(reason: Reason) -> Reply {
    Reply::Refused { reason }
}

/// Offers the disk to the slot's QEMU, one connection at a time, until the
/// volume is over here. QEMU connects again after a lost connection.
fn offer<S: io::Read + Write, R: DiskRecord<S>>(
    listener: &UnixListener,
    uid: u32,
    volume: &str,
    mut disk: VolumeDisk<S, R>,
) {
    loop {
        let mut conn = match socket::accept_from(listener, uid) {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(volume, error = %e, "the disk's socket failed");
                return;
            }
        };
        let length = nbd::Disk::length(&disk);
        if nbd::negotiate(&mut conn, volume, length).is_ok() {
            let ended = nbd::transmit(&mut conn, &mut disk);
            tracing::info!(volume, ?ended, "the VM's connection ended");
        }
        if disk.volume.state() == State::Over {
            tracing::info!(volume, "the volume is over here");
            return;
        }
    }
}

/// The record's answers the volume's write path waits on.
struct Answers<A> {
    me: String,
    volume: String,
    /// The other copy, while it counts.
    peer: Option<String>,
    epoch: u64,
    book: Arc<Book>,
    asks: Arc<A>,
    runtime: tokio::runtime::Handle,
}

impl<A: Asks> Answers<A> {
    /// The record's answer for the drop, once it has one.
    fn dropped(&self, read: Option<&Read>) -> Option<Answer> {
        let Some(read) = read else {
            return Some(Answer::Replaced);
        };
        let r = &read.record;
        if r.holder.as_deref() != Some(&self.me) || r.epoch != self.epoch {
            return Some(Answer::Replaced);
        }
        match &self.peer {
            Some(peer) if r.current.contains(peer) => None,
            _ => Some(Answer::Dropped),
        }
    }

    fn drop_peer(&mut self) -> Answer {
        loop {
            let read = self.book.get(&self.volume);
            if let Some(answer) = self.dropped(read.as_ref()) {
                if answer == Answer::Dropped {
                    self.peer = None;
                }
                return answer;
            }
            let (Some(read), Some(copy)) = (read, self.peer.clone()) else {
                return Answer::Replaced;
            };
            let ask = Ask::Drop {
                copy,
                epoch: self.epoch,
                generation: read.record.generation,
            };
            if let Err(e) = self.runtime.block_on(self.asks.ask(&self.volume, &ask, 0)) {
                tracing::warn!(volume = self.volume, error = %e, "asking the record to drop the other copy");
            }
            // The record answers by moving; a request refused for an old
            // generation is asked again with the new one.
            let generation = read.record.generation;
            self.book.wait_for(&self.volume, ASK_AGAIN, |read| {
                (read.map(|r| r.record.generation) != Some(generation)).then_some(())
            });
        }
    }
}

impl<S, A: Asks> DiskRecord<S> for Answers<A> {
    fn drop_peer(&mut self) -> Answer {
        Answers::drop_peer(self)
    }

    /// Catching up and `add` come with the next part: until then the volume
    /// never waits for them, and this only waits for a new read.
    fn wait(&mut self, _volume: &mut Volume<S>) {
        let generation = self.book.get(&self.volume).map(|r| r.record.generation);
        self.book.wait_for(&self.volume, ASK_AGAIN, |read| {
            (read.map(|r| r.record.generation) != generation).then_some(())
        });
    }
}

/// The VM driver's socket: each request on a thread of its own, since an
/// open waits for the record. Connections from any uid but the VM driver's
/// are closed unanswered.
pub fn serve<A: Asks + 'static, K: Keepers>(
    listener: &UnixListener,
    vm_driver: u32,
    disks: &Arc<Disks<A, K>>,
) -> io::Result<()> {
    loop {
        let Some(conn) = socket::accept_from(listener, vm_driver)? else {
            continue;
        };
        let disks = disks.clone();
        std::thread::spawn(move || {
            if let Err(e) = answer(conn, &disks) {
                tracing::info!(error = %e, "a request from the VM driver");
            }
        });
    }
}

/// Reads one request, a line of JSON, and writes its reply.
pub fn answer<A: Asks + 'static, K: Keepers>(
    conn: UnixStream,
    disks: &Arc<Disks<A, K>>,
) -> io::Result<()> {
    conn.set_read_timeout(Some(REQUEST_WITHIN))?;
    let mut line = String::new();
    BufReader::new((&conn).take(MAX_REQUEST)).read_line(&mut line)?;
    let reply = match serde_json::from_str::<Request>(&line) {
        Ok(request) => disks.open(&request),
        Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
    };
    let mut out = serde_json::to_vec(&reply).map_err(io::Error::other)?;
    out.push(b'\n');
    (&conn).write_all(&out)
}

/// Binds the VM driver's socket, replacing one an earlier run left. Any
/// user may connect; only the VM driver's uid is answered.
pub fn listen(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    socket::listen(path)
}

#[cfg(test)]
mod tests;
