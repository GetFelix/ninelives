//! A VM's disk of two copies, on the machine the VM runs on
//! (storage-replicated.md, "To the VM driver"). The VM driver asks, on a
//! local socket only its uid is answered on, for a volume's disk for one
//! start of its VM, and names the uid that will connect to it. The service
//! asks the record to `open` the volume here for that start; once the record
//! names this machine holder at that start, it takes its own copy at the new
//! epoch, opens a session to the other copy's keeper if that copy counts,
//! and offers the volume on an NBD socket for that start alone, to that uid
//! (V8: never before the open is confirmed).
//!
//! A peer that doesn't answer when the volume opens, or later, is dropped
//! through the record before a write is answered. While the volume is
//! offered, a tender catches a dropped copy up once its keeper answers again
//! and asks the record to `add` it. The VM driver's `close`, once its QEMU
//! has stopped, flushes every copy and asks the record to `close`. A record
//! that names another holder or a later epoch ends the volume here.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read as _, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nl_storage_replicated::disk::{Answer, Record as DiskRecord, Shared, VolumeDisk, lock};
use nl_storage_replicated::gate::Ticket;
use nl_storage_replicated::holder::State;
use nl_storage_replicated::nbd;
use nl_storage_replicated::peer::{PeerError, PeerSession};
use nl_storage_replicated::socket;
use nl_storage_replicated::store::Store;
use nl_storage_replicated::volume::{Outcome, Progress, Volume};
use nl_volume_copies::{Ask, Record, Start};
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
/// How long the record has to accept an `open` or a `close`.
pub const OPEN_WITHIN: Duration = Duration::from_secs(30);
/// How long a `drop` waits for the record before it is asked again, and
/// how often the tender looks for a dropped copy's keeper.
pub const ASK_AGAIN: Duration = Duration::from_secs(5);
/// The longest the catching up pauses after a batch, for the guest's own
/// requests.
const MAX_PAUSE: Duration = Duration::from_millis(100);
/// How long the VM driver has to send its request.
const REQUEST_WITHIN: Duration = Duration::from_secs(5);

/// What the VM driver asks: `{"open": {...}}` or `{"close": {...}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    /// `volume`'s disk for start `start` of its VM, for `uid` to connect to.
    Open {
        volume: String,
        start: u64,
        uid: u32,
    },
    /// The VM's QEMU for that start has stopped: flush and close.
    Close { volume: String, start: u64 },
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
    /// Every copy is flushed and the record has it closed.
    Closed,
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
    /// Another request for the volume is being answered, or another start's
    /// disk is offered, or too many disks are.
    Busy,
    /// This machine failed to take its copy, offer the disk, or close it.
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

pub struct Disks<A, K: Keepers> {
    pub me: String,
    pub book: Arc<Book>,
    pub store: Arc<Store>,
    pub asks: Arc<A>,
    pub keepers: Arc<K>,
    pub runtime: tokio::runtime::Handle,
    /// Where the NBD sockets are.
    pub dir: PathBuf,
    /// How long the record has to accept an `open` or a `close`.
    pub within: Duration,
    /// How often the tender looks for a dropped copy's keeper.
    pub again: Duration,
    /// The disks offered, by volume, and those being opened or closed.
    held: Mutex<BTreeMap<String, Held<K::Stream, A>>>,
}

enum Held<S, A> {
    Busy,
    Offered(Box<Offered<S, A>>),
}

struct Offered<S, A> {
    start: u64,
    reply: Reply,
    socket: PathBuf,
    volume: Shared<S>,
    answers: Answers<A>,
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
            again: ASK_AGAIN,
            held: Mutex::new(BTreeMap::new()),
        }
    }

    fn held(&self) -> MutexGuard<'_, BTreeMap<String, Held<K::Stream, A>>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a disk is offered for `volume`, or one is being opened or
    /// closed.
    pub fn holds(&self, volume: &str) -> bool {
        self.held().contains_key(volume)
    }

    pub fn answer(self: &Arc<Self>, request: &Request) -> Reply {
        match request {
            Request::Open { volume, start, uid } => self.open(volume, *start, *uid),
            Request::Close { volume, start } => self.close(volume, *start),
        }
    }

    /// The disk once the record has opened it here, or why not. The same
    /// start asked again gets the same socket. A newer start, once the record
    /// has it, ends an older one still offered: the VM driver may have been
    /// restarted since and not know what it had open, so no close came.
    fn open(self: &Arc<Self>, volume: &str, start: u64, uid: u32) -> Reply {
        let older = match self.held().get(volume) {
            Some(Held::Offered(o)) if o.start < start => Some(o.start),
            _ => None,
        };
        if let Some(older) = older {
            if let Err(reason) = self.newest(volume, start) {
                return refused(reason);
            }
            tracing::info!(volume, older, start, "a newer start ends the older one");
            let _ = self.close(volume, older);
        }
        {
            let mut held = self.held();
            match held.get(volume) {
                Some(Held::Offered(o)) if o.start == start => return o.reply.clone(),
                Some(_) => return refused(Reason::Busy),
                None if held.len() >= MAX_HELD => return refused(Reason::Busy),
                None => {}
            }
            held.insert(volume.to_owned(), Held::Busy);
        }
        match self.opened(volume, start, uid) {
            Ok(offered) => {
                let reply = offered.reply.clone();
                self.held()
                    .insert(volume.to_owned(), Held::Offered(Box::new(offered)));
                reply
            }
            Err(reason) => {
                self.held().remove(volume);
                refused(reason)
            }
        }
    }

    fn opened(
        self: &Arc<Self>,
        volume: &str,
        start: u64,
        uid: u32,
    ) -> Result<Offered<K::Stream, A>, Reason> {
        let ours = self
            .store
            .copy_id(volume)
            .ok()
            .flatten()
            .ok_or(Reason::NotCurrent)?;
        // After a restart the volume's loop may not have read its entry yet.
        // That is no answer about the volume, so it is waited for, and the
        // relay asks again after a `NotOpened`.
        let read = self
            .book
            .wait_for(volume, self.within, |read| read.cloned())
            .ok_or(Reason::NotOpened)?;
        self.openable(&read.record, &ours, start)?;
        let was = read.record.epoch;
        let ask = Ask::Open {
            start,
            copy: ours.clone(),
        };
        self.ask(volume, &ask).map_err(|_| Reason::Failed)?;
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
        // Kept already, unless the service restarted and the volume's loop
        // hasn't got to it.
        let (gate, copy, ticket) = self
            .store
            .adopt(volume, read.record.length)
            .and_then(|()| self.store.hold(volume, epoch))
            .map_err(|e| {
                tracing::warn!(volume, error = %e, "taking the copy for its holder");
                Reason::Failed
            })?;
        let length = copy.length();
        let answers = Answers {
            me: self.me.clone(),
            volume: volume.to_owned(),
            peer: Arc::new(Mutex::new(None)),
            epoch,
            book: self.book.clone(),
            asks: self.asks.clone(),
            runtime: self.runtime.clone(),
            again: self.again,
        };
        // The other copy, if it counts: the record leaves both current at an
        // open only when they are equal and flushed.
        let peer = read
            .record
            .current
            .iter()
            .filter(|c| **c != ours)
            .find_map(|c| Some((c.clone(), read.record.copies.get(c)?.clone())));
        let volume_now = match peer {
            None => Volume::one(gate, ticket, copy),
            Some((peer_copy, machine)) => {
                *answers.peer() = Some(peer_copy.clone());
                let address = read.peers.get(&machine).cloned().unwrap_or_default();
                match self
                    .keepers
                    .session(&machine, &address, volume, &peer_copy, ticket)
                {
                    Ok(session) => {
                        let (keepers, volume_id) = (self.keepers.clone(), volume.to_owned());
                        Volume::both(gate, ticket, copy, session).with_reconnect(Box::new(
                            move |t| keepers.session(&machine, &address, &volume_id, &peer_copy, t),
                        ))
                    }
                    Err(e) => {
                        tracing::warn!(volume, %machine, error = ?e, "the other copy doesn't answer; dropping it");
                        match answers.clone().drop_peer() {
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
        let disk = VolumeDisk::new(volume_now, answers.clone());
        let shared = disk.volume.clone();
        let (this, volume_id) = (self.clone(), volume.to_owned());
        std::thread::spawn(move || {
            offer(&listener, uid, &volume_id, disk);
            this.ended(&volume_id, start);
        });
        let (this, volume_id, tended) = (self.clone(), volume.to_owned(), shared.clone());
        let tender = answers.clone();
        std::thread::spawn(move || this.tend(&volume_id, &tended, &tender));
        Ok(Offered {
            start,
            reply: Reply::Opened {
                socket: path.clone(),
                export: volume.to_owned(),
                length,
            },
            socket: path,
            volume: shared,
            answers,
        })
    }

    /// The disk of `volume`'s start `start` is no longer offered.
    fn ended(&self, volume: &str, start: u64) {
        let mut held = self.held();
        if let Some(Held::Offered(o)) = held.get(volume)
            && o.start == start
        {
            let _ = std::fs::remove_file(&o.socket);
            held.remove(volume);
        }
    }

    /// Whether the record lets this machine open `volume` for `start`.
    fn openable(&self, r: &Record, ours: &str, start: u64) -> Result<(), Reason> {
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

    /// Whether the record, as last read, has `start` as the one to open here.
    fn newest(&self, volume: &str, start: u64) -> Result<(), Reason> {
        let ours = self.store.copy_id(volume).ok().flatten();
        let ours = ours.ok_or(Reason::NotCurrent)?;
        let read = self.book.get(volume).ok_or(Reason::NotOpened)?;
        self.openable(&read.record, &ours, start)
    }

    fn ask(&self, volume: &str, ask: &Ask) -> anyhow::Result<()> {
        self.runtime
            .block_on(self.asks.ask(volume, ask, 0))
            .inspect_err(|e| tracing::warn!(volume, error = %e, ?ask, "asking the record"))
    }

    /// Flushes every copy and asks the record to close, once the VM driver
    /// says the start's QEMU has stopped. The disk is no longer offered
    /// after it, whatever the record answers.
    fn close(self: &Arc<Self>, volume: &str, start: u64) -> Reply {
        let offered = {
            let mut held = self.held();
            match held.remove(volume) {
                Some(Held::Offered(o)) if o.start == start => {
                    held.insert(volume.to_owned(), Held::Busy);
                    o
                }
                Some(other) => {
                    held.insert(volume.to_owned(), other);
                    return refused(Reason::Busy);
                }
                // Not offered here: closed already, or never opened.
                None => return self.closed_already(volume, start),
            }
        };
        let reply = self.closing(volume, &offered);
        // Over here: the offer's thread ends at its next connection.
        lock(&offered.volume).replaced();
        let _ = UnixStream::connect(&offered.socket);
        let _ = std::fs::remove_file(&offered.socket);
        self.held().remove(volume);
        reply
    }

    fn closing(&self, volume: &str, offered: &Offered<K::Stream, A>) -> Reply {
        let mut answers = offered.answers.clone();
        // Every copy that counts has every write: a flush, through drops.
        loop {
            let outcome = lock(&offered.volume).flush();
            match outcome {
                Outcome::Answered => break,
                Outcome::AskDrop => {
                    let answer = answers.drop_peer();
                    let mut v = lock(&offered.volume);
                    match answer {
                        Answer::Dropped => v.dropped(),
                        Answer::Replaced => v.replaced(),
                    }
                }
                Outcome::Wait => std::thread::sleep(Duration::from_millis(50)),
                Outcome::Over | Outcome::Failed => return refused(Reason::Failed),
            }
        }
        let epoch = answers.epoch;
        let Some(read) = self.book.get(volume) else {
            return refused(Reason::Unknown);
        };
        let ask = Ask::Close {
            epoch,
            generation: read.record.generation,
        };
        if self.ask(volume, &ask).is_err() {
            return refused(Reason::Failed);
        }
        let closed = self.book.wait_for(volume, self.within, |read| {
            let r = &read?.record;
            let holder = r.holder.as_deref() == Some(&self.me) && r.epoch == epoch;
            (r.clean || !holder).then_some(())
        });
        match closed {
            Some(()) => Reply::Closed,
            None => refused(Reason::Failed),
        }
    }

    /// A close for a disk not offered here: done if the record has it
    /// closed, or names another holder or start.
    fn closed_already(&self, volume: &str, start: u64) -> Reply {
        let Some(read) = self.book.get(volume) else {
            return Reply::Closed;
        };
        let r = &read.record;
        let ours = r.holder.as_deref() == Some(&self.me)
            && r.start.as_ref().map(|s| s.number) == Some(start);
        if r.clean || !ours {
            Reply::Closed
        } else {
            // Opened here for this start by a run of the service before a
            // restart: nothing of it is offered, so nothing can be flushed.
            refused(Reason::NotOpened)
        }
    }

    /// While the disk is offered: catches a dropped copy up once its keeper
    /// answers, and asks the record to add it back.
    fn tend(&self, volume: &str, shared: &Shared<K::Stream>, answers: &Answers<A>) {
        let mut answers = answers.clone();
        // The copy being caught up, and the generation it began at.
        let mut catching: Option<(String, u64)> = None;
        loop {
            let state = lock(shared).state();
            match state {
                State::Over => return,
                State::One => {
                    catching = self.peer_back(volume, shared, &answers);
                    if catching.is_none() {
                        std::thread::sleep(self.again);
                    }
                }
                State::CatchingUp => {
                    let began = Instant::now();
                    let progress = lock(shared).catch_up();
                    // The guest's requests get the lock for as long again.
                    std::thread::sleep(began.elapsed().min(MAX_PAUSE));
                    match progress {
                        Progress::More | Progress::Idle => {}
                        Progress::PeerFailed => std::thread::sleep(self.again),
                        Progress::AskAdd => {
                            if let Some((copy, generation)) = catching.take() {
                                self.add(volume, shared, &mut answers, &copy, generation);
                            }
                        }
                    }
                }
                State::Both | State::Hold | State::Adding | State::AddAsked => {
                    std::thread::sleep(self.again);
                }
            }
        }
    }

    /// The copy the record keeps that isn't current, on a machine whose
    /// keeper answers: a session to it, handed to the volume.
    fn peer_back(
        &self,
        volume: &str,
        shared: &Shared<K::Stream>,
        answers: &Answers<A>,
    ) -> Option<(String, u64)> {
        let read = self.book.get(volume)?;
        let r = &read.record;
        if r.holder.as_deref() != Some(&self.me) || r.epoch != answers.epoch {
            return None;
        }
        let ours = self.store.copy_id(volume).ok().flatten()?;
        let (copy, machine) = r
            .copies
            .iter()
            .find(|(c, m)| **c != ours && !r.current.contains(*c) && read.peers.contains_key(*m))?;
        let address = read.peers.get(machine)?;
        let last = lock(shared).peer_ticket();
        let ticket = Ticket {
            epoch: answers.epoch,
            session: last.session.checked_add(1)?,
        };
        let session = self
            .keepers
            .session(machine, address, volume, copy, ticket)
            .ok()?;
        let mut v = lock(shared);
        if v.state() != State::One {
            return None;
        }
        v.peer_back(session, ticket);
        tracing::info!(volume, %machine, "catching the other copy up");
        Some((copy.clone(), r.generation))
    }

    /// Asks the record to add `copy`, named with the generation catching up
    /// began at, and tells the volume the record's answer. Writes wait for it
    /// as long as it takes: a request that got no answer may still be
    /// accepted, and a write answered here alone meanwhile would be missing
    /// from a copy that counts. Every `add` the record takes up moves it or
    /// finds it moved, so asking again is harmless and always gets an answer.
    fn add(
        &self,
        volume: &str,
        shared: &Shared<K::Stream>,
        answers: &mut Answers<A>,
        copy: &str,
        generation: u64,
    ) {
        let ask = Ask::Add {
            copy: copy.to_owned(),
            epoch: answers.epoch,
            generation,
        };
        loop {
            let _ = self.ask(volume, &ask);
            let answer = self.book.wait_for(volume, self.again, |read| {
                let Some(read) = read else {
                    return Some(Err(()));
                };
                let r = &read.record;
                if r.holder.as_deref() != Some(&self.me) || r.epoch != answers.epoch {
                    return Some(Err(()));
                }
                if r.current.contains(copy) {
                    return Some(Ok(true));
                }
                (r.generation != generation).then_some(Ok(false))
            });
            let mut v = lock(shared);
            match answer {
                Some(Ok(true)) => {
                    *answers.peer() = Some(copy.to_owned());
                    v.added();
                }
                Some(Err(())) => v.replaced(),
                // The record moved: the copy is caught up again later.
                Some(Ok(false)) => v.add_refused(),
                None if v.state() == State::AddAsked => continue,
                None => {}
            }
            return;
        }
    }
}

fn refused(reason: Reason) -> Reply {
    Reply::Refused { reason }
}

/// Offers the disk to the connecting QEMU, one connection at a time, until
/// the volume is over here. QEMU connects again after a lost connection.
fn offer<S: io::Read + Write, R: DiskRecord<S>>(
    listener: &UnixListener,
    uid: u32,
    volume: &str,
    mut disk: VolumeDisk<S, R>,
) {
    loop {
        let conn = socket::accept_from(listener, uid);
        if lock(&disk.volume).state() == State::Over {
            tracing::info!(volume, "the volume is over here");
            return;
        }
        let mut conn = match conn {
            Ok(Some(c)) => c,
            Ok(None) => {
                tracing::warn!(volume, uid, "closed a connection from another uid");
                continue;
            }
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
    }
}

/// The record's answers the volume's write path waits on.
struct Answers<A> {
    me: String,
    volume: String,
    /// The other copy, while it counts.
    peer: Arc<Mutex<Option<String>>>,
    epoch: u64,
    book: Arc<Book>,
    asks: Arc<A>,
    runtime: tokio::runtime::Handle,
    again: Duration,
}

impl<A> Clone for Answers<A> {
    fn clone(&self) -> Self {
        Answers {
            me: self.me.clone(),
            volume: self.volume.clone(),
            peer: self.peer.clone(),
            epoch: self.epoch,
            book: self.book.clone(),
            asks: self.asks.clone(),
            runtime: self.runtime.clone(),
            again: self.again,
        }
    }
}

impl<A: Asks> Answers<A> {
    fn peer(&self) -> MutexGuard<'_, Option<String>> {
        self.peer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The record's answer for the drop, once it has one.
    fn dropped(&self, read: Option<&Read>) -> Option<Answer> {
        let Some(read) = read else {
            return Some(Answer::Replaced);
        };
        let r = &read.record;
        if r.holder.as_deref() != Some(&self.me) || r.epoch != self.epoch {
            return Some(Answer::Replaced);
        }
        match &*self.peer() {
            Some(peer) if r.current.contains(peer) => None,
            _ => Some(Answer::Dropped),
        }
    }

    fn drop_peer(&mut self) -> Answer {
        loop {
            let read = self.book.get(&self.volume);
            if let Some(answer) = self.dropped(read.as_ref()) {
                if answer == Answer::Dropped {
                    *self.peer() = None;
                }
                return answer;
            }
            let (Some(read), Some(copy)) = (read, self.peer().clone()) else {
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
            self.book.wait_for(&self.volume, self.again, |read| {
                (read.map(|r| r.record.generation) != Some(generation)).then_some(())
            });
        }
    }
}

impl<S, A: Asks> DiskRecord<S> for Answers<A> {
    fn drop_peer(&mut self) -> Answer {
        Answers::drop_peer(self)
    }

    /// A request waits while the tender catches up or asks `add`: until
    /// the next read, or a short while.
    fn wait(&mut self, _volume: &Mutex<Volume<S>>) {
        let generation = self.book.get(&self.volume).map(|r| r.record.generation);
        self.book
            .wait_for(&self.volume, Duration::from_millis(100), |read| {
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
        Ok(request) => disks.answer(&request),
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
