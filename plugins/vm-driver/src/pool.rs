//! The VM driver's child pool, the service's side (decision 0017; init.md,
//! "Child pools"): QEMU runs as a child the init's slot launcher starts in
//! one of the pool's slots, from the arguments and fds the driver sends on
//! its pool socket, its stdin.
//!
//! [`Pool::spawn`] runs one task that owns the socket. [`Pool`] is a handle
//! any VM's task can clone: [`Pool::start`] picks a free slot, sends the
//! start and waits for `started` (with the child's pidfd) or `refused`;
//! [`Child::exited`] is told when the slot's launcher reaps it. A restarted
//! driver learns from the launcher's first `slots` which slots still run a
//! child, and [`Pool::adopt`] waits for such a child's exit.
//!
//! The socket ending is the init's launcher ending: every pending start,
//! reset and exit wait then fails with [`PoolError::Closed`], and the
//! driver ends with it, so the init starts it again on a new socket. The
//! children keep running; the next instance adopts them.

pub mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use tokio::io::Interest;
use tokio::net::UnixDatagram;
use tokio::sync::{mpsc, oneshot};

pub use wire::{Exit, MAX_ARG, MAX_FDS, Reason};
use wire::{MAX_MESSAGE, Reply};

/// Why a request to the pool did not get what it asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolError {
    /// The launcher refused it, with the errno for [`Reason::Setup`].
    Refused(Reason, i32),
    /// Every slot runs a child, or is lost.
    Full,
    /// An argument that is not printable or too long, too many arguments,
    /// or more than [`MAX_FDS`] fds: refused here, never sent.
    Request(&'static str),
    /// What was to be noted before the start could not be, so it was not
    /// sent.
    Note(String),
    /// The slot is not one this pool has, or has no child to wait for.
    NoChild,
    /// The socket ended or failed: the launcher is gone.
    Closed,
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(reason, 0) => write!(f, "pool refused: {reason}"),
            Self::Refused(reason, errno) => write!(f, "pool refused: {reason} (errno {errno})"),
            Self::Full => f.write_str("no free slot in the pool"),
            Self::Request(why) => write!(f, "start not sent: {why}"),
            Self::Note(why) => write!(f, "start not sent: {why}"),
            Self::NoChild => f.write_str("no child in that slot"),
            Self::Closed => f.write_str("the pool socket closed"),
        }
    }
}

impl std::error::Error for PoolError {}

/// A child the pool started.
#[derive(Debug)]
pub struct Child {
    pub slot: u16,
    /// The child's pidfd, from `started`. Signals go through it, so a pid
    /// reused after the child is reaped is never the one signalled.
    pub pidfd: Option<OwnedFd>,
    /// Told the child's exit once the slot's launcher has reaped it.
    pub exited: oneshot::Receiver<Exit>,
}

/// Told the slot a start goes to, before it is sent.
pub type Note = Box<dyn FnOnce(u16) -> io::Result<()> + Send>;

/// Which slot a start may take (decision 0017: a VM keeps its slot, and
/// so its uid, while its disks exist; a slot is emptied before it passes
/// to another VM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    /// The first free slot not in `except`, emptied before the start: the
    /// launcher gets `reset` then `start` on the slot's socket, which keeps
    /// their order, so the child starts with none of the last one's files.
    /// A reset that fails leaves the slot lost and the start refused.
    Any { except: BTreeSet<u16> },
    /// This slot, as it is, if it is free. Refused [`Reason::Lost`] when it
    /// is out of use until the next boot, [`PoolError::Full`] otherwise.
    Slot(u16),
}

enum Request {
    Start {
        args: Vec<String>,
        fds: Vec<OwnedFd>,
        note: Note,
        pick: Pick,
        reply: oneshot::Sender<Result<Child, PoolError>>,
    },
    Reset {
        slot: u16,
        reply: oneshot::Sender<Result<(), PoolError>>,
    },
    Adopt {
        slot: u16,
        reply: oneshot::Sender<Result<oneshot::Receiver<Exit>, PoolError>>,
    },
    Busy {
        reply: oneshot::Sender<Vec<u16>>,
    },
}

/// A handle on the pool's task.
#[derive(Clone)]
pub struct Pool {
    tx: mpsc::Sender<Request>,
}

impl Pool {
    /// Runs the pool's task on `socket` (the service's stdin), for a pool
    /// of `slots` slots numbered from 0. The task ends when the socket
    /// does, or once every handle is dropped.
    pub fn spawn(socket: OwnedFd, slots: u16) -> io::Result<(Pool, tokio::task::JoinHandle<()>)> {
        let flags = fcntl_getfl(&socket)?;
        fcntl_setfl(&socket, flags | OFlags::NONBLOCK)?;
        // Tokio has no type for SOCK_SEQPACKET. A datagram socket's
        // registration is all this uses of it: every read and write is
        // recvmsg and sendmsg on the fd, one whole message each, which is
        // what SOCK_SEQPACKET keeps.
        let fd = UnixDatagram::from_std(std::os::unix::net::UnixDatagram::from(socket))?;
        let (tx, rx) = mpsc::channel(64);
        let task = tokio::spawn(run(fd, slots, rx));
        Ok((Pool { tx }, task))
    }

    async fn ask<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<T, PoolError>>) -> Request,
    ) -> Result<T, PoolError> {
        let (reply, answer) = oneshot::channel();
        self.tx
            .send(make(reply))
            .await
            .map_err(|_| PoolError::Closed)?;
        answer.await.map_err(|_| PoolError::Closed)?
    }

    /// Starts a child in a free slot with `args` and `fds`, in that order
    /// for the child. Waits for the launcher's answer.
    pub async fn start(&self, args: Vec<String>, fds: Vec<OwnedFd>) -> Result<Child, PoolError> {
        self.start_noted(args, fds, Box::new(|_| Ok(()))).await
    }

    /// [`Pool::start`], with `note` run once the slot is picked and before
    /// the launcher is asked, so what it writes down is there however the
    /// driver ends from then on. The start is not sent if it fails. It runs
    /// on the pool's task, so it must not block for long.
    pub async fn start_noted(
        &self,
        args: Vec<String>,
        fds: Vec<OwnedFd>,
        note: Note,
    ) -> Result<Child, PoolError> {
        let pick = Pick::Any {
            except: BTreeSet::new(),
        };
        self.start_picked(args, fds, note, pick).await
    }

    /// [`Pool::start_noted`] in a slot `pick` allows.
    pub async fn start_picked(
        &self,
        args: Vec<String>,
        fds: Vec<OwnedFd>,
        note: Note,
        pick: Pick,
    ) -> Result<Child, PoolError> {
        if fds.len() > MAX_FDS {
            return Err(PoolError::Request("more than 16 fds"));
        }
        self.ask(|reply| Request::Start {
            args,
            fds,
            note,
            pick,
            reply,
        })
        .await
    }

    /// Empties a free slot's directory, so the next child starts with none
    /// of the last one's files.
    pub async fn reset(&self, slot: u16) -> Result<(), PoolError> {
        self.ask(|reply| Request::Reset { slot, reply }).await
    }

    /// Waits for the exit of a child nobody waits for: one the launcher's
    /// `slots` listed as running, or one whose [`Child`] was dropped. One
    /// waiter a slot. The channel ends with no exit if the launcher frees
    /// the slot without one, as when an earlier instance's start was still
    /// in flight and then refused.
    pub async fn adopt(&self, slot: u16) -> Result<oneshot::Receiver<Exit>, PoolError> {
        self.ask(|reply| Request::Adopt { slot, reply }).await
    }

    /// The slots that run a child, or have a start in flight.
    pub async fn busy(&self) -> Result<Vec<u16>, PoolError> {
        let (reply, answer) = oneshot::channel();
        self.tx
            .send(Request::Busy { reply })
            .await
            .map_err(|_| PoolError::Closed)?;
        answer.await.map_err(|_| PoolError::Closed)
    }
}

/// The task's state: what the launcher said, and who waits for what.
struct State {
    slots: u16,
    /// From the launcher's `slots`, then its `started` and `exited`.
    running: BTreeSet<u16>,
    /// Refused `lost`, or a reset that would not empty: out of use until
    /// the next boot.
    lost: BTreeSet<u16>,
    /// Starts sent and not answered, by id.
    starting: BTreeMap<u64, (u16, oneshot::Sender<Result<Child, PoolError>>)>,
    resetting: BTreeMap<u16, Vec<oneshot::Sender<Result<(), PoolError>>>>,
    exits: BTreeMap<u16, oneshot::Sender<Exit>>,
    /// Exits heard for a running child nobody waited for yet.
    unclaimed: BTreeMap<u16, Exit>,
    /// Requests held until the launcher's first `slots`.
    held: Vec<Request>,
    heard_slots: bool,
    next_id: u64,
}

impl State {
    fn free(&self, s: u16) -> bool {
        s < self.slots
            && !self.running.contains(&s)
            && !self.lost.contains(&s)
            && !self.starting.values().any(|(slot, _)| *slot == s)
            && !self.resetting.contains_key(&s)
    }

    fn free_slot(&self, pick: &Pick) -> Option<u16> {
        match pick {
            Pick::Slot(s) => self.free(*s).then_some(*s),
            Pick::Any { except } => (0..self.slots).find(|s| !except.contains(s) && self.free(*s)),
        }
    }
}

async fn run(fd: UnixDatagram, slots: u16, mut rx: mpsc::Receiver<Request>) {
    let mut state = State {
        slots,
        running: BTreeSet::new(),
        lost: BTreeSet::new(),
        starting: BTreeMap::new(),
        resetting: BTreeMap::new(),
        exits: BTreeMap::new(),
        unclaimed: BTreeMap::new(),
        held: Vec::new(),
        heard_slots: false,
        next_id: 1,
    };
    loop {
        // What the launcher already said is read before the next request
        // is acted on, so a request sees every slot the launcher has
        // reported.
        tokio::select! {
            biased;
            got = receive(&fd) => {
                let Ok((reply, pidfd)) = got else { break };
                heard(&mut state, reply, pidfd);
                if state.heard_slots && !state.held.is_empty() {
                    let held = std::mem::take(&mut state.held);
                    for request in held {
                        if handle(&fd, &mut state, request).await.is_err() {
                            return close(state);
                        }
                    }
                }
            }
            request = rx.recv() => {
                let Some(request) = request else { break };
                if state.heard_slots {
                    if handle(&fd, &mut state, request).await.is_err() {
                        break;
                    }
                } else {
                    state.held.push(request);
                }
            }
        }
    }
    close(state);
}

/// The socket ended: every waiter hears `Closed` by its sender dropping.
fn close(state: State) {
    for (_, (_, reply)) in state.starting {
        let _ = reply.send(Err(PoolError::Closed));
    }
    for (_, replies) in state.resetting {
        for reply in replies {
            let _ = reply.send(Err(PoolError::Closed));
        }
    }
    for request in state.held {
        refuse(request, PoolError::Closed);
    }
}

fn refuse(request: Request, error: PoolError) {
    match request {
        Request::Start { reply, .. } => {
            let _ = reply.send(Err(error));
        }
        Request::Reset { reply, .. } => {
            let _ = reply.send(Err(error));
        }
        Request::Adopt { reply, .. } => {
            let _ = reply.send(Err(error));
        }
        Request::Busy { reply } => drop(reply),
    }
}

/// Acts on one request; `Err` only when the socket failed.
async fn handle(fd: &UnixDatagram, state: &mut State, request: Request) -> io::Result<()> {
    match request {
        Request::Start {
            args,
            fds,
            note,
            pick,
            reply,
        } => {
            let Some(slot) = state.free_slot(&pick) else {
                let lost = matches!(&pick, Pick::Slot(s) if state.lost.contains(s));
                let _ = reply.send(Err(if lost {
                    PoolError::Refused(Reason::Lost, 0)
                } else {
                    PoolError::Full
                }));
                return Ok(());
            };
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1).max(1);
            let bytes: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
            let Some(message) = wire::encode_start(id, slot, &bytes) else {
                let _ = reply.send(Err(PoolError::Request(
                    "an argument not printable ASCII under 4 KiB, or too many",
                )));
                return Ok(());
            };
            if let Err(e) = note(slot) {
                let _ = reply.send(Err(PoolError::Note(e.to_string())));
                return Ok(());
            }
            if matches!(pick, Pick::Any { .. }) {
                // Its answer has no waiter: a refusal marks the slot lost
                // when it comes, and the start's own refusal answers.
                send(fd, &wire::encode_reset(slot), &[]).await?;
            }
            let borrowed: Vec<BorrowedFd<'_>> = fds.iter().map(AsFd::as_fd).collect();
            send(fd, &message, &borrowed).await?;
            // The fds went with the message; the launcher holds its copies.
            drop(fds);
            state.starting.insert(id, (slot, reply));
        }
        Request::Reset { slot, reply } => {
            // Not under a child, nor one whose start is in flight: the
            // launcher answers those `busy` too, but only after the start.
            if slot >= state.slots
                || state.running.contains(&slot)
                || state.starting.values().any(|(s, _)| *s == slot)
            {
                let _ = reply.send(Err(PoolError::Refused(Reason::Busy, 0)));
                return Ok(());
            }
            send(fd, &wire::encode_reset(slot), &[]).await?;
            state.resetting.entry(slot).or_default().push(reply);
        }
        Request::Adopt { slot, reply } => {
            if let Some(exit) = state.unclaimed.remove(&slot) {
                let (tx, rx) = oneshot::channel();
                let _ = tx.send(exit);
                let _ = reply.send(Ok(rx));
            } else if state.running.contains(&slot)
                // One waiter a slot, but not one that has gone: a VM's loop
                // that ended leaves its child to the next.
                && state.exits.get(&slot).is_none_or(oneshot::Sender::is_closed)
            {
                let (tx, rx) = oneshot::channel();
                state.exits.insert(slot, tx);
                let _ = reply.send(Ok(rx));
            } else {
                let _ = reply.send(Err(PoolError::NoChild));
            }
        }
        Request::Busy { reply } => {
            let mut busy = state.running.clone();
            busy.extend(state.starting.values().map(|(s, _)| *s));
            let _ = reply.send(busy.into_iter().collect());
        }
    }
    Ok(())
}

/// Acts on one message from the launcher.
fn heard(state: &mut State, reply: Reply, pidfd: Option<OwnedFd>) {
    match reply {
        Reply::Slots { busy } => {
            // The busy set from now on (init.md): a start in flight keeps
            // its slot until its answer.
            state.running = busy.into_iter().filter(|s| *s < state.slots).collect();
            // A slot freed with no `exited`: the earlier instance's start in
            // flight there was refused. Its waiter hears the end of its
            // channel.
            state.exits.retain(|slot, _| state.running.contains(slot));
            state.heard_slots = true;
        }
        Reply::Started { id, slot } => {
            state.running.insert(slot);
            state.unclaimed.remove(&slot);
            let (tx, rx) = oneshot::channel();
            state.exits.insert(slot, tx);
            match state.starting.remove(&id) {
                Some((_, reply)) => {
                    let child = Child {
                        slot,
                        pidfd,
                        exited: rx,
                    };
                    if let Err(Ok(child)) = reply.send(Ok(child)) {
                        // The asker is gone. The child runs; keep its exit
                        // for whoever adopts the slot.
                        state.exits.remove(&slot);
                        drop(child);
                    }
                }
                // Not ours: an earlier instance's. Its exit is unclaimed.
                None => {
                    state.exits.remove(&slot);
                }
            }
        }
        Reply::Refused { id, reason, errno } => {
            if let Some((slot, reply)) = state.starting.remove(&id) {
                match reason {
                    Reason::Lost | Reason::Reset => {
                        state.lost.insert(slot);
                    }
                    // The launcher knows a child we did not: it waits for
                    // that one's exit.
                    Reason::Busy => {
                        state.running.insert(slot);
                    }
                    _ => {}
                }
                let _ = reply.send(Err(PoolError::Refused(reason, errno)));
            }
        }
        Reply::Exited { slot, exit } => {
            state.running.remove(&slot);
            match state.exits.remove(&slot) {
                Some(tx) => {
                    if tx.send(exit).is_err() {
                        state.unclaimed.insert(slot, exit);
                    }
                }
                None => {
                    state.unclaimed.insert(slot, exit);
                }
            }
        }
        Reply::Reset { slot, refused } => {
            let waiting = state.resetting.get_mut(&slot);
            let reply = waiting.and_then(|w| (!w.is_empty()).then(|| w.remove(0)));
            if state.resetting.get(&slot).is_some_and(Vec::is_empty) {
                state.resetting.remove(&slot);
            }
            if let Some((Reason::Reset | Reason::Lost, _)) = refused {
                state.lost.insert(slot);
            }
            if let Some(reply) = reply {
                let _ = reply.send(match refused {
                    None => Ok(()),
                    Some((reason, errno)) => Err(PoolError::Refused(reason, errno)),
                });
            }
        }
    }
}

async fn send(fd: &UnixDatagram, message: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let sent = fd
        .async_io(Interest::WRITABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
                return Err(io::Error::other("fds do not fit"));
            }
            sendmsg(
                fd.as_fd(),
                &[IoSlice::new(message)],
                &mut control,
                SendFlags::NOSIGNAL,
            )
            .map_err(io::Error::from)
        })
        .await?;
    if sent == message.len() {
        Ok(())
    } else {
        Err(io::Error::other("datagram cut short"))
    }
}

/// One message and the fd that came with it. An unreadable layout is the
/// launcher breaking the protocol: the socket counts as ended.
async fn receive(fd: &UnixDatagram) -> io::Result<(Reply, Option<OwnedFd>)> {
    let mut buffer = vec![0u8; MAX_MESSAGE];
    let (bytes, pidfd) = fd
        .async_io(Interest::READABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let msg = recvmsg(
                fd.as_fd(),
                &mut [IoSliceMut::new(&mut buffer)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            )
            .map_err(io::Error::from)?;
            let mut pidfd = None;
            for message in control.drain() {
                if let RecvAncillaryMessage::ScmRights(mut fds) = message {
                    pidfd = fds.next();
                }
            }
            if msg
                .flags
                .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "pool message or its fds cut short",
                ));
            }
            Ok((msg.bytes, pidfd))
        })
        .await?;
    if bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "pool socket closed",
        ));
    }
    let reply = buffer
        .get(..bytes)
        .and_then(wire::decode_reply)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "pool message layout"))?;
    Ok((reply, pidfd))
}

#[cfg(test)]
mod tests;
