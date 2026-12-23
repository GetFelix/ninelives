//! The messages of a child pool (decision 0017; init.md, "Child pools"):
//! between a service and its launcher, and between that launcher and its
//! slots' launchers. Their fixed layouts and the checks each side makes on
//! what it receives. Pure, so both sides are tested without a socket.
//!
//! Each message is one `SOCK_SEQPACKET` datagram of at most
//! [`MAX_MESSAGE`] bytes: a type byte, then a fixed body, little-endian,
//! except `start`, whose arguments vary.
//!
//! | Type | From | Body |
//! |---|---|---|
//! | `start` | service | id (`u64`), slot (`u16`), count (`u16`), then per argument its length (`u16`) and bytes; the fds travel as `SCM_RIGHTS` |
//! | `reset` | service | slot (`u16`) |
//! | `started` | launcher | id (`u64`), slot (`u16`); the child's pidfd travels as `SCM_RIGHTS` |
//! | `refused` | launcher | id (`u64`), reason (`u8`), errno (`i32`, 0 unless the reason is `setup`) |
//! | `exited` | launcher | slot (`u16`), how (`u8`: 0 exit code, 1 signal), value (`i32`) |
//! | `slots` | launcher | count (`u16`), then each busy slot (`u16`), ascending |
//!
//! The service's launcher sends `slots` first on every connection, so a
//! restarted service learns which of its children still run. It checks
//! every `start` itself ([`check_start`], [`fd_kind`]) before a slot's
//! launcher sees it, and the slot's launcher checks it again against its
//! own slot: neither trusts the side that runs at the service's uid.

#![cfg_attr(not(test), allow(dead_code))]

use crate::config::pool::{FdKind, MAX_ARGS, MAX_FDS, Pool};

/// The largest datagram either side sends or accepts: a `start` with
/// [`MAX_ARGS`] arguments of the usual size fits, and one that would not
/// is refused, never cut.
pub(crate) const MAX_MESSAGE: usize = 64 * 1024;
/// The longest one argument may be (0017: "each printable, under 4 KiB").
pub(crate) const MAX_ARG: usize = 4095;

const START: u8 = 1;
const RESET: u8 = 2;
const STARTED: u8 = 3;
const REFUSED: u8 = 4;
const EXITED: u8 = 5;
const SLOTS: u8 = 6;
const RESET_DONE: u8 = 7;

const STARTED_LEN: usize = 1 + 8 + 2;
const REFUSED_LEN: usize = 1 + 8 + 1 + 4;
const EXITED_LEN: usize = 1 + 2 + 1 + 4;
const RESET_LEN: usize = 1 + 2;
const RESET_DONE_LEN: usize = 1 + 2 + 1 + 1 + 4;
/// The most `reset`s one slot may have unanswered; one more is refused
/// `busy`.
pub(crate) const MAX_RESETS: usize = 4;
const START_HEADER: usize = 1 + 8 + 2 + 2;

/// What the service asks of its launcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Request<'a> {
    Start {
        id: u64,
        slot: u16,
        args: Vec<&'a [u8]>,
    },
    Reset {
        slot: u16,
    },
}

/// Why a start was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    /// No such slot in the pool.
    NoSlot,
    /// A child still runs in the slot.
    Busy,
    /// Too many arguments, or one too long or not printable.
    Args,
    /// More than [`MAX_FDS`] fds.
    TooManyFds,
    /// An fd of a kind the pool does not list.
    FdKind,
    /// The slot's directory could not be emptied after a `reset`.
    Reset,
    /// The slot's launcher could not start the child; the errno says why.
    Setup,
    /// The slot's launcher is gone, so the slot is out of use until the
    /// next boot.
    Lost,
}

impl Reason {
    const ALL: [Reason; 8] = [
        Reason::NoSlot,
        Reason::Busy,
        Reason::Args,
        Reason::TooManyFds,
        Reason::FdKind,
        Reason::Reset,
        Reason::Setup,
        Reason::Lost,
    ];

    fn code(self) -> u8 {
        let i = Reason::ALL.iter().position(|r| *r == self).unwrap_or(0);
        u8::try_from(i).unwrap_or(u8::MAX)
    }

    fn from_code(code: u8) -> Option<Reason> {
        Reason::ALL.get(usize::from(code)).copied()
    }
}

/// How a child ended, as `waitid` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exit {
    Code(i32),
    Signal(i32),
}

/// What a launcher tells the side that asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Started {
        id: u64,
        slot: u16,
    },
    Refused {
        id: u64,
        reason: Reason,
        errno: i32,
    },
    Exited {
        slot: u16,
        exit: Exit,
    },
    Slots {
        busy: Vec<u16>,
    },
    /// The answer to every `reset`: `None` once the slot's directory is
    /// empty (or the pool gives it none), else why not. A slot whose
    /// directory cannot be emptied is lost after this answer.
    Reset {
        slot: u16,
        refused: Option<(Reason, i32)>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Malformed {
    /// Empty, of an unknown type, or not the length its type allows.
    Layout,
    /// Over [`MAX_MESSAGE`].
    TooLong,
}

pub(crate) fn encode_start(id: u64, slot: u16, args: &[&[u8]]) -> Option<Vec<u8>> {
    let count = u16::try_from(args.len()).ok()?;
    let mut out = Vec::with_capacity(START_HEADER);
    out.push(START);
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for arg in args {
        out.extend_from_slice(&u16::try_from(arg.len()).ok()?.to_le_bytes());
        out.extend_from_slice(arg);
    }
    (out.len() <= MAX_MESSAGE).then_some(out)
}

pub(crate) fn encode_reset(slot: u16) -> Vec<u8> {
    let mut out = vec![RESET];
    out.extend_from_slice(&slot.to_le_bytes());
    out
}

pub(crate) fn encode_reply(reply: &Reply) -> Vec<u8> {
    let mut out = Vec::new();
    match reply {
        Reply::Started { id, slot } => {
            out.push(STARTED);
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&slot.to_le_bytes());
        }
        Reply::Refused { id, reason, errno } => {
            out.push(REFUSED);
            out.extend_from_slice(&id.to_le_bytes());
            out.push(reason.code());
            out.extend_from_slice(&errno.to_le_bytes());
        }
        Reply::Exited { slot, exit } => {
            out.push(EXITED);
            out.extend_from_slice(&slot.to_le_bytes());
            let (how, value) = match exit {
                Exit::Code(c) => (0u8, *c),
                Exit::Signal(s) => (1u8, *s),
            };
            out.push(how);
            out.extend_from_slice(&value.to_le_bytes());
        }
        Reply::Reset { slot, refused } => {
            out.push(RESET_DONE);
            out.extend_from_slice(&slot.to_le_bytes());
            let (refused, reason, errno) = match refused {
                None => (0u8, 0u8, 0i32),
                Some((reason, errno)) => (1u8, reason.code(), *errno),
            };
            out.push(refused);
            out.push(reason);
            out.extend_from_slice(&errno.to_le_bytes());
        }
        Reply::Slots { busy } => {
            out.push(SLOTS);
            let count = u16::try_from(busy.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&count.to_le_bytes());
            for slot in busy.iter().take(usize::from(count)) {
                out.extend_from_slice(&slot.to_le_bytes());
            }
        }
    }
    out
}

/// A little-endian reader that fails, rather than panics, past the end.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let out = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(out)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
}

pub(crate) fn decode_request(bytes: &[u8]) -> Result<Request<'_>, Malformed> {
    if bytes.len() > MAX_MESSAGE {
        return Err(Malformed::TooLong);
    }
    let mut r = Reader { bytes, at: 0 };
    let request = match r.u8() {
        Some(START) => {
            let (Some(id), Some(slot), Some(count)) = (r.u64(), r.u16(), r.u16()) else {
                return Err(Malformed::Layout);
            };
            let mut args =
                Vec::with_capacity(usize::from(count).min(usize::try_from(MAX_ARGS).unwrap_or(0)));
            for _ in 0..count {
                let len = r.u16().ok_or(Malformed::Layout)?;
                args.push(r.take(usize::from(len)).ok_or(Malformed::Layout)?);
            }
            Request::Start { id, slot, args }
        }
        Some(RESET) if bytes.len() == RESET_LEN => Request::Reset {
            slot: r.u16().ok_or(Malformed::Layout)?,
        },
        _ => return Err(Malformed::Layout),
    };
    if r.done() {
        Ok(request)
    } else {
        Err(Malformed::Layout)
    }
}

pub(crate) fn decode_reply(bytes: &[u8]) -> Result<Reply, Malformed> {
    if bytes.len() > MAX_MESSAGE {
        return Err(Malformed::TooLong);
    }
    let mut r = Reader { bytes, at: 0 };
    let layout = Malformed::Layout;
    let reply = match (r.u8(), bytes.len()) {
        (Some(STARTED), STARTED_LEN) => Reply::Started {
            id: r.u64().ok_or(layout)?,
            slot: r.u16().ok_or(layout)?,
        },
        (Some(REFUSED), REFUSED_LEN) => Reply::Refused {
            id: r.u64().ok_or(layout)?,
            reason: r.u8().and_then(Reason::from_code).ok_or(layout)?,
            errno: r.i32().ok_or(layout)?,
        },
        (Some(EXITED), EXITED_LEN) => {
            let slot = r.u16().ok_or(layout)?;
            let exit = match (r.u8(), r.i32()) {
                (Some(0), Some(c)) => Exit::Code(c),
                (Some(1), Some(s)) => Exit::Signal(s),
                _ => return Err(layout),
            };
            Reply::Exited { slot, exit }
        }
        (Some(RESET_DONE), RESET_DONE_LEN) => {
            let slot = r.u16().ok_or(layout)?;
            let refused = match (r.u8(), r.u8(), r.i32()) {
                (Some(0), Some(0), Some(0)) => None,
                (Some(1), Some(code), Some(errno)) => {
                    Some((Reason::from_code(code).ok_or(layout)?, errno))
                }
                _ => return Err(layout),
            };
            Reply::Reset { slot, refused }
        }
        (Some(SLOTS), _) => {
            let count = r.u16().ok_or(layout)?;
            let mut busy = Vec::with_capacity(usize::from(count).min(256));
            for _ in 0..count {
                let slot = r.u16().ok_or(layout)?;
                // Ascending, each once.
                if busy.last().is_some_and(|&last| last >= slot) {
                    return Err(layout);
                }
                busy.push(slot);
            }
            Reply::Slots { busy }
        }
        _ => return Err(layout),
    };
    if r.done() { Ok(reply) } else { Err(layout) }
}

/// An argument a child may be given: under [`MAX_ARG`] bytes of printable
/// ASCII, spaces included. No NUL, which `execve` cannot pass, and no
/// control byte, so an argument cannot forge a line in a record.
pub(crate) fn printable(arg: &[u8]) -> bool {
    arg.len() <= MAX_ARG && arg.iter().all(|b| (0x20..0x7f).contains(b))
}

/// The checks a `start` passes before anything is cloned, on either side:
/// the slot is in the pool, the arguments fit `args_max` and are
/// printable, and there are at most [`MAX_FDS`] fds. Whether the slot is
/// free, and each fd's kind, are checked by the caller, which holds them.
pub(crate) fn check_start(
    pool: &Pool,
    slot: u16,
    args: &[&[u8]],
    fds: usize,
) -> Result<(), Reason> {
    if u32::from(slot) >= pool.count {
        return Err(Reason::NoSlot);
    }
    let count = u32::try_from(args.len()).unwrap_or(u32::MAX);
    if count > pool.args_max || !args.iter().all(|a| printable(a)) {
        return Err(Reason::Args);
    }
    if fds > MAX_FDS {
        return Err(Reason::TooManyFds);
    }
    Ok(())
}

/// What `fstat` and, for a socket, `SO_DOMAIN` say of an fd a start passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FdInfo {
    Block,
    Char {
        major: u32,
        minor: u32,
    },
    /// A socket, with its domain.
    Socket {
        domain: i32,
    },
    /// A regular file.
    File,
    /// Anything else: a directory, a symlink (an `O_PATH` fd), a pipe, a
    /// pidfd.
    Other,
}

/// `/dev/net/tun`, which a tap's fd stays after `TUNSETIFF`.
pub(crate) const TUN: (u32, u32) = (10, 200);

/// The pool's kind this fd is, if the pool lists one it matches. A tap
/// is a character device 10:200, so `char 10:200` and `tun` both admit one.
pub(crate) fn fd_kind(pool: &Pool, info: FdInfo) -> Option<FdKind> {
    let candidates: &[FdKind] = match info {
        FdInfo::Block => &[FdKind::Block],
        FdInfo::Char { major, minor } if (major, minor) == TUN => &[
            FdKind::Tun,
            FdKind::Char {
                major: TUN.0,
                minor: TUN.1,
            },
        ],
        FdInfo::Char { major, minor } => {
            return pool
                .fds
                .iter()
                .copied()
                .find(|k| *k == FdKind::Char { major, minor });
        }
        FdInfo::Socket { domain } if domain == libc::AF_UNIX => &[FdKind::Unix],
        FdInfo::File => &[FdKind::File],
        FdInfo::Socket { .. } | FdInfo::Other => &[],
    };
    candidates.iter().copied().find(|k| pool.fds.contains(k))
}

/// Every fd of a start, each of a kind the pool lists.
pub(crate) fn check_fds(pool: &Pool, fds: &[FdInfo]) -> Result<(), Reason> {
    if fds.len() > MAX_FDS {
        return Err(Reason::TooManyFds);
    }
    if fds.iter().all(|&info| fd_kind(pool, info).is_some()) {
        Ok(())
    } else {
        Err(Reason::FdKind)
    }
}

/// The slots in use, from a slot's launcher's point of view: free, or a
/// child running, or out of use for the rest of the boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    Free,
    /// A `start` was passed on and not yet answered, or its child runs.
    Busy,
    /// Its launcher is gone.
    Lost,
}

/// The service's launcher's view of its slots, which it answers `slots`
/// from and checks a `start` against. A slot is busy from the `start` it
/// passes on until that start is refused or the child exits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Slots {
    slots: Vec<Slot>,
    /// The start in flight in each slot, if one is: its id, and the
    /// instance of the service that made it.
    pending: Vec<Option<(u64, u64)>>,
    /// The `reset`s in flight in each slot, oldest first, each by the
    /// instance that sent it: the slot's launcher answers them in order.
    resets: Vec<Vec<u64>>,
    /// The current instance of the service: each start of the service is
    /// a new one, with a new pool socket.
    instance: u64,
}

/// What to do with a slot's launcher's answer, once [`Slots::heard`] took
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Heard {
    /// Pass it on to the current instance.
    Forward,
    /// Keep it: it answers a start an earlier instance made, whose id
    /// means nothing to this one. The slot stays busy, as `slots` told
    /// this instance, until its `exited`.
    Drop,
    /// Keep it, and send the current instance `slots` again: an earlier
    /// instance's start was refused, so a slot `slots` called busy is free
    /// with no `exited` to say so.
    Resend,
}

impl Slots {
    pub(crate) fn new(count: u32) -> Slots {
        let n = usize::try_from(count).unwrap_or(0);
        Slots {
            slots: vec![Slot::Free; n],
            pending: vec![None; n],
            resets: vec![Vec::new(); n],
            instance: 0,
        }
    }

    /// A new instance of the service connects; starts in flight are the
    /// earlier instance's from now on.
    pub(crate) fn connect(&mut self) {
        self.instance = self.instance.wrapping_add(1);
    }

    pub(crate) fn busy(&self) -> Vec<u16> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| **s == Slot::Busy)
            .filter_map(|(i, _)| u16::try_from(i).ok())
            .collect()
    }

    /// Takes the slot for a start of the current instance, or why not.
    pub(crate) fn take(&mut self, slot: u16, id: u64) -> Result<(), Reason> {
        let i = usize::from(slot);
        match self.slots.get(i) {
            None => Err(Reason::NoSlot),
            Some(Slot::Busy) => Err(Reason::Busy),
            Some(Slot::Lost) => Err(Reason::Lost),
            Some(Slot::Free) => {
                if let (Some(s), Some(p)) = (self.slots.get_mut(i), self.pending.get_mut(i)) {
                    *s = Slot::Busy;
                    *p = Some((id, self.instance));
                }
                Ok(())
            }
        }
    }

    /// Notes a `reset` of the current instance for the slot, to pass on to
    /// its launcher, or why not: only a free slot is emptied (0017), and a
    /// child that still runs could write to its directory.
    pub(crate) fn reset(&mut self, slot: u16) -> Result<(), Reason> {
        let i = usize::from(slot);
        match (self.slots.get(i), self.resets.get_mut(i)) {
            (None, _) | (_, None) => Err(Reason::NoSlot),
            (Some(Slot::Busy), _) => Err(Reason::Busy),
            (Some(Slot::Lost), _) => Err(Reason::Lost),
            (Some(Slot::Free), Some(queue)) if queue.len() >= MAX_RESETS => Err(Reason::Busy),
            (Some(Slot::Free), Some(queue)) => {
                queue.push(self.instance);
                Ok(())
            }
        }
    }

    /// The slot's launcher is gone: how many of the current instance's
    /// `reset`s there went unanswered, each to be refused `lost`.
    pub(crate) fn lose_resets(&mut self, slot: u16) -> usize {
        let instance = self.instance;
        self.resets
            .get_mut(usize::from(slot))
            .map(|queue| {
                let ours = queue.iter().filter(|&&from| from == instance).count();
                queue.clear();
                ours
            })
            .unwrap_or(0)
    }

    /// A slot's launcher's answer, checked against what is in flight
    /// there: what to do with it, or `None` if the slot's launcher said
    /// something it could not have, which the caller treats as the slot
    /// lost.
    pub(crate) fn heard(&mut self, slot: u16, reply: &Reply) -> Option<Heard> {
        let i = usize::from(slot);
        if let Reply::Reset { slot: s, .. } = reply {
            let queue = self.resets.get_mut(i)?;
            if *s != slot || queue.is_empty() {
                return None;
            }
            let from = queue.remove(0);
            return Some(if from == self.instance {
                Heard::Forward
            } else {
                Heard::Drop
            });
        }
        let pending = *self.pending.get(i)?;
        let ours = |instance: u64| instance == self.instance;
        match (*self.slots.get(i)?, reply, pending) {
            (Slot::Busy, Reply::Started { id, slot: s }, Some((p, from)))
                if *id == p && *s == slot =>
            {
                *self.pending.get_mut(i)? = None;
                Some(if ours(from) {
                    Heard::Forward
                } else {
                    Heard::Drop
                })
            }
            (Slot::Busy, Reply::Refused { id, .. }, Some((p, from))) if *id == p => {
                *self.pending.get_mut(i)? = None;
                *self.slots.get_mut(i)? = Slot::Free;
                Some(if ours(from) {
                    Heard::Forward
                } else {
                    Heard::Resend
                })
            }
            (Slot::Busy, Reply::Exited { slot: s, .. }, None) if *s == slot => {
                *self.slots.get_mut(i)? = Slot::Free;
                Some(Heard::Forward)
            }
            _ => None,
        }
    }

    /// The slot's launcher is gone: its slot is out of use, and a start in
    /// flight there is refused, if the current instance made it.
    pub(crate) fn lose(&mut self, slot: u16) -> Option<u64> {
        let i = usize::from(slot);
        if let Some(s) = self.slots.get_mut(i) {
            *s = Slot::Lost;
        }
        let (id, from) = self.pending.get_mut(i).and_then(Option::take)?;
        (from == self.instance).then_some(id)
    }
}

#[cfg(test)]
mod tests;
