//! The pool socket's messages, the service's side (decision 0017; init.md,
//! "Child pools"). The layouts are init's (`init/src/relay.rs`), which
//! checks every message the service sends before a slot's launcher sees
//! it; this side only has to agree. The tests hold both sides to the same
//! bytes.
//!
//! | Type | From | Body |
//! |---|---|---|
//! | `start` (1) | service | id (`u64`), slot (`u16`), count (`u16`), then per argument its length (`u16`) and bytes; the fds as `SCM_RIGHTS` |
//! | `reset` (2) | service | slot (`u16`) |
//! | `started` (3) | launcher | id (`u64`), slot (`u16`); the child's pidfd as `SCM_RIGHTS` |
//! | `refused` (4) | launcher | id (`u64`), reason (`u8`), errno (`i32`) |
//! | `exited` (5) | launcher | slot (`u16`), how (`u8`: 0 code, 1 signal), value (`i32`) |
//! | `slots` (6) | launcher | count (`u16`), then each busy slot (`u16`), ascending |
//! | `reset` done (7) | launcher | slot (`u16`), refused (`u8`), reason (`u8`), errno (`i32`) |
//!
//! Little-endian; one message per `SOCK_SEQPACKET` datagram of at most
//! [`MAX_MESSAGE`] bytes.

use std::fmt;

/// The largest datagram either side sends or accepts.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// The longest one argument may be.
pub const MAX_ARG: usize = 4095;
/// The most fds a start may carry.
pub const MAX_FDS: usize = 16;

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
const RESET_DONE_LEN: usize = 1 + 2 + 1 + 1 + 4;

/// Why a start, or a reset, was refused: init's order, which is the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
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
    /// The slot's directory could not be emptied after a reset.
    Reset,
    /// The slot's launcher could not start the child; the errno says why.
    Setup,
    /// The slot's launcher is gone until the next boot.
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

    fn from_code(code: u8) -> Option<Reason> {
        Reason::ALL.get(usize::from(code)).copied()
    }

    #[cfg(test)]
    pub(crate) fn code(self) -> u8 {
        let i = Reason::ALL.iter().position(|r| *r == self).unwrap_or(0);
        u8::try_from(i).unwrap_or(u8::MAX)
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Reason::NoSlot => "no such slot",
            Reason::Busy => "slot busy",
            Reason::Args => "arguments refused",
            Reason::TooManyFds => "too many fds",
            Reason::FdKind => "an fd of a kind the pool does not take",
            Reason::Reset => "the slot's directory would not empty",
            Reason::Setup => "the child could not be set up",
            Reason::Lost => "the slot is lost until the next boot",
        })
    }
}

/// How a child ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

/// What the launcher says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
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
    Reset {
        slot: u16,
        refused: Option<(Reason, i32)>,
    },
}

/// An argument a child may be given: under [`MAX_ARG`] bytes of printable
/// ASCII, spaces included.
pub fn printable(arg: &[u8]) -> bool {
    arg.len() <= MAX_ARG && arg.iter().all(|b| (0x20..0x7f).contains(b))
}

/// A `start`, or `None` if it could not pass init's checks on its layout:
/// an argument not [`printable`], or the whole over [`MAX_MESSAGE`].
pub fn encode_start(id: u64, slot: u16, args: &[&[u8]]) -> Option<Vec<u8>> {
    let count = u16::try_from(args.len()).ok()?;
    let mut out = Vec::new();
    out.push(START);
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for arg in args {
        if !printable(arg) {
            return None;
        }
        out.extend_from_slice(&u16::try_from(arg.len()).ok()?.to_le_bytes());
        out.extend_from_slice(arg);
    }
    (out.len() <= MAX_MESSAGE).then_some(out)
}

pub fn encode_reset(slot: u16) -> Vec<u8> {
    let mut out = vec![RESET];
    out.extend_from_slice(&slot.to_le_bytes());
    out
}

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
}

/// A launcher's message, or `None` if its layout is not one of them.
pub fn decode_reply(bytes: &[u8]) -> Option<Reply> {
    if bytes.len() > MAX_MESSAGE {
        return None;
    }
    let mut r = Reader { bytes, at: 0 };
    let reply = match (r.u8()?, bytes.len()) {
        (STARTED, STARTED_LEN) => Reply::Started {
            id: r.u64()?,
            slot: r.u16()?,
        },
        (REFUSED, REFUSED_LEN) => Reply::Refused {
            id: r.u64()?,
            reason: Reason::from_code(r.u8()?)?,
            errno: r.i32()?,
        },
        (EXITED, EXITED_LEN) => {
            let slot = r.u16()?;
            let exit = match (r.u8()?, r.i32()?) {
                (0, c) => Exit::Code(c),
                (1, s) => Exit::Signal(s),
                _ => return None,
            };
            Reply::Exited { slot, exit }
        }
        (RESET_DONE, RESET_DONE_LEN) => {
            let slot = r.u16()?;
            let refused = match (r.u8()?, r.u8()?, r.i32()?) {
                (0, 0, 0) => None,
                (1, code, errno) => Some((Reason::from_code(code)?, errno)),
                _ => return None,
            };
            Reply::Reset { slot, refused }
        }
        (SLOTS, _) => {
            let count = r.u16()?;
            let mut busy: Vec<u16> = Vec::with_capacity(usize::from(count).min(256));
            for _ in 0..count {
                let slot = r.u16()?;
                if busy.last().is_some_and(|&last| last >= slot) {
                    return None;
                }
                busy.push(slot);
            }
            Reply::Slots { busy }
        }
        _ => return None,
    };
    (r.at == bytes.len()).then_some(reply)
}

/// What the launcher would encode, for the tests' fake launcher.
#[cfg(test)]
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
            let (r, code, errno) = match refused {
                None => (0u8, 0u8, 0i32),
                Some((reason, errno)) => (1u8, reason.code(), *errno),
            };
            out.push(r);
            out.push(code);
            out.extend_from_slice(&errno.to_le_bytes());
        }
        Reply::Slots { busy } => {
            out.push(SLOTS);
            out.extend_from_slice(&u16::try_from(busy.len()).unwrap_or(0).to_le_bytes());
            for s in busy {
                out.extend_from_slice(&s.to_le_bytes());
            }
        }
    }
    out
}

/// A `start` as init reads it: id, slot, arguments. For the tests' fake
/// launcher.
#[cfg(test)]
pub(crate) fn decode_start(bytes: &[u8]) -> Option<(u64, u16, Vec<Vec<u8>>)> {
    let mut r = Reader { bytes, at: 0 };
    if r.u8()? != START {
        return None;
    }
    let (id, slot, count) = (r.u64()?, r.u16()?, r.u16()?);
    let mut args = Vec::new();
    for _ in 0..count {
        let len = r.u16()?;
        args.push(r.take(usize::from(len))?.to_vec());
    }
    (r.at == bytes.len()).then_some((id, slot, args))
}
