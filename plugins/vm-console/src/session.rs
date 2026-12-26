//! The session streams' messages (vm-console.md, "The session streams"):
//! [`In`] on `plg.vm.console.<host>.<vm>.in`, [`Out`] on its `out`, and
//! [`Record`] on `plg.vm.console.<host>.sessions`. Each is one Felix event, a
//! type byte first, then fixed fields; integers little-endian.

#[cfg(test)]
mod tests;

use std::fmt;

use crate::wire::{Which, vm_ok};

/// A session's id, which the person's client picks at random.
pub type SessionId = [u8; 16];

/// The namespace the session streams are in, and nothing else: a proxy may make
/// any stream there, since Felix has no narrower right to make one than over a
/// namespace.
pub const NAMESPACE: &str = "system-consoles";

/// The durable stream of a machine's session records.
pub fn sessions_stream(host: &str) -> String {
    format!("plg.vm.console.{host}.sessions")
}

/// The `in` stream of a VM on `host`: a person's [`In`], for the proxy there.
/// The machine is in the name so that Felix's rules can hold each proxy to its
/// own machine's VMs. Neither a machine's name nor a VM's has a dot.
pub fn in_stream(host: &str, vm: &str) -> String {
    format!("plg.vm.console.{host}.{vm}.in")
}

/// The `out` stream of a VM on `host`: the proxy's [`Out`], for the people with
/// `vm.console` on the VM.
pub fn out_stream(host: &str, vm: &str) -> String {
    format!("plg.vm.console.{host}.{vm}.out")
}

/// The most bytes one `data` carries.
pub const MAX_DATA: usize = 64 * 1024;

/// The longest principal a record carries, as Felix's stamp allows.
pub const MAX_PRINCIPAL: usize = 255;

/// A message that does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a console session message")
    }
}

impl std::error::Error for Malformed {}

/// From a person's client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum In {
    Open { session: SessionId, which: Which },
    Data { session: SessionId, bytes: Vec<u8> },
    Alive { session: SessionId },
    Close { session: SessionId },
}

/// Why a session ended, or was never opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The person closed it.
    Closed,
    /// Nothing from the person for 90 s.
    Idle,
    /// A serial console already has a session.
    Busy,
    /// The VM stopped or left this machine.
    Moved,
    /// The proxy that opened it stopped; closed by its next start.
    Restart,
    /// The record could not be written, or the driver gave no console.
    Failed,
    /// The console's descriptor closed: the VM ended, or QEMU dropped it.
    Gone,
}

impl Ended {
    const ALL: [Ended; 7] = [
        Ended::Closed,
        Ended::Idle,
        Ended::Busy,
        Ended::Moved,
        Ended::Restart,
        Ended::Failed,
        Ended::Gone,
    ];

    fn byte(self) -> u8 {
        match self {
            Ended::Closed => 1,
            Ended::Idle => 2,
            Ended::Busy => 3,
            Ended::Moved => 4,
            Ended::Restart => 5,
            Ended::Failed => 6,
            Ended::Gone => 7,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.byte() == b)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Ended::Closed => "closed",
            Ended::Idle => "idle",
            Ended::Busy => "busy",
            Ended::Moved => "moved",
            Ended::Restart => "restart",
            Ended::Failed => "failed",
            Ended::Gone => "gone",
        }
    }
}

/// From the proxy to the people following a VM's console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    Opened { session: SessionId },
    Data { session: SessionId, bytes: Vec<u8> },
    Closed { session: SessionId, why: Ended },
}

/// The durable record of a session (C3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    Open {
        session: SessionId,
        /// The machine whose proxy opened it, which alone closes it.
        machine: String,
        vm: String,
        which: Which,
        /// As Felix stamped the open request.
        principal: Vec<u8>,
        /// Milliseconds since the Unix epoch, by the proxy's clock.
        at_ms: u64,
    },
    Close {
        session: SessionId,
        /// The machine that opened it. A client picks the id, and everyone
        /// who reads a VM's `out` sees it, so an id alone does not say which
        /// session closed.
        machine: String,
        why: Ended,
        at_ms: u64,
    },
}

/// Reads a byte string's fields front to back.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn u8(&mut self) -> Result<u8, Malformed> {
        let (b, rest) = self.0.split_first().ok_or(Malformed)?;
        self.0 = rest;
        Ok(*b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        let (b, rest) = self.0.split_at_checked(n).ok_or(Malformed)?;
        self.0 = rest;
        Ok(b)
    }

    fn session(&mut self) -> Result<SessionId, Malformed> {
        self.take(16)?.try_into().map_err(|_| Malformed)
    }

    fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| Malformed)?,
        ))
    }

    fn which(&mut self) -> Result<Which, Malformed> {
        match self.u8()? {
            0 => Ok(Which::Serial),
            1 => Ok(Which::Screen),
            _ => Err(Malformed),
        }
    }

    fn machine(&mut self) -> Result<String, Malformed> {
        let len = self.u8()?;
        let name = std::str::from_utf8(self.take(usize::from(len))?).map_err(|_| Malformed)?;
        if name.is_empty() {
            return Err(Malformed);
        }
        Ok(name.to_owned())
    }

    fn ended(&mut self) -> Result<Ended, Malformed> {
        Ended::from_byte(self.u8()?).ok_or(Malformed)
    }

    /// The rest, as `data`: 1 to [`MAX_DATA`] bytes.
    fn data(&mut self) -> Result<Vec<u8>, Malformed> {
        let rest = std::mem::take(&mut self.0);
        if rest.is_empty() || rest.len() > MAX_DATA {
            return Err(Malformed);
        }
        Ok(rest.to_vec())
    }

    fn end(self) -> Result<(), Malformed> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Malformed)
        }
    }
}

fn which_byte(which: Which) -> u8 {
    match which {
        Which::Serial => 0,
        Which::Screen => 1,
        // Never asked through a session: the proxy opens only what a
        // session record names, and that reads only as 0 or 1.
        Which::App => 2,
    }
}

impl In {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            In::Open { session, which } => {
                out.push(1);
                out.extend_from_slice(session);
                out.push(which_byte(*which));
            }
            In::Data { session, bytes } => {
                out.push(2);
                out.extend_from_slice(session);
                out.extend_from_slice(bytes);
            }
            In::Alive { session } => {
                out.push(3);
                out.extend_from_slice(session);
            }
            In::Close { session } => {
                out.push(4);
                out.extend_from_slice(session);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut f = Fields(bytes);
        let kind = f.u8()?;
        let session = f.session()?;
        let message = match kind {
            1 => In::Open {
                session,
                which: f.which()?,
            },
            2 => In::Data {
                session,
                bytes: f.data()?,
            },
            3 => In::Alive { session },
            4 => In::Close { session },
            _ => return Err(Malformed),
        };
        f.end()?;
        Ok(message)
    }

    pub fn session(&self) -> &SessionId {
        match self {
            In::Open { session, .. }
            | In::Data { session, .. }
            | In::Alive { session }
            | In::Close { session } => session,
        }
    }
}

impl Out {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Out::Opened { session } => {
                out.push(1);
                out.extend_from_slice(session);
            }
            Out::Data { session, bytes } => {
                out.push(2);
                out.extend_from_slice(session);
                out.extend_from_slice(bytes);
            }
            Out::Closed { session, why } => {
                out.push(3);
                out.extend_from_slice(session);
                out.push(why.byte());
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut f = Fields(bytes);
        let kind = f.u8()?;
        let session = f.session()?;
        let message = match kind {
            1 => Out::Opened { session },
            2 => Out::Data {
                session,
                bytes: f.data()?,
            },
            3 => Out::Closed {
                session,
                why: f.ended()?,
            },
            _ => return Err(Malformed),
        };
        f.end()?;
        Ok(message)
    }
}

impl Record {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Record::Open {
                session,
                machine,
                vm,
                which,
                principal,
                at_ms,
            } => {
                out.push(1);
                out.extend_from_slice(session);
                out.push(u8::try_from(machine.len()).unwrap_or(0));
                out.extend_from_slice(machine.as_bytes());
                out.push(u8::try_from(vm.len()).unwrap_or(0));
                out.extend_from_slice(vm.as_bytes());
                out.push(which_byte(*which));
                out.push(u8::try_from(principal.len()).unwrap_or(0));
                out.extend_from_slice(principal);
                out.extend_from_slice(&at_ms.to_le_bytes());
            }
            Record::Close {
                session,
                machine,
                why,
                at_ms,
            } => {
                out.push(2);
                out.extend_from_slice(session);
                out.push(u8::try_from(machine.len()).unwrap_or(0));
                out.extend_from_slice(machine.as_bytes());
                out.push(why.byte());
                out.extend_from_slice(&at_ms.to_le_bytes());
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut f = Fields(bytes);
        let kind = f.u8()?;
        let session = f.session()?;
        let record = match kind {
            1 => {
                let machine = f.machine()?;
                let len = f.u8()?;
                let vm = std::str::from_utf8(f.take(usize::from(len))?).map_err(|_| Malformed)?;
                if !vm_ok(vm) {
                    return Err(Malformed);
                }
                let which = f.which()?;
                let len = f.u8()?;
                let principal = f.take(usize::from(len))?;
                if principal.is_empty() {
                    return Err(Malformed);
                }
                Record::Open {
                    session,
                    machine,
                    vm: vm.to_owned(),
                    which,
                    principal: principal.to_vec(),
                    at_ms: f.u64()?,
                }
            }
            2 => Record::Close {
                session,
                machine: f.machine()?,
                why: f.ended()?,
                at_ms: f.u64()?,
            },
            _ => return Err(Malformed),
        };
        f.end()?;
        Ok(record)
    }

    pub fn session(&self) -> &SessionId {
        match self {
            Record::Open { session, .. } | Record::Close { session, .. } => session,
        }
    }
}

/// The sessions `machine`'s proxy left open, in the order they opened:
/// the ones its next start closes as [`Ended::Restart`]. A record that
/// does not read is skipped; a close with no open is ignored.
pub fn unclosed<'a>(machine: &str, records: impl IntoIterator<Item = &'a [u8]>) -> Vec<SessionId> {
    let mut open: Vec<SessionId> = Vec::new();
    for bytes in records {
        match Record::decode(bytes) {
            Ok(Record::Open {
                session,
                machine: m,
                ..
            }) if m == machine => {
                if !open.contains(&session) {
                    open.push(session);
                }
            }
            Ok(Record::Close {
                session,
                machine: m,
                ..
            }) if m == machine => open.retain(|s| *s != session),
            Ok(_) | Err(_) => {}
        }
    }
    open
}
