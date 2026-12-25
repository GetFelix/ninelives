//! The VM driver's console socket (vm-console.md, "The console socket"):
//! one datagram each way, little-endian, as the attach and taps sockets.
//! The driver's side answers from what it runs; [`crate::driver`] is the
//! proxy's side.

#[cfg(test)]
mod tests;

use std::fmt;

/// The longest message either way.
pub const MAX_MESSAGE: usize = 2 + 64 + 1;

/// Which console of a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Which {
    /// The guest's first serial port.
    Serial,
    /// The screen, as RFB from QEMU's VNC server.
    Screen,
}

impl Which {
    fn byte(self) -> u8 {
        match self {
            Which::Serial => 0,
            Which::Screen => 1,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Which::Serial),
            1 => Some(Which::Screen),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Which::Serial => "serial",
            Which::Screen => "screen",
        }
    }
}

/// A VM id as the VM driver has it: 1 to 64 of `a-z`, `0-9`, `-`.
pub fn vm_ok(vm: &str) -> bool {
    (1..=64).contains(&vm.len())
        && vm
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The proxy's one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub vm: String,
    pub which: Which,
}

/// Why the driver hands no console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The VM does not run here, or not under the driver's current claim.
    NotRunning,
    /// The request did not read.
    Layout,
    /// The console could not be reached; tried again by a new session.
    Failed,
}

impl Reason {
    fn byte(self) -> u8 {
        match self {
            Reason::NotRunning => 1,
            Reason::Layout => 2,
            Reason::Failed => 3,
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Reason::NotRunning => "the VM does not run here",
            Reason::Layout => "the request did not read",
            Reason::Failed => "the console could not be reached",
        })
    }
}

/// The driver's answer. `Opened` goes with one descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Opened,
    Refused(Reason),
}

/// A message that does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a console socket message")
    }
}

impl std::error::Error for Malformed {}

const CONSOLE: u8 = 1;
const OPENED: u8 = 2;
const REFUSED: u8 = 3;

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![CONSOLE, u8::try_from(self.vm.len()).unwrap_or(0)];
        out.extend_from_slice(self.vm.as_bytes());
        out.push(self.which.byte());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let [CONSOLE, len, rest @ ..] = bytes else {
            return Err(Malformed);
        };
        let (vm, rest) = rest.split_at_checked(usize::from(*len)).ok_or(Malformed)?;
        let [which] = rest else { return Err(Malformed) };
        let vm = std::str::from_utf8(vm).map_err(|_| Malformed)?;
        if !vm_ok(vm) {
            return Err(Malformed);
        }
        Ok(Self {
            vm: vm.to_owned(),
            which: Which::from_byte(*which).ok_or(Malformed)?,
        })
    }
}

impl Reply {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Reply::Opened => vec![OPENED],
            Reply::Refused(reason) => vec![REFUSED, reason.byte()],
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        match bytes {
            [OPENED] => Ok(Reply::Opened),
            [REFUSED, 1] => Ok(Reply::Refused(Reason::NotRunning)),
            [REFUSED, 2] => Ok(Reply::Refused(Reason::Layout)),
            [REFUSED, 3] => Ok(Reply::Refused(Reason::Failed)),
            _ => Err(Malformed),
        }
    }
}
