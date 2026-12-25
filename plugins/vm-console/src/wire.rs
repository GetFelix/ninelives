//! The VM driver's console socket (vm-console.md, "The console socket"):
//! one datagram each way, little-endian, as the attach and taps sockets.
//! The driver's side answers from what it runs; [`crate::driver`] is the
//! proxy's side.

#[cfg(test)]
mod tests;

use std::fmt;

/// The longest message either way: a `running` reply at its fullest is
/// 1 + 1 + 16 × 65 + 1 bytes.
pub const MAX_MESSAGE: usize = 2048;

/// The most VMs one `running` reply carries.
pub const MAX_RUNNING: usize = 16;

/// Which console of a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Which {
    /// The guest's first serial port.
    Serial,
    /// The screen, as RFB from QEMU's VNC server.
    Screen,
    /// The app runner's channel, the virtio serial port `ninelives.app.0`
    /// (app-runner.md): asked only on the driver's app socket, by
    /// `nl-guest`, and refused on the console socket.
    App,
}

impl Which {
    fn byte(self) -> u8 {
        match self {
            Which::Serial => 0,
            Which::Screen => 1,
            Which::App => 2,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Which::Serial),
            1 => Some(Which::Screen),
            2 => Some(Which::App),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Which::Serial => "serial",
            Which::Screen => "screen",
            Which::App => "app",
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

/// The proxy's request for a console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub vm: String,
    pub which: Which,
}

/// What the proxy may ask, as the driver reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    Console(Request),
    /// The VMs the driver runs here now, by id, after `after`: the VMs
    /// whose `in` streams the proxy reads.
    Running {
        after: Option<String>,
    },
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Opened,
    Refused(Reason),
    /// Up to [`MAX_RUNNING`] VMs in id order, and whether there are more.
    Running {
        vms: Vec<String>,
        more: bool,
    },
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
const RUNNING: u8 = 4;
const RUNNING_REPLY: u8 = 5;

fn put_vm(out: &mut Vec<u8>, vm: &str) {
    out.push(u8::try_from(vm.len()).unwrap_or(0));
    out.extend_from_slice(vm.as_bytes());
}

/// A VM id at the front of `bytes`, and the rest.
fn take_vm(bytes: &[u8]) -> Result<(String, &[u8]), Malformed> {
    let (len, rest) = bytes.split_first().ok_or(Malformed)?;
    let (vm, rest) = rest.split_at_checked(usize::from(*len)).ok_or(Malformed)?;
    let vm = std::str::from_utf8(vm).map_err(|_| Malformed)?;
    if !vm_ok(vm) {
        return Err(Malformed);
    }
    Ok((vm.to_owned(), rest))
}

impl Ask {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Ask::Console(r) => r.encode(),
            Ask::Running { after } => {
                let mut out = vec![RUNNING];
                if let Some(vm) = after {
                    put_vm(&mut out, vm);
                }
                out
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        match bytes {
            [RUNNING] => Ok(Ask::Running { after: None }),
            [RUNNING, rest @ ..] => {
                let (vm, rest) = take_vm(rest)?;
                if !rest.is_empty() {
                    return Err(Malformed);
                }
                Ok(Ask::Running { after: Some(vm) })
            }
            _ => Request::decode(bytes).map(Ask::Console),
        }
    }
}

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
            Reply::Running { vms, more } => {
                let count = vms.len().min(MAX_RUNNING);
                let mut out = vec![RUNNING_REPLY, u8::try_from(count).unwrap_or(0)];
                for vm in vms.iter().take(count) {
                    put_vm(&mut out, vm);
                }
                out.push(u8::from(*more || vms.len() > MAX_RUNNING));
                out
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        match bytes {
            [OPENED] => Ok(Reply::Opened),
            [REFUSED, 1] => Ok(Reply::Refused(Reason::NotRunning)),
            [REFUSED, 2] => Ok(Reply::Refused(Reason::Layout)),
            [REFUSED, 3] => Ok(Reply::Refused(Reason::Failed)),
            [RUNNING_REPLY, count, rest @ ..] => {
                let count = usize::from(*count);
                if count > MAX_RUNNING {
                    return Err(Malformed);
                }
                let mut vms = Vec::with_capacity(count);
                let mut rest = rest;
                for _ in 0..count {
                    let (vm, after) = take_vm(rest)?;
                    vms.push(vm);
                    rest = after;
                }
                let more = match rest {
                    [0] => false,
                    [1] => true,
                    _ => return Err(Malformed),
                };
                Ok(Reply::Running { vms, more })
            }
            _ => Err(Malformed),
        }
    }
}
