//! Interactive VM serial console framing over Felix streams in namespace
//! `system-consoles` (docs/components/vm-console.md, matching
//! `plugins/vm-console/src/session.rs`).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::writes::{CONSOLE_NAMESPACE, Console, WriteError};

/// Namespace where `nl-vm-console` exposes VM console session streams.
pub const NAMESPACE: &str = CONSOLE_NAMESPACE;

/// 16-byte random session identifier.
pub type SessionId = [u8; 16];

/// Maximum payload bytes carried in one `Data` frame (64 KiB).
pub const MAX_DATA: usize = 64 * 1024;

/// Which console stream to open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    Serial = 0,
    Screen = 1,
}

/// Reason a console session closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    Closed,
    Idle,
    Busy,
    Moved,
    Restart,
    Failed,
    Gone,
}

impl Ended {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Ended::Closed),
            2 => Some(Ended::Idle),
            3 => Some(Ended::Busy),
            4 => Some(Ended::Moved),
            5 => Some(Ended::Restart),
            6 => Some(Ended::Failed),
            7 => Some(Ended::Gone),
            _ => None,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Ended::Closed => "Session closed.",
            Ended::Idle => "Session closed after being idle for 90 seconds.",
            Ended::Busy => "Another serial console session is already open on this VM.",
            Ended::Moved => "The VM stopped or moved to another machine.",
            Ended::Restart => "The console proxy restarted.",
            Ended::Failed => "The machine could not open the VM's serial console.",
            Ended::Gone => "The VM's serial console closed.",
        }
    }
}

/// Message published to `plg.vm.console.<vm>.in`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum In {
    Open { session: SessionId, which: Which },
    Data { session: SessionId, bytes: Vec<u8> },
    Alive { session: SessionId },
    Close { session: SessionId },
}

impl In {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            In::Open { session, which } => {
                out.push(1);
                out.extend_from_slice(session);
                out.push(*which as u8);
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
}

/// Message received from `plg.vm.console.<vm>.out`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    Opened { session: SessionId },
    Data { session: SessionId, bytes: Vec<u8> },
    Closed { session: SessionId, why: Ended },
}

impl Out {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&kind, rest) = bytes.split_first()?;
        if rest.len() < 16 {
            return None;
        }
        let (sid, tail) = rest.split_at(16);
        let session: SessionId = sid.try_into().ok()?;
        match kind {
            1 if tail.is_empty() => Some(Out::Opened { session }),
            2 if !tail.is_empty() && tail.len() <= MAX_DATA => Some(Out::Data {
                session,
                bytes: tail.to_vec(),
            }),
            3 if tail.len() == 1 => {
                let why = Ended::from_byte(*tail.first()?)?;
                Some(Out::Closed { session, why })
            }
            _ => None,
        }
    }

    pub fn session(&self) -> &SessionId {
        match self {
            Out::Opened { session } | Out::Data { session, .. } | Out::Closed { session, .. } => {
                session
            }
        }
    }
}

/// Output stream name for VM `vm` in [`NAMESPACE`].
pub fn out_stream(vm: &str) -> String {
    format!("plg.vm.console.{vm}.out")
}

/// Generates a fresh 16-byte session identifier using OS-seeded hash state and
/// high-resolution clock entropy.
pub fn new_session_id() -> SessionId {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u128(nanos);
    let a = h1.finish().to_le_bytes();
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u128(nanos.wrapping_add(1));
    let b = h2.finish().to_le_bytes();
    let mut out = [0u8; 16];
    let (left, right) = out.split_at_mut(8);
    left.copy_from_slice(&a);
    right.copy_from_slice(&b);
    out
}

/// Sends one encoded console input message for VM `vm`.
pub async fn send<C: Console>(writer: &C, vm: &str, msg: &In) -> Result<(), WriteError> {
    writer.publish_console(vm, msg.encode()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_in_frames_matching_vm_console_wire() {
        let sid = [7u8; 16];
        let open = In::Open {
            session: sid,
            which: Which::Serial,
        }
        .encode();
        assert_eq!(open.len(), 18);
        assert_eq!(open[0], 1);
        assert_eq!(&open[1..17], &sid);
        assert_eq!(open[17], 0);

        let data = In::Data {
            session: sid,
            bytes: b"uname -a\n".to_vec(),
        }
        .encode();
        assert_eq!(data[0], 2);
        assert_eq!(&data[17..], b"uname -a\n");

        let alive = In::Alive { session: sid }.encode();
        assert_eq!(alive.len(), 17);
        assert_eq!(alive[0], 3);

        let close = In::Close { session: sid }.encode();
        assert_eq!(close.len(), 17);
        assert_eq!(close[0], 4);
    }

    #[test]
    fn decodes_out_frames() {
        let sid = [3u8; 16];
        let mut opened = vec![1];
        opened.extend_from_slice(&sid);
        assert_eq!(Out::decode(&opened), Some(Out::Opened { session: sid }));

        let mut data = vec![2];
        data.extend_from_slice(&sid);
        data.extend_from_slice(b"login: ");
        assert_eq!(
            Out::decode(&data),
            Some(Out::Data {
                session: sid,
                bytes: b"login: ".to_vec()
            })
        );

        let mut closed = vec![3];
        closed.extend_from_slice(&sid);
        closed.push(3);
        assert_eq!(
            Out::decode(&closed),
            Some(Out::Closed {
                session: sid,
                why: Ended::Busy
            })
        );
    }
}
