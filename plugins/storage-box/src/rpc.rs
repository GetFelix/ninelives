//! ONC RPC over TCP (RFC 5531), as an NFS server speaks it: one connection to
//! one program, with calls sent one after the other without waiting for the
//! answers in between.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::Fail;
use crate::wire::{In, Out, garbled};

/// How long a box has to take a connection.
pub const CONNECT_WITHIN: Duration = Duration::from_secs(5);
/// How long it may say nothing while an answer is due.
pub const ANSWER_WITHIN: Duration = Duration::from_secs(30);
/// The longest answer taken: a read of the most that is asked for at once.
pub const MAX_ANSWER: usize = (1 << 20) + 4096;

const CALL: u32 = 0;
const REPLY: u32 = 1;
const RPC_VERSION: u32 = 2;
const AUTH_NONE: u32 = 0;
const AUTH_SYS: u32 = 1;
const LAST_FRAGMENT: u32 = 1 << 31;

/// Who the box is told asks. NFS believes it (volumes-and-networks.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug)]
pub struct Rpc {
    stream: TcpStream,
    program: u32,
    version: u32,
    user: User,
    xid: u32,
}

impl Rpc {
    pub fn connect(
        address: SocketAddr,
        (program, version): (u32, u32),
        user: User,
    ) -> Result<Self, Fail> {
        let stream = TcpStream::connect_timeout(&address, CONNECT_WITHIN)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(ANSWER_WITHIN))?;
        stream.set_write_timeout(Some(ANSWER_WITHIN))?;
        // A server drops a call whose number it has seen from us lately.
        let mut seed = [0u8; 4];
        rustix::rand::getrandom(&mut seed, rustix::rand::GetRandomFlags::empty())
            .map_err(std::io::Error::from)?;
        Ok(Self {
            stream,
            program,
            version,
            user,
            xid: u32::from_ne_bytes(seed),
        })
    }

    /// Sends a call, and returns the number its answer has.
    pub fn send(&mut self, procedure: u32, args: &[u8]) -> Result<u32, Fail> {
        self.xid = self.xid.wrapping_add(1);
        let sys = Out::default()
            .u32(0)
            .opaque(b"ninelives")
            .u32(self.user.uid)
            .u32(self.user.gid)
            .u32(0);
        let head = Out::default()
            .u32(self.xid)
            .u32(CALL)
            .u32(RPC_VERSION)
            .u32(self.program)
            .u32(self.version)
            .u32(procedure)
            .u32(AUTH_SYS)
            .opaque(&sys.0)
            .u32(AUTH_NONE)
            .u32(0);
        let length = head.0.len().saturating_add(args.len());
        let length = u32::try_from(length)
            .ok()
            .filter(|l| l & LAST_FRAGMENT == 0);
        let length = length.ok_or_else(|| Fail::Refused("a call too long".to_owned()))?;
        let whole = Out::default()
            .u32(length | LAST_FRAGMENT)
            .bytes(&head.0)
            .bytes(args);
        self.stream.write_all(&whole.0)?;
        Ok(self.xid)
    }

    /// The next answer: its call's number and the result.
    pub fn receive(&mut self) -> Result<(u32, Vec<u8>), Fail> {
        let mut record = Vec::new();
        loop {
            let mut mark = [0u8; 4];
            self.stream.read_exact(&mut mark)?;
            let mark = u32::from_be_bytes(mark);
            let n = usize::try_from(mark & !LAST_FRAGMENT).unwrap_or(usize::MAX);
            let start = record.len();
            let end = start.saturating_add(n);
            if end > MAX_ANSWER {
                return Err(garbled("an answer of a length we asked for"));
            }
            record.resize(end, 0);
            let part = record.get_mut(start..).unwrap_or_default();
            self.stream.read_exact(part)?;
            if mark & LAST_FRAGMENT != 0 {
                break;
            }
            // Fragments of nothing would go on forever.
            if n == 0 {
                return Err(garbled("an answer"));
            }
        }
        let (xid, result) = answered(&record)?;
        Ok((xid, result.to_vec()))
    }

    pub fn call(&mut self, procedure: u32, args: &[u8]) -> Result<Vec<u8>, Fail> {
        let xid = self.send(procedure, args)?;
        let (answered, result) = self.receive()?;
        if answered != xid {
            return Err(garbled("the answer to our call"));
        }
        Ok(result)
    }
}

/// An answer's call and its result, if the call was accepted.
fn answered(record: &[u8]) -> Result<(u32, &[u8]), Fail> {
    let mut r = In(record);
    let xid = r.u32()?;
    if r.u32()? != REPLY {
        return Err(garbled("an answer"));
    }
    if r.u32()? != 0 {
        // Denied: another RPC version (0), or who we say we are (1).
        return Err(match r.u32()? {
            1 => Fail::SignIn("it doesn't take a plain user number".to_owned()),
            _ => Fail::Refused("it speaks another version of RPC".to_owned()),
        });
    }
    let _verifier = (r.u32()?, r.opaque(400)?);
    match r.u32()? {
        0 => Ok((xid, r.0)),
        1 | 2 => Err(Fail::Refused("it doesn't speak NFS version 3".to_owned())),
        3 => Err(Fail::Refused("it doesn't know the call".to_owned())),
        n => Err(Fail::Away(format!("it failed at the call ({n})"))),
    }
}
