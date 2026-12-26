//! `nl-backup serve`'s socket: how a service on the same machine has a step
//! done without starting a process or holding any of the bucket's secrets
//! (vm-backup.md, "Services and steps"). `storage-local` is the caller: it has
//! the descriptors of the volumes and of the image cache, and no way out to the
//! bucket.
//!
//! One `SOCK_SEQPACKET` connection for a step. The caller sends one message:
//! the step's command line, its arguments ended by a zero byte each, with the
//! descriptors beside it. The first of them is 3 on that command line, the
//! next 4, and so on. `--config` is the service's to say. The answer is a byte,
//! the exit status that the step's own process would have had, and its
//! output, in as many messages as it takes, until the service closes.

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix,
    SocketFlags, SocketType, connect, recv, sendmsg, socket_with,
};

/// The most descriptors of a step: a spec and a VM's disks.
pub const MAX_FDS: usize = 16;
/// The longest command line.
pub const MAX_CALL: usize = 4 << 10;
/// The longest message of an answer.
pub const MAX_PIECE: usize = 32 << 10;
/// The longest answer that is read.
const MAX_ANSWER: usize = 4 << 20;

/// What a step came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// 0 done, 1 the step failed, 2 it was refused and nothing was sent.
    pub status: u8,
    /// Its lines, or why not.
    pub text: String,
}

/// Has the service at `socket` do the step `args` with `fds`, and waits for its
/// end, which the step's own `--timeout` sets. An error says that nobody knows
/// what became of the step.
pub fn call(socket: &Path, args: &[&str], fds: &[BorrowedFd<'_>]) -> io::Result<Outcome> {
    let mut line = Vec::new();
    for arg in args {
        line.extend_from_slice(arg.as_bytes());
        line.push(0);
    }
    if line.len() > MAX_CALL || fds.len() > MAX_FDS {
        return Err(io::Error::other("the step's command line is too long"));
    }
    let conn = open(socket)?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(io::Error::other("no room for the descriptors"));
    }
    let sent = sendmsg(
        &conn,
        &[io::IoSlice::new(&line)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    if sent != line.len() {
        return Err(io::Error::other("short send"));
    }
    let mut answer = Vec::new();
    let mut piece = vec![0; MAX_PIECE];
    loop {
        let n = match recv(conn.as_fd(), piece.as_mut_slice(), RecvFlags::empty()) {
            Ok((_, n)) => n,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            break;
        }
        answer.extend_from_slice(piece.get(..n).unwrap_or_default());
        if answer.len() > MAX_ANSWER {
            return Err(io::Error::other("the answer is too long"));
        }
    }
    let (status, text) = answer
        .split_first()
        .ok_or_else(|| io::Error::other("the service ended without an answer"))?;
    Ok(Outcome {
        status: *status,
        text: String::from_utf8_lossy(text).into_owned(),
    })
}

fn open(path: &Path) -> io::Result<OwnedFd> {
    let conn = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    connect(&conn, &SocketAddrUnix::new(path)?)?;
    Ok(conn)
}
