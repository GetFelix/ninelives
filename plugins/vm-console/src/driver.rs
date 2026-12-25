//! Both ends of the driver's console socket: [`ask`] for the proxy, and
//! [`listen`] and [`serve_one`] for the VM driver, which answers from the
//! VMs it runs.

#[cfg(test)]
mod tests;

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use rustix::fs::{AtFlags, CWD, Mode, chmodat, unlinkat};
use rustix::io::Errno;
use rustix::net::sockopt::{Timeout, set_socket_timeout, socket_peercred};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
    accept_with, bind, connect, listen as listen_on, recvmsg, sendmsg, socket_with,
};

use crate::wire::{Ask, MAX_MESSAGE, MAX_RUNNING, Reason, Reply, Request, Which};

/// Where the image puts the driver's console socket.
pub const SOCKET: &str = "/run/ninelives/vm-driver/console";
/// Where the image puts the driver's app socket, which answers only
/// [`Which::App`], and only to `nl-guest`'s uid (app-runner.md).
pub const APP_SOCKET: &str = "/run/ninelives/vm-driver/app";

/// How long either side waits on the other.
pub const WITHIN: Duration = Duration::from_secs(10);

/// Why the proxy got no console.
#[derive(Debug)]
pub enum AskError {
    Refused(Reason),
    /// The driver hung up, did not answer, or answered out of layout.
    Io(io::Error),
}

impl std::fmt::Display for AskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AskError::Refused(reason) => write!(f, "the driver refused: {reason}"),
            AskError::Io(e) => write!(f, "the driver's console socket: {e}"),
        }
    }
}

impl std::error::Error for AskError {}

impl From<io::Error> for AskError {
    fn from(e: io::Error) -> Self {
        AskError::Io(e)
    }
}

impl From<Errno> for AskError {
    fn from(e: Errno) -> Self {
        AskError::Io(e.into())
    }
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

fn connect_to(socket: &Path) -> Result<OwnedFd, AskError> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    set_socket_timeout(&fd, Timeout::Recv, Some(WITHIN))?;
    set_socket_timeout(&fd, Timeout::Send, Some(WITHIN))?;
    connect(&fd, &SocketAddrUnix::new(socket)?)?;
    Ok(fd)
}

fn send_ask(fd: &OwnedFd, ask: &Ask) -> Result<(), AskError> {
    let mut none: [MaybeUninit<u8>; 0] = [];
    sendmsg(
        fd,
        &[io::IoSlice::new(&ask.encode())],
        &mut SendAncillaryBuffer::new(&mut none),
        SendFlags::NOSIGNAL,
    )?;
    Ok(())
}

/// The proxy's side: one request on a connection of its own, the console
/// back as a descriptor.
pub fn ask(socket: &Path, vm: &str, which: Which) -> Result<OwnedFd, AskError> {
    let fd = connect_to(socket)?;
    send_ask(
        &fd,
        &Ask::Console(Request {
            vm: vm.to_owned(),
            which,
        }),
    )?;
    let (reply, console) = receive(&fd)?;
    match (reply, console) {
        (Reply::Opened, Some(console)) => Ok(console),
        (Reply::Refused(reason), None) => Err(AskError::Refused(reason)),
        _ => Err(AskError::Io(bad("a reply and its descriptor do not match"))),
    }
}

/// The most VMs the proxy reads from the driver: far more than a machine
/// runs, so a driver that answers `more` for ever cannot keep it asking.
const MAX_VMS: usize = 4096;

/// The proxy's side: every VM the driver runs here now, a page a
/// connection.
pub fn running(socket: &Path) -> Result<Vec<String>, AskError> {
    let mut out: Vec<String> = Vec::new();
    loop {
        let fd = connect_to(socket)?;
        send_ask(
            &fd,
            &Ask::Running {
                after: out.last().cloned(),
            },
        )?;
        match receive(&fd)? {
            (Reply::Running { vms, more }, None) => {
                // In id order and after the last one, or the driver's list
                // moved under us; either way it is read again next time.
                if vms
                    .first()
                    .zip(out.last())
                    .is_some_and(|(first, last)| first <= last)
                    || vms.windows(2).any(|w| w.first() >= w.get(1))
                {
                    return Err(AskError::Io(bad("VMs out of order")));
                }
                out.extend(vms);
                if !more {
                    return Ok(out);
                }
                if out.len() > MAX_VMS {
                    return Err(AskError::Io(bad("too many VMs")));
                }
            }
            (Reply::Refused(reason), None) => return Err(AskError::Refused(reason)),
            _ => return Err(AskError::Io(bad("not a list of VMs"))),
        }
    }
}

/// What the driver answers from: the VMs it runs.
pub trait Host {
    /// The VM's console as a descriptor, or why not. Runs with the
    /// connection open, so it should be quick.
    fn console(&self, request: &Request) -> Result<OwnedFd, Reason>;
    /// The VMs it runs here now under their current claims.
    fn running(&self) -> Vec<String>;
}

fn receive(fd: &OwnedFd) -> Result<(Reply, Option<OwnedFd>), AskError> {
    let mut buf = [0u8; MAX_MESSAGE];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = match recvmsg(
        fd,
        &mut [io::IoSliceMut::new(&mut buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    ) {
        Ok(msg) => msg,
        Err(Errno::AGAIN) => return Err(AskError::Io(io::ErrorKind::TimedOut.into())),
        Err(e) => return Err(e.into()),
    };
    let mut files = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = message {
            files.extend(fds);
        }
    }
    if msg.bytes == 0 {
        return Err(AskError::Io(bad("the driver closed the connection")));
    }
    if msg.flags.contains(ReturnFlags::TRUNC) || msg.flags.contains(ReturnFlags::CTRUNC) {
        return Err(AskError::Io(bad("the reply did not fit")));
    }
    let reply = Reply::decode(buf.get(..msg.bytes).unwrap_or_default())
        .map_err(|_| bad("the reply did not read"))?;
    if files.len() > 1 {
        return Err(AskError::Io(bad("more than one descriptor")));
    }
    Ok((reply, files.pop()))
}

/// The driver's side: binds the console socket at `path`, replacing one a
/// previous run left. The directory's mode and group are the image's
/// (vm-console.md); the uid check in [`serve_one`] is the second fence.
pub fn listen(path: &Path) -> io::Result<OwnedFd> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    match unlinkat(CWD, path, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    chmodat(CWD, path, Mode::from_raw_mode(0o666), AtFlags::empty())?;
    listen_on(&fd, 8)?;
    Ok(fd)
}

/// Accepts one connection, and answers its one request from `host` when
/// the peer is `proxy_uid`. Any other peer is dropped unanswered.
pub fn serve_one(listener: &OwnedFd, proxy_uid: u32, host: &dyn Host) -> io::Result<()> {
    let conn = accept_with(listener, SocketFlags::CLOEXEC)?;
    let peer = socket_peercred(&conn)?;
    if peer.uid.as_raw() != proxy_uid {
        return Ok(());
    }
    set_socket_timeout(&conn, Timeout::Recv, Some(WITHIN))?;
    set_socket_timeout(&conn, Timeout::Send, Some(WITHIN))?;
    let mut buf = [0u8; MAX_MESSAGE + 1];
    let mut none: [MaybeUninit<u8>; 0] = [];
    let msg = match recvmsg(
        &conn,
        &mut [io::IoSliceMut::new(&mut buf)],
        &mut RecvAncillaryBuffer::new(&mut none),
        RecvFlags::CMSG_CLOEXEC,
    ) {
        Ok(msg) => msg,
        Err(Errno::AGAIN | Errno::CONNRESET) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let ask = match buf.get(..msg.bytes).map(Ask::decode) {
        Some(Ok(ask)) if !msg.flags.contains(ReturnFlags::TRUNC) => Some(ask),
        _ => None,
    };
    let (reply, file) = match ask {
        Some(Ask::Console(request)) => match host.console(&request) {
            Ok(file) => (Reply::Opened, Some(file)),
            Err(reason) => (Reply::Refused(reason), None),
        },
        Some(Ask::Running { after }) => {
            let mut vms = host.running();
            vms.sort();
            vms.dedup();
            vms.retain(|vm| after.as_ref().is_none_or(|a| vm > a));
            let more = vms.len() > MAX_RUNNING;
            vms.truncate(MAX_RUNNING);
            (Reply::Running { vms, more }, None)
        }
        None => (Reply::Refused(Reason::Layout), None),
    };
    let fds: Vec<_> = file.iter().map(|f| f.as_fd()).collect();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(bad("no room for the descriptor"));
    }
    match sendmsg(
        &conn,
        &[io::IoSlice::new(&reply.encode())],
        &mut control,
        SendFlags::NOSIGNAL,
    ) {
        Ok(_) | Err(Errno::PIPE | Errno::CONNRESET) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// The serial console of a VM whose QEMU listens on `socket` (the driver's
/// `console.sock`): a new connection to it.
pub fn connect_serial(socket: &Path) -> io::Result<OwnedFd> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    connect(&fd, &SocketAddrUnix::new(socket)?)?;
    Ok(fd)
}
