//! A volume's NBD socket. QEMU in the VM's pool slot (0017) connects to it;
//! the service checks the caller's uid with `SO_PEERCRED` against the slot
//! the VM driver named. A socket offers one volume to one start of its VM,
//! and its path names both, so a QEMU that was replaced and still waits to
//! reconnect never finds the disk of a later start. After a restart of the
//! service the same start binds the same path again, which is what lets
//! QEMU's `reconnect-delay` carry the guest over it.
//!
//! A service that also has TCP sockets, and no port of its own, must not be
//! able to `listen` at all: on a TCP socket that was never bound that opens a
//! port which Landlock doesn't see (init.md, "Service profiles"). Such a
//! service has a [`door`] instead, a datagram socket, and whoever wants a
//! connection makes a pair and sends one end of it there. [`connect`] does
//! either.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::net::sockopt::{socket_domain, socket_peercred, socket_type};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketType, recvmsg, sendmsg,
};

/// How long a door may have no room for one more connection.
const ROOM_WITHIN: Duration = Duration::from_secs(5);

/// The socket's mode. Its directory, and then the uid check, say who may
/// connect: the slot runs as another user, and a connection needs write.
pub const SOCKET_MODE: u32 = 0o666;

/// Where the socket for `volume`'s start `start` is, under `dir`.
pub fn path(dir: &Path, volume: &str, start: u64) -> PathBuf {
    dir.join(format!("{volume}.{start}.nbd"))
}

/// Binds the socket, replacing one an earlier run of the service left for
/// the same start.
pub fn listen(path: &Path) -> io::Result<UnixListener> {
    bound(path, |path| UnixListener::bind(path))
}

/// The same for a service that can't listen.
pub fn door(path: &Path) -> io::Result<UnixDatagram> {
    bound(path, |path| UnixDatagram::bind(path))
}

fn bound<S>(path: &Path, bind: impl FnOnce(&Path) -> io::Result<S>) -> io::Result<S> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let socket = bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(SOCKET_MODE))?;
    Ok(socket)
}

/// Accepts one connection, kept only if it comes from `uid`. `None` means
/// one came from someone else and was closed.
pub fn accept_from(listener: &UnixListener, uid: u32) -> io::Result<Option<UnixStream>> {
    let (conn, _) = listener.accept()?;
    let peer = socket_peercred(&conn).map_err(io::Error::from)?;
    Ok((peer.uid.as_raw() == uid).then_some(conn))
}

/// Takes one connection that was brought to `door`, kept only if `uid` made
/// it. `None` means that something else came, which was closed.
pub fn taken_from(door: &UnixDatagram, uid: u32) -> io::Result<Option<UnixStream>> {
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0u8; 1];
    let mut data = [io::IoSliceMut::new(&mut byte)];
    recvmsg(door, &mut data, &mut control, RecvFlags::CMSG_CLOEXEC)?;
    let mut sent = control.drain().filter_map(|message| match message {
        RecvAncillaryMessage::ScmRights(fds) => Some(fds),
        _ => None,
    });
    let Some(fd) = sent.next().and_then(|mut fds| fds.next()) else {
        return Ok(None);
    };
    // The kernel notes on both ends of a pair who made it. Only of a pair, or
    // a connection, can that be asked.
    let is = socket_domain(&fd) == Ok(AddressFamily::UNIX)
        && socket_type(&fd) == Ok(SocketType::STREAM)
        && socket_peercred(&fd).is_ok_and(|by| by.uid.as_raw() == uid);
    Ok(is.then(|| UnixStream::from(fd)))
}

/// A connection to the socket at `path`, whichever kind it is.
pub fn connect(path: &Path) -> io::Result<UnixStream> {
    match UnixStream::connect(path) {
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::PROTOTYPE.raw_os_error()) => {}
        connected => return connected,
    }
    let (ours, theirs) = UnixStream::pair()?;
    let to = UnixDatagram::unbound()?;
    to.connect(path)?;
    to.set_write_timeout(Some(ROOM_WITHIN))?;
    let fds = [std::os::fd::AsFd::as_fd(&theirs)];
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    sendmsg(
        &to,
        &[io::IoSlice::new(b"+")],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(ours)
}

#[cfg(test)]
mod tests;
