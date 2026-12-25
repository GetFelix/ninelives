//! A volume's NBD socket. QEMU in the VM's pool slot (0017) connects to it;
//! the service checks the caller's uid with `SO_PEERCRED` against the slot
//! the VM driver named. A socket offers one volume to one start of its VM,
//! and its path names both, so a QEMU that was replaced and still waits to
//! reconnect never finds the disk of a later start. After a restart of the
//! service the same start binds the same path again, which is what lets
//! QEMU's `reconnect-delay` carry the guest over it.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use rustix::net::sockopt::socket_peercred;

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
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(SOCKET_MODE))?;
    Ok(listener)
}

/// Accepts one connection, kept only if it comes from `uid`. `None` means
/// one came from someone else and was closed.
pub fn accept_from(listener: &UnixListener, uid: u32) -> io::Result<Option<UnixStream>> {
    let (conn, _) = listener.accept()?;
    let peer = socket_peercred(&conn).map_err(io::Error::from)?;
    Ok((peer.uid.as_raw() == uid).then_some(conn))
}

#[cfg(test)]
mod tests;
