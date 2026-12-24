//! The one place `nl-backup` needs `unsafe` (decision 0005): taking the
//! descriptors its caller passed it, which it never opened.

use std::collections::BTreeSet;
use std::io;
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::sync::Mutex;

/// Descriptors already taken: each becomes one owner once.
static TAKEN: Mutex<BTreeSet<i32>> = Mutex::new(BTreeSet::new());

/// Takes inherited descriptor `fd` (3 or more) as the process's only owner
/// of it.
///
/// # Errors
///
/// `fd` is below 3, already taken, or not open.
pub fn take(fd: i32) -> io::Result<OwnedFd> {
    if fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("descriptor {fd}: only 3 or more are passed"),
        ));
    }
    let mut taken = TAKEN
        .lock()
        .map_err(|_| io::Error::other("descriptor table poisoned"))?;
    if taken.contains(&fd) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("descriptor {fd} was already taken"),
        ));
    }
    // Whether fd is open, without touching it: /proc names exactly the
    // open descriptors. A link that is not there is EBADF's case.
    std::fs::symlink_metadata(format!("/proc/self/fd/{fd}")).map_err(|_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("descriptor {fd} is not open: the caller passed none"),
        )
    })?;
    taken.insert(fd);
    // SAFETY: fd is open (checked just above), nl-backup opens nothing
    // before it takes its descriptors so fd is one it inherited and no
    // object in this process owns it, and TAKEN makes this its only owner
    // for the rest of the process.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
