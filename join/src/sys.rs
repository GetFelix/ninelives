//! The join's system calls that need `unsafe` (decision 0005): taking fd 3
//! from the launcher, and reading the kernel's clock state.

use std::io;
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{FileType, OFlags};

use crate::clock::ClockState;
use crate::partition::Device;

/// The descriptor number the join's launcher passes the partition on
/// (join.md, "Reading it without root", step 4).
pub const CONFIG_FD: i32 = 3;

static TAKEN: AtomicBool = AtomicBool::new(false);

/// The config partition, open read-write, as the launcher handed it over.
#[derive(Debug)]
pub struct ConfigFd(OwnedFd);

impl ConfigFd {
    /// Takes fd 3, once per process. The init passes none when its checks of
    /// the partition failed; then this fails and the join fails closed.
    ///
    /// # Errors
    ///
    /// fd 3 is not open, was already taken, or is not a block device open
    /// read-write.
    pub fn take() -> io::Result<Self> {
        if TAKEN.swap(true, Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "fd 3 was already taken",
            ));
        }
        // SAFETY: F_GETFD only reads the descriptor's flags; it touches no
        // memory and fails with EBADF if fd 3 is not open.
        let flags = unsafe { libc::fcntl(CONFIG_FD, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no config partition on fd 3: the init passed none",
            ));
        }
        // SAFETY: fd 3 is open (checked just above), nothing in the join
        // opens or closes descriptors before this, and TAKEN makes this the
        // only owner for the rest of the process.
        let fd = unsafe { OwnedFd::from_raw_fd(CONFIG_FD) };
        Self::checked(fd)
    }

    /// Holds a descriptor to the same checks as fd 3.
    ///
    /// # Errors
    ///
    /// It is not a block device, or not open read-write.
    pub fn checked(fd: OwnedFd) -> io::Result<Self> {
        let stat = rustix::fs::fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::BlockDevice {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fd 3 is not a block device",
            ));
        }
        let mode = rustix::fs::fcntl_getfl(&fd)? & OFlags::RWMODE;
        if mode != OFlags::RDWR {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fd 3 is not open read-write",
            ));
        }
        Ok(Self(fd))
    }
}

impl Device for ConfigFd {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        Ok(rustix::io::pread(self.0.as_fd(), buf, offset)?)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        Ok(rustix::io::pwrite(self.0.as_fd(), buf, offset)?)
    }

    fn sync_data(&self) -> io::Result<()> {
        Ok(rustix::fs::fdatasync(&self.0)?)
    }
}

/// The kernel's clock state, from a read-only `adjtimex` (`modes` 0). Without
/// `CAP_SYS_TIME` a write would be refused anyway.
///
/// # Errors
///
/// The call's error.
pub fn clock_state() -> io::Result<ClockState> {
    // SAFETY: an all-zero timex is a valid value of a plain C struct.
    let mut timex: libc::timex = unsafe { std::mem::zeroed() };
    // SAFETY: with modes 0 adjtimex only writes the kernel's state into the
    // struct, which is valid and writable for the call.
    let rc = unsafe { libc::adjtimex(&raw mut timex) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let unsync = timex.status & libc::STA_UNSYNC != 0;
    Ok(ClockState {
        synchronized: !unsync && rc != libc::TIME_ERROR,
    })
}

/// The real-time clock since the epoch, or `None` before it.
#[must_use]
pub fn realtime() -> Option<std::time::Duration> {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Realtime);
    let secs = u64::try_from(t.tv_sec).ok()?;
    let nanos = u32::try_from(t.tv_nsec).ok()?;
    Some(std::time::Duration::new(secs, nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_regular_file_is_not_the_partition() {
        let file = std::fs::File::open("/proc/self/exe").unwrap();
        let e = ConfigFd::checked(OwnedFd::from(file)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn the_clock_state_reads() {
        // Its value depends on the machine; the call itself must work unprivileged.
        clock_state().unwrap();
        assert!(realtime().is_some());
    }
}
