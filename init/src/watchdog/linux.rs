//! The watchdog device: opened once, as root, in step 8, then petted
//! through the fd, which needs no privilege, after the drop too.

use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::io::{Errno, read, write};

use super::{Opened, STEP, Schedule, interval, is_kthreadd};
use crate::clock;
use crate::console::Console;
use crate::record::{MachineState, Record};
use crate::sys;

const PATH: &str = "/dev/watchdog";

pub(crate) struct Watchdog {
    fd: OwnedFd,
    schedule: Schedule,
    /// A pet failed and none has worked since, so the next failure is not
    /// recorded again.
    failing: bool,
}

/// Opens `/dev/watchdog`, write-only and close-on-exec, without following
/// a link, and sets its timeout to `timeout_s`. Opening it starts it, so
/// only the machine's own PID 1 does: anywhere `/proc/2/stat` is not
/// `kthreadd`'s, or cannot be read, the device is left alone.
pub(crate) fn open_watchdog(timeout_s: u32) -> Result<(Option<Watchdog>, Opened), Errno> {
    if !machine_init() {
        return Ok((None, Opened::Namespace));
    }
    let fd = match open(
        PATH,
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NOCTTY,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok((None, Opened::Absent)),
        Err(e) => return Err(e),
    };
    if FileType::from_raw_mode(fstat(&fd)?.st_mode) != FileType::CharacterDevice {
        return Err(Errno::NODEV);
    }
    let set = sys::watchdog_set_timeout(&fd, timeout_s).map_err(|e| e.raw_os_error().unwrap_or(0));
    let mut watchdog = Watchdog {
        fd,
        schedule: Schedule::new(interval(set.ok()), clock::monotonic()),
        failing: false,
    };
    // The first pet at once, so the full timeout runs from here.
    watchdog.pet_now();
    Ok((Some(watchdog), Opened::Petting(set)))
}

/// Whether PID 2 is `kthreadd` (`super::is_kthreadd`). Its stat line is
/// short; the first read is enough for the fields checked.
pub(crate) fn machine_init() -> bool {
    let Ok(fd) = open(
        "/proc/2/stat",
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) else {
        return false;
    };
    let mut buf = [0u8; 64];
    match read(&fd, &mut buf) {
        Ok(n) => is_kthreadd(buf.get(..n).unwrap_or_default()),
        Err(_) => false,
    }
}

impl Watchdog {
    /// Pets it if a pet is due, and records the first of a run of failed
    /// pets on the console as `state`.
    pub(crate) fn pet(&mut self, console: &mut Console, state: MachineState) {
        if self.schedule.due(clock::monotonic())
            && let Some(errno) = self.pet_now()
        {
            console.write(&Record {
                step: Some(STEP),
                result: Some("pet failed"),
                error: Some(errno),
                ..Record::new(state)
            });
        }
    }

    /// How long a wait may sleep: until `limit`, if any, or the next pet.
    pub(crate) fn bound(&self, limit: Option<Duration>) -> Duration {
        self.schedule.bound(clock::monotonic(), limit)
    }

    /// Writes one zero byte, never `V`, which on a kernel without
    /// `NOWAYOUT` would arm a disarm on close. Returns the errno of a
    /// failure that starts a run of them.
    fn pet_now(&mut self) -> Option<i32> {
        let result = write(&self.fd, &[0]);
        self.schedule.petted(clock::monotonic());
        match result {
            Ok(_) => {
                self.failing = false;
                None
            }
            Err(e) if !self.failing => {
                self.failing = true;
                Some(e.raw_os_error())
            }
            Err(_) => None,
        }
    }
}
