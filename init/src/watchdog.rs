//! The hardware watchdog (init.md, "Watchdog and panics"): opened as root
//! in step 8, set to `machine.watchdog_s`, and petted from PID 1's own
//! waits, in boot and in the main loop, up to `reboot(2)`. If the loop
//! hangs the pets stop and the machine resets. The kernel is built with
//! `WATCHDOG_NOWAYOUT`, so nothing can disarm it, and the init never tries:
//! a pet is one zero byte, never the magic `V`.
//!
//! Only the machine's own PID 1 opens it. The init run as PID 1 of a PID
//! namespace, as the root tests run it, mounts the host's devtmpfs, where
//! a `/dev/watchdog` is the host's: opening it would start the host's
//! watchdog, and once the namespace ended without a pet the host would
//! reset. The machine's PID 1 is told apart by PID 2, which there is
//! always `kthreadd`, the one process besides PID 1 whose parent is 0; in
//! a namespace no process but its PID 1 has parent 0.
//!
//! This part is the schedule and that check, which are pure; `linux` holds
//! the device.

use std::time::Duration;

/// How often the init pets a watchdog whose timeout is at least three
/// times this.
pub(crate) const PET_EVERY: Duration = Duration::from_secs(10);
/// The shortest interval, for a driver that rounds the timeout down to
/// almost nothing.
pub(crate) const MIN_PET: Duration = Duration::from_millis(250);
/// The interval when the timeout could not be set or read, short enough
/// for any driver's default.
pub(crate) const UNKNOWN_PET: Duration = Duration::from_secs(1);
/// The timeout without a config, in an emergency that could not read one.
pub(crate) const DEFAULT_TIMEOUT_S: u32 = 60;
/// The bounds on `machine.watchdog_s`. Below the lower one a launcher's
/// 5 s wait in boot, which pets only before it, could outlast a third of
/// it; above the upper one a hung loop holds the machine for over an hour.
pub(crate) const MIN_TIMEOUT_S: u32 = 10;
pub(crate) const MAX_TIMEOUT_S: u32 = 3600;
/// The step its records name.
pub(crate) const STEP: &str = "watchdog";

/// How often to pet a watchdog whose timeout is `timeout_s`, or `None`
/// where it is not known: a third of it, so two pets can be late or lost
/// before it fires, and never more than `PET_EVERY`.
pub(crate) fn interval(timeout_s: Option<u32>) -> Duration {
    match timeout_s {
        Some(t) => Duration::from_secs(u64::from(t))
            .checked_div(3)
            .unwrap_or(MIN_PET)
            .clamp(MIN_PET, PET_EVERY),
        None => UNKNOWN_PET,
    }
}

/// When the next pet is due, on the monotonic clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Schedule {
    every: Duration,
    next: Duration,
}

impl Schedule {
    /// A schedule whose first pet is due at once.
    pub(crate) fn new(every: Duration, now: Duration) -> Schedule {
        Schedule { every, next: now }
    }

    pub(crate) fn due(&self, now: Duration) -> bool {
        now >= self.next
    }

    /// Called after each pet, whether the write worked or not: a failed
    /// pet is not retried sooner, so a broken device cannot spin the loop.
    pub(crate) fn petted(&mut self, now: Duration) {
        self.next = now.saturating_add(self.every);
    }

    /// How long a wait that started at `now` may sleep: until `limit`, if
    /// any, or until the next pet, whichever is sooner.
    pub(crate) fn bound(&self, now: Duration, limit: Option<Duration>) -> Duration {
        let pet = self.next.saturating_sub(now);
        limit.map_or(pet, |l| l.min(pet))
    }
}

/// Whether `/proc/2/stat` is `kthreadd`'s: PID 2, named `kthreadd`, with
/// parent 0. Anything else, a different shape included, is not.
pub(crate) fn is_kthreadd(stat: &[u8]) -> bool {
    let Some(rest) = stat.strip_prefix(b"2 (kthreadd) ") else {
        return false;
    };
    // The state, one letter, then the parent's PID.
    matches!(rest, [state, b' ', b'0', b' ', ..] if state.is_ascii_alphabetic())
}

/// What opening the watchdog found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Opened {
    /// Not the machine's own PID 1, so the device is left alone.
    Namespace,
    /// No `/dev/watchdog`: nothing to pet.
    Absent,
    /// Open, with the timeout the driver took, or the errno of the
    /// `WDIOC_SETTIMEOUT` it refused, in which case its own default holds
    /// and the init pets every `UNKNOWN_PET`.
    Petting(Result<u32, i32>),
}

impl Opened {
    /// The record's result for the open.
    pub(crate) fn result(self) -> &'static str {
        match self {
            Opened::Namespace => "not the machine's init",
            Opened::Absent => "absent",
            Opened::Petting(Ok(_)) => "petting",
            Opened::Petting(Err(_)) => "petting at the driver's timeout",
        }
    }

    /// The errno of a refused timeout, if any.
    pub(crate) fn error(self) -> Option<i32> {
        match self {
            Opened::Petting(Err(errno)) => Some(errno),
            Opened::Namespace | Opened::Absent | Opened::Petting(Ok(_)) => None,
        }
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
