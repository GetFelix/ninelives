//! The two clocks records carry. Deadlines use only the monotonic one, so a
//! clock step changes no decision.

use std::time::Duration;

use rustix::time::{ClockId, Timespec, clock_gettime};

pub(crate) fn monotonic() -> Duration {
    to_duration(clock_gettime(ClockId::Monotonic)).unwrap_or(Duration::ZERO)
}

pub(crate) fn realtime() -> Option<Duration> {
    to_duration(clock_gettime(ClockId::Realtime))
}

pub(crate) fn to_timespec(d: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(d.subsec_nanos()),
    }
}

fn to_duration(t: Timespec) -> Option<Duration> {
    let secs = u64::try_from(t.tv_sec).ok()?;
    let nanos = u64::try_from(t.tv_nsec).ok()?;
    Duration::from_secs(secs).checked_add(Duration::from_nanos(nanos))
}

/// The clock watch's timer (T69): a `timerfd` on `CLOCK_REALTIME` armed
/// far ahead with `TFD_TIMER_CANCEL_ON_SET`, so the kernel wakes the loop
/// when the clock is set, by `clock_settime`, `settimeofday` or
/// `clock_adjtime` with `ADJ_SETOFFSET`. Made before the drop; arming it
/// again after each wakeup is `timerfd_settime`, which PID 1's own filter
/// allows.
pub(crate) fn watch_timer() -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::time::{TimerfdClockId, TimerfdFlags, timerfd_create};
    let fd = timerfd_create(
        TimerfdClockId::Realtime,
        TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK,
    )?;
    arm(&fd)?;
    Ok(fd)
}

/// Arms the timer at [`FAR`], which no clock set by a sane client reaches.
pub(crate) fn arm(fd: &std::os::fd::OwnedFd) -> std::io::Result<()> {
    use rustix::time::{Itimerspec, TimerfdTimerFlags, timerfd_settime};
    let far = Timespec {
        tv_sec: FAR,
        tv_nsec: 0,
    };
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    timerfd_settime(
        fd,
        TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
        &Itimerspec {
            it_interval: zero,
            it_value: far,
        },
    )?;
    Ok(())
}

/// 2^36 s after 1970, about the year 4147: past any clock a time client
/// sets, inside what `timerfd_settime` takes.
const FAR: i64 = 1 << 36;

/// One reading of the clocks and the kernel's sync state, for the watch.
/// `None` if `adjtimex` failed.
pub(crate) fn sample() -> Option<crate::clock_watch::Sample> {
    let ns = |t: Timespec| {
        i128::from(t.tv_sec)
            .saturating_mul(1_000_000_000)
            .saturating_add(i128::from(t.tv_nsec))
    };
    let boot = ns(clock_gettime(ClockId::Boottime));
    let real = ns(clock_gettime(ClockId::Realtime));
    let mono = ns(clock_gettime(ClockId::Monotonic));
    let raw = ns(clock_gettime(ClockId::MonotonicRaw));
    let synced = crate::sys::clock_synced().ok()?;
    Some(crate::clock_watch::Sample {
        boot_ns: boot,
        real_ns: real,
        mono_ns: mono,
        raw_ns: raw,
        synced,
    })
}
