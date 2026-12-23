//! PID 1's watch on the wall clock (init.md, "Bounding the clock and the
//! network helpers"; T69, #69, #270). Pure: `host` reads the clocks and
//! the kernel's sync state, and the machine feeds each reading here.
//!
//! The time client holds `CAP_SYS_TIME`, and seccomp cannot stop a step
//! made through `clock_adjtime`, so a client that turns can set any time.
//! PID 1 cannot put the clock back. It measures every change and treats
//! one outside the policy as a compromised time client: the machine then
//! records it and reboots, under the launcher-loss limit (I23).
//!
//! The clock's place is `CLOCK_REALTIME` minus `CLOCK_BOOTTIME`, which only
//! a step or a slew moves. The policy:
//!
//! - Before the kernel first reports the clock synchronized, a step is the
//!   first sync. While no service holding a certificate has started, any
//!   step passes. Once one has, one step of at most [`BEFORE_SYNC`] passes,
//!   and any other is a breach.
//! - After it, a step of more than [`AFTER_SYNC`] is a breach, and so is a
//!   slew of more than [`MAX_PPM`] between two hourly readings.
//!
//! A step is judged by the sync state PID 1 had seen before it: the client
//! steps, then reports the sync, and both can land between two readings.
//! `host` reads the sync state on every wakeup until it first sees it, so
//! that window is one wakeup wide.

use std::time::Duration;

/// The service whose clock this is: the one that holds `CAP_SYS_TIME`
/// (`config::CAPABILITIES`). It is the service retired at the reboot limit.
pub(crate) const TIME_SERVICE: &str = "time";

/// The record step a breach is recorded with.
pub(crate) const STEP: &str = "clock";

/// The one step allowed before the first sync once a certificate holder
/// has started: the join's own cross-check with the issuer, enough to
/// correct an RTC read at boot.
pub(crate) const BEFORE_SYNC: Duration = Duration::from_secs(60);

/// The largest step after the first sync: a leap second passes.
pub(crate) const AFTER_SYNC: Duration = Duration::from_secs(1);

/// The largest slew between two hourly readings, in parts per million of
/// the time between them (3.6 s an hour).
pub(crate) const MAX_PPM: u64 = 1000;

/// One reading of the clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sample {
    /// `CLOCK_BOOTTIME`, in nanoseconds.
    pub(crate) boot_ns: i128,
    /// `CLOCK_REALTIME`, in nanoseconds; before 1970 is negative.
    pub(crate) real_ns: i128,
    /// The kernel reports the clock synchronized: `adjtimex` without modes
    /// shows `STA_UNSYNC` clear.
    pub(crate) synced: bool,
}

impl Sample {
    fn offset(self) -> i128 {
        self.real_ns.saturating_sub(self.boot_ns)
    }
}

/// A change outside the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Breach {
    /// A step after the first sync, of this many milliseconds.
    Step(i64),
    /// A second step before it, or one past [`BEFORE_SYNC`], with a
    /// certificate holder started.
    StepBeforeSync(i64),
    /// This many milliseconds of slew between two hourly readings, past
    /// [`MAX_PPM`].
    Slew(i64),
}

impl Breach {
    /// The `result` of its record.
    pub(crate) fn result(self) -> &'static str {
        match self {
            Breach::Step(_) => "step",
            Breach::StepBeforeSync(_) => "step before sync",
            Breach::Slew(_) => "slew",
        }
    }

    /// Its size, the record's `clock_ms`.
    pub(crate) fn ms(self) -> i64 {
        match self {
            Breach::Step(ms) | Breach::StepBeforeSync(ms) | Breach::Slew(ms) => ms,
        }
    }
}

/// What PID 1 has seen of the clock this boot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Watch {
    /// The clock's place at the last reading; none before the first.
    offset: Option<i128>,
    /// The kernel has reported the clock synchronized this boot.
    synced: bool,
    /// The one step allowed before the sync, with a holder started, is
    /// used.
    early_step: bool,
    /// Where the slew is measured from: the boot time and place of the
    /// reading at the first sync or the last hourly one.
    mark: Option<(i128, i128)>,
    /// The steps since the mark, which the slew leaves out.
    stepped: i128,
}

impl Watch {
    /// The kernel said the clock was set. `holder`: a service holding a
    /// certificate has started this boot.
    pub(crate) fn stepped(&mut self, now: Sample, holder: bool) -> Option<Breach> {
        let offset = now.offset();
        let Some(before) = self.offset.replace(offset) else {
            self.saw_sync(now, offset);
            return None;
        };
        let step = offset.saturating_sub(before);
        let size = step.unsigned_abs();
        let breach = if self.synced {
            (size > AFTER_SYNC.as_nanos()).then_some(Breach::Step(ms(step)))
        } else if !holder {
            None
        } else if !self.early_step && size <= BEFORE_SYNC.as_nanos() {
            self.early_step = true;
            None
        } else {
            Some(Breach::StepBeforeSync(ms(step)))
        };
        self.stepped = self.stepped.saturating_add(step);
        self.saw_sync(now, offset);
        breach
    }

    /// A reading with no step: on a wakeup until the first sync, and at
    /// each hourly uptime record, where the slew since the last is checked.
    pub(crate) fn read(&mut self, now: Sample, hourly: bool) -> Option<Breach> {
        let offset = now.offset();
        self.offset = Some(offset);
        let mut breach = None;
        if hourly && let Some((boot, place)) = self.mark {
            let elapsed = now.boot_ns.saturating_sub(boot);
            let slew = offset.saturating_sub(place).saturating_sub(self.stepped);
            // ppm > MAX_PPM, without dividing: slew * 1e6 > MAX_PPM * elapsed.
            if elapsed > 0
                && slew.unsigned_abs().saturating_mul(1_000_000)
                    > u128::from(MAX_PPM).saturating_mul(elapsed.unsigned_abs())
            {
                breach = Some(Breach::Slew(ms(slew)));
            }
            self.mark = Some((now.boot_ns, offset));
            self.stepped = 0;
        }
        self.saw_sync(now, offset);
        breach
    }

    /// Whether the kernel has reported a sync this boot.
    #[cfg(test)]
    pub(crate) fn synced(&self) -> bool {
        self.synced
    }

    fn saw_sync(&mut self, now: Sample, offset: i128) {
        if now.synced && !self.synced {
            self.synced = true;
            self.mark = Some((now.boot_ns, offset));
            self.stepped = 0;
        }
    }
}

fn ms(ns: i128) -> i64 {
    ns.checked_div(1_000_000)
        .and_then(|v| i64::try_from(v).ok())
        .unwrap_or(if ns < 0 { i64::MIN } else { i64::MAX })
}

#[cfg(test)]
mod tests;
