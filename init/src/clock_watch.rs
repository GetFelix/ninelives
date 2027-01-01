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
//! Two measures, since the kernel moves the clocks two ways. A step (by
//! `clock_settime`, `settimeofday` or `ADJ_SETOFFSET`) moves only
//! `CLOCK_REALTIME`, so the clock's place is `CLOCK_REALTIME` minus
//! `CLOCK_BOOTTIME`. A slew (frequency, tick or `adjtime` offset) changes
//! the rate of `CLOCK_REALTIME` and `CLOCK_MONOTONIC` alike and leaves that
//! place where it was, so the rate is `CLOCK_MONOTONIC` against
//! `CLOCK_MONOTONIC_RAW`, which no adjustment touches. Neither counts time
//! suspended. The policy:
//!
//! - Before the kernel first reports the clock synchronized, a step is the
//!   first sync. While no service holding a certificate has started, any
//!   step passes. Once one has, one step of at most [`BEFORE_SYNC`] passes,
//!   and any other is a breach.
//! - After it, steps adding up to more than [`AFTER_SYNC`] (and
//!   [`READ_MARGIN`] for the reads) between two
//!   hourly readings are a breach: one leap second passes.
//! - A rate more than [`MAX_PPM`] off the raw clock between two hourly
//!   readings is a breach, measured from the first sync, or from the first
//!   reading after a certificate holder started if that comes sooner.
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

/// The most the steps after the first sync may add up to between two
/// hourly readings: a leap second passes.
pub(crate) const AFTER_SYNC: Duration = Duration::from_secs(1);

/// What a reading of the clock's place may be off by: it is two clock
/// reads, and a preemption between them moves the difference. Without it a
/// leap second, which the kernel steps by exactly 1 s, would read as more
/// about a third of the time. Still well under the 1.1 s that must fail.
pub(crate) const READ_MARGIN: Duration = Duration::from_millis(50);

/// The shortest span the rate is judged over. Over less, one preemption
/// between the monotonic and raw reads is more than [`MAX_PPM`]; the
/// check is skipped and the mark kept.
pub(crate) const MIN_SPAN: Duration = Duration::from_secs(60);

/// The most the clock's rate may differ from the raw clock's between two
/// hourly readings, in parts per million (3.6 s an hour). The kernel holds
/// a frequency correction to 500 ppm and the image's chrony slews at most
/// 500 ppm, so an honest client stays inside it.
pub(crate) const MAX_PPM: u64 = 1000;

/// The earliest build time PID 1 accepts for a pre-sync step: 2026-12-15 00:00
/// UTC (matching `join/src/run.rs`). A build without `SOURCE_DATE_EPOCH`, or
/// with an older one, carries this floor instead.
pub(crate) const BUILD_FLOOR: u64 = 1_797_292_800;

/// The image's build time (`SOURCE_DATE_EPOCH`, clamped below at
/// [`BUILD_FLOOR`]). Bounds bare-metal first-boot NTS updates that run with
/// certificate time checks off (#270, S15).
pub(crate) const BUILD_TIME: Duration =
    Duration::from_secs(build_time(option_env!("SOURCE_DATE_EPOCH")));

/// How far past [`BUILD_TIME`] a pre-sync step may land before PID 1 treats it
/// as a compromised time client (#270, S15): five years (`5 * 365 * 86_400` s),
/// matching `join/src/clock.rs`.
pub(crate) const MAX_FORWARD_FROM_BUILD: Duration = Duration::from_secs(157_680_000);

const _: () = assert!(
    epoch_valid(option_env!("SOURCE_DATE_EPOCH")),
    "SOURCE_DATE_EPOCH must be a number of seconds"
);

const fn parse_epoch(text: &str) -> Option<u64> {
    let mut rest = text.as_bytes();
    if rest.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    while let Some((&b, tail)) = rest.split_first() {
        if !b.is_ascii_digit() {
            return None;
        }
        value = match value.checked_mul(10) {
            Some(v) => match v.checked_add(b.wrapping_sub(b'0') as u64) {
                Some(v) => v,
                None => return None,
            },
            None => return None,
        };
        rest = tail;
    }
    Some(value)
}

const fn epoch_valid(env: Option<&str>) -> bool {
    match env {
        None => true,
        Some(text) => parse_epoch(text).is_some(),
    }
}

const fn build_time(env: Option<&str>) -> u64 {
    let epoch = match env {
        Some(text) => match parse_epoch(text) {
            Some(v) => v,
            None => 0,
        },
        None => 0,
    };
    if epoch > BUILD_FLOOR {
        epoch
    } else {
        BUILD_FLOOR
    }
}

/// One reading of the clocks, in nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sample {
    /// `CLOCK_BOOTTIME`.
    pub(crate) boot_ns: i128,
    /// `CLOCK_REALTIME`; before 1970 is negative.
    pub(crate) real_ns: i128,
    /// `CLOCK_MONOTONIC`, which a slew moves with `CLOCK_REALTIME`.
    pub(crate) mono_ns: i128,
    /// `CLOCK_MONOTONIC_RAW`, which nothing adjusts.
    pub(crate) raw_ns: i128,
    /// The kernel reports the clock synchronized: `adjtimex` without modes
    /// shows `STA_UNSYNC` clear.
    pub(crate) synced: bool,
}

impl Sample {
    /// The clock's place, which only a step moves.
    fn offset(self) -> i128 {
        self.real_ns.saturating_sub(self.boot_ns)
    }

    /// The adjusted clock's lead on the raw one, which only a slew moves.
    fn lead(self) -> i128 {
        self.mono_ns.saturating_sub(self.raw_ns)
    }
}

/// A change outside the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Breach {
    /// A step after the first sync, of this many milliseconds, that took
    /// the hour's steps past [`AFTER_SYNC`].
    Step(i64),
    /// A second step before it, or one past [`BEFORE_SYNC`], with a
    /// certificate holder started.
    StepBeforeSync(i64),
    /// A pre-sync step that left `CLOCK_REALTIME` earlier than the image's
    /// build time (#270, S15).
    StepBeforeBuild(i64),
    /// A pre-sync step that pushed `CLOCK_REALTIME` past the image's build
    /// time plus [`MAX_FORWARD_FROM_BUILD`] (#270, S15).
    StepPastBound(i64),
    /// This many milliseconds gained on the raw clock between two hourly
    /// readings, past [`MAX_PPM`].
    Slew(i64),
}

impl Breach {
    /// The `result` of its record.
    pub(crate) fn result(self) -> &'static str {
        match self {
            Breach::Step(_) => "step",
            Breach::StepBeforeSync(_) => "step before sync",
            Breach::StepBeforeBuild(_) => "step before build",
            Breach::StepPastBound(_) => "step past forward bound",
            Breach::Slew(_) => "slew",
        }
    }

    /// Its size, the record's `clock_ms`.
    pub(crate) fn ms(self) -> i64 {
        match self {
            Breach::Step(ms)
            | Breach::StepBeforeSync(ms)
            | Breach::StepBeforeBuild(ms)
            | Breach::StepPastBound(ms)
            | Breach::Slew(ms) => ms,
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
    /// Where the rate is measured from: the raw clock and the lead at the
    /// first sync, the first reading with a holder started, or the last
    /// hourly reading.
    mark: Option<(i128, i128)>,
    /// The size of the steps since the sync or the last hourly reading,
    /// added up whichever way each went.
    stepped: u128,
    /// Optional `[floor_ns, ceiling_ns]` bounds on `CLOCK_REALTIME` for
    /// pre-sync steps (bare-metal first-boot NTS bounds, #270).
    first_boot_bounds: Option<(i128, i128)>,
}

impl Watch {
    /// A watch that bounds any pre-sync step to land within
    /// `[build_time, build_time + max_forward]`, protecting bare-metal first
    /// boots whose initial NTS update runs with `nocerttimecheck 1` (#270).
    pub(crate) fn with_bounds(build_time: Duration, max_forward: Duration) -> Self {
        let to_ns = |d: Duration| {
            i128::from(d.as_secs())
                .saturating_mul(1_000_000_000)
                .saturating_add(i128::from(d.subsec_nanos()))
        };
        let floor = to_ns(build_time);
        let ceiling = to_ns(build_time.saturating_add(max_forward));
        Self {
            first_boot_bounds: Some((floor, ceiling)),
            ..Self::default()
        }
    }

    /// The kernel said the clock was set. `holder`: a service holding a
    /// certificate has started this boot.
    pub(crate) fn stepped(&mut self, now: Sample, holder: bool) -> Option<Breach> {
        let offset = now.offset();
        let before = self.offset.replace(offset);
        let step = before.map(|b| offset.saturating_sub(b));
        if !self.synced
            && let Some((floor, ceiling)) = self.first_boot_bounds
        {
            if now.real_ns < floor {
                let delta = step.unwrap_or_else(|| now.real_ns.saturating_sub(floor));
                self.saw(now, holder);
                return Some(Breach::StepBeforeBuild(ms(delta)));
            }
            if now.real_ns > ceiling {
                let delta = step.unwrap_or_else(|| now.real_ns.saturating_sub(ceiling));
                self.saw(now, holder);
                return Some(Breach::StepPastBound(ms(delta)));
            }
        }
        let Some(step) = step else {
            self.saw(now, holder);
            return None;
        };
        let size = step.unsigned_abs();
        let breach = if self.synced {
            self.stepped = self.stepped.saturating_add(size);
            let bound = AFTER_SYNC.saturating_add(READ_MARGIN).as_nanos();
            (self.stepped > bound).then_some(Breach::Step(ms(step)))
        } else if !holder {
            None
        } else if !self.early_step && size <= BEFORE_SYNC.as_nanos() {
            self.early_step = true;
            None
        } else {
            Some(Breach::StepBeforeSync(ms(step)))
        };
        self.saw(now, holder);
        breach
    }

    /// A reading with no step: on a wakeup until the first sync, and at
    /// each hourly uptime record, where the rate since the mark is checked.
    pub(crate) fn read(&mut self, now: Sample, hourly: bool, holder: bool) -> Option<Breach> {
        self.offset = Some(now.offset());
        let mut breach = None;
        if hourly
            && let Some((raw, lead)) = self.mark
            && now.raw_ns.saturating_sub(raw) >= MIN_SPAN.as_nanos().try_into().unwrap_or(i128::MAX)
        {
            let elapsed = now.raw_ns.saturating_sub(raw);
            let gained = now.lead().saturating_sub(lead);
            // ppm > MAX_PPM, without dividing: gained * 1e6 > MAX_PPM * elapsed.
            if elapsed > 0
                && gained.unsigned_abs().saturating_mul(1_000_000)
                    > u128::from(MAX_PPM).saturating_mul(elapsed.unsigned_abs())
            {
                breach = Some(Breach::Slew(ms(gained)));
            }
            self.mark = Some((now.raw_ns, now.lead()));
            self.stepped = 0;
        }
        self.saw(now, holder);
        breach
    }

    /// Whether the kernel has reported a sync this boot.
    #[cfg(test)]
    pub(crate) fn synced(&self) -> bool {
        self.synced
    }

    /// The first sync starts the count of steps, and the rate's mark if a
    /// holder has not started it already.
    fn saw(&mut self, now: Sample, holder: bool) {
        if now.synced && !self.synced {
            self.synced = true;
            self.stepped = 0;
            self.mark.get_or_insert((now.raw_ns, now.lead()));
        }
        if holder {
            self.mark.get_or_insert((now.raw_ns, now.lead()));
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
