//! Whether the clock can be trusted yet (docs/components/join.md, "Time").
//!
//! The join sends nothing until the kernel says the clock is synchronized
//! (`STA_UNSYNC` clear, read with a read-only `adjtimex`) and the clock is no
//! earlier than the image's build time. Until then it exits 75 and is
//! retried. Once connected, the issuer's own time must agree with the local
//! clock within [`MAX_SKEW`], or the join stops for good.

use std::fmt;
use std::time::Duration;

/// How far the issuer's clock may be from the local one (join.md: "more than
/// 60 seconds" fails).
pub const MAX_SKEW: Duration = Duration::from_secs(60);

/// How far past the image's build time the clock may read before the join
/// refuses to trust a first-boot update (#270, S15). On bare metal, chrony's
/// first NTS update runs with certificate time checks off (`nocerttimecheck 1`),
/// so bounding the clock between `build_time` and
/// `build_time + MAX_FORWARD_FROM_BUILD` limits how far forward an attacker can
/// push the clock before the issuer's cross-check runs. Five years
/// (`5 * 365 * 86_400` s) sits well above reproducible-build time-skew tests
/// (400 days) and any image shelf life.
pub const MAX_FORWARD_FROM_BUILD: Duration = Duration::from_secs(157_680_000);

/// The kernel's view of the clock, from `adjtimex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockState {
    /// `STA_UNSYNC` is clear and the call did not return `TIME_ERROR`.
    pub synchronized: bool,
}

/// Why the join waits: each is worth a retry (exit 75), and none sends
/// anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClockWait {
    /// The time client has not synchronized the clock yet.
    Unsynchronized,
    /// The clock reads earlier than the image was built.
    BeforeBuild {
        /// The clock, seconds since the epoch.
        now: u64,
        /// The image's build time, seconds since the epoch.
        build: u64,
    },
    /// The clock reads further ahead of the image's build time than
    /// [`MAX_FORWARD_FROM_BUILD`].
    AfterMaxForward {
        /// The clock, seconds since the epoch.
        now: u64,
        /// The latest time accepted relative to the image's build time,
        /// seconds since the epoch.
        max: u64,
    },
    /// The clock could not be read, or reads before the epoch.
    Unreadable,
}

impl fmt::Display for ClockWait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsynchronized => {
                f.write_str("waiting for the clock: the kernel reports it unsynchronized")
            }
            Self::BeforeBuild { now, build } => {
                write!(
                    f,
                    "waiting for the clock: it reads {now}, before the image's build time {build}"
                )
            }
            Self::AfterMaxForward { now, max } => {
                write!(
                    f,
                    "waiting for the clock: it reads {now}, past the maximum forward bound {max}"
                )
            }
            Self::Unreadable => f.write_str("waiting for the clock: it cannot be read"),
        }
    }
}

/// Checks the clock before anything is sent. `now` is the real-time clock
/// since the epoch, `None` if it could not be read.
///
/// # Errors
///
/// A [`ClockWait`] for each reason to wait.
pub fn ready(
    state: ClockState,
    now: Option<Duration>,
    build_time: Duration,
) -> Result<(), ClockWait> {
    if !state.synchronized {
        return Err(ClockWait::Unsynchronized);
    }
    let now = now.ok_or(ClockWait::Unreadable)?;
    if now < build_time {
        return Err(ClockWait::BeforeBuild {
            now: now.as_secs(),
            build: build_time.as_secs(),
        });
    }
    let max = build_time.saturating_add(MAX_FORWARD_FROM_BUILD);
    if now > max {
        return Err(ClockWait::AfterMaxForward {
            now: now.as_secs(),
            max: max.as_secs(),
        });
    }
    Ok(())
}

/// The issuer's time disagrees with the local clock: a permanent failure
/// (T69), because a time client that can move the clock can also clear
/// `STA_UNSYNC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skew {
    /// The local clock, seconds since the epoch.
    pub local: u64,
    /// The issuer's, seconds since the epoch.
    pub issuer: u64,
}

impl fmt::Display for Skew {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the issuer's clock ({}) and this machine's ({}) differ by more than {} seconds",
            self.issuer,
            self.local,
            MAX_SKEW.as_secs()
        )
    }
}

impl std::error::Error for Skew {}

/// Compares the issuer's time, from Hello or Issued, with the local clock.
///
/// # Errors
///
/// [`Skew`] when they differ by more than [`MAX_SKEW`].
pub fn cross_check(local: Duration, issuer: Duration) -> Result<(), Skew> {
    let gap = local.abs_diff(issuer);
    if gap > MAX_SKEW {
        return Err(Skew {
            local: local.as_secs(),
            issuer: issuer.as_secs(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
