//! Which backups a retention policy keeps: the newest few, and the newest
//! in each of the last so many days, weeks and months that have one. The
//! same rules as restic's `forget --keep-*`: each looks at every backup.
//! Proxmox's `keep-*` differ: there each option looks only at backups older
//! than those the one before it covered, so the same numbers keep more.

use std::cmp::Reverse;
use std::fmt;

use serde::{Deserialize, Serialize};

/// The latest time a backup may carry: the last second of the year 9999,
/// UTC. Bounding times keeps every date calculation below in range.
pub const MAX_TIME: i64 = 253_402_300_799;

/// How many of each to keep. A backup kept by more than one rule counts for
/// each, as in restic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Policy {
    /// The newest this many.
    pub last: u32,
    /// The newest in each of the last this many days that have a backup.
    pub daily: u32,
    /// The same per ISO week, Monday to Sunday.
    pub weekly: u32,
    /// The same per calendar month.
    pub monthly: u32,
}

/// Why a policy or a backup's time was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// A policy that keeps nothing would prune every backup, which is never
    /// what someone meant.
    KeepsNothing,
    /// A time before 1970 or after [`MAX_TIME`].
    Time { id: String },
    /// Two backups with one id.
    Duplicate { id: String },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeepsNothing => f.write_str("the policy keeps nothing"),
            Self::Time { id } => write!(f, "backup {id}: time out of range"),
            Self::Duplicate { id } => write!(f, "backup {id} is listed twice"),
        }
    }
}

impl std::error::Error for PolicyError {}

/// One backup: its id and when it was taken, in seconds since 1970 UTC, as
/// the log recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backup<'a> {
    pub id: &'a str,
    pub time: i64,
}

/// A rule that kept a backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    Last,
    Daily,
    Weekly,
    Monthly,
}

/// What a policy does to a set of backups, newest first in both lists.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    /// Each kept backup with the rules that kept it.
    pub keep: Vec<(String, Vec<Reason>)>,
    pub prune: Vec<String>,
}

pub(crate) const DAY: i64 = 86_400;

/// Days since 1970-01-01 to (year, month, day), Howard Hinnant's
/// civil-from-days. `days` is at most `MAX_TIME / DAY`, so nothing here can
/// overflow.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "days is bounded by MAX_TIME, far inside i64"
)]
pub(crate) fn civil(days: i64) -> (i64, i64, i64) {
    let days = days.clamp(0, MAX_TIME / DAY);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// (year, month, day) to days since 1970-01-01, Howard Hinnant's
/// days-from-civil: the inverse of [`civil`]. `None` outside 1970 to 9999
/// or for a day the month does not have.
#[cfg(all(feature = "host", target_os = "linux"))]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "every input is range-checked first, so values stay small"
)]
pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    // A day past the month's end lands in the next month.
    (civil(days) == (year, month, day)).then_some(days)
}

/// The bucket a backup falls in for each rule: its day, the Monday of its
/// ISO week, its month.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "time is checked to be within 0..=MAX_TIME first"
)]
fn buckets(time: i64) -> [i64; 3] {
    let day = time.div_euclid(DAY);
    // 1970-01-01 was a Thursday: (day + 3) mod 7 is 0 on a Monday.
    let monday = day - (day + 3).rem_euclid(7);
    let (year, month, _) = civil(day);
    [day, monday, year * 12 + month]
}

impl Policy {
    pub fn check(&self) -> Result<(), PolicyError> {
        if self.last == 0 && self.daily == 0 && self.weekly == 0 && self.monthly == 0 {
            return Err(PolicyError::KeepsNothing);
        }
        Ok(())
    }
}

/// What `policy` keeps of `backups`. Ties in time are broken by id, so the
/// plan is the same whatever order the backups come in.
pub fn plan(policy: &Policy, backups: &[Backup<'_>]) -> Result<Plan, PolicyError> {
    policy.check()?;
    let mut sorted: Vec<Backup<'_>> = backups.to_vec();
    for b in &sorted {
        if !(0..=MAX_TIME).contains(&b.time) {
            return Err(PolicyError::Time {
                id: b.id.to_owned(),
            });
        }
    }
    sorted.sort_by_key(|b| (Reverse(b.time), Reverse(b.id)));
    if let Some(id) = duplicate(&sorted) {
        return Err(PolicyError::Duplicate { id });
    }
    let mut reasons: Vec<Vec<Reason>> = vec![Vec::new(); sorted.len()];
    for (slot, _) in reasons.iter_mut().zip(&sorted).take(policy.last as usize) {
        slot.push(Reason::Last);
    }
    let rules = [
        (policy.daily, Reason::Daily, 0usize),
        (policy.weekly, Reason::Weekly, 1),
        (policy.monthly, Reason::Monthly, 2),
    ];
    for (count, reason, which) in rules {
        let mut left = count;
        let mut previous: Option<i64> = None;
        for (slot, b) in reasons.iter_mut().zip(&sorted) {
            if left == 0 {
                break;
            }
            let bucket = buckets(b.time).get(which).copied().unwrap_or_default();
            if previous != Some(bucket) {
                // Newest first, so the first backup seen in a bucket is its
                // newest.
                slot.push(reason);
                previous = Some(bucket);
                left = left.saturating_sub(1);
            }
        }
    }
    let mut out = Plan::default();
    for (b, why) in sorted.iter().zip(reasons) {
        if why.is_empty() {
            out.prune.push(b.id.to_owned());
        } else {
            out.keep.push((b.id.to_owned(), why));
        }
    }
    Ok(out)
}

/// An id listed twice, if any. Sorted by time first, so two entries with
/// one id need not be next to each other.
fn duplicate(sorted: &[Backup<'_>]) -> Option<String> {
    let mut ids: Vec<&str> = sorted.iter().map(|b| b.id).collect();
    ids.sort_unstable();
    ids.windows(2).find_map(|w| match w {
        [a, b] if a == b => Some((*a).to_owned()),
        _ => None,
    })
}

#[cfg(test)]
mod tests;
