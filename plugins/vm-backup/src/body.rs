//! The bodies of the requests about backups, read the same way by admission
//! and by the controller, so that admission accepts exactly what the
//! controller takes (vm-backup.md, "Requests").
//!
//! The key of each is the VM's name, and the grant it needs on it is
//! `vm.backup`.

use serde::Deserialize;
use serde_json::Value;

use crate::controller::{MIN_EVERY, Schedule};
use crate::retention::Policy;

/// Sets a VM's schedule, or takes it away: `{"every_s": 86400, "keep":
/// {"last": 7, "daily": 7, "weekly": 4, "monthly": 6}}`, or `{"off": true}`.
/// Taking it away keeps the backups there are.
pub const SCHEDULE: &str = "ninelives:backup/schedule@1";
/// A backup now: `{}`.
pub const NOW: &str = "ninelives:backup/now@1";

/// The longest schedule: a year.
pub const MAX_EVERY: i64 = 366 * 24 * 3600;
/// The most of any one kind that a policy keeps. Retention plans over every
/// backup the controller keeps, so this bounds its state.
pub const MAX_KEEP: u32 = 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleWire {
    every_s: Option<i64>,
    keep: Option<KeepWire>,
    off: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeepWire {
    #[serde(default)]
    last: u32,
    #[serde(default)]
    daily: u32,
    #[serde(default)]
    weekly: u32,
    #[serde(default)]
    monthly: u32,
}

/// A schedule's body: the schedule, or `None` to take it away.
pub fn schedule(body: &Value) -> Result<Option<Schedule>, &'static str> {
    let wire = ScheduleWire::deserialize(body).map_err(|_| {
        "a schedule is {\"every_s\": seconds, \"keep\": {\"last\", \"daily\", \"weekly\", \"monthly\"}} or {\"off\": true}"
    })?;
    match wire {
        ScheduleWire {
            every_s: None,
            keep: None,
            off: Some(true),
        } => Ok(None),
        ScheduleWire {
            every_s: Some(every_s),
            keep: Some(k),
            off: None | Some(false),
        } => {
            if !(MIN_EVERY..=MAX_EVERY).contains(&every_s) {
                return Err("every_s is an hour to a year, in seconds");
            }
            if [k.last, k.daily, k.weekly, k.monthly]
                .iter()
                .any(|n| *n > MAX_KEEP)
            {
                return Err("keep counts are at most 1000 each");
            }
            let keep = Policy {
                last: k.last,
                daily: k.daily,
                weekly: k.weekly,
                monthly: k.monthly,
            };
            keep.check().map_err(|_| "a schedule that keeps nothing")?;
            Ok(Some(Schedule { every_s, keep }))
        }
        _ => Err("a schedule has every_s and keep, or off alone"),
    }
}

/// A backup now's body, which says nothing more.
pub fn now(body: &Value) -> Result<(), &'static str> {
    match body {
        Value::Null => Ok(()),
        Value::Object(o) if o.is_empty() => Ok(()),
        _ => Err("a backup now takes an empty body"),
    }
}

#[cfg(test)]
mod tests;
