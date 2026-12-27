//! `fx backup now|schedule|list`: a VM's backups (vm-backup.md, "As built:
//! the controller's workload").
//!
//! `now` and `schedule` are typed requests, sent and waited for as
//! `fx volume`'s are ([`crate::typed`]): `ninelives:backup/now@1` and
//! `ninelives:backup/schedule@1`, keyed by the VM's name, which admission
//! takes with the grant `vm.backup` on the VM and the backup controller,
//! `vm-backup`, answers. Both bodies are checked here as
//! `nl_vm_backup::body` reads them for admission and the controller alike,
//! so a body either would refuse is said before anything is sent.
//!
//! `list` reads the controller's records on `wl.vm-backup.out` in `system`
//! through [`ninelives_reader::backups`]: each VM's schedule, the backups it
//! has and when each was taken, and the steps its machine's driver is asked
//! to run now. A step that ended is no longer among them, and how it ended
//! is the driver's event, which the controller reads and does not write
//! down; a backup that was taken is in the list.

use std::fmt::Write as _;
use std::time::Duration;

use serde_json::{Value, json};

use ninelives_reader::backups::{
    self as kept, Backup, Backups, Found, Keep, Missed, Schedule, Step, What,
};
use ninelives_reader::conn::Conn;
use ninelives_reader::path::valid_id;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::Log;

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped, time};
use crate::typed::{Ask, Given};

/// The shortest schedule, an hour, and the longest, a year
/// (`nl_vm_backup::controller::MIN_EVERY`, `body::MAX_EVERY`).
pub(crate) const MIN_EVERY: i64 = 3600;
pub(crate) const MAX_EVERY: i64 = 366 * 24 * 3600;
/// The most of any one kind a schedule keeps (`body::MAX_KEEP`).
pub(crate) const MAX_KEEP: u32 = 1000;

/// A schedule, or none: the body of `ninelives:backup/schedule@1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scheduled {
    Every { every_s: i64, keep: Keep },
    Off,
}

impl Scheduled {
    /// The request's body, as `nl_vm_backup::body::schedule` reads it.
    pub(crate) fn body(&self) -> Value {
        match self {
            Scheduled::Every { every_s, keep } => json!({
                "every_s": every_s,
                "keep": {"last": keep.last, "daily": keep.daily, "weekly": keep.weekly,
                    "monthly": keep.monthly},
            }),
            Scheduled::Off => json!({"off": true}),
        }
    }
}

/// `fx backup list`: what is read, and how it is shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct List {
    /// One VM's, or every VM's.
    pub(crate) vm: Option<String>,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// `fx backup`'s words and flags, after the word itself.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut off = false;
    let mut once: Vec<(&'static str, String)> = Vec::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    const VALUED: [&str; 6] = [
        "--every",
        "--keep-last",
        "--keep-daily",
        "--keep-weekly",
        "--keep-monthly",
        "--wait-secs",
    ];
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--off" => off = true,
            flag if VALUED.contains(&flag) => {
                let Some(flag) = VALUED.iter().find(|f| **f == flag) else {
                    continue;
                };
                if once.iter().any(|(f, _)| f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                once.push((flag, value()?));
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx backup",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }
    let take = |flag: &str| taken(&once, flag);
    let usage = "give fx backup now <vm>, fx backup schedule <vm> --every <n>h|d|w with \
                 --keep-last, --keep-daily, --keep-weekly or --keep-monthly, fx backup \
                 schedule <vm> --off, or fx backup list [<vm>]";
    let (word, vm) = match words.as_slice() {
        ["list"] => ("list", None),
        [word, vm] => (*word, Some(vm_name(vm)?)),
        _ => return Err(usage.to_owned()),
    };
    if !matches!((word, &vm), ("list", _) | ("now" | "schedule", Some(_))) {
        return Err(usage.to_owned());
    }
    // What each word takes beside --json and the settings.
    let takes: &[&str] = match word {
        "now" => &["--wait-secs"],
        "schedule" => &VALUED,
        "list" => &[],
        _ => return Err(usage.to_owned()),
    };
    if let Some((flag, _)) = once.iter().find(|(f, _)| !takes.contains(f)) {
        return Err(format!("{flag} is not for fx backup {word}"));
    }
    if off && word != "schedule" {
        return Err(format!("--off is not for fx backup {word}"));
    }
    let conn = conn(&given, env)?;
    let vm = match (word, vm) {
        ("now" | "schedule", Some(vm)) => vm,
        (_, vm) => return Ok(Command::BackupList(Box::new(List { vm, json, conn }))),
    };
    let wait = match take("--wait-secs") {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    let ask = match word {
        "now" => Ask::BackupNow { vm },
        _ => Ask::BackupSchedule {
            vm,
            schedule: scheduled(off, &once)?,
        },
    };
    Ok(Command::Typed(Box::new(Given {
        ask,
        wait: Duration::from_secs(wait),
        json,
        conn,
    })))
}

/// The schedule `--every` and the `--keep-*` counts give, or `--off`, as
/// `nl_vm_backup::body::schedule` takes it.
fn scheduled(off: bool, once: &[(&str, String)]) -> Result<Scheduled, String> {
    let take = |flag: &str| taken(once, flag);
    let keeps = [
        "--keep-last",
        "--keep-daily",
        "--keep-weekly",
        "--keep-monthly",
    ];
    let given = |flag: &str| take(flag).is_some();
    if off {
        if given("--every") || keeps.iter().any(|f| given(f)) {
            return Err("--off takes the schedule away, with no --every or --keep-*".to_owned());
        }
        return Ok(Scheduled::Off);
    }
    let every_s =
        every(take("--every").ok_or(
            "give how often with --every <n>h, <n>d or <n>w, such as --every 1d, or --off",
        )?)?;
    let count = |flag: &str| -> Result<u32, String> {
        take(flag).map_or(Ok(0), |v| {
            v.parse::<u32>()
                .ok()
                .filter(|n| *n <= MAX_KEEP && n.to_string() == v)
                .ok_or_else(|| format!("{flag} is 0 to {MAX_KEEP}"))
        })
    };
    let keep = Keep {
        last: count("--keep-last")?,
        daily: count("--keep-daily")?,
        weekly: count("--keep-weekly")?,
        monthly: count("--keep-monthly")?,
    };
    if keep == Keep::default() {
        return Err(
            "say what is kept with --keep-last, --keep-daily, --keep-weekly or --keep-monthly: a \
             schedule that keeps nothing is refused"
                .to_owned(),
        );
    }
    Ok(Scheduled::Every { every_s, keep })
}

/// The value given with `flag`.
fn taken<'a>(once: &'a [(&str, String)], flag: &str) -> Option<&'a str> {
    once.iter()
        .find(|(f, _)| *f == flag)
        .map(|(_, v)| v.as_str())
}

/// `<n>h`, `<n>d` or `<n>w`, an hour to a year, in seconds.
fn every(text: &str) -> Result<i64, String> {
    let bad = || {
        format!(
            "--every {} is not an hour to a year as <n>h, <n>d or <n>w, such as 6h or 1d",
            escape(text.as_bytes())
        )
    };
    let unit = match text.chars().last() {
        Some('h') => 3600,
        Some('d') => 24 * 3600,
        Some('w') => 7 * 24 * 3600,
        _ => return Err(bad()),
    };
    let number = text.get(..text.len().saturating_sub(1)).unwrap_or_default();
    number
        .parse::<i64>()
        .ok()
        .filter(|n| n.to_string() == number)
        .and_then(|n| n.checked_mul(unit))
        .filter(|s| (MIN_EVERY..=MAX_EVERY).contains(s))
        .ok_or_else(bad)
}

fn vm_name(name: &str) -> Result<String, String> {
    match valid_id(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a VM's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

/// `every_s` as people say it: `1d`, `6h`, `2w`, or seconds.
pub(crate) fn every_text(every_s: i64) -> String {
    for (unit, seconds) in [("w", 7 * 24 * 3600), ("d", 24 * 3600), ("h", 3600)] {
        if every_s.checked_rem(seconds) == Some(0) {
            let n = every_s.checked_div(seconds).unwrap_or_default();
            return format!("{n}{unit}");
        }
    }
    format!("{every_s}s")
}

/// What a schedule keeps, in a few words.
fn keeps(keep: &Keep) -> String {
    let parts: Vec<String> = [
        ("last", keep.last),
        ("daily", keep.daily),
        ("weekly", keep.weekly),
        ("monthly", keep.monthly),
    ]
    .iter()
    .filter(|(_, n)| *n > 0)
    .map(|(what, n)| format!("{what} {n}"))
    .collect();
    parts.join(", ")
}

/// Seconds since 1970 as RFC 3339, or the number when it is out of range.
fn seconds(s: i64) -> String {
    u64::try_from(s)
        .ok()
        .and_then(|s| s.checked_mul(1_000_000))
        .map_or_else(|| format!("{s} s"), time)
}

/// Reads the backup controller's records through `control`, a reader of
/// `system`.
pub(crate) async fn read<C: Log>(control: &C) -> Result<Backups, String> {
    Backups::read(control).await.map_err(|e| {
        format!(
            "read {} in {}: {:#}",
            kept::stream(),
            kept::NAMESPACE,
            ninelives_reader::error::said(e)
        )
    })
}

fn at(at: u64) -> String {
    format!("{}:{at}", kept::stream())
}

fn e(text: &str) -> String {
    escape(text.as_bytes())
}

/// One step, in a few words.
fn step_line(id: &str, found: &Found<Step>) -> String {
    let step = match &found.value {
        Ok(step) => step,
        Err(why) => {
            return format!(
                "{}  record unreadable: {} ({})",
                e(id),
                e(why),
                at(found.at)
            );
        }
    };
    let what = match &step.what {
        What::BackUp { backup, .. } => format!("backup {}", e(backup)),
        What::Prune { backups, .. } => {
            let names: Vec<String> = backups.iter().map(|b| e(b)).collect();
            format!("prune of {}", names.join(", "))
        }
        What::Collect => "collection of what no backup names".to_owned(),
    };
    let state = match step.started_s {
        Some(started) => format!("started {}", seconds(started)),
        None => "asked, not started yet".to_owned(),
    };
    format!(
        "{}  {what} on {}, {state}, within {} ({})",
        e(id),
        e(&step.host),
        every_text(step.deadline_s),
        at(found.at)
    )
}

fn backup_line(found: &Found<Backup>) -> String {
    match &found.value {
        Ok(b) => format!("{}  {} ({})", e(&b.backup), seconds(b.time), at(found.at)),
        Err(why) => format!("record unreadable: {} ({})", e(why), at(found.at)),
    }
}

/// The VM's last backup, which was not taken.
fn missed_line(found: &Found<Missed>) -> String {
    match &found.value {
        Ok(m) => format!(
            "the last one, {}, was not taken at {}: {} ({})",
            e(&m.backup),
            seconds(m.at_s),
            e(&m.why),
            at(found.at)
        ),
        Err(why) => format!("record unreadable: {} ({})", e(why), at(found.at)),
    }
}

fn schedule_line(found: Option<&Found<Schedule>>) -> String {
    match found {
        None => "no schedule".to_owned(),
        Some(Found {
            at: a,
            value: Ok(s),
        }) => format!(
            "every {}, keeps {} ({})",
            every_text(s.every_s),
            keeps(&s.keep),
            at(*a)
        ),
        Some(Found {
            at: a,
            value: Err(why),
        }) => format!("schedule unreadable: {} ({})", e(why), at(*a)),
    }
}

/// Where a listing was read from, and what it did not read.
fn from(read: &Backups) -> String {
    let mut from = format!(
        "from the backup controller's records on {} in {}, offsets {} to {}",
        kept::stream(),
        kept::NAMESPACE,
        read.from,
        read.next
    );
    if !read.whole {
        let _ = write!(
            from,
            "; what is below {} is not read (trimmed, or more than {} records back)",
            read.from,
            kept::SCAN
        );
    }
    from
}

/// The VMs `list` shows.
fn shown<'a>(read: &'a Backups, list: &'a List) -> Vec<&'a str> {
    match &list.vm {
        Some(vm) => vec![vm.as_str()],
        None => read.vms(),
    }
}

/// `fx backup list` for people.
pub(crate) fn text(read: &Backups, list: &List) -> String {
    let mut out = format!("backups, {}\n", from(read));
    let vms = shown(read, list);
    if vms.is_empty() {
        out.push_str("no VM has a backup, a schedule or a step under way\n");
    }
    for vm in vms {
        let backups = read.of(vm);
        let _ = writeln!(
            out,
            "{}  {}, {} backup{}",
            e(vm),
            schedule_line(read.schedules.get(vm)),
            backups.len(),
            if backups.len() == 1 { "" } else { "s" }
        );
        for found in backups {
            let _ = writeln!(out, "  {}", backup_line(found));
        }
        if let Some(found) = read.missed.get(vm) {
            let _ = writeln!(out, "  {}", missed_line(found));
        }
        for (id, found) in read.steps_of(Some(vm)) {
            let _ = writeln!(out, "  under way: {}", step_line(id, found));
        }
    }
    if list.vm.is_none() {
        for (id, found) in read.steps_of(None) {
            let _ = writeln!(out, "the repository: {}", step_line(id, found));
        }
    }
    out
}

fn step_json(id: &str, found: &Found<Step>) -> Value {
    match &found.value {
        Ok(step) => {
            let what = match &step.what {
                What::BackUp { vm, backup } => {
                    json!({"kind": "back_up", "vm": vm, "backup": backup})
                }
                What::Prune { vm, backups } => {
                    json!({"kind": "prune", "vm": vm, "backups": backups})
                }
                What::Collect => json!({"kind": "collect"}),
            };
            json!({"step": id, "host": step.host, "what": what, "deadline_s": step.deadline_s,
                "started_s": step.started_s, "offset": found.at})
        }
        Err(why) => json!({"step": id, "error": why, "offset": found.at}),
    }
}

/// `fx backup list` as one JSON object.
pub(crate) fn json(read: &Backups, list: &List) -> String {
    let vms: Vec<Value> = shown(read, list)
        .into_iter()
        .map(|vm| {
            let schedule = match read.schedules.get(vm) {
                None => Value::Null,
                Some(Found { at, value: Ok(s) }) => json!({"every_s": s.every_s,
                    "keep": {"last": s.keep.last, "daily": s.keep.daily,
                        "weekly": s.keep.weekly, "monthly": s.keep.monthly},
                    "offset": at}),
                Some(Found {
                    at,
                    value: Err(why),
                }) => json!({"error": why, "offset": at}),
            };
            let backups: Vec<Value> = read
                .of(vm)
                .into_iter()
                .map(|found| match &found.value {
                    Ok(b) => json!({"backup": b.backup, "time": b.time, "offset": found.at}),
                    Err(why) => json!({"error": why, "offset": found.at}),
                })
                .collect();
            let steps: Vec<Value> = read
                .steps_of(Some(vm))
                .map(|(id, found)| step_json(id, found))
                .collect();
            let missed = read.missed.get(vm).map(|found| match &found.value {
                Ok(m) => json!({"backup": m.backup, "at_s": m.at_s, "why": m.why,
                    "offset": found.at}),
                Err(why) => json!({"error": why, "offset": found.at}),
            });
            json!({"vm": vm, "schedule": schedule, "backups": backups, "missed": missed,
                "steps": steps})
        })
        .collect();
    let repository: Vec<Value> = match list.vm {
        Some(_) => Vec::new(),
        None => read
            .steps_of(None)
            .map(|(id, found)| step_json(id, found))
            .collect(),
    };
    let value = json!({
        "namespace": kept::NAMESPACE,
        "stream": kept::stream(),
        "from": read.from,
        "next": read.next,
        "whole": read.whole,
        "vms": vms,
        "repository": repository,
    });
    escaped(value).to_string() + "\n"
}

#[cfg(test)]
mod tests;
