//! `fx backup now|schedule|list|restore`: a VM's backups (vm-backup.md, "As
//! built: the controller's workload", "Restore", #336).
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
//!
//! `restore` plans a restore of one recorded backup point to either the same
//! VM (creating new volumes first, then stopping/deleting keeping old volumes
//! intact, and recreating the VM) or a new VM (`--as`/`--to`), prints a diff
//! preview of what changes (`--dry-run` stops before sending), and submits
//! each step through admission and `vm-placement`.

use std::fmt::Write as _;
use std::time::Duration;

use serde_json::{Value, json};

use ninelives_reader::backups::{
    self as kept, Backup, Backups, Found, Keep, Missed, Schedule, Step, What,
};
use ninelives_reader::conn::Conn;
use ninelives_reader::path::valid_id;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::vms::{self, Found as VmFound};
use ninelives_reader::volumes::Volumes;
use ninelives_reader::walk::Log;
use ninelives_start::Stopped;
use ninelives_start::backup::{
    RestorePlan, RestoreSpec, RestoreTarget, backup_id_ok, disks_from_described, plan_restore,
};
use ninelives_start::typed::{self as start_typed, Settled};
use ninelives_start::writes::Requests;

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

/// `fx backup restore`: restore a backup point to the same VM or a new VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Restore {
    pub(crate) vm: String,
    pub(crate) backup: String,
    /// `None` restores in-place to `vm`; `Some(name)` restores to `name`.
    pub(crate) target: Option<String>,
    pub(crate) machine: Option<String>,
    /// Optional disk-0 size override in GiB when restoring a deleted VM whose
    /// old volume record is no longer on the stream.
    pub(crate) size_gib: Option<u32>,
    pub(crate) start: bool,
    pub(crate) dry_run: bool,
    pub(crate) wait: Duration,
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
    let mut dry_run = false;
    let mut no_start = false;
    let mut once: Vec<(&'static str, String)> = Vec::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    const SCHEDULE_VALUED: [&str; 6] = [
        "--every",
        "--keep-last",
        "--keep-daily",
        "--keep-weekly",
        "--keep-monthly",
        "--wait-secs",
    ];
    const RESTORE_VALUED: [&str; 5] = ["--as", "--to", "--machine", "--size", "--wait-secs"];
    const ALL_VALUED: [&str; 10] = [
        "--every",
        "--keep-last",
        "--keep-daily",
        "--keep-weekly",
        "--keep-monthly",
        "--wait-secs",
        "--as",
        "--to",
        "--machine",
        "--size",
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
            "--dry-run" => dry_run = true,
            "--no-start" => no_start = true,
            flag if ALL_VALUED.contains(&flag) => {
                let Some(flag) = ALL_VALUED.iter().find(|f| **f == flag) else {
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
                 schedule <vm> --off, fx backup list [<vm>], or fx backup restore <vm> \
                 <backup-id> [--as <new-vm>] [--machine <host>] [--dry-run]";
    let (word, vm, backup_id) = match words.as_slice() {
        ["list"] => ("list", None, None),
        ["restore", vm, id] => {
            let vm = vm_name(vm)?;
            if !backup_id_ok(id) {
                return Err(format!(
                    "{} is not a backup id (1 to 128 of A-Z, a-z, 0-9, '-', '_' and '.')",
                    escape(id.as_bytes())
                ));
            }
            ("restore", Some(vm), Some((*id).to_owned()))
        }
        [word, vm] if matches!(*word, "list" | "now" | "schedule") => {
            (*word, Some(vm_name(vm)?), None)
        }
        _ => return Err(usage.to_owned()),
    };
    // What each word takes beside --json and the settings.
    let takes: &[&str] = match word {
        "now" => &["--wait-secs"],
        "schedule" => &SCHEDULE_VALUED,
        "list" => &[],
        "restore" => &RESTORE_VALUED,
        _ => return Err(usage.to_owned()),
    };
    if let Some((flag, _)) = once.iter().find(|(f, _)| !takes.contains(f)) {
        return Err(format!("{flag} is not for fx backup {word}"));
    }
    if off && word != "schedule" {
        return Err(format!("--off is not for fx backup {word}"));
    }
    if dry_run && word != "restore" {
        return Err(format!("--dry-run is not for fx backup {word}"));
    }
    if no_start && word != "restore" {
        return Err(format!("--no-start is not for fx backup {word}"));
    }
    let conn = conn(&given, env)?;
    let wait = match take("--wait-secs") {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    match (word, vm, backup_id) {
        ("list", vm, _) => Ok(Command::BackupList(Box::new(List { vm, json, conn }))),
        ("restore", Some(vm), Some(backup)) => {
            let as_vm = take("--as");
            let to_vm = take("--to");
            if as_vm.is_some() && to_vm.is_some() {
                return Err("give either --as or --to, not both".to_owned());
            }
            let target = match as_vm.or(to_vm) {
                Some(name) => Some(vm_name(name)?),
                None => None,
            };
            let machine = match take("--machine") {
                Some(name) => Some(vm_name(name)?),
                None => None,
            };
            let size_gib = match take("--size") {
                Some(raw) => {
                    let s = raw.strip_suffix("GiB").unwrap_or(raw);
                    let parsed = s
                        .parse::<u32>()
                        .ok()
                        .filter(|n| (1..=65_536).contains(n) && n.to_string() == s)
                        .ok_or("--size is 1 to 65536 GiB")?;
                    Some(parsed)
                }
                None => None,
            };
            Ok(Command::BackupRestore(Box::new(Restore {
                vm,
                backup,
                target,
                machine,
                size_gib,
                start: !no_start,
                dry_run,
                wait: Duration::from_secs(wait),
                json,
                conn,
            })))
        }
        ("now", Some(vm), _) => Ok(Command::Typed(Box::new(Given {
            ask: Ask::BackupNow { vm },
            wait: Duration::from_secs(wait),
            json,
            conn,
        }))),
        ("schedule", Some(vm), _) => Ok(Command::Typed(Box::new(Given {
            ask: Ask::BackupSchedule {
                vm,
                schedule: scheduled(off, &once)?,
            },
            wait: Duration::from_secs(wait),
            json,
            conn,
        }))),
        _ => Err(usage.to_owned()),
    }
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

/// Reads backup, admission, and volume state from `control` and builds a
/// [`RestorePlan`] with diff preview for `ask`.
pub(crate) async fn plan_from_log<C: Log>(
    control: &C,
    ask: &Restore,
) -> Result<RestorePlan, String> {
    let backups = read(control).await?;
    let found_backup = backups
        .of(&ask.vm)
        .into_iter()
        .find_map(|f| f.value.as_ref().ok().filter(|b| b.backup == ask.backup));
    let Some(backup_rec) = found_backup else {
        let available: Vec<String> = backups
            .of(&ask.vm)
            .into_iter()
            .filter_map(|f| f.value.as_ref().ok().map(|b| e(&b.backup)))
            .collect();
        let hint = if available.is_empty() {
            format!("no backups are recorded for VM {}", e(&ask.vm))
        } else {
            format!(
                "available backups for {}: {}",
                e(&ask.vm),
                available.join(", ")
            )
        };
        return Err(format!(
            "backup {} for VM {} was not found ({hint})",
            e(&ask.backup),
            e(&ask.vm)
        ));
    };

    let current = vms::described(control, &ask.vm).await.map_err(|err| {
        format!(
            "read {} description: {:#}",
            e(&ask.vm),
            ninelives_reader::error::said(err)
        )
    })?;
    let (target_exists, described) = match current {
        VmFound::There(d) => (true, d),
        VmFound::Deleted { .. } => {
            let recovered = vms::last_described(control, &ask.vm).await.map_err(|err| {
                format!(
                    "read last description of deleted VM {}: {:#}",
                    e(&ask.vm),
                    ninelives_reader::error::said(err)
                )
            })?;
            match recovered {
                VmFound::There(d) => (false, d),
                _ => {
                    return Err(format!(
                        "VM {} was deleted and its previous description was not found in admission",
                        e(&ask.vm)
                    ));
                }
            }
        }
        VmFound::Never => {
            return Err(format!(
                "no accepted description for VM {} in admission",
                e(&ask.vm)
            ));
        }
        VmFound::Unread { from } => {
            return Err(format!(
                "description of VM {} is older than offset {from} and was not read",
                e(&ask.vm)
            ));
        }
    };

    let volumes = Volumes::read(control).await.map_err(|err| {
        format!(
            "read volumes in {}: {:#}",
            kept::NAMESPACE,
            ninelives_reader::error::said(err)
        )
    })?;
    let mut disks = disks_from_described(&described, &volumes, ask.size_gib)?;
    if let Some(size_gib) = ask.size_gib
        && let Some(first) = disks.first_mut()
    {
        first.size_gib = size_gib;
    }

    let target = match &ask.target {
        Some(name) => RestoreTarget::NewVm(name.clone()),
        None => RestoreTarget::SameVm,
    };
    let target_running = target_exists && volumes.vms.contains_key(&ask.vm);

    plan_restore(&RestoreSpec {
        source_vm: ask.vm.clone(),
        backup_id: ask.backup.clone(),
        backup_time_s: backup_rec.time,
        target,
        source_body: described.body,
        disks,
        target_exists,
        target_running,
        machine: ask.machine.clone(),
        start: ask.start,
    })
}

/// One step's settled outcome during `fx backup restore`.
#[derive(Clone, Debug)]
pub(crate) struct StepDone {
    pub(crate) label: String,
    pub(crate) kind: String,
    pub(crate) key: String,
    pub(crate) request_offset: u64,
    pub(crate) decision_offset: Option<u64>,
    pub(crate) outcome: String,
    pub(crate) detail: Option<String>,
    pub(crate) ok: bool,
}

/// Executes each request in `plan.steps` sequentially, stopping at the first
/// refusal or failure.
pub(crate) async fn execute_restore<L: Log, W: Requests>(
    control: &L,
    intake: &W,
    plan: &RestorePlan,
    wait: Duration,
) -> Result<Vec<StepDone>, String> {
    let mut results = Vec::with_capacity(plan.steps.len());
    for step in &plan.steps {
        let sent = start_typed::send(control, intake, &step.request, wait)
            .await
            .map_err(|err| match err {
                Stopped::Unasked(why) => format!("{}: {why:#}", step.label),
                Stopped::MayHaveAsked { asked_at, why } => format!(
                    "{}: may have been published after offset {asked_at}: {why:#}",
                    step.label
                ),
                Stopped::Unsettled { request, why } => format!(
                    "{}: request at offset {request} did not settle: {why:#}",
                    step.label
                ),
            })?;
        let (decision_offset, outcome, detail, ok) = match sent.settled {
            Settled::Granted {
                decision,
                answer: Some(answer),
            } => {
                if answer.outcome == "refused" {
                    let word = answer.word.as_deref().unwrap_or("refused");
                    (
                        Some(decision),
                        format!("refused ({word})"),
                        answer.reason,
                        false,
                    )
                } else {
                    (Some(decision), answer.outcome, answer.reason, true)
                }
            }
            Settled::Granted {
                decision,
                answer: None,
            } => (
                Some(decision),
                "granted".to_owned(),
                Some("controller has not answered within wait window".to_owned()),
                true,
            ),
            Settled::Refused {
                decision,
                reason,
                word,
                detail,
            } => {
                let label = match word {
                    Some(w) => format!("rejected ({reason}: {w})"),
                    None => format!("rejected ({reason})"),
                };
                (Some(decision), label, Some(detail), false)
            }
        };
        results.push(StepDone {
            label: step.label.clone(),
            kind: step.request.kind.clone(),
            key: step.request.key.clone(),
            request_offset: sent.request,
            decision_offset,
            outcome,
            detail,
            ok,
        });
        if !ok {
            break;
        }
    }
    Ok(results)
}

/// Human-readable restore diff preview (for `--dry-run` and before submit).
pub(crate) fn restore_preview_text(plan: &RestorePlan, dry_run: bool) -> String {
    let mut out = String::new();
    let mode = if plan.same_vm {
        "in-place (same VM)"
    } else {
        "new VM"
    };
    let _ = writeln!(
        out,
        "backup restore preview: {} backup {} ({}) -> {} [{mode}]",
        e(&plan.source_vm),
        e(&plan.backup_id),
        seconds(plan.backup_time_s),
        e(&plan.target_vm)
    );
    out.push_str("what changes:\n");
    for diff in &plan.changes {
        let _ = writeln!(
            out,
            "  {}: {} -> {}",
            e(&diff.field),
            e(&diff.before),
            e(&diff.after)
        );
    }
    let _ = writeln!(out, "requests ({}):", plan.steps.len());
    for (i, step) in plan.steps.iter().enumerate() {
        let n = i.saturating_add(1);
        let _ = writeln!(
            out,
            "  {n}. {} {} — {}",
            e(&step.request.kind),
            e(&step.request.key),
            e(&step.label)
        );
    }
    if dry_run {
        let _ = writeln!(out, "dry run: nothing was sent ({})", e(&plan.cli_command));
    }
    out
}

/// Structured JSON representation of a restore preview (and optional step results).
pub(crate) fn restore_json(
    plan: &RestorePlan,
    dry_run: bool,
    executed: Option<&[StepDone]>,
) -> String {
    let disks: Vec<Value> = plan
        .disks
        .iter()
        .map(|d| {
            json!({
                "disk": d.disk_index,
                "volume": d.volume_name,
                "size_gib": d.size_gib,
                "copies": d.copies,
                "boot": d.boot,
                "replaces_volume": d.replaces_volume,
            })
        })
        .collect();
    let changes: Vec<Value> = plan
        .changes
        .iter()
        .map(|c| json!({"field": c.field, "before": c.before, "after": c.after}))
        .collect();
    let steps: Vec<Value> = plan
        .steps
        .iter()
        .map(|s| {
            json!({
                "label": s.label,
                "type": s.request.kind,
                "key": s.request.key,
                "body": s.request.body,
            })
        })
        .collect();
    let mut obj = json!({
        "dry_run": dry_run,
        "source_vm": plan.source_vm,
        "target_vm": plan.target_vm,
        "same_vm": plan.same_vm,
        "backup": plan.backup_id,
        "time": plan.backup_time_s,
        "vcpus": plan.vcpus,
        "memory_mib": plan.memory_mib,
        "disks": disks,
        "changes": changes,
        "steps": steps,
        "cli": plan.cli_command,
    });
    if let (Some(done), Some(map)) = (executed, obj.as_object_mut()) {
        let ok = done.len() == plan.steps.len() && done.iter().all(|s| s.ok);
        let ran: Vec<Value> = done
            .iter()
            .map(|s| {
                json!({
                    "label": s.label,
                    "type": s.kind,
                    "key": s.key,
                    "request": s.request_offset,
                    "decision": s.decision_offset,
                    "outcome": s.outcome,
                    "detail": s.detail,
                    "ok": s.ok,
                })
            })
            .collect();
        map.insert("ok".to_owned(), ok.into());
        map.insert("executed".to_owned(), Value::Array(ran));
    }
    escaped(obj).to_string() + "\n"
}

/// Human-readable summary after executing a restore plan.
pub(crate) fn restore_done_text(plan: &RestorePlan, done: &[StepDone]) -> String {
    let mut out = restore_preview_text(plan, false);
    out.push_str("executed:\n");
    for (i, step) in done.iter().enumerate() {
        let n = i.saturating_add(1);
        let _ = write!(
            out,
            "  {n}. {} {} (req @{}): {}",
            e(&step.kind),
            e(&step.key),
            step.request_offset,
            e(&step.outcome)
        );
        if let Some(detail) = &step.detail {
            let _ = write!(out, " — {}", e(detail));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests;
