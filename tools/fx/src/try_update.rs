//! `fx try <app>@<version>` (docs/components/trying-updates.md, #553 Piece 2):
//! compares each workload of an app that changes in an update against past
//! calls, call by call, with zero writes and zero external effects (U1, U2, U3).
//!
//! Exit 0 whatever differences it finds (so CI can inspect `--json` and decide
//! for itself), and exit 1 if it could not compare.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use felixd_core::check::Produced;
use felixd_core::guest_settings::GuestSettings;
use felixd_core::whatif::{decision_json, show};
use serde_json::{Value, json};

use crate::app::{self, Form, NotSent};
use crate::at::{self, Target};
use crate::config::{Command, MAX_INPUTS, conn};
use crate::render::{escape, escaped};
use crate::whatif::{self, Candidate, Compared, Options};
use ninelives_reader::by_call::{self, Counts, Verdict};
use ninelives_reader::conn::Conn;
use ninelives_reader::path::valid_id;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::Log;

/// Default comparison time cap: 15 minutes (trying-updates.md).
pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 900;

/// Maximum calls listed per program in text / JSON output.
const LISTED: usize = 50;

/// Parsed arguments for `fx try <app>@<version>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ask {
    pub(crate) app: String,
    pub(crate) version: String,
    /// Optional `--since` (duration like `7d`/`24h`/`30m`, RFC 3339, or offset).
    pub(crate) since: Option<String>,
    /// Optional `--program <name>` to restrict comparison to one program.
    pub(crate) program: Option<String>,
    /// Optional overrides (`--set`, `--entry`, `--built-in`).
    pub(crate) form: Form,
    pub(crate) max_inputs: u64,
    pub(crate) timeout: Duration,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// What happened for one program of the app during `fx try`.
#[derive(Debug)]
pub(crate) enum ProgramOutcome {
    /// Workload changed and was replayed call by call.
    Compared {
        workload: String,
        compared: Box<Compared>,
    },
    /// Program's module and settings did not change in the target version.
    Unchanged { workload: String },
    /// Program is a VM (VMs are not replayed; compare via `fx app copy`).
    SkippedVm { reason: String },
    /// Comparison stopped before this program due to the time limit.
    TimedOut { workload: String },
}

#[derive(Debug)]
pub(crate) struct ProgramReport {
    pub(crate) name: String,
    pub(crate) outcome: ProgramOutcome,
}

/// Complete report of `fx try <app>@<version>`.
#[derive(Debug)]
pub(crate) struct TryReport {
    pub(crate) app: String,
    pub(crate) entry: String,
    pub(crate) from_version: String,
    pub(crate) to_version: String,
    pub(crate) totals: Counts,
    pub(crate) timed_out: bool,
    pub(crate) programs: Vec<ProgramReport>,
}

/// Parses `fx try <app>@<version> [--since <dur|time|offset>] [--program <name>] ...`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut iter = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut since: Option<String> = None;
    let mut program: Option<String> = None;
    let mut form = Form::default();
    let mut once: BTreeMap<&str, String> = BTreeMap::new();
    let mut json = false;
    let mut given: Vec<(&str, String)> = Vec::new();

    while let Some(arg) = iter.next() {
        let mut value = |what: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs {what}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--built-in" => form.built_in = true,
            "--since" => {
                if since.is_some() {
                    return Err("--since given twice".to_owned());
                }
                since = Some(value("<7d|24h|RFC3339|offset>")?);
            }
            "--program" => {
                if program.is_some() {
                    return Err("--program given twice".to_owned());
                }
                let p = value("<program>")?;
                if !valid_id(&p) {
                    return Err(format!("invalid program name {:?}", escape(p.as_bytes())));
                }
                program = Some(p);
            }
            "--set" => {
                let raw = value("<id>=<value>")?;
                let Some((k, v)) = raw.split_once('=') else {
                    return Err(format!(
                        "--set needs [<program>.]<id>=<value>, got {:?}",
                        escape(raw.as_bytes())
                    ));
                };
                if k.is_empty() {
                    return Err("--set key cannot be empty".to_owned());
                }
                form.set.push((k.to_owned(), v.to_owned()));
            }
            flag @ ("--entry" | "--max-inputs" | "--timeout-secs") => {
                let v = value("a value")?;
                if once.insert(flag, v).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            flag if flag.starts_with('-') => {
                let Some(flag) = Connection::ALL
                    .iter()
                    .map(|s| s.flag())
                    .find(|f| *f == flag)
                else {
                    return Err(format!(
                        "unknown flag {:?} for fx try",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value("a value")?));
            }
            word => words.push(word),
        }
    }

    let [spec] = words.as_slice() else {
        return Err(
            "usage: fx try <app>@<version> [--since <7d|24h|time>] [--program <name>] [--json]"
                .to_owned(),
        );
    };
    let (app_name, version) = parse_app_version(spec)?;
    if form.built_in && once.contains_key("--entry") {
        return Err("give --entry or --built-in, not both".to_owned());
    }
    form.entry = once.remove("--entry");

    let max_inputs = match once.get("--max-inputs") {
        None => MAX_INPUTS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| "--max-inputs must be a positive integer".to_owned())?,
    };
    let timeout_secs = match once.get("--timeout-secs") {
        None => DEFAULT_TIMEOUT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|&n| (1..=86_400).contains(&n))
            .ok_or_else(|| "--timeout-secs is 1 to 86400".to_owned())?,
    };

    // Validate `--since` eagerly before connecting.
    if let Some(s) = &since {
        let _ = parse_since(s, now_micros())?;
    }

    let conn = conn(&given, env)?;
    Ok(Command::Try(Box::new(Ask {
        app: app_name,
        version,
        since,
        program,
        form,
        max_inputs,
        timeout: Duration::from_secs(timeout_secs),
        json,
        conn,
    })))
}

/// Parses `<app>@<version>`.
pub(crate) fn parse_app_version(spec: &str) -> Result<(String, String), String> {
    let Some((app_name, version)) = spec.split_once('@') else {
        return Err(format!(
            "give <app>@<version> (for example receipts@1.5.0), got {:?}",
            escape(spec.as_bytes())
        ));
    };
    if !valid_id(app_name) {
        return Err(format!(
            "invalid app name {:?}",
            escape(app_name.as_bytes())
        ));
    }
    if version.is_empty()
        || version.len() > 64
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        return Err(format!("invalid version {:?}", escape(version.as_bytes())));
    }
    Ok((app_name.to_owned(), version.to_owned()))
}

/// Parses `--since`: relative duration (`7d`, `24h`, `30m`, `60s`), RFC 3339
/// timestamp, or decimal input offset.
pub(crate) fn parse_since(text: &str, now: u64) -> Result<Target, String> {
    let text = text.trim();
    if let Some(dur) = parse_duration_micros(text) {
        return Ok(Target::Time(now.saturating_sub(dur)));
    }
    at::parse_position(text).map_err(|e| format!("--since {text:?}: {e}"))
}

fn parse_duration_micros(text: &str) -> Option<u64> {
    let (num, unit_secs) = if let Some(n) = text.strip_suffix('d') {
        (n, 86_400u64)
    } else if let Some(n) = text.strip_suffix('h') {
        (n, 3_600u64)
    } else if let Some(n) = text.strip_suffix('m') {
        (n, 60u64)
    } else {
        let n = text.strip_suffix('s')?;
        (n, 1u64)
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let amount = num.parse::<u64>().ok().filter(|&n| n > 0)?;
    amount.checked_mul(unit_secs)?.checked_mul(1_000_000)
}

fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Runs `fx try` read-only over `control` (for admission + library) and `log`
/// (for the app's workloads, snapshots, modules, and streams) (U1, U2, U3).
pub(crate) async fn run_try<C: Log, L: Log>(
    control: &C,
    log: &L,
    ask: &Ask,
    now: u64,
) -> Result<TryReport> {
    let started = Instant::now();
    let from = match &ask.since {
        None => Target::Offset(0),
        Some(s) => parse_since(s, now).map_err(|e| anyhow!(e))?,
    };
    let current = app::current(control, &ask.app)
        .await
        .map_err(not_sent_error)?;
    let kept = app::updated_entry(control, &current.app.entry, &ask.version, &ask.form)
        .await
        .map_err(not_sent_error)?;
    let entry = kept.entry();

    if let Some(wanted) = &ask.program
        && !entry.programs.iter().any(|p| p.name == *wanted)
    {
        let known: Vec<&str> = entry.programs.iter().map(|p| p.name.as_str()).collect();
        bail!(
            "{} {} has no program {:?} (known: {})",
            entry.id,
            entry.version,
            wanted,
            known.join(", ")
        );
    }

    let mut wrong = Vec::new();
    let overrides = app::by_program(entry, "--set", &ask.form.set, &mut wrong);
    if !wrong.is_empty() {
        bail!("{}", wrong.join("; "));
    }

    let mut programs = Vec::new();
    let mut totals = Counts::default();
    let mut timed_out = false;

    for program in &entry.programs {
        if let Some(wanted) = &ask.program
            && program.name != *wanted
        {
            continue;
        }
        if program.is_container() {
            programs.push(ProgramReport {
                name: program.name.clone(),
                outcome: ProgramOutcome::SkippedVm {
                    reason: "VMs are not replayed; compare on a copy with fx app copy".to_owned(),
                },
            });
            continue;
        }

        let workload_id = format!("{}-{}", ask.app, program.name);
        if started.elapsed() >= ask.timeout {
            timed_out = true;
            programs.push(ProgramReport {
                name: program.name.clone(),
                outcome: ProgramOutcome::TimedOut {
                    workload: workload_id,
                },
            });
            continue;
        }

        // Build candidate settings: carry over current settings that remain in
        // the new version, apply new version defaults, then apply `--set`.
        let mut next_settings: BTreeMap<String, String> = BTreeMap::new();
        for setting in &program.settings {
            if let Some(default) = &setting.default {
                next_settings.insert(setting.id.clone(), default.clone());
            }
        }
        let current_item = current.items.get(&program.name);
        if let Some(had) = current_item {
            for (k, v) in &had.settings {
                if program.settings.iter().any(|s| s.id == *k) {
                    next_settings.insert(k.clone(), v.clone());
                }
            }
        }
        for (k, v) in overrides.get(&program.name).into_iter().flatten() {
            next_settings.insert(k.clone(), v.clone());
        }

        let spec = at::open(log, &workload_id).await?;
        let current_module = spec.module_at(u64::MAX);
        let current_settings: BTreeMap<String, String> = spec
            .settings_at(u64::MAX)
            .iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();

        // Determine which settings actually change relative to what currently runs.
        let mut changed_settings = BTreeMap::new();
        for (k, v) in &next_settings {
            if current_settings.get(k) != Some(v) {
                changed_settings.insert(k.clone(), v.clone());
            }
        }
        let target_module = program
            .module
            .strip_prefix("sha256:")
            .unwrap_or(&program.module);
        let module_changed =
            !target_module.bytes().all(|b| b == b'0') && target_module != current_module;
        let settings_changed = !changed_settings.is_empty();

        if !module_changed && !settings_changed && ask.program.is_none() {
            programs.push(ProgramReport {
                name: program.name.clone(),
                outcome: ProgramOutcome::Unchanged {
                    workload: workload_id,
                },
            });
            continue;
        }

        let module_hash = if target_module.bytes().all(|b| b == b'0') {
            None
        } else {
            Some(target_module)
        };
        let mut candidate = whatif::candidate(log, &workload_id, module_hash).await?;
        if !changed_settings.is_empty() {
            let set = GuestSettings::try_from(changed_settings)
                .map_err(|e| anyhow!("settings for {}: {e}", program.name))?;
            candidate = Candidate { set, ..candidate };
        }
        let options = Options {
            from,
            to: None,
            max_inputs: ask.max_inputs,
            calls: true,
        };
        let compared = whatif::what_if(log, &workload_id, candidate, options).await?;
        if let Some(calls) = &compared.calls {
            totals.add(calls.counts());
        }
        programs.push(ProgramReport {
            name: program.name.clone(),
            outcome: ProgramOutcome::Compared {
                workload: workload_id,
                compared: Box::new(compared),
            },
        });
    }

    Ok(TryReport {
        app: ask.app.clone(),
        entry: current.app.entry,
        from_version: current.app.version,
        to_version: ask.version.clone(),
        totals,
        timed_out,
        programs,
    })
}

fn not_sent_error(err: NotSent) -> anyhow::Error {
    match err {
        NotSent::Form(list) | NotSent::NotReady(list) => anyhow!("{}", list.join("; ")),
        NotSent::Read(msg) => anyhow!(msg),
    }
}

/// Renders `fx try` as escaped human-readable text (I2).
pub(crate) fn try_text(report: &TryReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "try {} ({} {} -> {})",
        escape(report.app.as_bytes()),
        escape(report.entry.as_bytes()),
        escape(report.from_version.as_bytes()),
        escape(report.to_version.as_bytes())
    );
    let t = report.totals;
    let _ = write!(out, "total {} calls: {} decided the same", t.total, t.same);
    if t.same_another_way > 0 {
        let _ = write!(out, " ({} in another order)", t.same_another_way);
    }
    let _ = writeln!(
        out,
        ", {} decided differently, {} can't tell, {} failed",
        t.changed, t.cant_tell, t.failed
    );
    if report.timed_out {
        let _ = writeln!(
            out,
            "stopped at time limit before every program finished; counts reflect completed programs"
        );
    }
    for prog in &report.programs {
        match &prog.outcome {
            ProgramOutcome::Unchanged { workload } => {
                let _ = writeln!(
                    out,
                    "\nprogram {} (/proc/{}): unchanged",
                    escape(prog.name.as_bytes()),
                    escape(workload.as_bytes())
                );
            }
            ProgramOutcome::SkippedVm { reason } => {
                let _ = writeln!(
                    out,
                    "\nprogram {}: skipped ({})",
                    escape(prog.name.as_bytes()),
                    escape(reason.as_bytes())
                );
            }
            ProgramOutcome::TimedOut { workload } => {
                let _ = writeln!(
                    out,
                    "\nprogram {} (/proc/{}): not run (time limit reached)",
                    escape(prog.name.as_bytes()),
                    escape(workload.as_bytes())
                );
            }
            ProgramOutcome::Compared { workload, compared } => {
                let _ = writeln!(
                    out,
                    "\nprogram {} (/proc/{}): {} inputs replayed from {}",
                    escape(prog.name.as_bytes()),
                    escape(workload.as_bytes()),
                    compared.steps,
                    escape(compared.start.to_string().as_bytes())
                );
                if let Some(calls) = &compared.calls {
                    let c = calls.counts();
                    let _ = writeln!(
                        out,
                        "  {} calls: {} same, {} changed, {} can't tell, {} failed",
                        c.total, c.same, c.changed, c.cant_tell, c.failed
                    );
                    if let Some(div) = &calls.divergence {
                        let where_str = div
                            .call_id
                            .as_deref()
                            .map(|id| format!(" (call {})", escape(id.as_bytes())))
                            .unwrap_or_default();
                        let scope = if div.keys_apart {
                            "for its key"
                        } else {
                            "for all subsequent calls"
                        };
                        let _ = writeln!(
                            out,
                            "  comparison stops being exact at input {}{where_str}: {} calls can't tell ({scope})",
                            div.first_unanswered_input, div.affected_calls
                        );
                    }
                    let groups = calls.grouped_diffs();
                    if !groups.is_empty() {
                        let _ = writeln!(out, "  grouped differences:");
                        for g in groups.iter().take(10) {
                            let _ = writeln!(
                                out,
                                "    {}: {} -> {} ({} calls)",
                                escape(g.field.as_bytes()),
                                escape(g.before.as_bytes()),
                                escape(g.after.as_bytes()),
                                g.call_ids.len()
                            );
                        }
                    }
                    for call in calls
                        .calls
                        .iter()
                        .filter(|c| !matches!(c.verdict, Verdict::Same | Verdict::SameAnotherWay))
                        .take(LISTED)
                    {
                        let _ = writeln!(
                            out,
                            "  call {} ({}): {}",
                            escape(call.id.as_bytes()),
                            escape(call.what.as_bytes()),
                            call.verdict.as_str()
                        );
                        for (side, decs) in [
                            ("recorded ", &call.recorded),
                            ("candidate", &call.candidate),
                        ] {
                            let ans = decs
                                .iter()
                                .find(|d| by_call::is_answer(d))
                                .map_or_else(|| "no answer".to_owned(), show);
                            let _ = writeln!(out, "    {side}: {}", escape(ans.as_bytes()));
                        }
                    }
                }
            }
        }
    }
    out
}

/// Renders `fx try --json` (complete counts + every non-identical call).
pub(crate) fn try_json(report: &TryReport) -> String {
    let decisions = |all: &[Produced]| all.iter().map(decision_json).collect::<Vec<_>>();
    let programs: Vec<Value> = report
        .programs
        .iter()
        .map(|prog| match &prog.outcome {
            ProgramOutcome::Unchanged { workload } => json!({
                "program": prog.name,
                "workload": workload,
                "status": "unchanged",
            }),
            ProgramOutcome::SkippedVm { reason } => json!({
                "program": prog.name,
                "status": "skipped_vm",
                "reason": reason,
            }),
            ProgramOutcome::TimedOut { workload } => json!({
                "program": prog.name,
                "workload": workload,
                "status": "timed_out",
            }),
            ProgramOutcome::Compared { workload, compared } => {
                let calls_val = compared.calls.as_ref().map(|calls| {
                    let c = calls.counts();
                    let listed: Vec<Value> = calls
                        .calls
                        .iter()
                        .filter(|call| call.verdict != Verdict::Same)
                        .take(LISTED)
                        .map(|call| {
                            json!({
                                "id": call.id,
                                "caller": call.caller,
                                "what": call.what,
                                "key": call.key,
                                "verdict": call.verdict.as_str(),
                                "inputs": call.inputs,
                                "recorded": decisions(&call.recorded),
                                "candidate": decisions(&call.candidate),
                            })
                        })
                        .collect();
                    let groups: Vec<Value> = calls
                        .grouped_diffs()
                        .into_iter()
                        .map(|g| {
                            json!({
                                "field": g.field,
                                "before": g.before,
                                "after": g.after,
                                "count": g.call_ids.len(),
                                "calls": g.call_ids,
                            })
                        })
                        .collect();
                    let divergence = calls.divergence.as_ref().map(|d| {
                        json!({
                            "first_unanswered_input": d.first_unanswered_input,
                            "call_id": d.call_id,
                            "key": d.key,
                            "keys_apart": d.keys_apart,
                            "affected_calls": d.affected_calls,
                        })
                    });
                    json!({
                        "total": c.total,
                        "same": c.same,
                        "same_another_way": c.same_another_way,
                        "changed": c.changed,
                        "cant_tell": c.cant_tell,
                        "failed": c.failed,
                        "between": calls.between,
                        "between_changed": calls.between_changed,
                        "earlier": calls.earlier,
                        "divergence": divergence,
                        "grouped_diffs": groups,
                        "listed": listed,
                    })
                });
                json!({
                    "program": prog.name,
                    "workload": workload,
                    "status": "compared",
                    "module": compared.module,
                    "inputs_run": compared.steps,
                    "started_from": compared.start.to_string(),
                    "calls": calls_val,
                })
            }
        })
        .collect();

    escaped(json!({
        "app": report.app,
        "entry": report.entry,
        "from_version": report.from_version,
        "to_version": report.to_version,
        "complete": !report.timed_out,
        "timed_out": report.timed_out,
        "totals": {
            "total": report.totals.total,
            "same": report.totals.same,
            "same_another_way": report.totals.same_another_way,
            "changed": report.totals.changed,
            "cant_tell": report.totals.cant_tell,
            "failed": report.totals.failed,
        },
        "programs": programs,
    }))
    .to_string()
}

#[cfg(test)]
mod tests;
