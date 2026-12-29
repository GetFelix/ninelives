//! `fx node drain <machine>`: live-migrates every eligible VM off `<machine>`
//! before planned maintenance or reboot, and reports any local-disk or pinned
//! VMs that require manual handling.

use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{Context as _, Result};
use ninelives_reader::conn::Conn;
use ninelives_reader::path::valid_id;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::Log;
use ninelives_start::writes::Requests;
use nl_vm_placement::placement::DrainPlan;
use serde_json::{Value, json};

use crate::at::{self, Options, Target};
use crate::config::{MAX_INPUTS, WAIT_SECS, conn};
use crate::render::{escape, escaped};
use crate::typed::{Ask, send};
use crate::undo::{VM_PLACEMENT, VM_PLACEMENT_LAYOUT, feed_of, placement_state, state};

/// Arguments for `fx node drain <machine>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Drain {
    pub(crate) machine: String,
    pub(crate) to: Option<String>,
    pub(crate) dry_run: bool,
    pub(crate) wait: Duration,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// Parses `fx node drain <machine> [--to <dest>] [--dry-run] [--wait-secs N] [--json]`.
/// `args` starts at `"drain"`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Drain, String> {
    let mut it = args.iter().skip(1);
    let mut words: Vec<&str> = Vec::new();
    let mut to: Option<String> = None;
    let mut dry_run = false;
    let mut json = false;
    let mut wait: Option<String> = None;
    let mut given: Vec<(&str, String)> = Vec::new();

    while let Some(arg) = it.next() {
        let mut value = |what: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs {what}"))
        };
        match arg.as_str() {
            "--dry-run" if dry_run => return Err("--dry-run given twice".to_owned()),
            "--dry-run" => dry_run = true,
            "--json" => json = true,
            "--to" => {
                if to.replace(value("a machine name")?).is_some() {
                    return Err("--to given twice".to_owned());
                }
            }
            "--wait-secs" => {
                if wait.replace(value("a number")?).is_some() {
                    return Err("--wait-secs given twice".to_owned());
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx node drain",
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

    let machine = match words.as_slice() {
        [name] => (*name).to_owned(),
        _ => {
            return Err(
                "give fx node drain <machine> [--to <machine>] [--dry-run] [--wait-secs N]"
                    .to_owned(),
            );
        }
    };
    if !valid_id(&machine) {
        return Err(format!(
            "{} is not a machine's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(machine.as_bytes())
        ));
    }
    if let Some(dest) = &to {
        if !valid_id(dest) {
            return Err(format!(
                "{} is not a machine's name: 1 to 64 of a-z, 0-9 and '-'",
                escape(dest.as_bytes())
            ));
        }
        if dest == &machine {
            return Err(format!(
                "--to {dest} cannot be the same machine being drained"
            ));
        }
    }
    let wait = match wait.as_deref() {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    Ok(Drain {
        machine,
        to,
        dry_run,
        wait: Duration::from_secs(wait),
        json,
        conn: conn(&given, env)?,
    })
}

/// Outcome of attempting to drain a single migratable VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Migrated {
    pub(crate) vm: String,
    pub(crate) to: Option<String>,
    pub(crate) error: Option<String>,
}

/// Reads `vm-placement`'s current state from `control` and builds a [`DrainPlan`].
pub(crate) async fn plan<L: Log>(control: &L, machine: &str) -> Result<DrainPlan> {
    let spec = at::open(control, VM_PLACEMENT)
        .await
        .with_context(|| format!("the controller {VM_PLACEMENT} in {}", crate::typed::CONTROL))?;
    let feed = feed_of(VM_PLACEMENT, &spec);
    let tail = at::tail(control, &feed.0).await?;
    let Some(now) = tail.checked_sub(1) else {
        return Ok(DrainPlan {
            machine: machine.to_owned(),
            migratable: Vec::new(),
            blocked: Vec::new(),
        });
    };
    let options = Options {
        target: Target::Offset(now),
        from_start: false,
        max_inputs: MAX_INPUTS,
    };
    let bytes = state(control, VM_PLACEMENT, options, VM_PLACEMENT_LAYOUT).await?;
    let controller = placement_state(Some(&bytes))?;
    Ok(controller.placement().drain_plan(machine))
}

/// Executes `fx node drain`: either renders the dry-run plan or submits
/// `ninelives:vm/migrate@1` for every migratable VM on the machine.
pub(crate) async fn run<L: Log, R: Requests>(
    control: &L,
    intake: &R,
    drain: &Drain,
) -> Result<(String, u8)> {
    let plan = plan(control, &drain.machine).await?;
    if drain.dry_run {
        let exit = u8::from(!plan.blocked.is_empty());
        let text = render_dry_run(&plan, drain.to.as_deref(), drain.json);
        return Ok((text, exit));
    }
    let mut results = Vec::with_capacity(plan.migratable.len());
    for vm in &plan.migratable {
        let ask = Ask::VmMigrate {
            name: vm.clone(),
            to: drain.to.clone(),
        };
        let entry = match send(control, intake, &ask, drain.wait).await {
            Ok(done) if done.code() == 0 => {
                let dest = match &done.sent.settled {
                    ninelives_start::typed::Settled::Granted {
                        answer: Some(ans), ..
                    } => ans
                        .json
                        .get("host")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    _ => None,
                };
                Migrated {
                    vm: vm.clone(),
                    to: dest,
                    error: None,
                }
            }
            Ok(done) => {
                let why = match &done.sent.settled {
                    ninelives_start::typed::Settled::Granted {
                        answer: Some(ans), ..
                    } => ans.reason.clone().unwrap_or_else(|| ans.outcome.clone()),
                    ninelives_start::typed::Settled::Refused { reason, .. } => reason.clone(),
                    _ => "timed out waiting for vm-placement".to_owned(),
                };
                Migrated {
                    vm: vm.clone(),
                    to: None,
                    error: Some(why),
                }
            }
            Err(e) => Migrated {
                vm: vm.clone(),
                to: None,
                error: Some(format!("{e:?}")),
            },
        };
        results.push(entry);
    }
    let any_err = !plan.blocked.is_empty() || results.iter().any(|r| r.error.is_some());
    let text = render_result(&plan, &results, drain.json);
    Ok((text, u8::from(any_err)))
}

pub(crate) fn render_dry_run(plan: &DrainPlan, to: Option<&str>, as_json: bool) -> String {
    if as_json {
        let mut v = json!({
            "machine": plan.machine,
            "dry_run": true,
            "migratable": plan.migratable,
            "blocked": plan.blocked.iter().map(|(vm, reason)| json!({"vm": vm, "reason": reason})).collect::<Vec<_>>(),
        });
        if let (Some(dest), Some(map)) = (to, v.as_object_mut()) {
            map.insert("to".to_owned(), dest.into());
        }
        return escaped(v).to_string() + "\n";
    }
    let mut out = String::new();
    let machine = escape(plan.machine.as_bytes());
    if plan.migratable.is_empty() && plan.blocked.is_empty() {
        let _ = writeln!(out, "{machine}: no live VMs to drain");
        return out;
    }
    let _ = writeln!(
        out,
        "{machine} (dry-run): {} migratable, {} blocked",
        plan.migratable.len(),
        plan.blocked.len()
    );
    for vm in &plan.migratable {
        let vm = escape(vm.as_bytes());
        match to {
            Some(dest) => {
                let _ = writeln!(out, "  migrate  {vm} -> {}", escape(dest.as_bytes()));
            }
            None => {
                let _ = writeln!(out, "  migrate  {vm} -> (auto)");
            }
        }
    }
    for (vm, reason) in &plan.blocked {
        let _ = writeln!(
            out,
            "  blocked  {}: {}",
            escape(vm.as_bytes()),
            escape(reason.as_bytes())
        );
    }
    out
}

pub(crate) fn render_result(plan: &DrainPlan, results: &[Migrated], as_json: bool) -> String {
    if as_json {
        let migrated: Vec<Value> = results
            .iter()
            .map(|r| {
                let mut m = json!({"vm": r.vm});
                if let Some(map) = m.as_object_mut() {
                    if let Some(to) = &r.to {
                        map.insert("to".to_owned(), to.as_str().into());
                    }
                    if let Some(err) = &r.error {
                        map.insert("error".to_owned(), err.as_str().into());
                    }
                }
                m
            })
            .collect();
        let blocked: Vec<Value> = plan
            .blocked
            .iter()
            .map(|(vm, reason)| json!({"vm": vm, "reason": reason}))
            .collect();
        let v = json!({
            "machine": plan.machine,
            "dry_run": false,
            "migrated": migrated,
            "blocked": blocked,
        });
        return escaped(v).to_string() + "\n";
    }
    let mut out = String::new();
    let machine = escape(plan.machine.as_bytes());
    if results.is_empty() && plan.blocked.is_empty() {
        let _ = writeln!(out, "{machine}: no live VMs to drain");
        return out;
    }
    let ok = results.iter().filter(|r| r.error.is_none()).count();
    let failed = results.len().saturating_sub(ok);
    let _ = writeln!(
        out,
        "{machine}: {ok} migrating, {failed} failed, {} blocked",
        plan.blocked.len()
    );
    for r in results {
        let vm = escape(r.vm.as_bytes());
        if let Some(err) = &r.error {
            let _ = writeln!(out, "  failed   {vm}: {}", escape(err.as_bytes()));
        } else {
            let dest = r.to.as_deref().unwrap_or("peer");
            let _ = writeln!(out, "  migrated {vm} -> {}", escape(dest.as_bytes()));
        }
    }
    for (vm, reason) in &plan.blocked {
        let _ = writeln!(
            out,
            "  blocked  {}: {}",
            escape(vm.as_bytes()),
            escape(reason.as_bytes())
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn_flags() -> Vec<String> {
        [
            "--brokers",
            "127.0.0.1:7443",
            "--server-name",
            "felix",
            "--ca-file",
            "/tmp/ca.pem",
            "--tenant",
            "ops",
            "--namespace",
            "default",
            "--token-file",
            "/tmp/tok",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn parses_drain_flags_and_rejects_self_target() {
        let mut args = vec![
            "drain".to_owned(),
            "node-1".to_owned(),
            "--to".to_owned(),
            "node-2".to_owned(),
            "--dry-run".to_owned(),
            "--json".to_owned(),
        ];
        args.extend(conn_flags());
        let parsed = parse(&args, &|_| None).unwrap();
        assert_eq!(parsed.machine, "node-1");
        assert_eq!(parsed.to.as_deref(), Some("node-2"));
        assert!(parsed.dry_run);
        assert!(parsed.json);

        // Draining onto the same machine is rejected.
        let mut bad = vec![
            "drain".to_owned(),
            "node-1".to_owned(),
            "--to".to_owned(),
            "node-1".to_owned(),
        ];
        bad.extend(conn_flags());
        assert!(parse(&bad, &|_| None).unwrap_err().contains("same machine"));
    }

    #[test]
    fn renders_dry_run_and_result_text_and_json() {
        let plan = DrainPlan {
            machine: "node-1".to_owned(),
            migratable: vec!["web".to_owned()],
            blocked: vec![("local-db".to_owned(), "local disk".to_owned())],
        };
        let dry = render_dry_run(&plan, None, false);
        assert!(dry.contains("1 migratable, 1 blocked"), "{dry}");
        assert!(dry.contains("migrate  web -> (auto)"), "{dry}");
        assert!(dry.contains("blocked  local-db: local disk"), "{dry}");

        let dry_json: Value =
            serde_json::from_str(&render_dry_run(&plan, Some("node-2"), true)).unwrap();
        assert_eq!(dry_json["machine"], "node-1");
        assert_eq!(dry_json["to"], "node-2");
        assert_eq!(dry_json["dry_run"], true);

        let res = render_result(
            &plan,
            &[Migrated {
                vm: "web".to_owned(),
                to: Some("node-2".to_owned()),
                error: None,
            }],
            false,
        );
        assert!(res.contains("1 migrating, 0 failed, 1 blocked"), "{res}");
        assert!(res.contains("migrated web -> node-2"), "{res}");
    }
}
