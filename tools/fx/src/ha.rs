//! `fx vm ha`: deterministic "what-if" N+1 failover readiness check.
//!
//! Loads `vm-ha`'s live state in `system` (via `fx at`'s replay, layout
//! `ninelives.vm-ha/1`) and simulates losing each healthy compute machine (or
//! one machine with `--lose <machine>`) with zero side effects.

use std::fmt::Write as _;

use anyhow::{Context as _, Result, anyhow};
use nl_vm_ha::simulate::{ClusterReadiness, LossReport, SimulatedOutcome};
use nl_vm_ha::workload::Workload as HaWorkload;

use ninelives_reader::conn::Conn;
use ninelives_reader::path::valid_id;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::Log;

use crate::at::{self, Options, Target};
use crate::config::{Command, MAX_INPUTS, conn};
use crate::render::escape;
use crate::undo;

/// The workload in `system` whose state is simulated.
pub(crate) const VM_HA: &str = "vm-ha";
/// The snapshot layout declared by `system/controllers/vm-ha/src/sys.rs`.
const VM_HA_LAYOUT: &str = "ninelives.vm-ha/1";

/// Parsed `fx vm ha` arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ask {
    pub(crate) lose: Option<String>,
    pub(crate) strict: bool,
    pub(crate) json: bool,
    pub(crate) max_inputs: u64,
    pub(crate) conn: Box<Conn>,
}

/// Output of `fx vm ha`: either one machine or the whole cluster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Cluster(ClusterReadiness),
    Machine(LossReport),
}

impl Outcome {
    pub(crate) fn ready(&self) -> bool {
        match self {
            Self::Cluster(r) => r.ready,
            Self::Machine(r) => r.ready,
        }
    }
}

/// Parse `fx vm ha [--lose <machine>] [--strict] [--json] [--max-inputs <n>]`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut lose: Option<String> = None;
    let mut strict = false;
    let mut json = false;
    let mut max_inputs: Option<u64> = None;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--strict" => strict = true,
            "--lose" => {
                if lose.is_some() {
                    return Err("--lose given twice".to_owned());
                }
                let m = value()?;
                if !valid_id(&m) {
                    return Err(format!(
                        "--lose {} is not a machine's name: 1 to 64 of a-z, 0-9 and '-'",
                        escape(m.as_bytes())
                    ));
                }
                lose = Some(m);
            }
            "--max-inputs" => {
                if max_inputs.is_some() {
                    return Err("--max-inputs given twice".to_owned());
                }
                let raw = value()?;
                let n = raw.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| {
                    format!(
                        "--max-inputs {} is not a positive number",
                        escape(raw.as_bytes())
                    )
                })?;
                max_inputs = Some(n);
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx vm ha",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => {
                return Err(format!(
                    "unexpected word {:?} for fx vm ha (use --lose <machine>)",
                    escape(word.as_bytes())
                ));
            }
        }
    }
    Ok(Command::VmHa(Box::new(Ask {
        lose,
        strict,
        json,
        max_inputs: max_inputs.unwrap_or(MAX_INPUTS),
        conn: conn(&given, env)?,
    })))
}

/// Replay `vm-ha` to its latest step and simulate machine loss.
pub(crate) async fn run<L: Log>(control: &L, ask: &Ask) -> Result<Outcome> {
    let spec = at::open(control, VM_HA)
        .await
        .with_context(|| format!("the controller {VM_HA} in {}", crate::typed::CONTROL))?;
    let feed = undo::feed_of(VM_HA, &spec);
    let tail = at::tail(control, &feed.0).await?;
    let workload = match tail.checked_sub(1) {
        None => HaWorkload::default(),
        Some(now) => {
            let options = Options {
                target: Target::Offset(now),
                from_start: false,
                max_inputs: ask.max_inputs,
            };
            let bytes = undo::state(control, VM_HA, options, VM_HA_LAYOUT).await?;
            postcard::from_bytes::<HaWorkload>(&bytes)
                .map_err(|e| anyhow!("vm-ha's snapshot does not read: {e}"))?
        }
    };
    let step = workload.state();
    Ok(match &ask.lose {
        Some(machine) => Outcome::Machine(step.simulate_loss(machine)),
        None => Outcome::Cluster(step.readiness()),
    })
}

/// Render human-readable or JSON output.
pub(crate) fn render(outcome: &Outcome, json: bool) -> String {
    if json {
        let rendered = match outcome {
            Outcome::Cluster(c) => serde_json::to_string_pretty(c),
            Outcome::Machine(r) => serde_json::to_string_pretty(r),
        };
        return rendered.unwrap_or_else(|_| "{}".to_owned()) + "\n";
    }
    let mut out = String::new();
    match outcome {
        Outcome::Cluster(c) => {
            let status = if c.ready { "N+1 READY" } else { "AT RISK" };
            let _ = writeln!(
                out,
                "VM failover readiness: {status} ({} machines, {} protected, {} waiting, {} lost, {} pinned)",
                c.machines.len(),
                c.protected_vms,
                c.waiting_vms,
                c.lost_vms,
                c.pinned_vms
            );
            for report in &c.machines {
                render_machine(&mut out, report);
            }
        }
        Outcome::Machine(report) => {
            render_machine(&mut out, report);
        }
    }
    out
}

fn render_machine(out: &mut String, report: &LossReport) {
    let tag = if report.ready { "ready" } else { "at risk" };
    let _ = writeln!(
        out,
        "\nIf {} is lost [{tag}]: {} move, {} wait, {} lost, {} pinned",
        escape(report.machine.as_bytes()),
        report.will_move,
        report.waiting,
        report.lost,
        report.pinned
    );
    if report.outcomes.is_empty() {
        let _ = writeln!(out, "  (no VMs)");
        return;
    }
    for vm in &report.outcomes {
        let name = escape(vm.vm.as_bytes());
        match &vm.outcome {
            SimulatedOutcome::WillMove { to, beside_spread } => {
                let spread = if *beside_spread {
                    " (beside spread group)"
                } else {
                    ""
                };
                let _ = writeln!(
                    out,
                    "  move   {name} ({} vCPU, {} MiB) -> {}{spread}",
                    vm.vcpus,
                    vm.memory_mib,
                    escape(to.as_bytes())
                );
            }
            SimulatedOutcome::Waiting { reason } => {
                let _ = writeln!(
                    out,
                    "  wait   {name} ({} vCPU, {} MiB): {}",
                    vm.vcpus,
                    vm.memory_mib,
                    escape(reason.as_bytes())
                );
            }
            SimulatedOutcome::Lost { disk } => {
                let _ = writeln!(
                    out,
                    "  lost   {name} ({} vCPU, {} MiB): unfenced/local disk {}",
                    vm.vcpus,
                    vm.memory_mib,
                    escape(disk.as_bytes())
                );
            }
            SimulatedOutcome::Pinned => {
                let _ = writeln!(
                    out,
                    "  pinned {name} ({} vCPU, {} MiB): pinned to machine",
                    vm.vcpus, vm.memory_mib
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;
