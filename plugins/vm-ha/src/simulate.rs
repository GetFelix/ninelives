//! Zero-side-effect "what-if" node failure simulator built directly on
//! [`Step`].
//!
//! Because `vm-ha` is a pure deterministic state machine, simulating the loss
//! of any compute machine clones [`Step`] and drives the exact same decision
//! logic to completion, reporting whether each VM would cleanly fail over,
//! wait for capacity, stay lost (unfenced/local disk), or remain pinned.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::step::{Input, Need, Output, Report, Step};

/// Any VM with a grace period of at least 10 years is treated as pinned to its
/// machine (`vm-placement` sets `STAYS_S = 100 years` for `--machine`).
pub const PINNED_GRACE_S: i64 = 10 * 365 * 86_400;

/// What would happen to one VM if its current machine crashed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SimulatedOutcome {
    /// Would fail over to `to` automatically.
    WillMove {
        to: String,
        #[serde(default)]
        beside_spread: bool,
    },
    /// Every disk is fenced, but no surviving peer currently has room or lease.
    Waiting { reason: String },
    /// At least one attached disk is not fenced (e.g. local storage) and will
    /// not auto-migrate.
    Lost { disk: String },
    /// Explicitly pinned to its machine; will not move automatically.
    Pinned,
}

/// Simulated failover result for one VM on a lost machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmOutcome {
    pub vm: String,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub outcome: SimulatedOutcome,
}

/// Simulated impact of losing a single compute machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossReport {
    pub machine: String,
    pub outcomes: Vec<VmOutcome>,
    /// True when no VM on this machine would wait for capacity or be lost.
    pub ready: bool,
    pub will_move: usize,
    pub waiting: usize,
    pub lost: usize,
    pub pinned: usize,
}

/// Cluster-wide N+1 failover readiness across all healthy compute machines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterReadiness {
    pub machines: Vec<LossReport>,
    /// True when every healthy machine can be lost without any VM waiting or
    /// being lost.
    pub ready: bool,
    pub protected_vms: usize,
    pub waiting_vms: usize,
    pub lost_vms: usize,
    pub pinned_vms: usize,
}

impl Step {
    /// Simulate losing `machine` without mutating `self`.
    pub fn simulate_loss(&self, machine: &str) -> LossReport {
        let mut sim = self.clone();

        // Snapshot VMs currently placed on `machine` in placement order.
        let mut affected: Vec<(u64, String, Need, Vec<String>, bool)> = self
            .vms
            .iter()
            .filter(|(_, v)| v.machine == machine)
            .map(|(name, v)| {
                (
                    v.order,
                    name.clone(),
                    v.need,
                    v.disks.clone(),
                    v.grace_s >= PINNED_GRACE_S,
                )
            })
            .collect();
        affected.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let max_grace = self
            .vms
            .values()
            .filter(|v| v.machine == machine && v.grace_s < PINNED_GRACE_S)
            .map(|v| v.grace_s)
            .max()
            .unwrap_or(0);
        let base_at = self
            .lost
            .values()
            .copied()
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let after_grace = base_at.saturating_add(max_grace).saturating_add(1);

        let mut pending_ports: Vec<(String, String)> = Vec::new();
        let mut final_reports: BTreeMap<String, Report> = BTreeMap::new();

        let collect = |outputs: Vec<Output>,
                       ports: &mut Vec<(String, String)>,
                       reports: &mut BTreeMap<String, Report>| {
            for o in outputs {
                match o {
                    Output::MovePort { vm, to, .. } => ports.push((vm, to)),
                    Output::Report { vm, report } => {
                        reports.insert(vm, report);
                    }
                    Output::Start { .. } => {}
                }
            }
        };

        let out = sim.step(Input::Lease {
            machine: machine.to_owned(),
            held: false,
            at: base_at,
        });
        collect(out, &mut pending_ports, &mut final_reports);

        let out = sim.step(Input::Tick { at: after_grace });
        collect(out, &mut pending_ports, &mut final_reports);

        // Drive PortMoved handshakes and any >MOST_MOVES batches to completion.
        let max_rounds = affected.len().saturating_add(2);
        for _ in 0..max_rounds {
            if pending_ports.is_empty() {
                break;
            }
            let batch = std::mem::take(&mut pending_ports);
            for (vm, to) in batch {
                let out = sim.step(Input::PortMoved { vm, machine: to });
                collect(out, &mut pending_ports, &mut final_reports);
            }
            let out = sim.step(Input::Tick { at: after_grace });
            collect(out, &mut pending_ports, &mut final_reports);
        }

        let used_after = sim.used_by_machine();
        let mut outcomes = Vec::with_capacity(affected.len());
        let (mut will_move, mut waiting, mut lost, mut pinned) = (0usize, 0usize, 0usize, 0usize);

        for (_, vm, need, disks, is_pinned) in affected {
            let outcome = if is_pinned {
                pinned = pinned.saturating_add(1);
                SimulatedOutcome::Pinned
            } else {
                match final_reports.get(&vm) {
                    Some(Report::Moved { to, beside, .. } | Report::Moving { to, beside }) => {
                        will_move = will_move.saturating_add(1);
                        SimulatedOutcome::WillMove {
                            to: to.clone(),
                            beside_spread: *beside,
                        }
                    }
                    Some(Report::Lost { disk }) => {
                        lost = lost.saturating_add(1);
                        SimulatedOutcome::Lost { disk: disk.clone() }
                    }
                    Some(Report::Waiting) | None => {
                        waiting = waiting.saturating_add(1);
                        let reason = sim.explain_waiting(machine, need, &disks, &used_after);
                        SimulatedOutcome::Waiting { reason }
                    }
                    Some(Report::Refused) => {
                        waiting = waiting.saturating_add(1);
                        SimulatedOutcome::Waiting {
                            reason: "open refused on surviving copy".to_owned(),
                        }
                    }
                }
            };
            outcomes.push(VmOutcome {
                vm,
                vcpus: need.vcpus,
                memory_mib: need.memory_mib,
                outcome,
            });
        }

        LossReport {
            machine: machine.to_owned(),
            ready: waiting == 0 && lost == 0,
            outcomes,
            will_move,
            waiting,
            lost,
            pinned,
        }
    }

    /// Run [`Step::simulate_loss`] for every machine currently holding a lease.
    pub fn readiness(&self) -> ClusterReadiness {
        let mut machines = Vec::new();
        let (mut protected_vms, mut waiting_vms, mut lost_vms, mut pinned_vms) =
            (0usize, 0usize, 0usize, 0usize);
        for m in &self.leases {
            let report = self.simulate_loss(m);
            protected_vms = protected_vms.saturating_add(report.will_move);
            waiting_vms = waiting_vms.saturating_add(report.waiting);
            lost_vms = lost_vms.saturating_add(report.lost);
            pinned_vms = pinned_vms.saturating_add(report.pinned);
            machines.push(report);
        }
        let ready = machines.iter().all(|r| r.ready);
        ClusterReadiness {
            machines,
            ready,
            protected_vms,
            waiting_vms,
            lost_vms,
            pinned_vms,
        }
    }

    fn used_by_machine(&self) -> BTreeMap<String, Need> {
        let mut used: BTreeMap<String, Need> = BTreeMap::new();
        for v in self.vms.values() {
            let entry = used.entry(v.machine.clone()).or_default();
            entry.vcpus = entry.vcpus.saturating_add(v.need.vcpus);
            entry.memory_mib = entry.memory_mib.saturating_add(v.need.memory_mib);
        }
        used
    }

    fn explain_waiting(
        &self,
        lost_machine: &str,
        need: Need,
        disks: &[String],
        used: &BTreeMap<String, Need>,
    ) -> String {
        let mut candidates: Option<BTreeSet<&String>> = None;
        for disk in disks {
            let these: BTreeSet<&String> = self
                .volumes
                .get(disk)
                .map(|v| v.hosts.iter().collect())
                .unwrap_or_default();
            candidates = Some(match candidates {
                None => these,
                Some(h) => h.intersection(&these).copied().collect(),
            });
        }
        let peers: Vec<&String> = candidates
            .unwrap_or_else(|| self.machines.keys().collect())
            .into_iter()
            .filter(|m| m.as_str() != lost_machine)
            .collect();
        if peers.is_empty() {
            return "no other machine holds a current copy of every disk".to_owned();
        }
        let mut reasons = Vec::new();
        for peer in peers {
            if !self.leases.contains(peer) {
                reasons.push(format!("{peer} is offline"));
                continue;
            }
            let Some(cap) = self.machines.get(peer) else {
                reasons.push(format!("{peer} capacity unknown"));
                continue;
            };
            let u = used.get(peer).copied().unwrap_or_default();
            let free_mem = cap.memory_mib.saturating_sub(u.memory_mib);
            let free_cpu = cap.vcpus.saturating_sub(u.vcpus);
            if free_mem < need.memory_mib {
                reasons.push(format!(
                    "{peer} has {free_mem} MiB free, needs {} MiB",
                    need.memory_mib
                ));
            } else if free_cpu < need.vcpus {
                reasons.push(format!(
                    "{peer} has {free_cpu} vCPUs free, needs {}",
                    need.vcpus
                ));
            } else {
                reasons.push(format!("{peer} unavailable"));
            }
        }
        reasons.join("; ")
    }
}

#[cfg(test)]
mod tests;
