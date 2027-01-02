//! Deterministic VM crash-failover simulator for Mission Control's Capacity
//! page, reusing [`nl_vm_ha::Step`] directly with zero side effects.

use std::collections::BTreeSet;

use nl_vm_ha::{
    ClusterReadiness, Input, LossReport, Machine, Need, Priority, SimulatedOutcome, Step,
};

use crate::feed::{Host, Report};
use crate::pages::cluster::host_group;
use crate::vms::Vm;
use crate::volumes::kept::Kept;

/// Builds an [`nl_vm_ha::Step`] for Mission Control's sample cluster so the
/// Capacity page can show exact per-node VM failover outcomes alongside
/// workload lease-slot redistribution.
pub(crate) fn sample_step() -> Step {
    let mut s = Step::default();
    for (name, vcpus, memory_mib, up) in [
        ("worker-1", 32, 128 * 1024, true),
        ("worker-2", 32, 128 * 1024, false),
        ("worker-3", 32, 128 * 1024, true),
        ("storage-1", 16, 64 * 1024, true),
        ("storage-2", 16, 64 * 1024, true),
    ] {
        s.step(Input::Machine {
            name: name.to_owned(),
            facts: Machine { vcpus, memory_mib },
        });
        if up {
            s.step(Input::Lease {
                machine: name.to_owned(),
                held: true,
                at: 0,
            });
        }
    }
    // Replicated disks (fenced across worker-1 & worker-3) vs local disk.
    s.step(Input::Volume {
        id: "vol-pg-replica".to_owned(),
        hosts: BTreeSet::from(["worker-3".to_owned(), "worker-1".to_owned()]),
        fenced: true,
    });
    s.step(Input::Volume {
        id: "vol-build-runner".to_owned(),
        hosts: BTreeSet::from(["worker-1".to_owned(), "worker-3".to_owned()]),
        fenced: true,
    });
    s.step(Input::Volume {
        id: "vol-ci-cache".to_owned(),
        hosts: BTreeSet::from(["worker-2".to_owned()]),
        fenced: false,
    });
    s.step(Input::Placed {
        vm: "build-runner".to_owned(),
        machine: "worker-1".to_owned(),
        start: 3,
        need: Need {
            vcpus: 8,
            memory_mib: 16 * 1024,
        },
        disks: vec!["vol-build-runner".to_owned()],
        grace_s: None,
        group: None,
        priority: Priority::Normal,
    });
    s.step(Input::Placed {
        vm: "pg-replica".to_owned(),
        machine: "worker-3".to_owned(),
        start: 1,
        need: Need {
            vcpus: 4,
            memory_mib: 32 * 1024,
        },
        disks: vec!["vol-pg-replica".to_owned()],
        grace_s: None,
        group: None,
        priority: Priority::Normal,
    });
    s.step(Input::Placed {
        vm: "ci-cache".to_owned(),
        machine: "worker-2".to_owned(),
        start: 1,
        need: Need {
            vcpus: 2,
            memory_mib: 4 * 1024,
        },
        disks: vec!["vol-ci-cache".to_owned()],
        grace_s: None,
        group: None,
        priority: Priority::Normal,
    });
    s
}

/// Builds an [`nl_vm_ha::Step`] from live cluster feeds (machines, VMs and
/// volumes) so Capacity can simulate single-machine loss on a real cluster
/// with the exact `vm-ha` algorithm.
pub(crate) fn live_step(hosts: &[Host], vms: &[Vm], volumes: Option<&Kept>) -> Step {
    let mut s = Step::default();
    let vm_hosts: BTreeSet<&str> = vms.iter().filter_map(Vm::host).collect();
    let mut eligible: Vec<&Host> = hosts
        .iter()
        .filter(|h| host_group(h) == "Workers" || vm_hosts.contains(h.id.as_str()))
        .collect();
    if eligible.is_empty() {
        eligible = hosts.iter().filter(|h| host_group(h) != "Core").collect();
    }

    let mut healthy_workers: BTreeSet<String> = BTreeSet::new();
    for h in &eligible {
        let (vcpus, memory_mib) = match &h.report {
            Report::Read(says) => (
                says.cores.filter(|c| *c > 0).unwrap_or(4),
                says.memory_bytes
                    .map(|b| b / (1024 * 1024))
                    .filter(|m| *m > 0)
                    .unwrap_or(4096),
            ),
            _ => (4, 4096),
        };
        s.step(Input::Machine {
            name: h.id.clone(),
            facts: Machine { vcpus, memory_mib },
        });
        if !h.lost && !h.draining {
            healthy_workers.insert(h.id.clone());
            s.step(Input::Lease {
                machine: h.id.clone(),
                held: true,
                at: 0,
            });
        }
    }

    let mut known_vols: BTreeSet<String> = BTreeSet::new();
    if let Some(kept) = volumes {
        for entry in &kept.volumes {
            let Ok(rec) = &entry.record else {
                continue;
            };
            if rec.deleting {
                continue;
            }
            let (vol_hosts, fenced) = if rec.twice || rec.storage.is_some() {
                (healthy_workers.clone(), true)
            } else if let Some(host) = &rec.host {
                (BTreeSet::from([host.clone()]), false)
            } else {
                continue;
            };
            known_vols.insert(rec.id.clone());
            s.step(Input::Volume {
                id: rec.id.clone(),
                hosts: vol_hosts,
                fenced,
            });
        }
    }

    for vm in vms {
        let Some(host) = vm.host() else {
            continue;
        };
        let Some(wants) = vm.run.as_ref().and_then(|r| r.wants()) else {
            continue;
        };
        if !wants.on {
            continue;
        }
        let disks: Vec<String> = wants
            .disks
            .iter()
            .filter(|d| known_vols.contains(&d.id))
            .map(|d| d.id.clone())
            .collect();
        s.step(Input::Placed {
            vm: vm.name.clone(),
            machine: host.to_owned(),
            start: 1,
            need: Need {
                vcpus: u32::try_from(wants.vcpus).unwrap_or(1).max(1),
                memory_mib: wants.memory_mib.max(256),
            },
            disks,
            grace_s: None,
            group: None,
            priority: Priority::Normal,
        });
    }
    s
}

/// Simulates losing `machine` on the live cluster.
pub(crate) fn simulate_live_loss(
    hosts: &[Host],
    vms: &[Vm],
    volumes: Option<&Kept>,
    machine: &str,
) -> LossReport {
    live_step(hosts, vms, volumes).simulate_loss(machine)
}

/// Cluster-wide N+1 failover readiness across healthy machines on the live
/// cluster.
pub(crate) fn live_readiness(
    hosts: &[Host],
    vms: &[Vm],
    volumes: Option<&Kept>,
) -> ClusterReadiness {
    live_step(hosts, vms, volumes).readiness()
}

/// Simulates losing `machine` on the sample cluster.
pub(crate) fn simulate_sample_loss(machine: &str) -> LossReport {
    sample_step().simulate_loss(machine)
}

/// Cluster-wide N+1 failover readiness across healthy machines on the sample
/// cluster.
pub(crate) fn sample_readiness() -> ClusterReadiness {
    sample_step().readiness()
}

/// Short human-readable summary of one VM's simulated fate.
pub(crate) fn fate_label(outcome: &SimulatedOutcome) -> String {
    match outcome {
        SimulatedOutcome::WillMove { to, beside_spread } => {
            if *beside_spread {
                format!("moves to {to} (beside spread group)")
            } else {
                format!("moves to {to}")
            }
        }
        SimulatedOutcome::Waiting { reason } => format!("waits · {reason}"),
        SimulatedOutcome::Lost { disk } => format!("lost · local disk {disk}"),
        SimulatedOutcome::Pinned => "pinned · stays on machine".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::Says;
    use crate::vms::{Disk, Record as VmRecord, Run, Wants};
    use crate::volumes::kept::{Entry as VolEntry, Record as VolRecord};

    #[test]
    fn sample_workers_are_n_plus_one_ready_while_local_disk_is_lost() {
        let readiness = sample_readiness();
        assert!(readiness.ready);
        assert_eq!(readiness.protected_vms, 2);

        let w3 = simulate_sample_loss("worker-3");
        assert!(w3.ready);
        assert_eq!(w3.will_move, 1);
        assert_eq!(
            w3.outcomes.first().map(|o| fate_label(&o.outcome)),
            Some("moves to worker-1".to_owned())
        );

        let w2 = simulate_sample_loss("worker-2");
        assert!(!w2.ready);
        assert_eq!(w2.lost, 1);
    }

    #[test]
    fn live_step_simulates_replicated_vs_local_vm_failover() {
        let mk_host = |id: &str, cores: u32, gib: u64| Host {
            id: id.to_owned(),
            group: "Machines".to_owned(),
            lost: false,
            word: "reporting".to_owned(),
            draining: false,
            holds: 0,
            report: Report::Read(Box::new(Says {
                version: "0.2.0".to_owned(),
                max: 64,
                held: 0,
                blocked: false,
                acked_drain: false,
                claims: "all",
                labels: Vec::new(),
                serves: Vec::new(),
                abi: None,
                reads: 14,
                cores: Some(cores),
                memory_bytes: Some(gib.saturating_mul(1_073_741_824)),
                boot: None,
            })),
        };
        let hosts = vec![mk_host("compute-1", 4, 8), mk_host("compute-2", 4, 8)];
        let kept = Kept {
            volumes: vec![
                VolEntry {
                    name: "demo-os".to_owned(),
                    record: Ok(VolRecord {
                        id: "v2f".to_owned(),
                        length: 4_294_967_296,
                        owner: "op".to_owned(),
                        made: 1,
                        image: None,
                        host: None,
                        twice: true,
                        storage: None,
                        vm: Some("demo-vm".to_owned()),
                        deleting: false,
                        refused: None,
                    }),
                },
                VolEntry {
                    name: "scratch".to_owned(),
                    record: Ok(VolRecord {
                        id: "v99".to_owned(),
                        length: 1_073_741_824,
                        owner: "op".to_owned(),
                        made: 2,
                        image: None,
                        host: Some("compute-1".to_owned()),
                        twice: false,
                        storage: None,
                        vm: Some("local-vm".to_owned()),
                        deleting: false,
                        refused: None,
                    }),
                },
            ],
            boxes: Vec::new(),
            from: None,
            unnamed: 0,
        };
        let mk_vm = |name: &str, host: &str, disk_id: &str| Vm {
            name: name.to_owned(),
            record: Some(Ok(VmRecord {
                host: host.to_owned(),
                owner: "op".to_owned(),
                made: 10,
                refused: None,
            })),
            run: Some(Run {
                at: 10,
                wants: Ok(Wants {
                    on: true,
                    vcpus: 2,
                    memory_mib: 1024,
                    disks: vec![Disk {
                        id: disk_id.to_owned(),
                        serial: None,
                        boot: true,
                        read_only: false,
                        image: false,
                    }],
                    cards: Vec::new(),
                }),
                seen: None,
            }),
        };
        let vms = vec![
            mk_vm("demo-vm", "compute-2", "v2f"),
            mk_vm("local-vm", "compute-1", "v99"),
        ];

        let lose_c2 = simulate_live_loss(&hosts, &vms, Some(&kept), "compute-2");
        assert!(lose_c2.ready);
        assert_eq!(lose_c2.will_move, 1);
        assert_eq!(
            lose_c2.outcomes.first().map(|o| fate_label(&o.outcome)),
            Some("moves to compute-1".to_owned())
        );

        let lose_c1 = simulate_live_loss(&hosts, &vms, Some(&kept), "compute-1");
        assert!(!lose_c1.ready);
        assert_eq!(lose_c1.lost, 1);
    }
}
