//! Deterministic VM crash-failover simulator for Mission Control's Capacity
//! page, reusing [`nl_vm_ha::Step`] directly with zero side effects.

use std::collections::BTreeSet;

use nl_vm_ha::{
    ClusterReadiness, Input, LossReport, Machine, Need, Priority, SimulatedOutcome, Step,
};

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
}
