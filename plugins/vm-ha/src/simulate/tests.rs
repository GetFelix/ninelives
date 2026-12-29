#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;

use super::*;
use crate::step::{Machine, Need, Priority};

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

fn base_cluster() -> Step {
    let mut s = Step::default();
    for (m, vcpus, memory_mib) in [
        ("node-1", 8, 8192),
        ("node-2", 8, 8192),
        ("node-3", 4, 4096),
    ] {
        s.step(Input::Machine {
            name: m.into(),
            facts: Machine { vcpus, memory_mib },
        });
        s.step(Input::Lease {
            machine: m.into(),
            held: true,
            at: 0,
        });
    }
    s
}

#[test]
fn healthy_replicated_cluster_is_n_plus_one_ready_and_unmutated() {
    let mut s = base_cluster();
    s.step(Input::Volume {
        id: "vol-db".into(),
        hosts: set(&["node-1", "node-2"]),
        fenced: true,
    });
    s.step(Input::Placed {
        vm: "postgres".into(),
        machine: "node-1".into(),
        start: 1,
        need: Need {
            vcpus: 4,
            memory_mib: 4096,
        },
        disks: vec!["vol-db".into()],
        grace_s: None,
        group: None,
        priority: Priority::Normal,
    });
    let before = s.clone();
    let readiness = s.readiness();
    assert_eq!(s, before, "simulation must not mutate Step");
    assert!(readiness.ready);
    assert_eq!(readiness.protected_vms, 1);
    assert_eq!(readiness.waiting_vms, 0);
    assert_eq!(readiness.lost_vms, 0);

    let loss1 = s.simulate_loss("node-1");
    assert!(loss1.ready);
    assert_eq!(loss1.outcomes.len(), 1);
    assert_eq!(
        loss1.outcomes[0].outcome,
        SimulatedOutcome::WillMove {
            to: "node-2".into(),
            beside_spread: false,
        }
    );
}

#[test]
fn shortage_local_disk_and_pinned_vms_are_classified_with_exact_reasons() {
    let mut s = base_cluster();
    // vol-ok is replicated between node-1 and node-3 (node-3 only has 4096 MiB).
    for id in ["vol-a", "vol-b"] {
        s.step(Input::Volume {
            id: id.into(),
            hosts: set(&["node-1", "node-3"]),
            fenced: true,
        });
    }
    s.step(Input::Volume {
        id: "vol-local".into(),
        hosts: set(&["node-1"]),
        fenced: false,
    });
    // First VM fits on node-3 (3072 MiB).
    s.step(Input::Placed {
        vm: "api".into(),
        machine: "node-1".into(),
        start: 1,
        need: Need {
            vcpus: 2,
            memory_mib: 3072,
        },
        disks: vec!["vol-a".into()],
        grace_s: None,
        group: None,
        priority: Priority::Normal,
    });
    // Second VM needs 2048 MiB, but node-3 only has 1024 MiB left -> Waiting with reason!
    s.step(Input::Placed {
        vm: "worker".into(),
        machine: "node-1".into(),
        start: 1,
        need: Need {
            vcpus: 2,
            memory_mib: 2048,
        },
        disks: vec!["vol-b".into()],
        grace_s: None,
        group: None,
        priority: Priority::Normal,
    });
    // Third VM has an unfenced local disk -> Lost!
    s.step(Input::Placed {
        vm: "scratch".into(),
        machine: "node-1".into(),
        start: 1,
        need: Need {
            vcpus: 1,
            memory_mib: 512,
        },
        disks: vec!["vol-local".into()],
        grace_s: None,
        group: None,
        priority: Priority::Normal,
    });
    // Fourth VM is pinned -> Pinned!
    s.step(Input::Placed {
        vm: "pinned".into(),
        machine: "node-1".into(),
        start: 1,
        need: Need {
            vcpus: 1,
            memory_mib: 512,
        },
        disks: vec!["vol-a".into()],
        grace_s: Some(100 * 365 * 86_400),
        group: None,
        priority: Priority::Normal,
    });

    let report = s.simulate_loss("node-1");
    assert!(!report.ready);
    assert_eq!(
        (report.will_move, report.waiting, report.lost, report.pinned),
        (1, 1, 1, 1)
    );
    let by_name = |name: &str| {
        report
            .outcomes
            .iter()
            .find(|o| o.vm == name)
            .unwrap()
            .outcome
            .clone()
    };
    assert_eq!(
        by_name("api"),
        SimulatedOutcome::WillMove {
            to: "node-3".into(),
            beside_spread: false,
        }
    );
    match by_name("worker") {
        SimulatedOutcome::Waiting { reason } => {
            assert!(reason.contains("node-3"), "{reason}");
            assert!(reason.contains("1024 MiB free"), "{reason}");
            assert!(reason.contains("2048 MiB"), "{reason}");
        }
        other => panic!("expected Waiting, got {other:?}"),
    }
    assert_eq!(
        by_name("scratch"),
        SimulatedOutcome::Lost {
            disk: "vol-local".into()
        }
    );
    assert_eq!(by_name("pinned"), SimulatedOutcome::Pinned);
}
