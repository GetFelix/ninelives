#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

const NEED: Need = Need {
    vcpus: 2,
    memory_mib: 2048,
};

/// Machines a, b, c with room for two VMs each, all with their leases; vm1
/// on a with one disk whose copies are on a and b.
fn three(fenced: bool) -> Step {
    let mut s = Step::default();
    for m in ["a", "b", "c"] {
        s.step(Input::Machine {
            name: m.into(),
            facts: Machine {
                vcpus: 4,
                memory_mib: 4096,
            },
        });
        s.step(Input::Lease {
            machine: m.into(),
            held: true,
            at: 0,
        });
    }
    s.step(Input::Volume {
        id: "d1".into(),
        hosts: set(&["a", "b"]),
        fenced,
    });
    s.step(Input::Placed {
        vm: "vm1".into(),
        machine: "a".into(),
        start: 3,
        need: NEED,
        disks: vec!["d1".into()],
        grace_s: None,
    });
    s
}

fn reports(out: &[Output]) -> Vec<(String, Report)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Report { vm, report } => Some((vm.clone(), report.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn a_vm_moves_to_its_disks_other_copy_after_the_grace_and_its_port() {
    let mut s = three(true);
    assert!(
        s.step(Input::Lease {
            machine: "a".into(),
            held: false,
            at: 100
        })
        .is_empty()
    );
    assert!(
        s.step(Input::Tick {
            at: 100 + GRACE_S - 1
        })
        .is_empty()
    );
    let out = s.step(Input::Tick { at: 100 + GRACE_S });
    // Only b holds a current copy; c has room but no copy.
    assert_eq!(
        out[0],
        Output::MovePort {
            vm: "vm1".into(),
            from: "a".into(),
            to: "b".into()
        }
    );
    assert_eq!(
        reports(&out),
        vec![("vm1".into(), Report::Moving { to: "b".into() })]
    );
    // Nothing starts until the port has moved; then a new, higher start.
    assert!(s.step(Input::Tick { at: 1000 }).is_empty());
    assert!(
        s.step(Input::PortMoved {
            vm: "vm1".into(),
            machine: "c".into()
        })
        .is_empty()
    );
    let out = s.step(Input::PortMoved {
        vm: "vm1".into(),
        machine: "b".into(),
    });
    assert_eq!(
        out[0],
        Output::Start {
            vm: "vm1".into(),
            start: 4,
            machine: "b".into()
        }
    );
    // a comes back: nothing is taken back to it.
    assert!(
        s.step(Input::Lease {
            machine: "a".into(),
            held: true,
            at: 2000
        })
        .is_empty()
    );
}

#[test]
fn a_machine_back_within_the_grace_keeps_its_vms() {
    let mut s = three(true);
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    s.step(Input::Lease {
        machine: "a".into(),
        held: true,
        at: 130,
    });
    assert!(s.step(Input::Tick { at: 100 + GRACE_S }).is_empty());
}

#[test]
fn a_disk_its_provider_cannot_fence_never_moves() {
    let mut s = three(false);
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    let out = s.step(Input::Tick { at: 200 });
    assert_eq!(
        reports(&out),
        vec![("vm1".into(), Report::Lost { disk: "d1".into() })]
    );
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::MovePort { .. } | Output::Start { .. }))
    );
    // Said once.
    assert!(s.step(Input::Tick { at: 300 }).is_empty());
}

#[test]
fn with_no_room_or_lease_where_the_copy_is_it_waits_then_moves() {
    let mut s = three(true);
    // b is full.
    s.step(Input::Placed {
        vm: "big".into(),
        machine: "b".into(),
        start: 1,
        need: Need {
            vcpus: 4,
            memory_mib: 4096,
        },
        disks: vec![],
        grace_s: None,
    });
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    let out = s.step(Input::Tick { at: 200 });
    assert_eq!(reports(&out), vec![("vm1".into(), Report::Waiting)]);
    assert!(s.step(Input::Tick { at: 300 }).is_empty());
    // b gets room when big moves elsewhere.
    s.step(Input::Placed {
        vm: "big".into(),
        machine: "c".into(),
        start: 2,
        need: Need {
            vcpus: 4,
            memory_mib: 4096,
        },
        disks: vec![],
        grace_s: None,
    });
    let out = s.step(Input::Tick { at: 400 });
    assert_eq!(
        out[0],
        Output::MovePort {
            vm: "vm1".into(),
            from: "a".into(),
            to: "b".into()
        }
    );
}

#[test]
fn vms_move_in_the_order_they_were_made_and_count_each_other() {
    let mut s = three(true);
    s.step(Input::Volume {
        id: "d2".into(),
        hosts: set(&["a", "b"]),
        fenced: true,
    });
    s.step(Input::Placed {
        vm: "vm2".into(),
        machine: "a".into(),
        start: 1,
        need: NEED,
        disks: vec!["d2".into()],
        grace_s: None,
    });
    s.step(Input::Volume {
        id: "d3".into(),
        hosts: set(&["a", "b"]),
        fenced: true,
    });
    s.step(Input::Placed {
        vm: "vm3".into(),
        machine: "a".into(),
        start: 1,
        need: NEED,
        disks: vec!["d3".into()],
        grace_s: None,
    });
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    let out = s.step(Input::Tick { at: 200 });
    // b has room for two: vm1 and vm2 move, vm3 waits.
    assert_eq!(
        reports(&out),
        vec![
            ("vm1".into(), Report::Moving { to: "b".into() }),
            ("vm2".into(), Report::Moving { to: "b".into() }),
            ("vm3".into(), Report::Waiting),
        ]
    );
}

#[test]
fn a_shorter_grace_and_a_refused_open() {
    let mut s = three(true);
    s.step(Input::Placed {
        vm: "vm1".into(),
        machine: "a".into(),
        start: 3,
        need: NEED,
        disks: vec!["d1".into()],
        grace_s: Some(5),
    });
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    assert!(!s.step(Input::Tick { at: 105 }).is_empty());
    s.step(Input::PortMoved {
        vm: "vm1".into(),
        machine: "b".into(),
    });
    let out = s.step(Input::OpenRefused { vm: "vm1".into() });
    assert_eq!(reports(&out), vec![("vm1".into(), Report::Refused)]);
    // A person decides: b losing its lease moves nothing.
    s.step(Input::Lease {
        machine: "b".into(),
        held: false,
        at: 200,
    });
    assert!(s.step(Input::Tick { at: 1000 }).is_empty());
}
