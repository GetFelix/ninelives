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
        group: None,
        priority: Priority::Normal,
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
        vec![(
            "vm1".into(),
            Report::Moving {
                to: "b".into(),
                beside: false,
            }
        )]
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
        group: None,
        priority: Priority::Normal,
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
        group: None,
        priority: Priority::Normal,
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
        group: None,
        priority: Priority::Normal,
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
        group: None,
        priority: Priority::Normal,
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
            (
                "vm1".into(),
                Report::Moving {
                    to: "b".into(),
                    beside: false,
                }
            ),
            (
                "vm2".into(),
                Report::Moving {
                    to: "b".into(),
                    beside: false,
                }
            ),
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
        group: None,
        priority: Priority::Normal,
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

#[test]
fn a_deleted_vm_is_not_started_again_and_frees_its_room() {
    let mut s = three(true);
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    assert!(s.step(Input::Deleted { vm: "vm1".into() }).is_empty());
    assert!(s.step(Input::Tick { at: 1000 }).is_empty());

    // Deleted while its port was moving: nothing starts once it has.
    let mut s = three(true);
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    assert!(!s.step(Input::Tick { at: 200 }).is_empty());
    s.step(Input::Deleted { vm: "vm1".into() });
    let moved = Input::PortMoved {
        vm: "vm1".into(),
        machine: "b".into(),
    };
    assert!(s.step(moved).is_empty());
    assert_eq!(
        s.used().get("b").copied().unwrap_or_default(),
        Need::default()
    );
}

#[test]
fn a_vm_lost_with_its_machine_is_judged_again_the_next_time() {
    let mut s = three(false);
    let lose = |s: &mut Step, at| {
        s.step(Input::Lease {
            machine: "a".into(),
            held: false,
            at,
        });
        s.step(Input::Tick { at: at + GRACE_S })
    };
    let lost = vec![("vm1".to_owned(), Report::Lost { disk: "d1".into() })];
    assert_eq!(reports(&lose(&mut s, 100)), lost);
    s.step(Input::Lease {
        machine: "a".into(),
        held: true,
        at: 200,
    });
    assert_eq!(reports(&lose(&mut s, 300)), lost);
}

#[test]
fn a_placement_older_than_the_move_is_passed_over() {
    let mut s = three(true);
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    s.step(Input::Tick { at: 200 });
    // A change while the port moves: the move goes on.
    s.step(Input::Placed {
        vm: "vm1".into(),
        machine: "a".into(),
        start: 3,
        need: NEED,
        disks: vec!["d1".into()],
        grace_s: Some(30),
        group: None,
        priority: Priority::Normal,
    });
    let out = s.step(Input::PortMoved {
        vm: "vm1".into(),
        machine: "b".into(),
    });
    assert!(matches!(&out[0], Output::Start { start: 4, .. }));
    // Written before placement saw the move: still start 3 on a.
    s.step(Input::Placed {
        vm: "vm1".into(),
        machine: "a".into(),
        start: 3,
        need: NEED,
        disks: vec!["d1".into()],
        grace_s: None,
        group: None,
        priority: Priority::Normal,
    });
    assert!(s.step(Input::Tick { at: 1000 }).is_empty());
}

#[test]
fn a_changed_vm_keeps_its_turn() {
    let mut s = three(true);
    for (id, vm) in [("d2", "vm2"), ("d3", "vm3")] {
        s.step(Input::Volume {
            id: id.into(),
            hosts: set(&["a", "b"]),
            fenced: true,
        });
        s.step(Input::Placed {
            vm: vm.into(),
            machine: "a".into(),
            start: 1,
            need: NEED,
            disks: vec![id.into()],
            grace_s: None,
            group: None,
            priority: Priority::Normal,
        });
    }
    // vm1 gets a longer grace; it was still made first.
    s.step(Input::Placed {
        vm: "vm1".into(),
        machine: "a".into(),
        start: 3,
        need: NEED,
        disks: vec!["d1".into()],
        grace_s: Some(70),
        group: None,
        priority: Priority::Normal,
    });
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    let order: Vec<String> = reports(&s.step(Input::Tick { at: 200 }))
        .into_iter()
        .map(|(vm, _)| vm)
        .collect();
    assert_eq!(order, ["vm1", "vm2", "vm3"]);
}

fn placed(s: &mut Step, vm: &str, machine: &str, memory_mib: u64, group: Option<&str>) {
    s.step(Input::Placed {
        vm: vm.into(),
        machine: machine.into(),
        start: 1,
        need: Need {
            vcpus: 1,
            memory_mib,
        },
        disks: Vec::new(),
        grace_s: None,
        group: group.map(str::to_owned),
        priority: Priority::Normal,
    });
}

fn lose(s: &mut Step, machine: &str) -> Vec<Output> {
    s.step(Input::Lease {
        machine: machine.into(),
        held: false,
        at: 100,
    });
    s.step(Input::Tick { at: 100 + GRACE_S })
}

/// A spread is a wish, weaker than staying up: a VM starts again apart from
/// its group where there is a machine for it, even one with less room, and
/// beside one where there is none, which its report says.
#[test]
fn a_spread_group_starts_again_apart_where_it_can() {
    let mut s = three(true);
    s.step(Input::Deleted { vm: "vm1".into() });
    placed(&mut s, "web1", "a", 1024, Some("ann/web"));
    placed(&mut s, "web2", "b", 1024, Some("ann/web"));
    // c has less room left than b.
    placed(&mut s, "big", "c", 1536, None);
    // Another owner's group of the same name is another group.
    placed(&mut s, "bobs", "c", 512, Some("bob/web"));
    let out = lose(&mut s, "a");
    assert_eq!(
        reports(&out),
        vec![(
            "web1".into(),
            Report::Moving {
                to: "c".into(),
                beside: false,
            }
        )]
    );
    let out = s.step(Input::PortMoved {
        vm: "web1".into(),
        machine: "c".into(),
    });
    assert_eq!(
        reports(&out),
        vec![(
            "web1".into(),
            Report::Moved {
                to: "c".into(),
                start: 2,
                beside: false,
            }
        )]
    );

    // Now b goes too: web2 has only c, where web1 is.
    let out = lose(&mut s, "b");
    assert_eq!(
        reports(&out),
        vec![(
            "web2".into(),
            Report::Moving {
                to: "c".into(),
                beside: true,
            }
        )]
    );
    let out = s.step(Input::PortMoved {
        vm: "web2".into(),
        machine: "c".into(),
    });
    assert!(matches!(
        &reports(&out)[0].1,
        Report::Moved { beside: true, .. }
    ));
}

/// Two of a group that lose their machine together go to different ones.
#[test]
fn a_group_that_moves_at_once_is_kept_apart() {
    let mut s = three(true);
    s.step(Input::Deleted { vm: "vm1".into() });
    placed(&mut s, "web1", "a", 1024, Some("ann/web"));
    placed(&mut s, "web2", "a", 1024, Some("ann/web"));
    let out = lose(&mut s, "a");
    let to: BTreeSet<String> = reports(&out)
        .into_iter()
        .map(|(_, r)| match r {
            Report::Moving { to, beside: false } => to,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(to, set(&["b", "c"]));
}

#[test]
fn a_moving_vm_moves_elsewhere_if_its_destination_is_lost() {
    // Two-copy volume (a, b): losing b before PortMoved puts vm1 in Waiting
    // after b's grace and releases the room reserved on b.
    let mut s = three(true);
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    let out = s.step(Input::Tick { at: 100 + GRACE_S });
    assert_eq!(
        reports(&out),
        vec![(
            "vm1".into(),
            Report::Moving {
                to: "b".into(),
                beside: false,
            }
        )]
    );
    assert_eq!(s.used().get("b").copied(), Some(NEED));
    s.step(Input::Lease {
        machine: "b".into(),
        held: false,
        at: 200,
    });
    assert!(
        s.step(Input::Tick {
            at: 200 + GRACE_S - 1
        })
        .is_empty()
    );
    let out = s.step(Input::Tick { at: 200 + GRACE_S });
    assert_eq!(reports(&out), vec![("vm1".into(), Report::Waiting)]);
    assert_eq!(s.used().get("b").copied(), None);

    // Three-copy volume (a, b, c): losing the first destination before
    // PortMoved retries onto c, ignores a late PortMoved for b, and starts
    // on c once c's PortMoved arrives.
    let mut s = three(true);
    s.step(Input::Volume {
        id: "d1".into(),
        hosts: set(&["a", "b", "c"]),
        fenced: true,
    });
    s.step(Input::Lease {
        machine: "a".into(),
        held: false,
        at: 100,
    });
    let out = s.step(Input::Tick { at: 100 + GRACE_S });
    assert_eq!(
        out[0],
        Output::MovePort {
            vm: "vm1".into(),
            from: "a".into(),
            to: "b".into(),
        }
    );
    s.step(Input::Lease {
        machine: "b".into(),
        held: false,
        at: 200,
    });
    assert!(
        s.step(Input::Tick {
            at: 200 + GRACE_S - 1
        })
        .is_empty()
    );
    let out = s.step(Input::Tick { at: 200 + GRACE_S });
    assert_eq!(
        out[0],
        Output::MovePort {
            vm: "vm1".into(),
            from: "a".into(),
            to: "c".into(),
        }
    );
    assert_eq!(
        reports(&out),
        vec![(
            "vm1".into(),
            Report::Moving {
                to: "c".into(),
                beside: false,
            }
        )]
    );
    assert_eq!(s.used().get("b").copied(), None);
    assert_eq!(s.used().get("c").copied(), Some(NEED));
    // Stale PortMoved from the lost destination is ignored.
    assert!(
        s.step(Input::PortMoved {
            vm: "vm1".into(),
            machine: "b".into(),
        })
        .is_empty()
    );
    let out = s.step(Input::PortMoved {
        vm: "vm1".into(),
        machine: "c".into(),
    });
    assert_eq!(
        out[0],
        Output::Start {
            vm: "vm1".into(),
            start: 4,
            machine: "c".into(),
        }
    );
    assert_eq!(
        reports(&out),
        vec![(
            "vm1".into(),
            Report::Moved {
                to: "c".into(),
                start: 4,
                beside: false,
            }
        )]
    );
}
