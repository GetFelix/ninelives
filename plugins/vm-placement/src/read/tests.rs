#![allow(clippy::unwrap_used)]

use serde_json::json;

use super::*;
use crate::Placement;

fn bytes(resource: &str, epoch: u64, status: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"format": 1, "value": {"resource": resource, "observed": {
        "status": status, "acted_on": 3, "epoch": epoch, "host": "pve-2"}}}),
    )
    .unwrap()
}

#[test]
fn a_vm_and_a_volume_from_their_events() {
    let vm = event(&bytes(
        "vm-qemu.vm.web-1",
        4,
        json!({"state": "stopped", "here": false}),
    ))
    .unwrap();
    assert_eq!(
        input(&vm),
        Some(Input::Vm {
            host: "pve-2".to_owned(),
            name: "web-1".to_owned(),
            here: false,
            why: None,
            guest_off: false,
        })
    );
    // Its guest powered itself off.
    let off = event(&bytes(
        "vm-qemu.vm.web-1",
        4,
        json!({"state": "stopped", "here": true, "by": "guest"}),
    ))
    .unwrap();
    assert!(matches!(
        input(&off),
        Some(Input::Vm {
            guest_off: true,
            ..
        })
    ));
    // A status that does not say whether anything is here says nothing.
    let old = event(&bytes("vm-qemu.vm.web-1", 4, json!({"state": "stopped"}))).unwrap();
    assert_eq!(input(&old), None);
    let vol = event(&bytes(
        "storage-local.volume.v1a-d0",
        2,
        json!({"state": "present", "length": 8192, "owner": "web-1", "attached": null, "hosts": ["pve-2"]}),
    ))
    .unwrap();
    assert!(matches!(
        input(&vol),
        Some(Input::Volume {
            length: Some(8192),
            owner: Some(ref o),
            ref has,
            ..
        }) if o == "web-1" && *has == Has::default()
    ));
    let bytes_of = |more: serde_json::Value| bytes("storage-local.volume.v1a-d0", 2, more);
    let full = bytes_of(json!({"state": "present", "length": 8192, "owner": "web-1",
        "attached": 5, "snapshots": ["snap-3", "b-7-0"], "rolled": 12, "hosts": ["pve-2"]}));
    let Some(Input::Volume { has, .. }) = input(&event(&full).unwrap()) else {
        panic!("not a volume");
    };
    assert!(has.open);
    assert_eq!(has.snapshots, ["snap-3", "b-7-0"]);
    assert_eq!(has.rolled, 12);
    // Why it isn't as it was asked to be, on one line and not too long.
    let why = "no\nroom".to_owned() + &"x".repeat(900);
    for (key, status) in [
        ("vm-qemu.vm.web-1", json!({"here": true, "why": why})),
        (
            "storage-local.volume.v1a-d0",
            json!({"state": "absent", "why": why}),
        ),
    ] {
        let said = input(&event(&bytes(key, 2, status)).unwrap());
        let Some(Input::Vm { why, .. } | Input::Volume { why, .. }) = said else {
            panic!("{said:?}");
        };
        let why = why.unwrap();
        assert!(why.starts_with("no room") && why.len() == MAX_WHY, "{why}");
    }
    let input_of = |state: &str| {
        let bytes = bytes(
            "storage-local.volume.v1a-d0",
            2,
            json!({"state": state, "hosts": ["pve-2"]}),
        );
        input(&event(&bytes).unwrap())
    };
    assert!(matches!(
        input_of("deleted"),
        Some(Input::Volume { length: None, .. })
    ));
    // Not there, and its delete hasn't been taken: too short for any VM.
    for state in ["absent", "lost"] {
        assert!(matches!(
            input_of(state),
            Some(Input::Volume {
                length: Some(0),
                why,
                ..
            }) if why.is_some() == (state == "lost")
        ));
    }
    assert_eq!(
        input(&event(&bytes("net-bridge.port.x", 1, json!({}))).unwrap()),
        None
    );
    assert!(event(br#"{"format":2,"value":{}}"#).is_err());
}

/// A cluster of one machine, `pve-2`, with the VM `web-1` placed on it.
fn placed() -> Placement {
    let mut p = Placement::new();
    p.step(Input::Machine {
        host: "pve-2".to_owned(),
        facts: Some(crate::Machine {
            vcpus: 16,
            memory_mib: 8192,
            pool_bytes: 500 << 30,
            plugins: crate::pick::PLUGINS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            ..Default::default()
        }),
    });
    let body = json!({"vcpus": 2, "memory_mib": 2048, "disks": [{"size_gib": 1, "boot": true}]});
    p.step(Input::Decision {
        by: "ann".to_owned(),
        cause: crate::Cause {
            stream: "wl.admission.out".to_owned(),
            offset: 1,
            request: 1,
        },
        of: crate::Of::Vm,
        name: "web-1".to_owned(),
        action: crate::placement::action("ninelives:vm/create@1", &body).unwrap(),
    });
    assert_eq!(p.host_of("web-1"), Some("pve-2"));
    p
}

const DISK: &str = "storage-local.volume.v1-d0";

/// One event, stepped.
fn observed(p: &mut Placement, resource: &str, epoch: u64, status: serde_json::Value) {
    p.observed(&event(&bytes(resource, epoch, status)).unwrap());
}

#[test]
fn an_event_from_an_older_claim_is_passed_over() {
    let mut p = placed();
    let here = json!({"state": "present", "length": 4096});
    observed(&mut p, DISK, 5, here.clone());
    // An older epoch's gone does not undo the newer present.
    observed(&mut p, DISK, 4, json!({"state": "deleted"}));
    assert_eq!(p.epoch_of("pve-2", DISK), Some(5));
    assert_eq!(p.length_of("pve-2", "v1-d0"), Some(4096));
    // Another machine under its name starts anew.
    p.forget_epochs("pve-2", "vm-qemu");
    assert_eq!(p.epoch_of("pve-2", DISK), Some(5));
    p.forget_epochs("pve-2", "storage-local");
    observed(&mut p, DISK, 1, here);
    assert_eq!(p.epoch_of("pve-2", DISK), Some(1));
}

#[test]
fn a_machine_speaks_for_what_is_on_it_only() {
    let mut p = placed();
    let here = json!({"state": "present", "length": 4096});
    // pve-1 says that pve-2's disk is on it, at an epoch nothing could follow.
    let mut other = event(&bytes(DISK, u64::MAX, here.clone())).unwrap();
    other.host = "pve-1".to_owned();
    p.observed(&other);
    assert_eq!(p.epoch_of("pve-1", DISK), None);
    // Or that pve-2's VM is.
    let mut other = event(&bytes("vm-qemu.vm.web-1", u64::MAX, json!({"here": true}))).unwrap();
    other.host = "pve-1".to_owned();
    p.observed(&other);
    assert_eq!(p.epoch_of("pve-2", "vm-qemu.vm.web-1"), Some(0));
    // Nor is anything kept of a volume nobody asked for.
    observed(&mut p, "storage-local.volume.x", 9, here.clone());
    assert_eq!(p.epoch_of("pve-2", "storage-local.volume.x"), None);
    observed(&mut p, DISK, 5, here);
    assert_eq!(p.length_of("pve-2", "v1-d0"), Some(4096));
}
