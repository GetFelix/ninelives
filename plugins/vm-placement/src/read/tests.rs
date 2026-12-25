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
            here: false
        })
    );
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
            ..
        })
    ));
    let gone = event(&bytes(
        "storage-local.volume.v1a-d0",
        2,
        json!({"state": "deleted", "hosts": ["pve-2"]}),
    ))
    .unwrap();
    assert!(matches!(
        input(&gone),
        Some(Input::Volume { length: None, .. })
    ));
    assert_eq!(
        input(&event(&bytes("net-bridge.port.x", 1, json!({}))).unwrap()),
        None
    );
    assert!(event(br#"{"format":2,"value":{}}"#).is_err());
}

#[test]
fn an_event_from_an_older_claim_is_passed_over() {
    let mut p = Placement::new();
    // Nothing the controller knows of: read, and nothing out.
    assert!(
        p.observed(&bytes(
            "storage-local.volume.v1-d0",
            5,
            json!({"state": "present", "length": 4096})
        ))
        .is_empty()
    );
    assert!(p.observed(b"not json").is_empty());
    // An older epoch's gone does not undo the newer present.
    p.observed(&bytes(
        "storage-local.volume.v1-d0",
        4,
        json!({"state": "deleted"}),
    ));
    assert_eq!(p.epochs_of("storage-local.volume.v1-d0"), Some(5));
    assert!(p.volume_length("pve-2", "v1-d0") == Some(4096));
}
