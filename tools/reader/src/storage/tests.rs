#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{Addressed, OutputHeader, encode_addressed};
use serde_json::json;

use super::*;
use crate::testing::{MemLog, claim, run};

#[test]
fn the_boxes_that_are_there() {
    let mut log = MemLog::default();
    let mut at = 0;
    let mut put = |payload: Vec<u8>| {
        log.put("wl.vm-placement.out", at, payload);
        at += 1;
    };
    let out = |name: &str, key: &str, value: &[u8]| {
        let header = OutputHeader {
            input_offset: 1,
            index: 0,
        };
        let addressed = Addressed {
            name,
            key: Some(key.as_bytes()),
            payload: value,
        };
        encode_addressed(header, 2, addressed).unwrap()
    };
    let nas = json!({"format": 1, "kind": "nfs", "address": "10.0.0.5", "path": "/vms"});
    let nas = nas.to_string();
    put(claim(2, None, "node-a"));
    put(out("out", "storage/old", nas.as_bytes()));
    put(out("out", "storage/nas", nas.as_bytes()));
    put(out("out", "volume/nas", b"{}"));
    put(out("answers", "storage/x", nas.as_bytes()));
    put(out("out", "storage/later", br#"{"format":2}"#));
    put(out("out", "storage/old", b""));
    let found = run(Boxes::read(&log)).unwrap();
    assert!(found.whole);
    assert_eq!(found.boxes.keys().collect::<Vec<_>>(), ["nas"]);
    let nas = found.boxes.get("nas").unwrap();
    assert_eq!(nas.get("path"), Some(&json!("/vms")));
}

#[test]
fn decodes_nfs_iscsi_and_ceph_storage_boxes() {
    let mut found = Boxes {
        whole: true,
        ..Boxes::default()
    };
    found.boxes.insert(
        "nas".to_owned(),
        json!({
            "format": 1,
            "kind": "nfs",
            "address": "10.0.0.5",
            "path": "/volume1/vms",
            "user": 1000,
            "group": 100,
            "owner": "ann",
            "made": 12
        }),
    );
    found.boxes.insert(
        "san".to_owned(),
        json!({
            "format": 1,
            "kind": "iscsi",
            "address": "10.0.0.6",
            "port": 3261,
            "target": "iqn.2026-12.org.example:vms",
            "initiator": "iqn.2026-12.io.github.getfelix:lab",
            "user": "nl",
            "credential": "san-login",
            "owner": "ben",
            "made": 14
        }),
    );
    found.boxes.insert(
        "ceph-prod".to_owned(),
        json!({
            "format": 1,
            "kind": "ceph",
            "monitors": ["10.10.0.11:3300"],
            "osd_cidrs": ["10.10.0.0/24"],
            "osd_ports": {"min": 6800, "max": 7300},
            "pool": "vms",
            "rados_namespace": "prod",
            "user": "nl-vms",
            "credential": "ceph-vms",
            "encryption": "secure",
            "owner": "ann",
            "made": 18
        }),
    );

    let parsed = found.parsed();
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].name, "ceph-prod");
    assert!(matches!(
        &parsed[0].kind,
        StorageKind::Ceph {
            pool,
            rados_namespace: Some(ns),
            osd_ports: Some((6800, 7300)),
            ..
        } if pool == "vms" && ns == "prod"
    ));
    assert_eq!(parsed[1].name, "nas");
    assert!(matches!(
        &parsed[1].kind,
        StorageKind::Nfs {
            address,
            path,
            user: 1000,
            group: 100
        } if address == "10.0.0.5" && path == "/volume1/vms"
    ));
    assert_eq!(parsed[2].name, "san");
    assert!(matches!(
        &parsed[2].kind,
        StorageKind::Iscsi {
            address,
            port: 3261,
            target,
            initiator: Some(init),
            user: Some(user),
            credential: Some(cred),
        } if address == "10.0.0.6"
            && target == "iqn.2026-12.org.example:vms"
            && init == "iqn.2026-12.io.github.getfelix:lab"
            && user == "nl"
            && cred == "san-login"
    ));
}
