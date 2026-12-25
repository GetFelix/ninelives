#![allow(clippy::unwrap_used)]

use serde_json::json;

use super::*;

fn web() -> serde_json::Value {
    json!({"vcpus": 2, "memory_mib": 2048,
           "disks": [{"size_gib": 20, "boot": true, "image": "library/debian-13"}, {"size_gib": 100}],
           "nics": [{"network": "prod"}],
           "cloud_init": {"user": "ops", "ssh_keys": ["ssh-ed25519 AAAA ops"]},
           "on": ["ssd"]})
}

#[test]
fn a_create_reads_and_says_what_it_needs() {
    let ask = vm(&web()).unwrap();
    assert_eq!(ask.disks.len(), 2);
    assert_eq!(ask.on.len(), 1);
    let need = ask.need();
    assert_eq!((need.vcpus, need.memory_mib), (2, 2048));
    assert_eq!(need.pool_bytes, (120 << 30) + crate::VARS_BYTES);
}

#[test]
fn vm_qemus_limits_and_unknown_fields_are_refused() {
    let with = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = web();
        f(&mut v);
        vm(&v)
    };
    assert!(matches!(
        with(&|v| v["vcpus"] = json!(65)),
        Err(BodyError::Limit(_))
    ));
    assert!(matches!(
        with(&|v| v["memory_mib"] = json!(129)),
        Err(BodyError::Limit(_))
    ));
    assert!(matches!(
        with(&|v| v["disks"][1]["boot"] = json!(true)),
        Err(BodyError::Limit(_))
    ));
    assert!(matches!(
        with(&|v| v["disks"][0]["size_gib"] = json!(0)),
        Err(BodyError::Limit(_))
    ));
    assert!(matches!(
        with(&|v| v["disks"][0]["image"] = json!("debian")),
        Err(BodyError::Limit(_))
    ));
    assert!(matches!(
        with(&|v| v["nics"][0]["network"] = json!("Prod")),
        Err(BodyError::Limit(_))
    ));
    // The seed takes a disk's place.
    assert!(matches!(
        with(
            &|v| v["disks"] = json!([{"size_gib": 1, "boot": true}, {"size_gib": 1}, {"size_gib": 1},
            {"size_gib": 1}, {"size_gib": 1}, {"size_gib": 1}, {"size_gib": 1}, {"size_gib": 1}])
        ),
        Err(BodyError::Limit(_))
    ));
    // What the controller picks is never in a body.
    assert!(matches!(
        with(&|v| v["nics"][0]["vlan"] = json!(120)),
        Err(BodyError::Shape(_))
    ));
    assert!(matches!(
        with(&|v| v["host"] = json!("pve-2")),
        Err(BodyError::Shape(_))
    ));
    assert!(matches!(
        with(&|v| v["cloud_init"]["networks"] = json!([{"dhcp": true}])),
        Err(BodyError::Shape(_))
    ));
}

#[test]
fn stop_delete_and_start_bodies() {
    assert_eq!(
        stop(&json!({"how": "forced", "within_s": 30})).unwrap().how,
        How::Forced
    );
    assert!(stop(&json!({"how": "now"})).is_err());
    assert_eq!(
        delete(&json!({"volumes": "keep"})).unwrap().volumes,
        Volumes::Keep
    );
    assert!(delete(&json!({})).is_err());
    assert!(start(&json!({})).is_ok());
    assert!(start(&json!({"at": 1})).is_err());
}
