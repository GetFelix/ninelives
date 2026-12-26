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
    // A disk is new or names a volume, never both or neither, and a volume
    // is named once.
    for disks in [
        json!([{"size_gib": 1, "volume": "pgdata", "boot": true}]),
        json!([{"boot": true}]),
        json!([{"volume": "pgdata", "image": "library/debian", "boot": true}]),
        json!([{"volume": "PG", "boot": true}]),
        json!([{"size_gib": 1, "boot": true}, {"volume": "pg"}, {"volume": "pg"}]),
        json!([{"size_gib": 1, "name": "pg", "boot": true}, {"volume": "pg"}]),
        json!([{"size_gib": 1, "boot": true, "serial": "cloud_init"}]),
    ] {
        assert!(
            matches!(
                with(&|v| v["disks"] = disks.clone()),
                Err(BodyError::Limit(_))
            ),
            "{disks}"
        );
    }
    assert!(matches!(
        with(&|v| v["disks"][0]["image"] = json!("debian")),
        Err(BodyError::Limit(_))
    ));
    assert!(matches!(
        with(&|v| v["nics"][0]["network"] = json!("Prod")),
        Err(BodyError::Limit(_))
    ));
    // A fixed address is one card's, and is one.
    let two = |a: &str, b: &str| {
        with(&|v| {
            v["nics"] = json!([{"network": "prod", "address": "10.20.0.40"},
                {"network": a, "address": b}, {"network": "prod"}, {"network": "prod"}]);
        })
    };
    assert!(two("prod", "10.20.0.41").is_ok());
    assert!(two("lab", "10.20.0.40").is_ok());
    assert!(matches!(
        two("prod", "10.20.0.40"),
        Err(BodyError::Limit(_))
    ));
    for bad in ["10.20.0", "10.20.0.40/24", "", "fd00::1"] {
        assert!(
            matches!(two("prod", bad), Err(BodyError::Shape(_))),
            "{bad}"
        );
    }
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

#[test]
fn volume_bodies() {
    let v = volume(&json!({"size_gib": 100, "on": {"machine": "pve-2"}})).unwrap();
    assert_eq!((v.size_gib, v.copies), (100, 1));
    assert_eq!(v.on.unwrap().machine.as_deref(), Some("pve-2"));
    assert!(volume(&json!({"size_gib": 0})).is_err());
    assert!(volume(&json!({"size_gib": 1, "copies": 3})).is_err());
    assert!(volume(&json!({"size_gib": 1, "image": "debian"})).is_err());
    assert!(volume(&json!({"size_gib": 1, "host": "pve-2"})).is_err());
    assert_eq!(grow(&json!({"size_gib": 200})).unwrap().size_gib, 200);
    assert!(grow(&json!({})).is_err());
    assert!(empty(&json!({})).is_ok());
    assert!(volume_name_ok(&"a".repeat(64)) && !volume_name_ok(&"a".repeat(65)));
    assert!(!volume_name_ok("") && !volume_name_ok("pg_data"));
    // A disk that names a volume adds nothing to what the VM needs.
    let ask = vm(&json!({"vcpus": 1, "memory_mib": 512,
        "disks": [{"size_gib": 2, "boot": true}, {"volume": "pgdata", "serial": "pg"}]}))
    .unwrap();
    assert_eq!(ask.need().pool_bytes, (2 << 30) + crate::VARS_BYTES);
}

/// The disks of two VMs whose long names begin alike still get names that a
/// path takes. Which are free is for the controller to look up.
#[test]
fn a_disks_default_name_fits_whatever_the_vms_is() {
    assert_eq!(default_name("web-1", 0), "web-1-disk0");
    let long = "a".repeat(64);
    for (vm, n) in [
        ("a", 0),
        (&long[..58], 0),
        (&long, 0),
        (&long, 12),
        (&long, 5000),
    ] {
        let name = default_name(vm, n);
        assert!(volume_name_ok(&name), "{name}");
        assert!(name.ends_with(&format!("-disk{n}")));
    }
    assert_eq!(default_name(&long[..58], 7).len(), 64);
}

#[test]
fn a_body_that_puts_a_vm_back_reads_as_the_same_without_saying_so() {
    let mut back = web();
    back["undo"] = json!({"to": 4711});
    assert_eq!(vm(&back), vm(&web()));
    for bad in [
        json!({}),
        json!({"to": "4711"}),
        json!({"to": -1}),
        json!({"to": 1, "why": "x"}),
        json!(4711),
        json!(null),
    ] {
        back["undo"] = bad.clone();
        assert!(matches!(vm(&back), Err(BodyError::Shape(_))), "{bad}");
    }
    // Only what a description is put back by has one.
    assert!(stop(&json!({"how": "clean", "undo": {"to": 1}})).is_err());
}
