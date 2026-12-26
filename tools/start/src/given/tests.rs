#![allow(clippy::unwrap_used)]

use super::*;

/// The bodies are those `fx volume create` sends, as its tests in
/// tools/fx/src/typed/tests.rs hold them.
#[test]
fn a_volumes_request_has_what_was_given_and_nothing_else() {
    let request = volume_create("pgdata", 100, None, None, &[]);
    assert_eq!(request.kind, "ninelives:volume/create@1");
    assert_eq!((request.key.as_str(), request.seen), ("pgdata", None));
    assert_eq!(request.body, json!({"size_gib": 100}));
    let labels = ["ssd".to_owned(), "fast".to_owned()];
    let all = volume_create("pg", 8, Some("lib/debian-13"), Some("node-2"), &labels);
    assert_eq!(
        all.body,
        json!({"size_gib": 8, "image": "lib/debian-13",
            "on": {"machine": "node-2", "labels": ["ssd", "fast"]}})
    );
    let labelled = volume_create("pg", 1, None, None, &labels[..1]);
    assert_eq!(
        labelled.body,
        json!({"size_gib": 1, "on": {"labels": ["ssd"]}})
    );
}

fn lab() -> Network {
    Network {
        lan: false,
        subnet: cidr("--subnet", "10.20.0.0/24").unwrap(),
        pool: pool("--pool", "10.20.0.10-10.20.0.99").unwrap(),
        gateway: None,
        dns: Vec::new(),
        vlan: Some(3001),
    }
}

/// As the address controller reads them, and fx's tests hold them.
#[test]
fn a_networks_body_has_what_was_given_and_nothing_else() {
    assert_eq!(
        lab().body().unwrap(),
        json!({"kind": "private", "subnet": "10.20.0.0/24",
            "pool": ["10.20.0.10", "10.20.0.99"], "vlan": 3001})
    );
    let office = Network {
        lan: true,
        subnet: "192.168.1.0/24".to_owned(),
        pool: pool("--pool", "192.168.1.200-192.168.1.239").unwrap(),
        gateway: Some(address("--gateway", "192.168.1.1").unwrap()),
        dns: dns("--dns", &["192.168.1.1".to_owned()]).unwrap(),
        vlan: None,
    };
    assert_eq!(
        office.body().unwrap(),
        json!({"kind": "lan", "subnet": "192.168.1.0/24",
            "pool": ["192.168.1.200", "192.168.1.239"], "gateway": "192.168.1.1",
            "dns": ["192.168.1.1"]})
    );
    let tagged = Network { lan: true, ..lab() };
    assert!(tagged.body().unwrap_err().contains("a LAN has no VLAN"));
}

#[test]
fn a_start_and_a_stop_are_the_ones_admission_takes() {
    let (start, stop) = (vm_start("db"), vm_stop("db"));
    assert_eq!(start.kind, "ninelives:vm/start@1");
    assert_eq!((start.key.as_str(), start.seen), ("db", None));
    assert_eq!(start.body, json!({}));
    assert_eq!(stop.kind, "ninelives:vm/stop@1");
    assert_eq!((stop.key.as_str(), stop.seen), ("db", None));
    assert_eq!(stop.body, json!({"how": "clean"}));
}

#[test]
fn a_message_names_what_was_given() {
    assert_eq!(
        gib("--size", "0").unwrap_err(),
        "--size 0 is not 1 to 65536 GiB, such as 100GiB"
    );
    assert_eq!(
        gib("The size", "1\u{1b}").unwrap_err(),
        "The size 1\\x1b is not 1 to 65536 GiB, such as 100GiB"
    );
    assert_eq!(
        image("--image", "x").unwrap_err(),
        "--image is <namespace>/<id>, such as lib/debian-13"
    );
    assert_eq!(vlan("--vlan", "0").unwrap_err(), "--vlan is 1 to 4094");
    assert_eq!(
        pool("--pool", "10.0.0.1").unwrap_err(),
        "--pool is two addresses, <first>-<last>"
    );
    assert_eq!(
        cidr("--subnet", "10.0.0.0/31").unwrap_err(),
        "--subnet 10.0.0.0/31 is not a range of /8 to /30, such as 10.20.0.0/24"
    );
}

#[test]
fn sizes_names_and_addresses_are_held_to_what_the_controllers_take() {
    for ok in ["1", "100G", "100GiB", "65536"] {
        assert!(gib("--size", ok).is_ok(), "{ok}");
    }
    for bad in ["", "0", "01", "65537", "1TiB", "1 GiB", "-1", "1.5"] {
        assert!(gib("--size", bad).is_err(), "{bad}");
    }
    assert!(volume_name(&"a".repeat(64)).is_ok());
    assert!(volume_name(&"a".repeat(65)).is_err());
    assert!(network_name(&"a".repeat(32)).is_ok());
    for bad in ["", "-a", "a-", "A", &"a".repeat(33)] {
        assert!(network_name(bad).is_err(), "{bad}");
    }
    for bad in ["", "Db", "a b"] {
        assert!(volume_name(bad).is_err(), "{bad}");
        assert!(vm_name(bad).is_err(), "{bad}");
        assert!(machine_or_label(bad).is_err(), "{bad}");
    }
    for bad in ["", "vm_disk", &"a".repeat(21)] {
        assert!(serial("--serial", bad).is_err(), "{bad}");
    }
    let four = vec!["10.0.0.1".to_owned(); 4];
    assert!(dns("--dns", &four).is_err());
    assert!(dns("--dns", &four[..3]).is_ok());
}
