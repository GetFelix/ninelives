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

/// #341 piece 3: firmware, a disk's bus and a create's `start`; SATA's own
/// limits; a reconfigure has no `start`; a body without them writes none.
#[test]
fn firmware_bus_and_start() {
    let mut v = web();
    v["firmware"] = json!("bios");
    v["start"] = json!(false);
    v["disks"][0]["bus"] = json!("scsi");
    let ask = vm(&v).unwrap();
    assert_eq!(ask.firmware, FirmwareAsk::Bios);
    assert!(!ask.start);
    assert_eq!(ask.disks[0].bus, BusAsk::Scsi);
    assert_eq!(ask.disks[1].bus, BusAsk::Virtio);
    let plain = vm(&web()).unwrap();
    assert!(plain.start && plain.firmware == FirmwareAsk::Uefi);
    let written = plain.write();
    for field in ["firmware", "start"] {
        assert!(written.get(field).is_none(), "{written}");
    }
    assert!(written["disks"][0].get("bus").is_none(), "{written}");
    for (field, bad) in [("firmware", json!("coreboot")), ("start", json!("yes"))] {
        let mut b = web();
        b[field] = bad;
        assert!(vm(&b).is_err(), "{field}");
    }
    let mut b = web();
    b["disks"][0]["bus"] = json!("ide");
    assert!(vm(&b).is_err());
    // SATA: six at most, none read-only.
    let mut b = web();
    b["disks"] = json!([{"size_gib": 1, "boot": true, "bus": "sata"}, {"size_gib": 1, "bus": "sata", "read_only": true}]);
    assert!(matches!(vm(&b), Err(BodyError::Limit(_))));
    let sata: Vec<_> = (0..7)
        .map(|i| json!({"size_gib": 1, "boot": i == 0, "bus": "sata"}))
        .collect();
    let mut b = web();
    b["disks"] = json!(sata[..7]);
    b.as_object_mut().unwrap().remove("cloud_init");
    assert!(matches!(vm(&b), Err(BodyError::Limit(_))));
    b["disks"] = json!(sata[..6]);
    assert!(vm(&b).is_ok());
    // A reconfigure takes firmware and buses, never `start`.
    let mut r = web();
    r["firmware"] = json!("bios");
    assert!(reconfigure(&r).is_ok());
    r["start"] = json!(true);
    assert!(matches!(reconfigure(&r), Err(BodyError::Limit(_))));
}

/// #341: custom NIC MAC addresses and `from` import provenance.
#[test]
fn mac_and_from_provenance() {
    let mut v = web();
    v["firmware"] = json!("bios");
    v["start"] = json!(false);
    v["nics"] = json!([
        {"network": "prod", "mac": "bc:24:11:0a:33:01", "address": "10.20.0.40"},
        {"network": "lab", "mac": "08:00:27:4e:a1:0b"},
    ]);
    v["from"] = json!({
        "kind": "proxmox",
        "id": "104",
        "name": "shop",
        "taken": 1_798_146_240u64,
        "sha256": format!("sha256:{}", "a".repeat(64)),
        "file": "vzdump-qemu-104-2026_12_24-21_04_00.vma.zst",
        "differs": ["The processor is the machine's own, was kvm64"],
        "stays": ["The cloud-init settings"],
    });
    let ask = vm(&v).unwrap();
    assert_eq!(ask.nics[0].mac.as_deref(), Some("bc:24:11:0a:33:01"));
    assert_eq!(ask.nics[1].mac.as_deref(), Some("08:00:27:4e:a1:0b"));
    let from = ask.from.as_ref().unwrap();
    assert_eq!(from.kind, FromKind::Proxmox);
    assert_eq!(from.id.as_deref(), Some("104"));
    assert_eq!(from.name.as_deref(), Some("shop"));
    assert_eq!(from.taken, Some(1_798_146_240));
    assert_eq!(from.differs.len(), 1);
    assert_eq!(from.stays.len(), 1);

    // Round-trip through write() preserves `mac` and `from`, and omits empty note arrays.
    let written = ask.write();
    assert_eq!(written["nics"][0]["mac"], "bc:24:11:0a:33:01");
    assert_eq!(written["from"]["kind"], "proxmox");
    assert_eq!(vm(&written).unwrap(), ask);

    let mut minimal = web();
    minimal["from"] = json!({"kind": "ovf", "name": "shop"});
    let written_min = vm(&minimal).unwrap().write();
    assert!(written_min["from"].get("differs").is_none());
    assert!(written_min["from"].get("stays").is_none());

    // Duplicate MAC on the same VM is refused.
    let mut dup = web();
    dup["nics"] = json!([
        {"network": "prod", "mac": "bc:24:11:0a:33:01"},
        {"network": "lab", "mac": "bc:24:11:0a:33:01"},
    ]);
    assert!(matches!(vm(&dup), Err(BodyError::Limit(_))));

    // Invalid, zero, multicast, broadcast, or uppercase MACs are refused.
    for bad in [
        "",
        "bc:24:11:0a:33",
        "BC:24:11:0A:33:01",
        "00:00:00:00:00:00",
        "ff:ff:ff:ff:ff:ff",
        "01:00:5e:00:00:01",
        "gg:24:11:0a:33:01",
    ] {
        let mut b = web();
        b["nics"][0]["mac"] = json!(bad);
        assert!(matches!(vm(&b), Err(BodyError::Limit(_))), "{bad}");
    }

    // Invalid `from` provenance fields are refused.
    for bad_from in [
        json!({"kind": "hyperv"}),
        json!({"kind": "proxmox", "sha256": "abc"}),
        json!({"kind": "proxmox", "sha256": format!("sha256:{}", "A".repeat(64))}),
        json!({"kind": "proxmox", "file": "../escape.vma"}),
        json!({"kind": "proxmox", "file": "sub/dir.vma"}),
        json!({"kind": "proxmox", "name": "bad\nname"}),
        json!({"kind": "proxmox", "id": ""}),
        json!({"kind": "proxmox", "differs": [""]}),
        json!({"kind": "proxmox", "stays": vec!["x"; MAX_FROM_NOTES + 1]}),
    ] {
        let mut b = web();
        b["from"] = bad_from.clone();
        assert!(vm(&b).is_err(), "{bad_from}");
    }
}

#[test]
fn undo_metadata_is_validated_on_create_and_reconfigure() {
    let mut create = web();
    create["undo"] = json!({"to": 42});
    let parsed = vm(&create).unwrap();
    assert_eq!(parsed, vm(&web()).unwrap());
    assert_eq!(
        undo_meta(&create).unwrap(),
        Some(UndoMeta {
            to: Some(42),
            time: None,
        })
    );

    let mut change = web();
    change["undo"] = json!({"time": "2026-04-12T10:15:30Z"});
    let parsed = reconfigure(&change).unwrap();
    assert_eq!(parsed, reconfigure(&web()).unwrap());
    assert_eq!(
        undo_meta(&change).unwrap(),
        Some(UndoMeta {
            to: None,
            time: Some("2026-04-12T10:15:30Z".to_owned()),
        })
    );

    let mut both = web();
    both["undo"] = json!({"to": 17, "time": "2026-04-12T10:15:30Z"});
    assert!(reconfigure(&both).is_ok());

    for bad in [
        json!({}),
        json!("42"),
        json!({"to": -1}),
        json!({"time": ""}),
        json!({"time": "bad\ntime"}),
        json!({"to": 42, "extra": true}),
    ] {
        let mut b = web();
        b["undo"] = bad.clone();
        assert!(vm(&b).is_err(), "{bad}");
        assert!(reconfigure(&b).is_err(), "{bad}");
    }
}

#[test]
fn nic_firewall_rules_and_security_groups_validate_and_round_trip() {
    let mut body = web();
    body["nics"] = json!([{
        "network": "prod",
        "security_groups": ["web", "ssh"],
        "firewall": [
            {
                "direction": "ingress",
                "action": "allow",
                "protocol": "tcp",
                "ports": "8000-8080",
                "cidr": "10.20.0.0/16",
                "comment": "app traffic"
            },
            {
                "direction": "egress",
                "action": "drop",
                "protocol": "icmp",
                "cidr": "192.168.1.5/32"
            }
        ]
    }]);
    let ask = vm(&body).unwrap();
    assert_eq!(ask.nics[0].security_groups, vec!["web", "ssh"]);
    assert_eq!(ask.nics[0].firewall.len(), 2);
    assert_eq!(vm(&ask.write()).unwrap(), ask);

    // Default empty firewall fields are omitted in VmAsk::write().
    let plain = vm(&web()).unwrap();
    let written = plain.write();
    assert!(written["nics"][0].get("security_groups").is_none());
    assert!(written["nics"][0].get("firewall").is_none());

    // Invalid rules and limits are rejected.
    let bad_nics = [
        // Non-canonical CIDR (host bits set)
        json!([{"network": "prod", "firewall": [{"direction": "ingress", "action": "allow", "cidr": "10.20.0.5/24"}]}]),
        // Prefix > 32
        json!([{"network": "prod", "firewall": [{"direction": "ingress", "action": "allow", "cidr": "10.20.0.0/33"}]}]),
        // Port 0
        json!([{"network": "prod", "firewall": [{"direction": "ingress", "action": "allow", "protocol": "tcp", "ports": "0"}]}]),
        // Reversed port range
        json!([{"network": "prod", "firewall": [{"direction": "ingress", "action": "allow", "protocol": "udp", "ports": "9000-8000"}]}]),
        // Ports with icmp
        json!([{"network": "prod", "firewall": [{"direction": "ingress", "action": "allow", "protocol": "icmp", "ports": "80"}]}]),
        // Ports with default protocol (any)
        json!([{"network": "prod", "firewall": [{"direction": "ingress", "action": "drop", "ports": "443"}]}]),
        // Bad comment with quotes
        json!([{"network": "prod", "firewall": [{"direction": "ingress", "action": "drop", "comment": "bad \"quote\""}]}]),
        // Bad security group name
        json!([{"network": "prod", "security_groups": ["Web_Prod"]}]),
        // Duplicate security group
        json!([{"network": "prod", "security_groups": ["web", "web"]}]),
        // Unknown rule field
        json!([{"network": "prod", "firewall": [{"direction": "ingress", "action": "allow", "extra": 1}]}]),
    ];
    for nics in bad_nics {
        let mut b = web();
        b["nics"] = nics.clone();
        assert!(vm(&b).is_err(), "expected error for {nics}");
    }

    // Excessive rule count (> 64) rejected.
    let too_many_rules: Vec<_> = (0..=nl_vm_qemu::MAX_FIREWALL_RULES)
        .map(|_| json!({"direction": "ingress", "action": "drop"}))
        .collect();
    let mut b = web();
    b["nics"] = json!([{"network": "prod", "firewall": too_many_rules}]);
    assert!(matches!(vm(&b), Err(BodyError::Limit(_))));

    // Excessive security group count (> 16) rejected.
    let too_many_sgs: Vec<_> = (0..=nl_vm_qemu::MAX_SECURITY_GROUPS)
        .map(|i| format!("sg-{i}"))
        .collect();
    let mut b = web();
    b["nics"] = json!([{"network": "prod", "security_groups": too_many_sgs}]);
    assert!(matches!(vm(&b), Err(BodyError::Limit(_))));
}
