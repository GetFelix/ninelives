#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::json;

use super::*;

fn described() -> Described {
    Described {
        body: json!({"vcpus": 2, "memory_mib": 2048, "cloud_init": {"user": "ann"},
            "disks": [{"size_gib": 20, "image": "lib/debian-13", "boot": true},
                      {"volume": "pgdata", "serial": "pg"}],
            "nics": [{"network": "office"}]}),
        decision: 26,
        seen: 30,
    }
}

fn disks() -> Vec<Disk> {
    let disk = |volume: &str, serial: Option<&str>, boot| Disk {
        volume: volume.to_owned(),
        image: false,
        serial: serial.map(str::to_owned),
        bus: None,
        boot,
        read_only: false,
    };
    vec![
        disk("db-disk0", None, true),
        disk("pgdata", Some("pg"), false),
    ]
}

fn change(c: Change) -> Result<Request, String> {
    reconfigure("db", &described(), &disks(), &c)
}

#[test]
fn attaching_a_volume_sends_the_description_whole_with_one_disk_more() {
    let attach = Change::AttachVolume {
        volume: "logs".to_owned(),
        serial: Some("logs".to_owned()),
    };
    let request = change(attach).unwrap();
    assert_eq!(request.kind, "ninelives:vm/reconfigure@1");
    assert_eq!((request.key.as_str(), request.seen), ("db", Some(30)));
    // The new disk the create made is named by its volume now, and nothing
    // else of the description changes.
    assert_eq!(
        request.body,
        json!({"vcpus": 2, "memory_mib": 2048, "cloud_init": {"user": "ann"},
            "disks": [{"volume": "db-disk0", "boot": true},
                      {"volume": "pgdata", "serial": "pg"},
                      {"volume": "logs", "serial": "logs"}],
            "nics": [{"network": "office"}]})
    );
}

#[test]
fn detaching_a_volume_leaves_it_out() {
    let request = change(Change::DetachVolume("pgdata".to_owned())).unwrap();
    assert_eq!(
        request.body["disks"],
        json!([{"volume": "db-disk0", "boot": true}])
    );
}

#[test]
fn what_is_there_or_isnt_and_the_boot_disk_are_said() {
    let again = Change::AttachVolume {
        volume: "pgdata".to_owned(),
        serial: None,
    };
    assert!(change(again).unwrap_err().contains("already"));
    let none = change(Change::DetachVolume("logs".to_owned())).unwrap_err();
    assert!(none.contains("no disk on logs"), "{none}");
    let boot = change(Change::DetachVolume("db-disk0".to_owned())).unwrap_err();
    assert!(boot.contains("boot disk"), "{boot}");
    let twice = change(attach("office", None)).unwrap_err();
    assert!(twice.contains("already"), "{twice}");
    let no_card = change(Change::DetachNetwork("lab".to_owned())).unwrap_err();
    assert!(no_card.contains("no card on lab"), "{no_card}");
}

fn attach(network: &str, address: Option<&str>) -> Change {
    Change::AttachNetwork {
        network: network.to_owned(),
        address: address.map(|a| a.parse().unwrap()),
    }
}

#[test]
fn a_card_is_added_or_taken_out_by_its_network() {
    let request = change(attach("lab", None)).unwrap();
    assert_eq!(
        request.body["nics"],
        json!([{"network": "office"}, {"network": "lab"}])
    );
    // A fixed address, as vm-placement's body reads a card's
    // (plugins/vm-placement/src/body/tests.rs).
    let request = change(attach("lab", Some("10.20.0.40"))).unwrap();
    assert_eq!(
        request.body["nics"],
        json!([{"network": "office"}, {"network": "lab", "address": "10.20.0.40"}])
    );
    let request = change(Change::DetachNetwork("office".to_owned())).unwrap();
    assert!(request.body.get("nics").is_none());
    assert_eq!(
        request.body["disks"][1],
        json!({"volume": "pgdata", "serial": "pg"})
    );
}

#[test]
fn another_size_keeps_the_rest_and_names_disks_by_volume() {
    let size = Change::Size {
        vcpus: Some(4),
        memory_mib: None,
    };
    let request = change(size).unwrap();
    assert_eq!(request.seen, Some(30));
    assert_eq!(
        request.body,
        json!({"vcpus": 4, "memory_mib": 2048, "cloud_init": {"user": "ann"},
            "disks": [{"volume": "db-disk0", "boot": true},
                      {"volume": "pgdata", "serial": "pg"}],
            "nics": [{"network": "office"}]})
    );
    let memory = Change::Size {
        vcpus: Some(2),
        memory_mib: Some(8192),
    };
    assert_eq!(change(memory).unwrap().body["memory_mib"], 8192);
    // The size it has is no change.
    let same = Change::Size {
        vcpus: Some(2),
        memory_mib: Some(2048),
    };
    assert!(change(same).unwrap_err().contains("that size already"));
}

/// A VM that was imported and left off: a `reconfigure` with `start` is refused,
/// and one that forgets the bus leaves the guest without the driver it boots by.
#[test]
fn an_imported_vm_keeps_its_buses_and_loses_its_start() {
    let mut described = described();
    described.body["start"] = json!(false);
    described.body["firmware"] = json!("bios");
    let mut disks = disks();
    disks[0].bus = Some("sata".to_owned());
    let attach = Change::AttachVolume {
        volume: "logs".to_owned(),
        serial: None,
    };
    let body = reconfigure("db", &described, &disks, &attach).unwrap().body;
    assert_eq!(body.get("start"), None);
    assert_eq!(body["firmware"], "bios");
    assert_eq!(
        body["disks"][0],
        json!({"volume": "db-disk0", "boot": true, "bus": "sata"})
    );
}

#[test]
fn a_machine_and_a_spread_are_set_and_the_rest_kept() {
    let pin = Change::Place {
        machine: Some("pve-2".to_owned()),
        spread: None,
    };
    let request = change(pin).unwrap();
    assert_eq!(request.body["machine"], "pve-2");
    assert!(request.body.get("spread").is_none());
    assert_eq!(
        request.body["disks"][0],
        json!({"volume": "db-disk0", "boot": true})
    );
    let both = Change::Place {
        machine: Some("pve-2".to_owned()),
        spread: Some("db".to_owned()),
    };
    let request = change(both).unwrap();
    assert_eq!(
        (
            request.body["machine"].clone(),
            request.body["spread"].clone()
        ),
        (json!("pve-2"), json!("db"))
    );
    // What it says already is no change.
    let mut pinned = described();
    pinned.body["spread"] = json!("db");
    let same = Change::Place {
        machine: None,
        spread: Some("db".to_owned()),
    };
    let error = reconfigure("db", &pinned, &disks(), &same).unwrap_err();
    assert!(error.contains("says so already"), "{error}");
}

#[test]
fn by_volume_is_the_description_as_a_reconfigure_names_it() {
    assert_eq!(
        by_volume(&described(), &disks()).unwrap(),
        json!({"vcpus": 2, "memory_mib": 2048, "cloud_init": {"user": "ann"},
            "disks": [{"volume": "db-disk0", "boot": true},
                      {"volume": "pgdata", "serial": "pg"}],
            "nics": [{"network": "office"}]})
    );
}

#[test]
fn firewall_reconfigure_emits_optimistic_concurrency_request() {
    let base = described();
    let add = Change::Firewall {
        nic: NicSelector::Network("office".to_owned()),
        op: FirewallOp::AddRule(FirewallRuleSpec {
            direction: "ingress".to_owned(),
            action: "drop".to_owned(),
            protocol: "tcp".to_owned(),
            ports: Some("22".to_owned()),
            cidr: Some("10.0.0.0/8".to_owned()),
            comment: Some("block ssh".to_owned()),
        }),
    };
    let req = reconfigure_with_if("db", &base, &disks(), &add, Some(99)).unwrap();
    assert_eq!(req.kind, RECONFIGURE);
    assert_eq!(req.key, "db");
    assert_eq!(req.seen, Some(99));
    assert_eq!(req.body["nics"][0]["firewall"][0]["action"], json!("drop"));
    assert_eq!(req.body["nics"][0]["firewall"][0]["ports"], json!("22"));

    let mut with_rule = base.clone();
    with_rule.body = req.body;
    let sg = Change::Firewall {
        nic: NicSelector::Index(0),
        op: FirewallOp::AddGroup("web".to_owned()),
    };
    let req2 = reconfigure("db", &with_rule, &disks(), &sg).unwrap();
    assert_eq!(req2.seen, Some(base.seen));
    assert_eq!(req2.body["nics"][0]["security_groups"], json!(["web"]));

    let mut with_both = base.clone();
    with_both.body = req2.body;
    let cleared = reconfigure(
        "db",
        &with_both,
        &disks(),
        &Change::Firewall {
            nic: NicSelector::Index(0),
            op: FirewallOp::Clear { all_nics: false },
        },
    )
    .unwrap();
    assert!(cleared.body["nics"][0].get("firewall").is_none());
    assert!(cleared.body["nics"][0].get("security_groups").is_none());
}

#[test]
fn snapshot_copy_and_backup_requests_match_controller_schemas() {
    let snap = volume_snapshot_request("demo-os", "pre-upgrade").unwrap();
    assert_eq!(snap.kind, VOLUME_SNAPSHOT);
    assert_eq!(snap.key, "demo-os");
    assert_eq!(snap.body, json!({"name": "pre-upgrade"}));

    let rb = volume_rollback_request("demo-os", "pre-upgrade").unwrap();
    assert_eq!(rb.kind, VOLUME_ROLLBACK);
    assert_eq!(rb.body, json!({"name": "pre-upgrade"}));

    let del = volume_delete_snapshot_request("demo-os", "pre-upgrade").unwrap();
    assert_eq!(del.kind, VOLUME_DELETE_SNAPSHOT);

    let copy = vm_copy_request(
        "stage-1",
        "demo-vm",
        "demo-staging",
        1_800_000_000,
        Some(2),
        Some(1024),
    )
    .unwrap();
    assert_eq!(copy.kind, VM_COPY);
    assert_eq!(copy.key, "stage-1");
    assert_eq!(
        copy.body,
        json!({
            "ends": 1_800_000_000u64,
            "vms": {"demo-staging": {"of": "demo-vm", "vcpus": 2, "memory_mib": 1024}}
        })
    );

    let bnow = backup_now_request("demo-vm").unwrap();
    assert_eq!(bnow.kind, BACKUP_NOW);
    assert_eq!(bnow.key, "demo-vm");
    assert_eq!(bnow.body, json!({}));

    let bsched = backup_schedule_request("demo-vm", 86_400, 7, 7, 4, 0).unwrap();
    assert_eq!(bsched.kind, BACKUP_SCHEDULE);
    assert_eq!(
        bsched.body,
        json!({"every_s": 86_400, "keep": {"last": 7, "daily": 7, "weekly": 4, "monthly": 0}})
    );
    assert!(backup_schedule_request("demo-vm", 86_400, 0, 0, 0, 0).is_err());

    let bdis = backup_disable_request("demo-vm").unwrap();
    assert_eq!(bdis.body, json!({"off": true}));
}

#[test]
fn app_volume_and_network_requests_match_admission_schemas() {
    let stop = app_stop_request("repo").unwrap();
    assert_eq!(stop.kind, APP_STOP);
    assert_eq!(stop.key, "repo");
    assert_eq!(stop.body, json!({}));
    assert!(app_stop_request("Bad Name").is_err());

    let vol = volume_create_request(&CreateVolume {
        name: "pgdata".to_owned(),
        size_gib: 40,
        copies: 2,
        image: Some("system/postgres".to_owned()),
        from: None,
        machine: Some("compute-1".to_owned()),
        storage: None,
        lun: None,
    })
    .unwrap();
    assert_eq!(vol.kind, VOLUME_CREATE);
    assert_eq!(vol.key, "pgdata");
    assert_eq!(
        vol.body,
        json!({
            "size_gib": 40,
            "copies": 2,
            "image": "system/postgres",
            "on": {"machine": "compute-1"}
        })
    );
    let boxed = volume_create_request(&CreateVolume {
        name: "san-db".to_owned(),
        size_gib: 100,
        copies: 1,
        image: None,
        from: None,
        machine: None,
        storage: Some("san-prod".to_owned()),
        lun: Some(3),
    })
    .unwrap();
    assert_eq!(
        boxed.body,
        json!({
            "size_gib": 100,
            "storage": {"name": "san-prod", "lun": 3}
        })
    );
    assert!(
        volume_create_request(&CreateVolume {
            name: "bad".to_owned(),
            size_gib: 10,
            copies: 1,
            image: Some("system/a".to_owned()),
            from: Some("vol/snap".to_owned()),
            machine: None,
            storage: None,
            lun: None,
        })
        .is_err()
    );
    assert!(
        volume_create_request(&CreateVolume {
            name: "bad-lun".to_owned(),
            size_gib: 10,
            copies: 1,
            image: None,
            from: None,
            machine: None,
            storage: None,
            lun: Some(1),
        })
        .is_err()
    );
    assert!(
        volume_create_request(&CreateVolume {
            name: "bad-combo".to_owned(),
            size_gib: 10,
            copies: 1,
            image: None,
            from: None,
            machine: Some("worker-1".to_owned()),
            storage: Some("nas".to_owned()),
            lun: None,
        })
        .is_err()
    );

    let grow = volume_grow_request("pgdata", 80).unwrap();
    assert_eq!(grow.kind, VOLUME_GROW);
    assert_eq!(grow.body, json!({"size_gib": 80}));

    let vdel = volume_delete_request("pgdata").unwrap();
    assert_eq!(vdel.kind, VOLUME_DELETE);
    assert_eq!(vdel.body, json!({}));

    let net = network_create_request(&CreateNetwork {
        name: "app-net".to_owned(),
        kind: "private".to_owned(),
        subnet: "10.20.0.0/24".to_owned(),
        pool_first: "10.20.0.10".to_owned(),
        pool_last: "10.20.0.250".to_owned(),
        gateway: Some("10.20.0.1".to_owned()),
        dns: vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()],
        vlan: Some(100),
    })
    .unwrap();
    assert_eq!(net.kind, NETWORK_CREATE);
    assert_eq!(net.key, "app-net");
    assert_eq!(
        net.body,
        json!({
            "kind": "private",
            "subnet": "10.20.0.0/24",
            "pool": ["10.20.0.10", "10.20.0.250"],
            "gateway": "10.20.0.1",
            "dns": ["1.1.1.1", "8.8.8.8"],
            "vlan": 100
        })
    );
    // Gateway inside pool is rejected
    assert!(
        network_create_request(&CreateNetwork {
            name: "bad-net".to_owned(),
            kind: "private".to_owned(),
            subnet: "10.20.0.0/24".to_owned(),
            pool_first: "10.20.0.10".to_owned(),
            pool_last: "10.20.0.250".to_owned(),
            gateway: Some("10.20.0.50".to_owned()),
            dns: vec![],
            vlan: None,
        })
        .is_err()
    );
    // LAN with VLAN is rejected
    assert!(
        network_create_request(&CreateNetwork {
            name: "lan-net".to_owned(),
            kind: "lan".to_owned(),
            subnet: "192.168.1.0/24".to_owned(),
            pool_first: "192.168.1.100".to_owned(),
            pool_last: "192.168.1.200".to_owned(),
            gateway: Some("192.168.1.1".to_owned()),
            dns: vec![],
            vlan: Some(10),
        })
        .is_err()
    );

    let ndel = network_delete_request("app-net").unwrap();
    assert_eq!(ndel.kind, NETWORK_DELETE);
    assert_eq!(ndel.body, json!({}));
}

#[test]
fn import_request_builds_valid_create_with_provenance() {
    let spec = ImportVm {
        name: "shop".to_owned(),
        vcpus: 2,
        memory_mib: 2048,
        firmware: "bios".to_owned(),
        disks: vec![
            ImportDisk {
                size_gib: 32,
                image: Some("default/import-shop-0".to_owned()),
                bus: "scsi".to_owned(),
                boot: true,
            },
            ImportDisk {
                size_gib: 10,
                image: None,
                bus: "sata".to_owned(),
                boot: false,
            },
        ],
        nics: vec![
            ImportNic {
                network: "office".to_owned(),
                mac: Some("bc:24:11:0a:33:01".to_owned()),
                address: Some("192.0.2.14".parse().unwrap()),
            },
            ImportNic {
                network: "guests".to_owned(),
                mac: None,
                address: None,
            },
        ],
        from: ImportFrom {
            kind: "proxmox".to_owned(),
            id: Some("104".to_owned()),
            name: Some("shop".to_owned()),
            taken: Some(1_798_146_240),
            sha256: Some(format!("sha256:{}", "a".repeat(64))),
            file: Some("vzdump-qemu-104.vma.zst".to_owned()),
            differs: vec!["The processor is the machine's own".to_owned()],
            stays: vec!["The cloud-init settings".to_owned()],
        },
    };
    let req = import_request(&spec).unwrap();
    assert_eq!(req.kind, "ninelives:vm/create@1");
    assert_eq!(req.key, "shop");
    assert_eq!(req.body["firmware"], "bios");
    assert_eq!(req.body["start"], false);
    assert_eq!(
        req.body["disks"],
        json!([
            {"size_gib": 32, "image": "default/import-shop-0", "bus": "scsi", "boot": true},
            {"size_gib": 10, "bus": "sata"}
        ])
    );
    assert_eq!(
        req.body["nics"],
        json!([
            {"network": "office", "mac": "bc:24:11:0a:33:01", "address": "192.0.2.14"},
            {"network": "guests"}
        ])
    );
    assert_eq!(req.body["from"]["kind"], "proxmox");
    assert_eq!(req.body["from"]["id"], "104");
    assert_eq!(req.body["from"]["file"], "vzdump-qemu-104.vma.zst");

    // Validation catches invalid inputs.
    let mut bad = spec.clone();
    bad.firmware = "coreboot".to_owned();
    assert!(import_request(&bad).is_err());

    let mut bad = spec.clone();
    bad.disks[0].bus = "ide".to_owned();
    assert!(import_request(&bad).is_err());

    let mut bad = spec.clone();
    bad.from.kind = "hyperv".to_owned();
    assert!(import_request(&bad).is_err());

    let mut bad = spec;
    bad.disks.clear();
    assert!(import_request(&bad).is_err());

    // `by_volume` preserves `from` provenance and `firmware`.
    let mut desc = described();
    desc.body["from"] = req.body["from"].clone();
    desc.body["firmware"] = json!("bios");
    let body = by_volume(&desc, &disks()).unwrap();
    assert_eq!(body["from"], req.body["from"]);
    assert_eq!(body["firmware"], "bios");
}

#[test]
fn node_replace_request_validates_roles_quorum_and_storage() {
    let core_req = node_replace_request(&NodeReplaceSpec {
        id: "core-1".to_owned(),
        role: "core".to_owned(),
        reason: "compromised ssh key".to_owned(),
        mode: "compromised".to_owned(),
        force_compromised: false,
        keep_evidence: true,
        retire: false,
        quorum: Some(NodeReplaceQuorum {
            total_cores: 3,
            healthy_cores: 2,
        }),
        storage: None,
    })
    .unwrap();
    assert_eq!(core_req.kind, NODE_REPLACE);
    assert_eq!(core_req.key, "core-1");
    assert_eq!(core_req.body["role"], "core");
    assert_eq!(core_req.body["keep_evidence"], true);
    assert_eq!(core_req.body["quorum"]["total_cores"], 3);
    assert_eq!(core_req.body["quorum"]["healthy_cores"], 2);

    let storage_req = node_replace_request(&NodeReplaceSpec {
        id: "storage-2".to_owned(),
        role: "storage".to_owned(),
        reason: "nvme fault".to_owned(),
        mode: "failed".to_owned(),
        force_compromised: false,
        keep_evidence: false,
        retire: true,
        quorum: None,
        storage: Some(NodeReplaceStorage {
            sole_replica_volumes: Vec::new(),
            healthy_storage_peers: Some(2),
        }),
    })
    .unwrap();
    assert_eq!(storage_req.body["retire"], true);
    assert_eq!(storage_req.body["storage"]["healthy_storage_peers"], 2);

    // Core without quorum is rejected.
    assert!(
        node_replace_request(&NodeReplaceSpec {
            id: "core-1".to_owned(),
            role: "core".to_owned(),
            reason: "alert".to_owned(),
            mode: "compromised".to_owned(),
            force_compromised: false,
            keep_evidence: false,
            retire: false,
            quorum: None,
            storage: None,
        })
        .is_err()
    );

    // Failed mode cannot combine with force_compromised.
    assert!(
        node_replace_request(&NodeReplaceSpec {
            id: "worker-1".to_owned(),
            role: "worker".to_owned(),
            reason: "disk failed".to_owned(),
            mode: "failed".to_owned(),
            force_compromised: true,
            keep_evidence: false,
            retire: false,
            quorum: None,
            storage: None,
        })
        .is_err()
    );
}
