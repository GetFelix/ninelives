#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

fn id() -> VmId {
    VmId::new("vm-7f3c").unwrap()
}

const VM: &str = r#"{
  "format": 1,
  "power": "on",
  "spec": {
    "vcpus": 2,
    "memory_mib": 2048,
    "vars": "vm-7f3c-vars",
    "disks": [
      {"volume": "vm-7f3c-boot", "serial": "boot", "boot": true},
      {"volume": "vm-7f3c-data", "serial": "data", "read_only": true}
    ],
    "nics": [{"mac": "52:54:00:12:34:56", "vlan": 120}, {"mac": "52:54:00:12:34:57", "vlan": 4094}],
    "cloud_init": {
      "user": "ops",
      "ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIATbLI7LRLJ+3eCDhfuJaopp ops"],
      "host_name": "web-1",
      "networks": [
        {"address": "10.0.0.5/24", "gateway": "10.0.0.1", "dns": ["10.0.0.2"]},
        {"dhcp": true}
      ]
    }
  }
}"#;

#[test]
fn a_vm_entry() {
    let d = vm_desired(&id(), 7, VM.as_bytes()).unwrap();
    assert_eq!((d.version, d.power), (7, Power::On));
    assert_eq!(d.spec.id, id());
    assert_eq!(d.spec.disks.len(), 2);
    assert!(d.spec.disks[1].read_only && !d.spec.disks[1].boot);
    assert_eq!(
        (d.spec.firmware.vars(), &d.spec.disks[1].source),
        (Some("vm-7f3c-vars"), &Source::Volume("vm-7f3c-data".into()))
    );
    assert_eq!(d.spec.nics[1].mac.to_string(), "52:54:00:12:34:57");
    assert_eq!(
        (d.spec.nics[0].vlan, d.spec.nics[1].vlan),
        (Some(120), Some(4094))
    );
    let c = d.spec.cloud_init.unwrap();
    assert_eq!(
        c.networks,
        [
            Addressing::Static {
                address: Ipv4Addr::new(10, 0, 0, 5),
                prefix: 24,
                gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
                dns: vec![Ipv4Addr::new(10, 0, 0, 2)],
            },
            Addressing::Dhcp
        ]
    );
    let off = r#"{"format":1,"power":"off","spec":{"vcpus":1,"memory_mib":128,"vars":"v","disks":[{"volume":"b","serial":"b","boot":true}]}}"#;
    let d = vm_desired(&id(), 1, off.as_bytes()).unwrap();
    assert_eq!(d.power, Power::Off);
    assert!(d.spec.nics.is_empty() && d.spec.cloud_init.is_none());
    // A stop with nothing asked is the default: the power button and the
    // driver's own time.
    assert_eq!(d.stop, nl_vm_qemu::Stop::default());
}

/// vm/stop@1's `how` and `within_s`, which vm-placement writes only when
/// the stop asked for one of them; an hour at most.
#[test]
fn a_stops_way_and_time() {
    let base: serde_json::Value = serde_json::from_str(VM).unwrap();
    let read = |stop: serde_json::Value| {
        let mut v = base.clone();
        v["power"] = "off".into();
        v["stop"] = stop;
        vm_desired(&id(), 1, v.to_string().as_bytes())
    };
    let forced = read(serde_json::json!({"how": "forced"})).unwrap().stop;
    assert!(forced.forced && forced.within_ms.is_none());
    let within = read(serde_json::json!({"how": "clean", "within_s": 30}))
        .unwrap()
        .stop;
    assert_eq!(
        within,
        nl_vm_qemu::Stop {
            forced: false,
            within_ms: Some(30_000)
        }
    );
    assert!(read(serde_json::json!({"how": "clean", "within_s": 3600})).is_ok());
    for bad in [
        serde_json::json!({"how": "clean", "within_s": 3601}),
        serde_json::json!({"how": "gentle"}),
        serde_json::json!({"within_s": 5}),
        serde_json::json!({"how": "forced", "now": true}),
    ] {
        assert!(read(bad.clone()).is_err(), "{bad}");
    }
}

/// An entry from before there was a choice reads as it did, so no VM restarts
/// for it, and saying the same in words is the same spec.
#[test]
fn firmware_and_buses() {
    let base: serde_json::Value = serde_json::from_str(VM).unwrap();
    let read = |v: &serde_json::Value| vm_desired(&id(), 1, v.to_string().as_bytes());
    let old = read(&base).unwrap().spec;
    assert!(old.disks.iter().all(|d| d.bus == Bus::Virtio));
    let mut v = base.clone();
    v["spec"]["firmware"] = "uefi".into();
    v["spec"]["disks"][0]["bus"] = "virtio".into();
    assert_eq!(read(&v).unwrap().spec, old);

    v["spec"]["firmware"] = "bios".into();
    let e = read(&v).unwrap_err().to_string();
    assert!(e.contains("no variables to keep"), "{e}");
    v["spec"].as_object_mut().unwrap().remove("vars");
    v["spec"]["disks"][0]["bus"] = "sata".into();
    v["spec"]["disks"][1]["bus"] = "scsi".into();
    let new = read(&v).unwrap().spec;
    assert_eq!(new.firmware, Firmware::Bios);
    assert_eq!((new.disks[0].bus, new.disks[1].bus), (Bus::Sata, Bus::Scsi));

    v["spec"]["firmware"] = "uefi".into();
    assert!(read(&v).is_err(), "no store");
    v["spec"]["firmware"] = "coreboot".into();
    assert!(read(&v).is_err());
    v["spec"]["firmware"] = "bios".into();
    v["spec"]["disks"][1]["bus"] = "sata".into();
    assert!(read(&v).is_err(), "a read-only disk on SATA");
    v["spec"]["disks"][1]["bus"] = "ide".into();
    assert!(read(&v).is_err());
}

/// A card with its cable out says so.
#[test]
fn a_card_on_no_network() {
    let mut v: serde_json::Value = serde_json::from_str(VM).unwrap();
    v["spec"]["nics"][0]["vlan"] = serde_json::Value::Null;
    let d = vm_desired(&id(), 1, v.to_string().as_bytes()).unwrap();
    assert_eq!((d.spec.nics[0].vlan, d.spec.nics.len()), (None, 2));
}

#[test]
fn refused_vm_entries() {
    let base: serde_json::Value = serde_json::from_str(VM).unwrap();
    let with = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = base.clone();
        f(&mut v);
        vm_desired(&id(), 1, v.to_string().as_bytes())
    };
    assert!(with(&|v| v["format"] = 2.into()).is_err());
    assert!(with(&|v| v["extra"] = 1.into()).is_err());
    assert!(with(&|v| v["spec"]["gpu"] = true.into()).is_err());
    assert!(with(&|v| v["power"] = "paused".into()).is_err());
    assert!(with(&|v| v["spec"]["vcpus"] = 0.into()).is_err());
    assert!(with(&|v| v["spec"]["nics"][0]["mac"] = "01:00:5e:00:00:01".into()).is_err());
    assert!(with(&|v| v["spec"]["nics"][0]["mac"] = "52:54:00:12:34".into()).is_err());
    // Every NIC names its network: the machines' own, a VLAN, or a tunnel.
    assert!(with(&|v| v["spec"]["nics"][0]["vlan"] = 0.into()).is_ok());
    assert!(with(&|v| v["spec"]["nics"][1]["vlan"] = 4095.into()).is_err());
    assert!(
        with(&|v| v["spec"]["nics"][0]
            .as_object_mut()
            .unwrap()
            .remove("vlan")
            .map(|_| ())
            .unwrap())
        .is_err()
    );
    assert!(with(&|v| v["spec"]["disks"][0]["boot"] = false.into()).is_err());
    // Every disk and the vars store name a volume, each its own.
    assert!(
        with(&|v| v["spec"]["disks"][0]
            .as_object_mut()
            .unwrap()
            .remove("volume")
            .map(|_| ())
            .unwrap())
        .is_err()
    );
    assert!(
        with(&|v| v["spec"]
            .as_object_mut()
            .unwrap()
            .remove("vars")
            .map(|_| ())
            .unwrap())
        .is_err()
    );
    assert!(with(&|v| v["spec"]["vars"] = "vm-7f3c-boot".into()).is_err());
    assert!(with(&|v| v["spec"]["disks"][1]["volume"] = "Data".into()).is_err());
    assert!(with(&|v| v["spec"]["cloud_init"]["user"] = "root".into()).is_err());
    assert!(
        with(&|v| v["spec"]["cloud_init"]["networks"][0]["address"] = "10.0.0.5".into()).is_err()
    );
    assert!(with(&|v| v["spec"]["cloud_init"]["networks"][1]["dhcp"] = false.into()).is_err());
    assert!(
        with(&|v| v["spec"]["cloud_init"]["networks"] = serde_json::json!([{"dhcp": true}]))
            .is_err()
    );
    assert!(with(&|v| v["spec"]["cloud_init"]["password"] = "x".into()).is_err());
    assert!(vm_desired(&id(), 1, &vec![b' '; MAX_ENTRY + 1]).is_err());
}

#[test]
fn host_entries() {
    let vms = host_vms(br#"{"format":1,"vms":["vm-b","vm-a","vm-b"]}"#).unwrap();
    let ids: Vec<&str> = vms.iter().map(VmId::as_str).collect();
    assert_eq!(ids, ["vm-a", "vm-b"]);
    assert!(host_vms(br#"{"format":1,"vms":["VM"]}"#).is_err());
    assert!(host_vms(br#"{"format":2,"vms":[]}"#).is_err());
    assert!(host_vms(br#"{"format":1,"vms":[],"x":1}"#).is_err());
    let many: Vec<String> = (0..=MAX_VMS).map(|i| format!("vm-{i}")).collect();
    let too_many = serde_json::json!({"format": 1, "vms": many}).to_string();
    assert!(host_vms(too_many.as_bytes()).is_err());
}

#[test]
fn keys() {
    assert_eq!(host_key("node-1"), "vm-qemu.host.node-1");
    assert_eq!(vm_key(&id()), "vm-qemu.vm.vm-7f3c");
    assert_eq!(vm_of("vm-qemu.vm.vm-7f3c"), Some(id()));
    assert_eq!(vm_of("vm-qemu.vm.Bad"), None);
    assert_eq!(vm_of("storage-local.volume.d0"), None);
}

#[test]
fn statuses() {
    assert_eq!(
        status(Qemu::Running { version: 3 }, true, false, false, false)["state"],
        "running"
    );
    assert_eq!(
        status(Qemu::Running { version: 3 }, true, false, false, false)["version"],
        3
    );
    assert_eq!(
        status(
            Qemu::Exited {
                at: 1,
                asked: false
            },
            true,
            false,
            false,
            false
        )["state"],
        "crashed"
    );
    assert_eq!(
        status(Qemu::Fenced, true, false, false, false)["state"],
        "fenced"
    );
    // A copy's VM that waits for room runs, and says why it does nothing.
    let stands = status(Qemu::Running { version: 3 }, true, true, false, false);
    assert_eq!(
        (&stands["state"], &stands["paused"]),
        (&"running".into(), &"room".into())
    );
    assert!(
        status(Qemu::Fenced, true, false, false, false)
            .get("paused")
            .is_none()
    );
    // A guest that powered itself off is stopped, and says by whom.
    let off = status(
        Qemu::Exited { at: 1, asked: true },
        true,
        false,
        false,
        true,
    );
    assert_eq!(
        (&off["state"], &off["by"]),
        (&"stopped".into(), &"guest".into())
    );
    assert!(
        status(Qemu::Absent, false, false, false, false)
            .get("by")
            .is_none()
    );
    // A guest QEMU holds still after a write found no room says so, and
    // runs: it goes on once there is room.
    let full = status(Qemu::Running { version: 3 }, true, false, true, false);
    assert_eq!(
        (&full["state"], &full["paused"]),
        (&"running".into(), &"disk-full".into())
    );
    // Whether anything of it is here, for the placement controller.
    assert_eq!(
        status(Qemu::Absent, false, false, false, false)["here"],
        false
    );
    assert_eq!(
        status(Qemu::Running { version: 3 }, true, false, false, false)["here"],
        true
    );
}

const APP_VM: &str = r#"{
  "format": 1,
  "power": "on",
  "spec": {
    "vcpus": 2,
    "memory_mib": 2048,
    "vars": "vm-7f3c-vars",
    "disks": [
      {"image": "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f", "namespace": "system", "serial": "runner", "read_only": true, "boot": true},
      {"image": "abababababababababababababababababababababababababababababababab", "namespace": "acme", "serial": "c0", "read_only": true},
      {"volume": "vm-7f3c-data", "serial": "v-data"}
    ],
    "app": {"volumes": ["data"], "format": 1, "containers": [{"name": "ocr", "disk": "c0"}]}
  }
}"#;

#[test]
fn an_app_vm_entry() {
    let d = vm_desired(&id(), 2, APP_VM.as_bytes()).unwrap();
    assert!(
        matches!(&d.spec.disks[0].source, Source::Image { id, namespace } if id.starts_with("0f0f") && namespace == "system")
    );
    assert_eq!(
        d.spec.disks[2].source,
        Source::Volume("vm-7f3c-data".into())
    );
    // The description as the guest reads it: no spaces, keys in order.
    assert_eq!(
        d.spec.app.unwrap().description,
        br#"{"containers":[{"disk":"c0","name":"ocr"}],"format":1,"volumes":["data"]}"#
    );
}

#[test]
fn an_app_entry_that_does_not_hold() {
    // A disk names a volume and an image, or neither, or an image without
    // its namespace, or a namespace for a volume.
    for disk in [
        r#"{"volume": "vm-7f3c-data", "image": "abababababababababababababababababababababababababababababababab", "serial": "c0", "read_only": true}"#,
        r#"{"serial": "c0", "read_only": true}"#,
        r#"{"image": "abababababababababababababababababababababababababababababababab", "serial": "c0", "read_only": true}"#,
        r#"{"volume": "vm-7f3c-data", "namespace": "acme", "serial": "c0", "read_only": true}"#,
    ] {
        let entry = APP_VM.replace(r#"{"volume": "vm-7f3c-data", "serial": "v-data"}"#, disk);
        assert!(vm_desired(&id(), 2, entry.as_bytes()).is_err(), "{disk}");
    }
    // An image disk that would be written.
    let writable = APP_VM.replace(r#""serial": "c0", "read_only": true"#, r#""serial": "c0""#);
    assert!(vm_desired(&id(), 2, writable.as_bytes()).is_err());
    // An app beside cloud-init.
    let both = APP_VM.replace(
        r#""app":"#,
        r#""cloud_init": {"user": "ops", "host_name": "web-1", "networks": []}, "app":"#,
    );
    assert!(vm_desired(&id(), 2, both.as_bytes()).is_err());
}

/// A disk that another service opens names it and the start it is opened for;
/// a provider without its start, another provider, or either on an image is
/// no entry.
#[test]
fn a_served_disk_names_its_provider_and_start() {
    let data = r#"{"volume": "vm-7f3c-data", "serial": "v-data"}"#;
    for by in Provider::ALL {
        let served = format!(
            r#"{{"volume": "v1f-d1", "provider": "{}", "start": 3, "serial": "v-data"}}"#,
            by.name()
        );
        let d = vm_desired(&id(), 2, APP_VM.replace(data, &served).as_bytes()).unwrap();
        assert_eq!(
            d.spec.disks[2].source,
            Source::Served {
                by,
                volume: "v1f-d1".into(),
                start: 3
            }
        );
    }
    for disk in [
        r#"{"volume": "v1f-d1", "provider": "storage-replicated", "serial": "v-data"}"#,
        r#"{"volume": "v1f-d1", "start": 3, "serial": "v-data"}"#,
        r#"{"volume": "v1f-d1", "provider": "ceph", "start": 3, "serial": "v-data"}"#,
        r#"{"image": "abababababababababababababababababababababababababababababababab", "namespace": "acme", "provider": "storage-replicated", "start": 3, "serial": "v-data", "read_only": true}"#,
    ] {
        assert!(
            vm_desired(&id(), 2, APP_VM.replace(data, disk).as_bytes()).is_err(),
            "{disk}"
        );
    }
}

/// An ISO on a CD drive: `bus: cd` with an image, read-only; with a volume it
/// doesn't read, since a CD drive is never written.
#[test]
fn an_iso_on_a_cd_drive() {
    let mut v: serde_json::Value = serde_json::from_str(VM).unwrap();
    let iso = serde_json::json!({"image": "cd".repeat(32), "namespace": "acme", "serial": "cd0",
        "bus": "cd", "read_only": true});
    v["spec"]["disks"].as_array_mut().unwrap().push(iso.clone());
    let d = vm_desired(&id(), 1, v.to_string().as_bytes()).unwrap();
    let cd = d.spec.disks.last().unwrap();
    assert_eq!(cd.bus, nl_vm_qemu::Bus::Cd);
    assert!(matches!(&cd.source, Source::Image { namespace, .. } if namespace == "acme"));
    let mut written = v.clone();
    let last = written["spec"]["disks"].as_array().unwrap().len() - 1;
    written["spec"]["disks"][last]["read_only"] = false.into();
    assert!(vm_desired(&id(), 1, written.to_string().as_bytes()).is_err());
}

/// vm/restart@1: the entry counts the restarts asked for, none if it doesn't say.
#[test]
fn an_entrys_restarts() {
    let mut v: serde_json::Value = serde_json::from_str(VM).unwrap();
    assert_eq!(
        vm_desired(&id(), 1, v.to_string().as_bytes())
            .unwrap()
            .restarts,
        0
    );
    v["restarts"] = 3.into();
    assert_eq!(
        vm_desired(&id(), 1, v.to_string().as_bytes())
            .unwrap()
            .restarts,
        3
    );
    v["restarts"] = (-1).into();
    assert!(vm_desired(&id(), 1, v.to_string().as_bytes()).is_err());
}

#[test]
fn migration_wire_entries() {
    assert!(
        host_migrations(br#"{"format":1,"vms":["vm-a"]}"#)
            .unwrap()
            .is_empty()
    );
    let keys = host_migrations(
        br#"{"format":1,"vms":["vm-a"],"migrations":["vm-b.node-a","vm-a.node-a"]}"#,
    )
    .unwrap();
    assert_eq!(
        keys,
        ["vm-qemu.migrate.vm-b.node-a", "vm-qemu.migrate.vm-a.node-a"]
    );
    assert!(host_migrations(br#"{"format":1,"vms":[],"migrations":["no-dot"]}"#).is_err());

    let mut v: serde_json::Value = serde_json::from_str(VM).unwrap();
    assert_eq!(vm_migration(v.to_string().as_bytes()).unwrap(), None);
    v["migration"] = serde_json::json!({
        "from": "node-a",
        "to": "node-b",
        "start": 9,
        "target_addr": "10.0.0.2:7440"
    });
    let mig = vm_migration(v.to_string().as_bytes()).unwrap().unwrap();
    assert_eq!(mig.from, "node-a");
    assert_eq!(mig.to, "node-b");
    assert_eq!(mig.start, 9);
    assert_eq!(mig.target_addr, Some("10.0.0.2:7440".parse().unwrap()));

    // vm_desired still accepts entries carrying a migration block.
    assert!(vm_desired(&id(), 1, v.to_string().as_bytes()).is_ok());

    // Invalid target_addr or zero start is rejected.
    v["migration"]["target_addr"] = "not-an-addr".into();
    assert!(vm_migration(v.to_string().as_bytes()).is_err());
    v["migration"]["target_addr"] = serde_json::Value::Null;
    v["migration"]["start"] = 0.into();
    assert!(vm_migration(v.to_string().as_bytes()).is_err());
}
