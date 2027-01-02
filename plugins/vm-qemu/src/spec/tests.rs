use super::*;

fn vars(id: impl Into<String>) -> Firmware {
    Firmware::Uefi { vars: id.into() }
}

fn good() -> VmSpec {
    VmSpec {
        id: VmId::new("vm-1").unwrap(),
        vcpus: 2,
        memory_mib: 2048,
        disks: vec![Disk {
            bus: crate::Bus::Virtio,
            source: Source::Volume("vm-root".into()),
            serial: "root".into(),
            read_only: false,
            boot: true,
        }],
        nics: vec![Nic {
            mac: Mac::new([0x00, 0x50, 0x56, 1, 2, 3]).unwrap(),
            vlan: Some(120),
            security_groups: Vec::new(),
            firewall: Vec::new(),
        }],
        firmware: crate::Firmware::Uefi {
            vars: "vm-vars".into(),
        },
        cloud_init: None,
        app: None,
    }
}

#[test]
fn a_good_spec() {
    assert_eq!(good().check(), Ok(()));
    assert_eq!(
        Mac::new([0x52, 0x54, 0, 0xab, 0, 1]).unwrap().to_string(),
        "52:54:00:ab:00:01"
    );
}

type Case = (fn(&mut VmSpec), SpecError);

#[test]
fn each_refusal() {
    let cases: Vec<Case> = vec![
        (|s| s.vcpus = 0, SpecError::Vcpus),
        (|s| s.vcpus = 65, SpecError::Vcpus),
        (|s| s.memory_mib = 64, SpecError::Memory),
        (|s| s.memory_mib = 2049, SpecError::Memory),
        (|s| s.memory_mib = (1 << 20) + 2, SpecError::Memory),
        (|s| s.disks.clear(), SpecError::Disks),
        (|s| s.disks = vec![s.disks[0].clone(); 9], SpecError::Disks),
        (|s| s.disks[0].boot = false, SpecError::Boot),
        (
            |s| {
                s.disks.push(Disk {
                    bus: crate::Bus::Virtio,
                    source: Source::Volume("vm-data".into()),
                    serial: "data".into(),
                    read_only: false,
                    boot: true,
                })
            },
            SpecError::Boot,
        ),
        (|s| s.disks[0].serial = String::new(), SpecError::Serial),
        (|s| s.disks[0].serial = "a,b".into(), SpecError::Serial),
        (|s| s.disks[0].serial = "x".repeat(21), SpecError::Serial),
        (
            |s| {
                s.disks.push(Disk {
                    bus: crate::Bus::Virtio,
                    source: Source::Volume("vm-root".into()),
                    serial: "root".into(),
                    read_only: true,
                    boot: false,
                })
            },
            SpecError::Serial,
        ),
        (|s| s.firmware = vars(String::new()), SpecError::Volume),
        (|s| s.firmware = vars("Vars"), SpecError::Volume),
        (
            |s| s.disks[0].source = Source::Volume("x".repeat(65)),
            SpecError::Volume,
        ),
        (
            |s| s.disks[0].source = Source::Volume("-root".into()),
            SpecError::Volume,
        ),
        // The vars store on a disk's volume, or two disks on one.
        (|s| s.firmware = vars("vm-root"), SpecError::Volume),
        (
            |s| {
                s.disks.push(Disk {
                    bus: crate::Bus::Virtio,
                    source: Source::Volume("vm-root".into()),
                    serial: "data".into(),
                    read_only: true,
                    boot: false,
                })
            },
            SpecError::Volume,
        ),
        (|s| s.nics[0].vlan = Some(4095), SpecError::Vlan),
        (|s| s.nics = vec![s.nics[0].clone(); 2], SpecError::Nics),
        (|s| s.nics = vec![s.nics[0].clone(); 5], SpecError::Nics),
        // An image is read-only and named by its SHA-256.
        (
            |s| {
                s.disks.push(Disk {
                    bus: crate::Bus::Virtio,
                    source: Source::Image {
                        id: "ab".repeat(32),
                        namespace: "system".into(),
                    },
                    serial: "c0".into(),
                    read_only: false,
                    boot: false,
                })
            },
            SpecError::Image,
        ),
        (
            |s| {
                s.disks.push(Disk {
                    bus: crate::Bus::Virtio,
                    source: Source::Image {
                        id: "AB".repeat(32),
                        namespace: "system".into(),
                    },
                    serial: "c0".into(),
                    read_only: true,
                    boot: false,
                })
            },
            SpecError::Image,
        ),
        (
            |s| {
                s.disks.push(Disk {
                    bus: crate::Bus::Virtio,
                    source: Source::Image {
                        id: "ab".repeat(31),
                        namespace: "system".into(),
                    },
                    serial: "c0".into(),
                    read_only: true,
                    boot: false,
                })
            },
            SpecError::Image,
        ),
        (
            |s| {
                s.disks.push(Disk {
                    bus: crate::Bus::Virtio,
                    source: Source::Image {
                        id: "ab".repeat(32),
                        namespace: "Sys/tem".into(),
                    },
                    serial: "c0".into(),
                    read_only: true,
                    boot: false,
                })
            },
            SpecError::Image,
        ),
        // An app's description, and never beside cloud-init.
        (
            |s| {
                s.app = Some(App {
                    description: Vec::new(),
                })
            },
            SpecError::App,
        ),
        (
            |s| {
                s.app = Some(App {
                    description: vec![b'a'; MAX_DESCRIPTION + 1],
                })
            },
            SpecError::App,
        ),
        (
            |s| {
                s.app = Some(App {
                    description: b"{\0}".to_vec(),
                })
            },
            SpecError::App,
        ),
        (
            |s| {
                s.app = Some(App {
                    description: b"{}".to_vec(),
                });
                s.disks[0].serial = "app".into();
            },
            SpecError::Serial,
        ),
    ];
    for (i, (change, want)) in cases.into_iter().enumerate() {
        let mut s = good();
        change(&mut s);
        assert_eq!(s.check(), Err(want), "case {i}");
    }
}

#[test]
fn bios_and_the_buses() {
    let mut s = good();
    s.firmware = Firmware::Bios;
    assert_eq!(s.check(), Ok(()));
    // It has no store, so no disk can be on the store's volume.
    s.disks[0].source = Source::Volume("vm-vars".into());
    assert_eq!(s.check(), Ok(()));

    // The fence is on a volume, and with BIOS only a disk can be one.
    s.disks[0].source = Source::Image {
        id: "0f".repeat(32),
        namespace: "system".into(),
    };
    s.disks[0].read_only = true;
    assert_eq!(s.check(), Err(SpecError::NoVolume));
    s.firmware = vars("vm-vars");
    assert_eq!(s.check(), Ok(()));

    let on = |bus, n: usize, read_only| {
        let mut s = good();
        s.disks = (0..n)
            .map(|i| Disk {
                bus,
                source: Source::Volume(format!("v{i}")),
                serial: format!("d{i}"),
                read_only: read_only && i == 1,
                boot: i == 0,
            })
            .collect();
        s.check()
    };
    assert_eq!(on(Bus::Scsi, MAX_DISKS, true), Ok(()));
    assert_eq!(on(Bus::Sata, MAX_SATA, false), Ok(()));
    assert_eq!(on(Bus::Sata, MAX_SATA + 1, false), Err(SpecError::Sata));
    assert_eq!(on(Bus::Sata, 2, true), Err(SpecError::Sata));
    // A CD drive takes a SATA port, holds an image and is read-only.
    let cd = |id: &str| Disk {
        bus: Bus::Cd,
        source: Source::Image {
            id: id.repeat(32),
            namespace: "acme".into(),
        },
        serial: format!("cd{id}"),
        read_only: true,
        boot: false,
    };
    let mut s = good();
    s.disks.push(cd("a1"));
    assert_eq!(s.check(), Ok(()));
    let mut full = good();
    full.disks = (0..MAX_SATA)
        .map(|i| Disk {
            bus: Bus::Sata,
            source: Source::Volume(format!("v{i}")),
            serial: format!("d{i}"),
            read_only: false,
            boot: i == 0,
        })
        .collect();
    full.disks.push(cd("a2"));
    assert_eq!(full.check(), Err(SpecError::Sata));
    let mut written = good();
    written.disks.push(Disk {
        read_only: false,
        ..cd("a3")
    });
    assert_eq!(written.check(), Err(SpecError::Image));
    let mut volume = good();
    volume.disks.push(Disk {
        source: Source::Volume("v9".into()),
        ..cd("a4")
    });
    assert_eq!(volume.check(), Err(SpecError::Image));
}

#[test]
fn ids_and_macs() {
    for bad in ["", "-a", "A", "a,b", "a=b", "a b", &"a".repeat(65)] {
        assert!(VmId::new(bad).is_err(), "{bad:?}");
    }
    assert!(Mac::new([0; 6]).is_err());
    assert!(Mac::new([1, 0, 0, 0, 0, 1]).is_err());
    assert!(Mac::new([0xff; 6]).is_err());
}

#[test]
fn an_app_s_description_disk_and_shared_images() {
    let mut s = good();
    s.app = Some(App {
        description: vec![b'x'; MAX_DESCRIPTION],
    });
    // Two disks may name one image: it is never written.
    for serial in ["c0", "c1"] {
        s.disks.push(Disk {
            bus: crate::Bus::Virtio,
            source: Source::Image {
                id: "0f".repeat(32),
                namespace: "system".into(),
            },
            serial: serial.into(),
            read_only: true,
            boot: false,
        });
    }
    assert_eq!(s.check(), Ok(()));
    s.cloud_init = Some(crate::CloudInit {
        user: "ops".into(),
        ssh_keys: Vec::new(),
        host_name: "web-1".into(),
        instance: None,
        networks: vec![crate::Addressing::Dhcp],
    });
    assert_eq!(s.check(), Err(SpecError::App));

    let image = App {
        description: b"{\"format\":1}".to_vec(),
    }
    .image();
    assert_eq!(image.len(), 512);
    assert_eq!(&image[..12], b"{\"format\":1}");
    assert!(image[12..].iter().all(|b| *b == 0));
    let full = App {
        description: vec![b'x'; MAX_DESCRIPTION],
    }
    .image();
    assert_eq!(full.len(), MAX_DESCRIPTION);
}

/// What can be added to a running guest: volumes on virtio after its disks,
/// none of them the boot disk, and nothing else changed.
#[test]
fn disks_a_running_guest_can_be_given() {
    let running = good();
    let disk = |v: &str, bus, boot| Disk {
        bus,
        source: Source::Volume(v.into()),
        serial: v.to_owned(),
        read_only: false,
        boot,
    };
    let mut more = running.clone();
    more.disks.push(disk("data", Bus::Virtio, false));
    more.disks.push(disk("logs", Bus::Virtio, false));
    let kept = running.disks.len();
    assert_eq!(added_disks(&running, &more), Some(vec![kept, kept + 1]));
    // Nothing added, or one taken away: not this.
    assert_eq!(added_disks(&running, &running), None);
    assert_eq!(added_disks(&more, &running), None);
    // Another bus, a boot disk, or something else changed too.
    let mut scsi = running.clone();
    scsi.disks.push(disk("data", Bus::Scsi, false));
    assert_eq!(added_disks(&running, &scsi), None);
    let mut boot = running.clone();
    boot.disks.push(disk("data", Bus::Virtio, true));
    assert_eq!(added_disks(&running, &boot), None);
    let mut bigger = more.clone();
    bigger.memory_mib *= 2;
    assert_eq!(added_disks(&running, &bigger), None);
    // An existing disk changed beside the new one.
    let mut moved = more.clone();
    moved.disks[0].read_only = !moved.disks[0].read_only;
    assert_eq!(added_disks(&running, &moved), None);
}
