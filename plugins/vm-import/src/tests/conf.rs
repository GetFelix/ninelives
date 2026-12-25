use crate::conf::*;

fn slot(name: &str) -> Slot {
    Slot::parse(name).unwrap()
}

#[test]
fn a_usual_configuration() {
    let conf = Conf::parse(
        b"#The%20shop%3A ask Ana\n#second line\nagent: 1\nbios: ovmf\nboot: order=scsi0;ide2;net0\ncores: 2\ncpu: x86-64-v2-AES\nefidisk0: local-lvm:vm-104-disk-0,efitype=4m,pre-enrolled-keys=1,size=4M\nide2: local:iso/debian.iso,media=cdrom,size=600M\nipconfig0: ip=192.0.2.14/24,gw=192.0.2.1,ip6=2001:db8::4/64\nmemory: 8192\nname: shop\nnet0: virtio=BC:24:11:0A:33:01,bridge=vmbr0,firewall=1,tag=20\nnet1: e1000=bc:24:11:7e:02:9c,bridge=vmbr1,link_down=1,rate=5\nostype: l26\nscsi1: local-lvm:vm-104-disk-2,backup=0,size=200G\nscsi0: local-lvm:vm-104-disk-1,iops_rd=500,size=32G\nscsihw: virtio-scsi-single\nsockets: 2\nunused0: local-lvm:vm-104-disk-9\n#qmdump#map:efidisk0:drive-efidisk0:local-lvm:raw:\n#qmdump#map:scsi0:other-name:local-lvm:raw:\n",
    )
    .unwrap();
    assert_eq!(conf.name.as_deref(), Some("shop"));
    assert_eq!((conf.vcpus, conf.memory_mib), (4, 8192));
    assert_eq!(conf.cpu.as_deref(), Some("x86-64-v2-AES"));
    assert_eq!(conf.firmware, Firmware::Uefi);
    assert_eq!(
        conf.vars,
        Some(Vars {
            four_mb: true,
            secure_boot: true
        })
    );
    assert!(conf.virtio_scsi && !conf.tpm && !conf.windows && !conf.local_time);
    let drives: Vec<_> = conf
        .drives
        .iter()
        .map(|d| (d.slot, d.medium, d.left_out, d.limited))
        .collect();
    assert_eq!(
        drives,
        [
            (slot("ide2"), Medium::Cd, false, false),
            (slot("scsi0"), Medium::Disk, false, true),
            (slot("scsi1"), Medium::Disk, true, false),
        ]
    );
    assert_eq!(conf.boot.as_deref().unwrap(), ["scsi0", "ide2", "net0"]);
    let [one, two] = &conf.nics[..] else {
        panic!("{:?}", conf.nics)
    };
    assert_eq!(one.mac, Some([0xbc, 0x24, 0x11, 0x0a, 0x33, 1]));
    assert_eq!(
        (one.bridge.as_deref(), one.tag, one.firewall),
        (Some("vmbr0"), Some(20), true)
    );
    assert_eq!(
        (one.address, one.address6),
        (Some("192.0.2.14".parse().unwrap()), true)
    );
    assert_eq!(
        (&*two.model, two.tag, two.down, two.limited),
        ("e1000", None, true, true)
    );
    assert_eq!(conf.unused, 1);
    assert_eq!(conf.notes.text(), "The shop: ask Ana\nsecond line");
    assert_eq!(conf.device("scsi0"), "other-name");
    assert_eq!(conf.device("scsi1"), "drive-scsi1");
    assert_eq!(conf.others.iter().collect::<Vec<_>>(), ["agent"]);
}

#[test]
fn what_it_says_nothing_of_is_proxmox_default() {
    let conf = Conf::parse(b"name: a\n").unwrap();
    assert_eq!((conf.vcpus, conf.memory_mib), (1, 512));
    assert_eq!(conf.cpu.as_deref(), Some("kvm64"));
    assert_eq!(conf.firmware, Firmware::Bios);
    assert!(!conf.virtio_scsi && conf.boot.is_none());
}

#[test]
fn values_in_all_their_forms() {
    let conf = |text: &str| Conf::parse(text.as_bytes()).unwrap();
    assert_eq!(conf("cores: 8\nvcpus: 2").vcpus, 2);
    assert_eq!(conf("cores: 4294967295\nsockets: 4").vcpus, u32::MAX);
    assert_eq!(conf("memory: current=2048").memory_mib, 2048);
    assert_eq!(conf("cpu: cputype=host,flags=+aes").cpu, None);
    assert_eq!(conf("cpu: host").cpu, None);
    assert_eq!(
        conf("boot: cdn\nbootdisk: virtio0").boot.unwrap(),
        ["virtio0"]
    );
    assert_eq!(conf("boot: c").boot, None);
    assert_eq!(conf("boot: ").boot.unwrap(), [""; 0]);
    assert!(conf("ostype: win11").local_time && !conf("ostype: win11\nlocaltime: 0").local_time);
    assert!(
        conf("efidisk0: a:b,size=128K")
            .vars
            .is_some_and(|v| !v.four_mb)
    );
    let nic = |text: &str| conf(text).nics.remove(0);
    assert_eq!(
        nic("net0: model=vmxnet3,macaddr=02:00:00:00:00:01").mac,
        Some([2, 0, 0, 0, 0, 1])
    );
    assert_eq!(nic("net0: virtio,bridge=b").mac, None);
    for (value, medium) in [
        ("none,media=cdrom", Medium::Cd),
        ("cdrom,media=cdrom", Medium::Cd),
        ("local-lvm:vm-104-cloudinit,media=cdrom", Medium::CloudInit),
        (
            "local:104/vm-104-cloudinit.qcow2,media=cdrom",
            Medium::CloudInit,
        ),
        ("local:104/vm-104-disk-0.qcow2", Medium::Disk),
        ("file=/dev/disk/by-id/x", Medium::Disk),
    ] {
        assert_eq!(
            conf(&format!("ide0: {value}")).drives[0].medium,
            medium,
            "{value}"
        );
    }
}

#[test]
fn sections_are_not_the_vm() {
    let conf = Conf::parse(
        b"cores: 2\n\n[PENDING]\ncores: 9\n\n[before]\ncores: 7\nsnaptime: 1\n\n[special:cloudinit]\nname: x\n\n[after]\nname: y\n",
    )
    .unwrap();
    assert_eq!((conf.vcpus, conf.snapshots, conf.name), (2, 2, None));
}

#[test]
fn what_is_no_vm_configuration_is_refused() {
    let error = |raw: &[u8]| Conf::parse(raw).unwrap_err();
    assert_eq!(error(b""), Error::Empty);
    assert_eq!(error(b"\xff\xfe\0\0 what is this"), Error::Empty);
    assert_eq!(
        error(b"arch: amd64\nhostname: ct\nrootfs: local:x\n"),
        Error::Container
    );
    assert_eq!(error(&vec![b'a'; (1 << 20) + 1]), Error::Long);
    for line in [
        "cores: many",
        "memory: -1",
        "bios: other",
        "net0: virtio=nonsense",
        "net0: virtio=02:00:00:00:00:01,tag=5000",
        "vcpus: ",
    ] {
        let key = line.split(':').next().unwrap();
        assert_eq!(
            error(line.as_bytes()),
            Error::Value(key.to_owned()),
            "{line}"
        );
        let shown = error(line.as_bytes()).to_string();
        assert!(
            !shown.contains("nonsense") && !shown.contains("many"),
            "{shown}"
        );
    }
}

#[test]
fn names_of_drives() {
    for name in ["ide0", "ide3", "scsi30", "virtio15", "sata5"] {
        assert_eq!(slot(name).to_string(), name);
    }
    for name in [
        "ide4",
        "scsi31",
        "scsi",
        "scsi01",
        "scsi+1",
        "scsihw",
        "sata6",
        "SCSI0",
        "virtio100",
        "",
    ] {
        assert_eq!(Slot::parse(name), None, "{name}");
    }
    let bad = [
        "02:00:00:00:00",
        "02:00:00:00:00:01:02",
        "2:0:0:0:0:1",
        "02:00:00:00:00:+1",
        "02-00-00-00-00-01",
    ];
    assert!(bad.iter().all(|m| parse_mac(m).is_none()));
}
