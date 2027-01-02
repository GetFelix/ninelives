use super::*;
use crate::spec::{App, Disk, MAX_DISKS, MAX_NICS, Mac, Nic, Source, VmId};

/// A PC's, whatever these tests run on.
fn args(spec: &VmSpec) -> Result<Vec<String>, SpecError> {
    args_on(Board::Q35, spec)
}

fn spec(disks: usize, nics: usize) -> VmSpec {
    VmSpec {
        id: VmId::new("vm-7f3c").unwrap(),
        vcpus: 4,
        memory_mib: 4096,
        disks: (0..disks)
            .map(|i| Disk {
                bus: crate::Bus::Virtio,
                source: Source::Volume(format!("vm-d{i}")),
                serial: format!("d{i}"),
                read_only: i == 1,
                boot: i == 0,
            })
            .collect(),
        nics: (0..nics)
            .map(|i| Nic {
                mac: Mac::new([0x52, 0x54, 0, 0, 0, (i as u8).wrapping_add(1)]).unwrap(),
                vlan: Some(120),
                security_groups: Vec::new(),
                firewall: Vec::new(),
            })
            .collect(),
        firmware: crate::Firmware::Uefi {
            vars: "vm-vars".into(),
        },
        cloud_init: None,
        app: None,
    }
}

fn after<'a>(a: &'a [String], flag: &str) -> Vec<&'a str> {
    a.windows(2)
        .filter(|w| w[0] == flag)
        .map(|w| w[1].as_str())
        .collect()
}

#[test]
fn fds_are_named_where_the_pool_puts_them() {
    let s = spec(2, 1);
    assert_eq!(
        fd_order(&s),
        [
            Fd::Control,
            Fd::Console,
            Fd::FirmwareVars,
            Fd::Disk(0),
            Fd::Disk(1),
            Fd::Nic(0)
        ]
    );
    let a = args(&s).unwrap();
    assert_eq!(
        after(&a, "-chardev"),
        [
            "socket,id=qmp,fd=0,server=on,wait=off",
            "socket,id=console,fd=3,server=on,wait=off"
        ]
    );
    assert_eq!(
        after(&a, "-add-fd"),
        ["fd=4,set=4", "fd=5,set=5", "fd=6,set=6"]
    );
    assert_eq!(after(&a, "-netdev"), ["tap,id=nic0,fd=7"]);
}

#[test]
fn the_whole_command_line() {
    let a = args(&spec(2, 1)).unwrap();
    let want = [
        "-name",
        "guest=vm-7f3c,debug-threads=on",
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-vnc",
        "none",
        "-device",
        "bochs-display",
        "-machine",
        "q35,accel=kvm,kernel-irqchip=split,smm=off,usb=off,dump-guest-core=off,mem-merge=off,pflash0=fw-code,pflash1=fw-vars",
        "-cpu",
        "host",
        "-global",
        "apic-common.vapic=off",
        "-smp",
        "4",
        "-m",
        "size=4096M",
        "-overcommit",
        "mem-lock=off",
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-msg",
        "timestamp=on",
        "-chardev",
        "socket,id=qmp,fd=0,server=on,wait=off",
        "-mon",
        "chardev=qmp,mode=control",
        "-chardev",
        "socket,id=console,fd=3,server=on,wait=off",
        "-serial",
        "chardev:console",
        "-blockdev",
        "driver=file,node-name=fw-code-file,filename=/usr/share/OVMF/OVMF_CODE_4M.fd,read-only=on",
        "-blockdev",
        "driver=raw,node-name=fw-code,file=fw-code-file,read-only=on",
        "-add-fd",
        "fd=4,set=4",
        "-blockdev",
        "driver=file,node-name=fw-vars-file,filename=/dev/fdset/4",
        "-blockdev",
        "driver=raw,node-name=fw-vars,file=fw-vars-file",
        "-add-fd",
        "fd=5,set=5",
        "-blockdev",
        "driver=file,node-name=disk0-file,filename=/dev/fdset/5,cache.direct=on,aio=native,read-only=off,discard=unmap",
        "-blockdev",
        "driver=raw,node-name=disk0,file=disk0-file,read-only=off,discard=unmap",
        "-device",
        "virtio-blk-pci,drive=disk0,serial=d0,bootindex=0",
        "-add-fd",
        "fd=6,set=6",
        "-blockdev",
        "driver=file,node-name=disk1-file,filename=/dev/fdset/6,cache.direct=on,aio=native,read-only=on,discard=unmap",
        "-blockdev",
        "driver=raw,node-name=disk1,file=disk1-file,read-only=on,discard=unmap",
        "-device",
        "virtio-blk-pci,drive=disk1,serial=d1",
        "-netdev",
        "tap,id=nic0,fd=7",
        "-device",
        "virtio-net-pci,netdev=nic0,mac=52:54:00:00:00:01,romfile=",
        "-object",
        "rng-builtin,id=rng",
        "-device",
        "virtio-rng-pci,rng=rng",
        // The hot-plug ports for the places after its two disks, last.
        "-device",
        "pcie-root-port,id=hp2,chassis=3",
        "-device",
        "pcie-root-port,id=hp3,chassis=4",
        "-device",
        "pcie-root-port,id=hp4,chassis=5",
        "-device",
        "pcie-root-port,id=hp5,chassis=6",
        "-device",
        "pcie-root-port,id=hp6,chassis=7",
        "-device",
        "pcie-root-port,id=hp7,chassis=8",
    ];
    assert_eq!(a, want);
}

#[test]
fn the_largest_vm_fits_the_pool() {
    let s = spec(MAX_DISKS, MAX_NICS);
    let a = args(&s).unwrap();
    // 48 for the machine, 8 per disk, 4 per NIC.
    assert_eq!(a.len(), 128);
    assert!(a.len() <= MAX_ARGS);
    assert!(
        a.iter()
            .all(|x| x.len() < MAX_ARG_BYTES && x.bytes().all(|b| b.is_ascii_graphic()))
    );
    assert!(fd_order(&s).len() <= 16);
    // A controller for SCSI disks is one more device.
    let mut s = s;
    for d in &mut s.disks {
        d.bus = Bus::Scsi;
    }
    assert_eq!(args(&s).unwrap().len(), 130);
}

#[test]
fn a_vm_with_bios_has_no_variable_store() {
    let mut s = spec(2, 1);
    s.firmware = Firmware::Bios;
    assert_eq!(
        fd_order(&s),
        [
            Fd::Control,
            Fd::Console,
            Fd::Disk(0),
            Fd::Disk(1),
            Fd::Nic(0)
        ]
    );
    let bios = args(&s).unwrap();
    assert_eq!(after(&bios, "-bios"), [FIRMWARE_BIOS]);
    assert_eq!(after(&bios, "-boot"), ["strict=on"]);
    assert_eq!(after(&bios, "-add-fd"), ["fd=4,set=4", "fd=5,set=5"]);
    assert!(
        !bios
            .iter()
            .any(|a| a.contains("pflash") || a.contains("fw-"))
    );
    // Of the machine and its devices only the display differs.
    let uefi = args(&spec(2, 1)).unwrap();
    let mut devices = after(&bios, "-device");
    assert_eq!(devices[0], "VGA");
    devices[0] = "bochs-display";
    assert_eq!(devices, after(&uefi, "-device"));
    assert!(after(&uefi, "-machine")[0].starts_with(after(&bios, "-machine")[0]));
}

#[test]
fn each_disk_is_on_its_bus() {
    let mut s = spec(6, 0);
    for (d, bus) in s.disks.iter_mut().zip([
        Bus::Sata,
        Bus::Scsi,
        Bus::Virtio,
        Bus::Sata,
        Bus::Scsi,
        Bus::Virtio,
    ]) {
        d.bus = bus;
    }
    let a = args(&s).unwrap();
    let disks: Vec<_> = after(&a, "-device")
        .into_iter()
        .filter(|d| d.contains("drive=disk") || d.contains("scsi-pci"))
        .collect();
    assert_eq!(
        disks,
        [
            "virtio-scsi-pci,id=scsi",
            "ide-hd,bus=ide.0,drive=disk0,serial=d0,bootindex=0",
            "scsi-hd,bus=scsi.0,scsi-id=1,drive=disk1,serial=d1",
            "virtio-blk-pci,drive=disk2,serial=d2",
            "ide-hd,bus=ide.1,drive=disk3,serial=d3",
            "scsi-hd,bus=scsi.0,scsi-id=4,drive=disk4,serial=d4",
            "virtio-blk-pci,drive=disk5,serial=d5",
        ]
    );
    // How the file itself is opened doesn't depend on the bus.
    let plain = args(&spec(6, 0)).unwrap();
    assert_eq!(after(&a, "-blockdev"), after(&plain, "-blockdev"));
}

#[test]
fn nothing_opens_a_path_but_the_firmware() {
    let a = args(&spec(MAX_DISKS, MAX_NICS)).unwrap();
    let mut files = 0;
    for x in &a {
        for part in x.split(',') {
            if let Some(f) = part.strip_prefix("filename=") {
                files += 1;
                assert!(
                    f == FIRMWARE_CODE
                        || f.strip_prefix("/dev/fdset/")
                            .is_some_and(|n| n.parse::<u32>().is_ok()),
                    "{x}"
                );
            }
            assert!(
                !part.starts_with("path=")
                    && !part.starts_with("script=")
                    && !part.starts_with("ifname="),
                "{x}"
            );
        }
    }
    // The firmware's code, its variables and each disk.
    assert_eq!(files, 2 + MAX_DISKS);
    // A PCI NIC opens an option ROM unless it is told there is none, and so
    // does the APIC.
    let nics = after(&a, "-device")
        .into_iter()
        .filter(|d| d.starts_with("virtio-net-pci"));
    assert_eq!(nics.filter(|d| d.ends_with(",romfile=")).count(), MAX_NICS);
    assert_eq!(after(&a, "-global"), ["apic-common.vapic=off"]);
}

/// A guest that sent 1500 bytes into a tunnel would lose them.
#[test]
fn a_card_on_a_tunnel_says_how_much_fits() {
    let mut s = spec(1, 2);
    s.nics[1].vlan = Some(4096);
    let a = args(&s).unwrap();
    let nics: Vec<_> = after(&a, "-device")
        .into_iter()
        .filter(|d| d.starts_with("virtio-net-pci"))
        .map(|d| d.contains("host_mtu"))
        .collect();
    assert_eq!(nics, [false, true]);
    assert!(a.iter().any(|d| d.ends_with(",host_mtu=1370,romfile=")));
}

#[test]
fn a_bad_spec_makes_no_command_line() {
    let mut s = spec(1, 0);
    s.vcpus = 0;
    assert!(args(&s).is_err());
}

fn seeded(disks: usize, nics: usize) -> VmSpec {
    let mut s = spec(disks, nics);
    s.cloud_init = Some(crate::CloudInit {
        user: "ops".to_owned(),
        ssh_keys: Vec::new(),
        host_name: "web-1".to_owned(),
        instance: None,
        networks: vec![crate::Addressing::Dhcp; nics],
    });
    s
}

/// A card with its cable out is there, in its place, with nothing behind it.
#[test]
fn a_card_with_its_cable_out_has_no_tap() {
    let mut s = seeded(1, 2);
    let all = args(&s).unwrap();
    s.nics[0].vlan = None;
    assert_eq!(fd_order(&s).last(), Some(&Fd::Nic(1)));
    assert!(!fd_order(&s).contains(&Fd::Nic(0)));
    let a = args(&s).unwrap();
    assert_eq!(after(&a, "-netdev"), ["tap,id=nic1,fd=7"]);
    let cards = |a: &[String]| -> Vec<String> {
        let cards = after(a, "-device").into_iter();
        let cards = cards.filter(|d| d.starts_with("virtio-net-pci,"));
        cards.map(str::to_owned).collect()
    };
    let (had, has) = (cards(&all), cards(&a));
    assert_eq!(has.len(), 2);
    assert_eq!(has[0], had[0].replace("netdev=nic0,", ""));
    assert_eq!(has[1], had[1]);
}

#[test]
fn the_seed_is_a_read_only_disk_after_the_others() {
    let s = seeded(2, 1);
    assert_eq!(
        fd_order(&s),
        [
            Fd::Control,
            Fd::Console,
            Fd::FirmwareVars,
            Fd::Disk(0),
            Fd::Disk(1),
            Fd::Seed,
            Fd::Nic(0)
        ]
    );
    let a = args(&s).unwrap();
    assert!(after(&a, "-add-fd").contains(&"fd=7,set=7"));
    assert!(after(&a, "-blockdev").contains(
        &"driver=raw,node-name=seed,read-only=on,file.driver=file,file.filename=/dev/fdset/7,file.read-only=on"
    ));
    assert!(after(&a, "-device").contains(&"virtio-blk-pci,drive=seed,serial=cidata"));
    assert!(after(&a, "-netdev").contains(&"tap,id=nic0,fd=8"));
}

#[test]
fn the_largest_seeded_vm_fits_the_pool() {
    let s = seeded(MAX_DISKS - 1, MAX_NICS);
    let a = args(&s).unwrap();
    assert!(a.len() <= MAX_ARGS, "{}", a.len());
    assert!(fd_order(&s).len() <= 16);
    assert!(args(&seeded(MAX_DISKS, 1)).is_err());
    // A disk can't take the seed's serial, unless there is no seed.
    let mut s = seeded(2, 0);
    s.disks[1].serial = "cidata".to_owned();
    assert!(args(&s).is_err());
    s.cloud_init = None;
    assert!(args(&s).is_ok());
}

fn with_app(disks: usize, nics: usize) -> VmSpec {
    let mut s = spec(disks, nics);
    s.app = Some(App {
        description: br#"{"format":1,"containers":[]}"#.to_vec(),
    });
    s
}

#[test]
fn an_app_gets_its_channel_and_its_description_disk() {
    let s = with_app(2, 1);
    assert_eq!(
        fd_order(&s),
        [
            Fd::Control,
            Fd::Console,
            Fd::FirmwareVars,
            Fd::AppChannel,
            Fd::Disk(0),
            Fd::Disk(1),
            Fd::Description,
            Fd::Nic(0)
        ]
    );
    let a = args(&s).unwrap();
    assert_eq!(
        after(&a, "-chardev"),
        [
            "socket,id=qmp,fd=0,server=on,wait=off",
            "socket,id=console,fd=3,server=on,wait=off",
            "socket,id=app-channel,fd=5,server=on,wait=off"
        ]
    );
    assert!(after(&a, "-blockdev").contains(
        &"driver=raw,node-name=app,read-only=on,file.driver=file,file.filename=/dev/fdset/8,file.read-only=on"
    ));
    let devices = after(&a, "-device");
    assert!(devices.contains(&"virtio-blk-pci,drive=app,serial=app"));
    assert!(devices.contains(&"virtio-serial-pci,id=app-bus"));
    assert!(
        devices.contains(&"virtserialport,bus=app-bus.0,chardev=app-channel,name=ninelives.app.0")
    );
    assert!(after(&a, "-netdev").contains(&"tap,id=nic0,fd=9"));
    // A VM without an app has no serial bus.
    let plain = args(&spec(2, 1)).unwrap();
    assert!(
        !after(&plain, "-device")
            .iter()
            .any(|d| d.starts_with("virtio-serial"))
    );
}

#[test]
fn the_largest_app_vm_fits_the_pool() {
    let s = with_app(MAX_DISKS - 1, MAX_NICS);
    let a = args(&s).unwrap();
    assert!(a.len() <= MAX_ARGS, "{}", a.len());
    assert_eq!(fd_order(&s).len(), 16);
    assert!(args(&with_app(MAX_DISKS, 1)).is_err());
}

#[test]
fn an_image_disk_is_opened_read_only_without_o_direct() {
    let mut s = with_app(2, 0);
    s.disks[1].source = Source::Image {
        id: "ab".repeat(32),
        namespace: "system".into(),
    };
    let a = args(&s).unwrap();
    let blocks = after(&a, "-blockdev");
    assert!(
        blocks.contains(&"driver=file,node-name=disk1-file,filename=/dev/fdset/7,read-only=on"),
        "{blocks:?}"
    );
    assert!(
        blocks.contains(&"driver=raw,node-name=disk1,file=disk1-file,read-only=on,discard=unmap")
    );
    // Regular volumes beside it still use O_DIRECT and native AIO.
    assert!(blocks.contains(
        &"driver=file,node-name=disk0-file,filename=/dev/fdset/6,cache.direct=on,aio=native,read-only=off,discard=unmap"
    ));
    // Nothing of the image's id reaches the command line: it is an fd.
    assert!(!a.iter().any(|x| x.contains(&"ab".repeat(32))));
}

/// A disk of two copies is an NBD connection the driver hands in: no
/// `-add-fd`, no file, and the raw node and device as any disk's.
#[test]
fn a_disk_of_two_copies_is_an_nbd_connection_handed_in() {
    let mut s = spec(2, 0);
    s.disks[1].source = Source::Served {
        by: crate::Provider::Replicated,
        volume: "v1f-d1".to_owned(),
        start: 3,
    };
    let a = args(&s).unwrap();
    assert_eq!(after(&a, "-add-fd"), ["fd=4,set=4", "fd=5,set=5"]);
    let blockdevs = after(&a, "-blockdev");
    assert!(blockdevs.contains(
        &"driver=nbd,node-name=disk1-file,server.type=fd,server.str=6,export=v1f-d1,read-only=on"
    ));
    assert!(
        blockdevs
            .contains(&"driver=raw,node-name=disk1,file=disk1-file,read-only=on,discard=unmap")
    );
    // It stops the guest on an error that can't be carried over; the
    // file disk beside it keeps QEMU's defaults.
    let devices = after(&a, "-device");
    assert!(
        devices
            .iter()
            .any(|d| d.starts_with("virtio-blk-pci,drive=disk1,")
                && d.ends_with(",werror=stop,rerror=stop"))
    );
    assert!(
        devices
            .iter()
            .any(|d| d.starts_with("virtio-blk-pci,drive=disk0,") && !d.contains("error"))
    );
    assert_eq!(fd_order(&s).len(), fd_order(&spec(2, 0)).len());
    // One on a storage box is the same connection.
    let mut boxed = s.clone();
    if let Source::Served { by, .. } = &mut boxed.disks[1].source {
        *by = crate::Provider::Box;
    }
    assert_eq!(args(&boxed).unwrap(), a);
    // Its volume is one of the VM's: no other disk may name it.
    s.disks[0].source = Source::Volume("v1f-d1".to_owned());
    assert!(args(&s).is_err());
}

/// An ISO on a CD drive (vm-images.md): on the SATA controller's next port,
/// whatever came before it, booted from when it is the boot disk, read-only
/// and opened by fd like any image.
#[test]
fn an_iso_is_a_cd_drive_on_the_sata_ports() {
    let mut s = spec(3, 0);
    s.disks[0].bus = Bus::Sata;
    s.disks[0].boot = false;
    s.disks[2] = Disk {
        bus: Bus::Cd,
        source: Source::Image {
            id: "cd".repeat(32),
            namespace: "acme".into(),
        },
        serial: "cd0".to_owned(),
        read_only: true,
        boot: true,
    };
    let a = args(&s).unwrap();
    let devices: Vec<_> = after(&a, "-device")
        .into_iter()
        .filter(|d| d.contains("drive=disk"))
        .collect();
    assert_eq!(
        devices,
        [
            "ide-hd,bus=ide.0,drive=disk0,serial=d0",
            "virtio-blk-pci,drive=disk1,serial=d1",
            "ide-cd,bus=ide.1,drive=disk2,serial=cd0,bootindex=0",
        ]
    );
    let blocks = after(&a, "-blockdev");
    assert!(
        blocks.contains(&"driver=raw,node-name=disk2,file=disk2-file,read-only=on,discard=unmap")
    );
    assert!(!a.iter().any(|x| x.contains(&"cd".repeat(32))));
}

/// An Arm machine's command line differs from a PC's in the machine, its
/// firmware, its screen with what a person types and points on, and nothing
/// else.
#[test]
fn an_arm_vm_is_a_virt_machine() {
    let s = seeded(2, 1);
    let (pc, arm) = (args(&s).unwrap(), args_on(Board::Virt, &s).unwrap());
    assert_eq!(
        after(&arm, "-machine"),
        [
            "virt,accel=kvm,gic-version=host,usb=off,dump-guest-core=off,mem-merge=off,pflash0=fw-code,pflash1=fw-vars"
        ]
    );
    assert!(after(&arm, "-global").is_empty());
    let differs = |a: &[String], b: &[String], flag| -> Vec<String> {
        let b = after(b, flag);
        let only = after(a, flag).into_iter().filter(|x| !b.contains(x));
        only.map(str::to_owned).collect()
    };
    assert_eq!(
        differs(&arm, &pc, "-blockdev"),
        [
            "driver=file,node-name=fw-code-file,filename=/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd,read-only=on"
        ]
    );
    assert_eq!(
        differs(&arm, &pc, "-device"),
        ["ramfb", "virtio-keyboard-pci", "virtio-tablet-pci"]
    );
    assert_eq!(differs(&pc, &arm, "-device"), ["bochs-display"]);
    for flag in ["-add-fd", "-chardev", "-netdev", "-sandbox", "-cpu", "-m"] {
        assert_eq!(after(&arm, flag), after(&pc, flag), "{flag}");
    }
}

/// `virt` has no SATA controller: a CD is on the SCSI one, with or without a
/// disk there, and a SATA disk or BIOS is refused.
#[test]
fn an_arm_vm_has_its_cd_on_scsi() {
    let mut s = spec(2, 0);
    s.disks[1] = Disk {
        bus: Bus::Cd,
        source: Source::Image {
            id: "a".repeat(64),
            namespace: "public".to_owned(),
        },
        serial: "cd0".to_owned(),
        read_only: true,
        boot: false,
    };
    let devices = |s: &VmSpec| -> Vec<String> {
        let a = args_on(Board::Virt, s).unwrap();
        let scsi = after(&a, "-device").into_iter();
        let scsi = scsi.filter(|d| d.contains("scsi") || d.contains("ide"));
        scsi.map(str::to_owned).collect()
    };
    let cd = "scsi-cd,bus=scsi.0,scsi-id=1,drive=disk1,serial=cd0";
    assert_eq!(devices(&s), ["virtio-scsi-pci,id=scsi", cd]);
    s.disks[0].bus = Bus::Scsi;
    let disk = "scsi-hd,bus=scsi.0,scsi-id=0,drive=disk0,serial=d0,bootindex=0";
    assert_eq!(devices(&s), ["virtio-scsi-pci,id=scsi", disk, cd]);
    s.disks[0].bus = Bus::Sata;
    assert_eq!(args_on(Board::Virt, &s), Err(SpecError::NeedsPc));
    let mut bios = spec(1, 0);
    bios.firmware = Firmware::Bios;
    assert_eq!(args_on(Board::Virt, &bios), Err(SpecError::NeedsPc));
    // The largest VM there still fits the pool.
    let mut most = with_app(MAX_DISKS - 1, MAX_NICS);
    most.disks[1].bus = Bus::Scsi;
    assert!(args_on(Board::Virt, &most).unwrap().len() <= MAX_ARGS);
}

#[test]
fn a_processor_names_its_board() {
    for board in [Board::Q35, Board::Virt] {
        assert_eq!(Board::of(board.processor()), Some(board));
        assert!(VmId::new(board.processor()).is_ok(), "it is a label");
    }
    assert_eq!(Board::of("riscv64"), None);
}

#[test]
fn incoming_migration_args_append_defer_within_pool_limit() {
    let s = spec(2, 1);
    let plain = args(&s).unwrap();
    let incoming = args_incoming(&s).unwrap();
    assert_eq!(incoming.len(), plain.len() + 2);
    assert_eq!(&incoming[..plain.len()], &plain[..]);
    assert_eq!(&incoming[plain.len()..], ["-incoming", "defer"]);
    assert!(incoming.len() <= MAX_ARGS);
}
