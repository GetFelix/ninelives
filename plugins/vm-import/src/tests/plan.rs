use crate::conf::{Conf, Firmware};
use crate::plan::*;

const GIB: u64 = 1 << 30;

fn found(devices: &[(&str, u64)]) -> Found {
    Found {
        unchecked: false,
        devices: devices.iter().map(|(n, s)| ((*n).to_owned(), *s)).collect(),
        taken: Some(1_798_146_240),
        data: Some(
            [
                ("drive-scsi0", 21 * GIB),
                ("drive-scsi1", 40 * GIB),
                ("other", GIB),
            ]
            .map(|(n, d)| (n.to_owned(), d))
            .into(),
        ),
    }
}

fn options(networks: &[(&str, &str)]) -> Options {
    Options {
        id: Some("104".to_owned()),
        networks: networks
            .iter()
            .map(|(b, n)| ((*b).to_owned(), (*n).to_owned()))
            .collect(),
        ..Options::default()
    }
}

fn plan(conf: &str, devices: &[(&str, u64)], options: &Options) -> Plan {
    Plan::of(
        &Conf::parse(conf.as_bytes()).unwrap(),
        &found(devices),
        options,
    )
}

const SHOP: &str = "boot: order=scsi0;net0
cores: 4
ide2: local:vm-104-cloudinit,media=cdrom
ipconfig0: ip=192.0.2.14/24,gw=192.0.2.1
memory: 8192
name: shop
net0: virtio=BC:24:11:0A:33:01,bridge=vmbr0,firewall=1
net1: virtio=BC:24:11:7E:02:9C,bridge=vmbr0,tag=20
scsi0: local-lvm:vm-104-disk-0,size=32G
scsi1: local-lvm:vm-104-disk-1,size=200G
scsihw: virtio-scsi-pci
";
const SHOP_DISKS: [(&str, u64); 2] = [("drive-scsi0", 32 * GIB), ("drive-scsi1", 200 * GIB)];

fn shop() -> Options {
    options(&[("vmbr0", "office"), ("vmbr0.20", "guests")])
}

#[test]
fn a_usual_vm() {
    let plan = plan(SHOP, &SHOP_DISKS, &shop());
    assert!(plan.possible(), "{:?}", plan.blocked);
    let disks: Vec<_> = plan
        .disks
        .iter()
        .map(|d| (&*d.device, d.size_gib, d.bus, d.boot))
        .collect();
    assert_eq!(
        disks,
        [
            ("drive-scsi0", 32, Bus::Scsi, true),
            ("drive-scsi1", 200, Bus::Scsi, false)
        ]
    );
    let cards: Vec<_> = plan
        .cards
        .iter()
        .map(|c| (&*c.was, &*c.network, c.address.is_some()))
        .collect();
    assert_eq!(cards, [("net0", "office", true), ("net1", "guests", false)]);
    assert_eq!(
        plan.text(80),
        "\
shop, from Proxmox VM 104 \"shop\", backed up 2026-12-24 21:04 UTC

Comes over     4 vCPUs, 8 GiB memory
               2 disks: 32 GiB, 200 GiB (61 GiB of data)
               2 network cards with their MAC addresses
               192.0.2.14 on office, as a reserved address
               BIOS firmware
Will differ    The processor is the machine's own, was kvm64
               Network cards may get other names in Linux (such as ens18
                 before). A guest that sets its address by that name starts
                 without a network. Its console works
Stays behind   The firewall rules of net0
               The cloud-init settings. What they set is in the VM already
Not possible   nothing
"
    );
}

/// The lines of a plan that has something in the way.
fn blocked(plan: &Plan) -> Vec<String> {
    plan.blocked
        .iter()
        .map(|b| format!("{} [{}]", b.reason, b.option.as_deref().unwrap_or("")))
        .collect()
}

#[test]
fn a_bridge_without_a_network_stops_it() {
    let plan = plan(SHOP, &SHOP_DISKS, &options(&[("vmbr0", "office")]));
    assert_eq!(
        blocked(&plan),
        ["No network was named for vmbr0.20, where net1 is [--network vmbr0.20=<network>]"]
    );
    // One card's own name goes before its bridge's.
    let mut by_card = shop();
    by_card.networks.insert("net0".to_owned(), "lab".to_owned());
    let plan = super::plan::plan(SHOP, &SHOP_DISKS, &by_card);
    assert_eq!(plan.cards[0].network, "lab");
}

#[test]
fn disks_go_where_their_system_finds_them() {
    let conf = "name: a\nide0: x:0\nsata1: x:1\nscsi2: x:2\nvirtio3: x:3\n";
    let devices = [
        ("drive-ide0", GIB),
        ("drive-sata1", GIB + 512),
        ("drive-scsi2", GIB),
        ("drive-virtio3", GIB),
    ];
    let bus = |plan: &Plan| plan.disks.iter().map(|d| d.bus).collect::<Vec<_>>();
    let one = plan(conf, &devices, &options(&[]));
    assert_eq!(bus(&one), [Bus::Sata, Bus::Sata, Bus::Virtio, Bus::Sata]);
    assert!(one.possible() && one.disks[0].boot, "{:?}", one.blocked);
    assert!(
        one.differs
            .contains(&"The disk sata1 grows from 1 GiB to 2 GiB".to_owned()),
        "{:?}",
        one.differs
    );
    assert!(
        one.differs
            .iter()
            .any(|l| l.contains("scsi2 is on a SATA controller"))
    );
    let two = plan(
        &format!("{conf}scsihw: virtio-scsi-single\n"),
        &devices,
        &options(&[]),
    );
    assert_eq!(bus(&two), [Bus::Sata, Bus::Scsi, Bus::Virtio, Bus::Sata]);
}

#[test]
fn the_disk_it_starts_from() {
    let devices = [("drive-scsi0", GIB), ("drive-virtio0", GIB)];
    let boots = |more: &str, without: &[&str]| {
        let mut o = options(&[]);
        o.without = without.iter().map(|w| (*w).to_owned()).collect();
        let conf = format!("name: a\nide2: none,media=cdrom\nscsi0: x:0\nvirtio0: x:1\n{more}");
        let plan = plan(&conf, &devices, &o);
        assert!(
            plan.disks.iter().filter(|d| d.boot).count() == 1,
            "{plan:?}"
        );
        plan.disks.iter().find(|d| d.boot).unwrap().was.to_string()
    };
    assert_eq!(boots("", &[]), "scsi0");
    assert_eq!(boots("boot: order=ide2;net0;virtio0;scsi0", &[]), "virtio0");
    assert_eq!(boots("boot: cdn\nbootdisk: virtio0", &[]), "virtio0");
    assert_eq!(boots("boot: order=net0", &[]), "scsi0");
    assert_eq!(boots("", &["scsi0"]), "virtio0");
}

#[test]
fn a_disk_that_was_not_backed_up() {
    let conf =
        "name: a\nboot: order=scsi0\nscsi0: x:0\nscsi1: x:1,backup=0\nscsi2: x:2\nonboot: 1\n";
    let one = plan(conf, &[("drive-scsi0", GIB)], &options(&[]));
    assert!(one.possible());
    assert_eq!(
        one.stays[..2],
        [
            "The disk scsi2: it isn't in the backup",
            "The disk scsi1: it was set to be left out of backups",
        ]
    );
    let two = plan(conf, &[("drive-scsi1", GIB)], &options(&[]));
    assert_eq!(
        blocked(&two),
        ["The disk it starts from, scsi0, can't come: it isn't in the backup []"]
    );
}

#[test]
fn firmware() {
    let conf = |more: &str| format!("name: a\nscsi0: x:0\nbios: ovmf\n{more}");
    let of = |more: &str, vars: u64| {
        plan(
            &conf(more),
            &[("drive-scsi0", GIB), ("drive-efidisk0", vars)],
            &options(&[]),
        )
    };
    let four = of("efidisk0: x:1,efitype=4m,pre-enrolled-keys=1", VARS_4MB);
    assert_eq!(
        (four.firmware, four.vars.as_deref()),
        (Firmware::Uefi, Some("drive-efidisk0"))
    );
    assert!(
        four.differs
            .iter()
            .any(|l| l.starts_with("Secure Boot is off"))
    );
    // A volume can be longer than what it holds.
    assert!(of("efidisk0: x:1,efitype=4m", 4 << 20).vars.is_some());
    for (more, size, says) in [
        ("efidisk0: x:1", 128 << 10, "an older form"),
        ("efidisk0: x:1,efitype=4m", 512, "aren't in the backup"),
    ] {
        let plan = of(more, size);
        assert!(plan.possible() && plan.vars.is_none());
        assert!(
            plan.differs.iter().any(|l| l.contains(says)),
            "{:?}",
            plan.differs
        );
        assert!(plan.stays.is_empty(), "{:?}", plan.stays);
    }
}

#[test]
fn a_tpm_stops_it_until_it_is_left() {
    let conf = "name: a\nostype: win11\nscsi0: x:0\ntpmstate0: x:2\n";
    let devices = [("drive-scsi0", GIB), ("drive-tpmstate0-backup", 4 << 20)];
    let one = plan(conf, &devices, &options(&[]));
    assert_eq!(
        one.blocked[0].option.as_deref(),
        Some("--without tpmstate0")
    );
    let mut o = options(&[]);
    o.without.insert("tpmstate0".to_owned());
    let two = plan(conf, &devices, &o);
    assert!(two.possible());
    assert!(
        two.stays[0].contains("recovery key") && two.stays.len() == 1,
        "{:?}",
        two.stays
    );
    assert!(two.differs.iter().any(|l| l.contains("local time")));
}

#[test]
fn more_than_a_vm_here_has() {
    let mut conf = "name: A_b\ncores: 65\nmemory: 64\narch: aarch64\n".to_owned();
    let mut devices = Vec::new();
    for n in 0..9 {
        conf += &format!("scsi{n}: x:{n}\n");
        devices.push(format!("drive-scsi{n}"));
    }
    for n in 0..5 {
        conf += &format!("net{n}: virtio=02:00:00:00:00:0{}\n", n / 4);
    }
    conf += "net9: virtio=01:00:00:00:00:00\n";
    let mut devices: Vec<_> = devices.iter().map(|d| (&**d, GIB)).collect();
    devices[3].1 = 3 << 40;
    let networks: Vec<String> = (0..10).map(|n| format!("net{n}")).collect();
    let networks: Vec<_> = networks.iter().map(|n| (&**n, "lab")).collect();
    let lines = blocked(&plan(&conf, &devices, &options(&networks))).join("\n");
    for says in [
        "\"a_b\" can't be a name here",
        "It has 65 vCPUs",
        "It has 64 MiB of memory",
        "a VM for aarch64",
        "The disk scsi3 has 3 TiB, and one here has up to 2 TiB [--without scsi3]",
        "It has 9 disks",
        "It has 6 network cards",
        "Two of its network cards have one MAC address, net1 is the second",
        "The MAC address of net9",
    ] {
        assert!(lines.contains(says), "{says}\n{lines}");
    }
    let sata: String = (0..7).map(|n| format!("scsi{n}: x:{n}\n")).collect();
    let lines = blocked(&plan(
        &format!("name: a\n{sata}"),
        &devices[..3],
        &options(&[]),
    ));
    assert!(
        lines.is_empty(),
        "only the disks that come over count: {lines:?}"
    );
    devices[3].1 = GIB;
    let lines = blocked(&plan(&format!("name: a\n{sata}"), &devices, &options(&[])));
    assert!(
        lines[0].starts_with("7 of its disks need a SATA port"),
        "{lines:?}"
    );
}

#[test]
fn an_option_that_names_nothing_is_a_slip() {
    let mut o = shop();
    o.without.insert("scsi7".to_owned());
    o.without.insert("tpmstate0".to_owned());
    o.addresses
        .insert("net5".to_owned(), "192.0.2.9".parse().unwrap());
    let lines = blocked(&plan(SHOP, &SHOP_DISKS, &o));
    assert_eq!(lines.len(), 3, "{lines:?}");
}

#[test]
fn what_nobody_expects_is_said() {
    let conf = "name: Shop\nscsi0: x:0,mbps=5\nunused0: x:1\nhostpci0: 0000:01:00.0\nusb0: host=1234:5678\nfrobnicate: 1\nballoon: 0\nsmbios1: uuid=1\nnonsense\nnet0: rtl8139=02:00:00:00:00:01,bridge=v\n[s]\n";
    let plan = plan(
        conf,
        &[("drive-scsi0", GIB), ("drive-odd\u{1b}[0m", GIB)],
        &options(&[("v", "n")]),
    );
    let text = plan.text(200);
    for says in [
        "Its name is in lower case",
        "net0 is a virtio card, was rtl8139",
        "The speed limits of scsi0",
        "1 snapshot\n",
        "1 disk that wasn't attached",
        "These settings and devices: frobnicate, hostpci0, usb0",
        "1 line that couldn't be read",
        "drive-odd\u{fffd}[0m, which no setting mentions",
    ] {
        assert!(text.contains(says), "{says}\n{text}");
    }
    assert!(!text.contains('\u{1b}') && !text.contains("smbios"));
    assert_eq!(plan.name, "shop");
}

/// N4: whatever holds a secret, nothing of it is in what a person sees or in
/// anything that could be logged or sent.
#[test]
fn no_secret_comes_out() {
    let keys = [
        "cipassword",
        "ciuser",
        "sshkeys",
        "args",
        "hookscript",
        "cicustom",
        "nameserver",
        "searchdomain",
        "smbios1",
        "vmgenid",
        "hostpci0",
        "usb1",
        "serial0",
        "ivshmem",
        "virtiofs0",
        "amd-sev",
        "watchdog",
        "keyboard",
        "vga",
        "machine",
        "agent",
        "tags",
        "description",
        "something_new",
        "parent",
        "meta",
        "unused1",
        "startup",
    ];
    let mut conf =
        "#SECRET%20in notes\n#qmdump#map:scsi9:SECRET:SECRET:raw:\n#vzdump#SECRET\n".to_owned();
    for key in keys {
        conf += &format!("{key}: SECRET,password=SECRET\n");
    }
    conf += "SECRET with no colon\nSECRET: upper case is no setting\nide2: SECRET:vm-1-cloudinit,media=cdrom,SECRET=1\nscsi0: SECRET:x,serial=SECRET,SECRET=SECRET\nnet0: virtio=02:00:00:00:00:01,bridge=v,SECRET=SECRET\nipconfig0: ip=SECRET,gw=SECRET\nefidisk0: SECRET\ntpmstate0: SECRET\nname: a\n[SECRET]\nx: SECRET\n";
    let parsed = Conf::parse(conf.as_bytes()).unwrap();
    let mut o = options(&[("v", "n")]);
    let plan = Plan::of(&parsed, &found(&[("drive-scsi0", GIB)]), &o);
    let seen = format!("{plan:?}{}", plan.text(100));
    assert!(!seen.contains("SECRET"), "{seen}");
    assert!(plan.stays.iter().any(|l| l.contains("--notes")));
    // The notes are the person's to send.
    o.notes = true;
    let plan = Plan::of(&parsed, &found(&[("drive-scsi0", GIB)]), &o);
    assert!(
        plan.notes
            .as_ref()
            .unwrap()
            .text()
            .contains("SECRET in notes")
    );
    assert!(!format!("{plan:?}{}", plan.text(100)).contains("SECRET"));
}

#[test]
fn days_and_sizes() {
    let at = |taken: i64| {
        let mut f = found(&[]);
        f.taken = Some(taken);
        let conf = Conf::parse(b"name: a").unwrap();
        Plan::of(&conf, &f, &options(&[]))
            .text(80)
            .lines()
            .next()
            .unwrap()
            .to_owned()
    };
    assert!(at(0).ends_with("1970-01-01 00:00 UTC"));
    assert!(at(951_782_399).ends_with("2000-02-28 23:59 UTC"));
    assert!(at(951_825_600).ends_with("2000-02-29 12:00 UTC"));
    assert!(at(1_735_689_599).ends_with("2024-12-31 23:59 UTC"));
    assert!(!at(-1).contains("backed up") && !at(i64::MAX).contains("backed up"));
}
