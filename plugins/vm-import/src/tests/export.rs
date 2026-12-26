//! Exports made by hand, so that a test can make any one thing in them wrong,
//! and disks made by qemu-img.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use ring::digest;

use crate::conf::{Controller, Firmware, Medium};
use crate::export::{Error, Export};
use crate::ovf::Ovf;
use crate::plan::{Bus, Options, Plan};
use crate::tar::Archive;
use crate::{vmdk, xml};

pub(crate) const GRAIN: usize = 64 << 10;

/// Bytes that no other block has.
pub(crate) fn block(n: usize) -> Vec<u8> {
    (0..GRAIN)
        .map(|i| (n * 31 + i / 256 + i % 251) as u8)
        .collect()
}

/// The disk in the two files that qemu-img made: 5 MiB and one sector.
pub(crate) fn disk() -> Vec<u8> {
    let mut raw = vec![0; (5 << 20) + 512];
    for n in [0, 3, 4, 63] {
        raw[n * GRAIN..][..GRAIN].copy_from_slice(&block(n));
    }
    raw[5 << 20..].copy_from_slice(&block(80)[..512]);
    raw
}

pub(crate) fn inflated(gz: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(gz)
        .read_to_end(&mut raw)
        .unwrap();
    raw
}

pub(crate) fn sparse() -> Vec<u8> {
    inflated(include_bytes!("../../tests/fixtures/sparse.vmdk.gz"))
}

fn stream() -> Vec<u8> {
    inflated(include_bytes!("../../tests/fixtures/stream.vmdk.gz"))
}

const DESCRIPTOR: &str = "# Disk DescriptorFile
version=1
CID=5fa8946e
parentCID=ffffffff
createType=\"streamOptimized\"

# Extent description
RW 10241 SPARSE \"shop-disk1.vmdk\"

ddb.adapterType = \"lsilogic\"
";

/// What VMware's and VirtualBox's exporters write: marks, and the tables last.
fn marked(blocks: &[(u64, Vec<u8>)], descriptor: &str) -> Vec<u8> {
    let mut raw = vec![0; 3 * 512];
    raw[..4].copy_from_slice(b"KDMV");
    for (at, n) in [(4, 3_u32), (8, 0x30001), (44, 512)] {
        raw[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    for (at, n) in [
        (12, 10241_u64),
        (20, 128),
        (28, 1),
        (36, 2),
        (56, u64::MAX),
        (64, 3),
    ] {
        raw[at..at + 8].copy_from_slice(&n.to_le_bytes());
    }
    raw[73..79].copy_from_slice(b"\n \r\n\x01\0");
    let mut header = raw[..512].to_vec();
    raw[512..512 + descriptor.len()].copy_from_slice(descriptor.as_bytes());
    let mut table = vec![0; 4 * 512];
    for (sector, data) in blocks {
        let mut packed = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        packed.write_all(data).unwrap();
        let packed = packed.finish().unwrap();
        let entry = (*sector / 128) as usize * 4;
        let place = (raw.len() / 512) as u32;
        if let Some(entry) = table.get_mut(entry..entry + 4) {
            entry.copy_from_slice(&place.to_le_bytes());
        }
        raw.extend(sector.to_le_bytes());
        raw.extend((packed.len() as u32).to_le_bytes());
        raw.extend(packed);
        raw.resize(raw.len().next_multiple_of(512), 0);
    }
    let mut end = |kind: u32, data: &[u8]| {
        raw.extend((data.len() as u64 / 512).to_le_bytes());
        raw.extend([0; 4]);
        raw.extend(kind.to_le_bytes());
        raw.resize(raw.len().next_multiple_of(512), 0);
        let at = raw.len() as u64 / 512;
        raw.extend(data);
        at
    };
    let table = end(1, &table);
    let mut list = vec![0; 512];
    list[..4].copy_from_slice(&(table as u32).to_le_bytes());
    let list = end(2, &list);
    header[56..64].copy_from_slice(&list.to_le_bytes());
    end(3, &header);
    end(0, &[]);
    raw
}

fn blocks() -> Vec<(u64, Vec<u8>)> {
    let mut last = block(80);
    last[512..].fill(0);
    let whole = [0, 3, 4, 63].map(|n| (n as u64 * 128, block(n)));
    whole.into_iter().chain([(80 * 128, last)]).collect()
}

fn unpack(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut disk = vec![0; 8 << 20];
    let mut seen = std::collections::BTreeSet::new();
    let size = vmdk::unpack(raw, |at, bytes| {
        assert!(seen.insert(at), "each place once");
        disk[at as usize..][..bytes.len()].copy_from_slice(bytes);
        Ok(())
    });
    disk.truncate(size.map_err(|e| e.to_string())? as usize);
    Ok(disk)
}

#[test]
fn every_kind_of_disk_comes_out_as_it_went_in() {
    for raw in [sparse(), stream(), marked(&blocks(), DESCRIPTOR)] {
        assert!(unpack(&raw).unwrap() == disk());
    }
}

/// Writes the hand-made disk to where qemu-img can be asked about it.
#[test]
#[ignore = "by hand: VMDK=/tmp/x.vmdk, then qemu-img convert -O raw and cmp"]
fn write_it_for_qemu() {
    let path = std::env::var("VMDK").unwrap();
    std::fs::write(&path, marked(&blocks(), DESCRIPTOR)).unwrap();
    std::fs::write(format!("{path}.raw"), disk()).unwrap();
}

#[test]
fn a_disk_cut_off_anywhere_is_refused() {
    let raw = marked(&blocks(), DESCRIPTOR);
    for cut in (0..raw.len()).step_by(509) {
        assert!(unpack(&raw[..cut]).is_err(), "{cut}");
    }
    // qemu-img adds zeros after the last block, and nothing needs them.
    let raw = stream();
    let end = raw.iter().rposition(|b| *b != 0).unwrap();
    for cut in (0..end).step_by(509) {
        assert!(unpack(&raw[..cut]).is_err(), "{cut}");
    }
    let raw = sparse();
    let end = raw.iter().rposition(|b| *b != 0).unwrap();
    for cut in (0..end).step_by(4093) {
        assert!(unpack(&raw[..cut]).is_err(), "{cut}");
    }
}

#[test]
fn no_other_file_is_opened() {
    let with = |from: &str, to: &str| {
        let text = DESCRIPTOR.replace(from, to);
        assert_ne!(text, DESCRIPTOR);
        unpack(&marked(&blocks(), &text)).unwrap_err()
    };
    let snapshot = "only what changed since another disk";
    assert!(with("parentCID=ffffffff", "parentCID=5fa8946d").contains(snapshot));
    assert!(with("version=1", "parentFileNameHint = \"/etc/shadow\"").contains(snapshot));
    let elsewhere = "its data is in other files";
    for extent in [
        "RW 10241 FLAT \"/home/ana/.ssh/id_ed25519\" 0",
        "rw 10241 VMFS \"shop-flat.vmdk\"",
        "RW 10241 SPARSE \"a.vmdk\"\nRW 2 SPARSE \"../b.vmdk\"",
    ] {
        let error = with("RW 10241 SPARSE \"shop-disk1.vmdk\"", extent);
        assert!(error.contains(elsewhere), "{error}");
    }
    assert!(with("RW 10241", "# 10241").contains("one part of a disk"));
    let alone = format!("{DESCRIPTOR}{}", " ".repeat(512));
    assert!(
        unpack(alone.as_bytes()).unwrap_err().contains(elsewhere),
        "a description with no data"
    );
}

#[test]
fn a_disk_that_lies_is_refused() {
    let whole = marked(&blocks(), DESCRIPTOR);
    let first = 3 * 512;
    let with = |at: usize, bytes: &[u8]| {
        let mut raw = whole.clone();
        raw[at..at + bytes.len()].copy_from_slice(bytes);
        unpack(&raw).unwrap_err()
    };
    let damaged = |at: usize| format!("it is damaged at byte {at}");
    // Its length: none, and more than is read.
    assert_eq!(with(12, &0_u64.to_le_bytes()), damaged(0));
    assert_eq!(with(12, &(1_u64 << 40).to_le_bytes()), damaged(0));
    // The size of a block.
    for n in [0_u64, 3, 8192, 1 << 63] {
        assert_eq!(with(20, &n.to_le_bytes()), damaged(0), "{n}");
    }
    // Where the description is, and how much stands before the blocks.
    assert_eq!(with(28, &u64::MAX.to_le_bytes()), damaged(28));
    assert_eq!(with(36, &(1_u64 << 40).to_le_bytes()), damaged(28));
    assert_eq!(with(64, &(1_u64 << 60).to_le_bytes()), damaged(512));
    // Changed line ends, as a copy in text mode does.
    assert_eq!(with(73, b"\n \n\n"), damaged(0));
    assert!(with(4, &4_u32.to_le_bytes()).contains("newer version"));
    assert!(with(77, &[2]).contains("another way"));
    // A block past the end, between two blocks, and too long.
    assert_eq!(with(first, &(81_u64 * 128).to_le_bytes()), damaged(first));
    assert_eq!(with(first, &1_u64.to_le_bytes()), damaged(first));
    assert_eq!(with(first + 8, &u32::MAX.to_le_bytes()), damaged(first));
    // Its data.
    assert_eq!(with(first + 40, &[0xff; 8]), damaged(first));
    // A mark of no kind.
    let end = whole.len() - 512;
    assert_eq!(with(end + 12, &[9]), damaged(end));

    // One block twice, and one that is longer or shorter than a block.
    let mut twice = blocks();
    twice[1] = twice[0].clone();
    assert!(
        unpack(&marked(&twice, DESCRIPTOR))
            .unwrap_err()
            .contains("damaged")
    );
    for len in [GRAIN - 1, GRAIN + 1, 64 << 20] {
        let long = [(0, vec![7; len])];
        assert_eq!(
            unpack(&marked(&long, DESCRIPTOR)).unwrap_err(),
            damaged(first),
            "{len}"
        );
    }

    // Tables that put two blocks in one place, or one in the tables, or that
    // aren't there.
    let sparse = sparse();
    let word = |raw: &[u8], at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
    let list = word(&sparse, 56) as usize * 512;
    let table = word(&sparse, list) as usize * 512;
    let with = |at: usize, n: u32| {
        let mut raw = sparse.clone();
        raw[at..at + 4].copy_from_slice(&n.to_le_bytes());
        unpack(&raw).unwrap_err()
    };
    let fourth = word(&sparse, table + 12);
    assert!(with(table, fourth).contains("damaged"));
    assert!(with(table, 2).contains("damaged"));
    assert!(with(list, 1 << 30).contains("aren't at its start"));
    assert!(with(56, 1 << 30).contains("aren't at its start"));
}

const ESXI: &str = include_str!("../../tests/fixtures/esxi.ovf");
const VBOX: &str = include_str!("../../tests/fixtures/virtualbox.ovf");

fn conf(text: &str) -> Ovf {
    Ovf::parse(text.as_bytes()).unwrap()
}

#[test]
fn an_ovf_from_esxi() {
    let ovf = conf(ESXI);
    let c = &ovf.conf;
    assert_eq!(c.name.as_deref(), Some("Shop & Till"));
    assert_eq!((c.vcpus, c.memory_mib), (4, 8192));
    assert_eq!(c.firmware, Firmware::Uefi);
    assert!(c.vars.unwrap().secure_boot && !c.windows && !c.virtio_scsi);
    let drives: Vec<_> = c
        .drives
        .iter()
        .map(|d| (d.slot.to_string(), d.medium))
        .collect();
    assert_eq!(
        drives,
        [
            ("scsi0".to_owned(), Medium::Disk),
            ("scsi17".to_owned(), Medium::Disk),
            ("sata0".to_owned(), Medium::Cd),
        ],
        "the second controller's come after the first one's"
    );
    assert_eq!(c.boot, Some(vec!["scsi0".to_owned()]));
    assert_eq!(c.device("scsi0"), "vmdisk1");
    let nic = &c.nics[0];
    assert_eq!((nic.number, nic.model.as_str()), (0, "vmxnet3"));
    assert_eq!(nic.bridge.as_deref(), Some("VM Network"));
    assert_eq!(nic.mac, Some([0, 0x0c, 0x29, 0x5a, 0x11, 0x02]));
    assert_eq!(c.nics[1].mac, None);
    assert!(c.nics[1].down);
    assert_eq!(c.notes.text(), "Till password is hunter2");
    let sizes: Vec<_> = ovf.disks.iter().map(|d| (d.size, &d.file)).collect();
    assert_eq!(
        sizes,
        [
            (40 << 30, &Some("shop-disk1.vmdk".to_owned())),
            (200 << 30, &None)
        ]
    );
    assert_eq!(c.unused, 1);
    // The larger size to choose from isn't the default.
    assert!(!format!("{ovf:?}").contains("hunter2"));
}

#[test]
fn an_ovf_from_virtualbox() {
    let ovf = conf(VBOX);
    let c = &ovf.conf;
    assert_eq!(c.name.as_deref(), Some("till"));
    assert_eq!((c.vcpus, c.memory_mib), (1, 2048));
    assert_eq!(c.firmware, Firmware::Bios);
    assert!(c.windows && c.local_time);
    let slots: Vec<_> = c.drives.iter().map(|d| d.slot.to_string()).collect();
    assert_eq!(slots, ["ide2", "sata0"], "the CD is on the second IDE");
    assert_eq!(c.boot, Some(vec!["sata0".to_owned()]));
    assert_eq!(c.nics[0].mac, Some([8, 0, 0x27, 0x4e, 0xa1, 0x0b]));
    assert_eq!(c.nics[0].model, "e1000");
    assert!(c.others.contains("a sound card"));
}

#[test]
fn an_nvme_disk_and_virtio_scsi() {
    let nvme = ESXI
        .replace(
            "<rasd:ResourceSubType>VirtualSCSI</rasd:ResourceSubType>",
            "<rasd:ResourceSubType>vmware.nvme.controller</rasd:ResourceSubType>",
        )
        .replace(
            "<rasd:ResourceType>6</rasd:ResourceType>",
            "<rasd:ResourceType>20</rasd:ResourceType>",
        );
    let c = conf(&nvme).conf;
    assert!(
        c.drives
            .iter()
            .any(|d| d.slot.controller == Controller::Nvme)
    );
    let c = conf(&ESXI.replace("VirtualSCSI", "VirtioSCSI")).conf;
    assert!(c.virtio_scsi);
}

fn ovf_error(text: &str) -> String {
    Ovf::parse(text.as_bytes()).unwrap_err().to_string()
}

#[test]
fn an_ovf_that_makes_no_sense_is_refused() {
    let with = |from: &str, to: &str| {
        let text = ESXI.replacen(from, to, 1);
        assert_ne!(text, ESXI, "{from}");
        ovf_error(&text)
    };
    let file = "ovf:href=\"shop-disk1.vmdk\"";
    for path in [
        "../shop.vmdk",
        "/etc/shadow",
        "C:\\shop.vmdk",
        "https://example.com/shop.vmdk",
        "..",
        "",
    ] {
        let error = with(file, &format!("ovf:href=\"{path}\""));
        assert!(error.contains("isn't the name of a file"), "{error}");
    }
    for (from, to, says) in [
        (
            "ovf:size=\"14848\"",
            "ovf:chunkSize=\"7\"",
            "split into pieces",
        ),
        (
            "ovf:size=\"14848\"",
            "ovf:compression=\"gzip\"",
            "compressed as a whole",
        ),
        ("ovf:size=\"14848\"", "ovf:size=\"-1\"", "a file's size"),
        (
            "ovf:fileRef=\"file1\"",
            "ovf:fileRef=\"file9\"",
            "a file that isn't in it",
        ),
        (
            "ovf:fileRef=\"file1\"",
            "ovf:parentRef=\"vmdisk0\"",
            "without its snapshots",
        ),
        (
            "ovf:capacity=\"40\"",
            "ovf:capacity=\"99999999999999\"",
            "the size of the disk",
        ),
        ("ovf:capacity=\"40\"", "", "the size of the disk"),
        ("byte * 2^30", "byte * 2^99", "the size of the disk"),
        ("vmdk.html#stream", "qcow2.html", "isn't a vmdk"),
        ("ovf:/disk/vmdisk2", "ovf:/disk/vmdisk1", "attached twice"),
        ("ovf:/disk/vmdisk2", "/etc/shadow", "isn't described"),
        (
            "<rasd:VirtualQuantity>8192<",
            "<rasd:VirtualQuantity>much<",
            "how much memory",
        ),
        (
            "<rasd:VirtualQuantity>4<",
            "<rasd:VirtualQuantity>0<",
            "how many processors",
        ),
        ("ovf:diskId=\"vmdisk2\"", "ovf:diskId=\"vmdisk1\"", "twice"),
    ] {
        let error = with(from, to);
        assert!(error.contains(says), "{to}: {error}");
    }
    let start = ESXI.find("<VirtualSystem ").unwrap();
    let end = ESXI.find("</VirtualSystem>").unwrap() + "</VirtualSystem>".len();
    let two = ESXI.replace(&ESXI[start..end], &ESXI[start..end].repeat(2));
    assert!(ovf_error(&two).contains("2 VMs"));
    let none = ESXI.replace(&ESXI[start..end], "");
    assert!(ovf_error(&none).contains("no VM"));
    assert_eq!(ovf_error("<html/>"), "this isn't an ovf");
}

#[test]
fn xml_reaches_nothing_outside_itself() {
    let error = |text: &str| xml::parse(text.as_bytes()).unwrap_err().0;
    let bomb =
        "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY b \"bb\"><!ENTITY c \"&b;&b;\">]><a>&c;</a>";
    assert!(error(bomb).contains("document type"));
    let outside = "<!DOCTYPE a SYSTEM \"file:///etc/shadow\"><a/>";
    assert!(error(outside).contains("document type"));
    assert!(error("<a>&b;</a>").contains("entity"));
    for text in ["<a>&#0x41;</a>", "<a>&#xD800;</a>", "<a>&#+65;</a>", "<a>&"] {
        assert!(error(text).contains("entity") || error(text).contains("ends"));
    }
    assert!(error(&"<a>".repeat(100)).contains("too many"));
    assert!(error(&format!("<a>{}</a>", "<b/>".repeat(100_001))).contains("too many"));
    for text in [
        "",
        "<",
        "<a",
        "<a b",
        "<a b=",
        "<a b='",
        "<a>",
        "<a></b>",
        "</a>",
        "<a/><b/>",
        "x<a/>",
        "<a/>x",
        "<a b=c/>",
        "<!--",
        "<a><![CDATA[",
        "<?xml",
        "< a/>",
        "<a:/>",
        "<:a/>",
        "<é",
    ] {
        assert!(xml::parse(text.as_bytes()).is_err(), "{text}");
    }
    let node =
        xml::parse("\u{feff}<x:a b='1 &lt; 2'>c&#x41;<!-- d --><![CDATA[&e;]]></x:a>".as_bytes());
    let root = xml::parse(b"<r><a>1</a><a> &amp;&#65;<![CDATA[&e;]]> </a><!--<a>--></r >").unwrap();
    assert_eq!(node.unwrap().get("b"), Some("1 < 2"));
    assert_eq!(root.text_of("a"), Some("1"));
    assert_eq!(root.all("a").count(), 2);
    assert_eq!(root.text_of("b"), None);
}

/// One entry of a tar archive.
fn entry(kind: u8, name: &str, data: &[u8], big: bool) -> Vec<u8> {
    let mut raw = vec![0; 512];
    raw[..name.len()].copy_from_slice(name.as_bytes());
    raw[100..108].copy_from_slice(b"0000644\0");
    if big {
        raw[124] = 0x80;
        raw[128..136].copy_from_slice(&(data.len() as u64).to_be_bytes());
    } else {
        raw[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    }
    raw[156] = kind;
    raw[257..265].copy_from_slice(b"ustar\x0000");
    raw[148..156].fill(b' ');
    let sum: u32 = raw.iter().map(|b| u32::from(*b)).sum();
    raw[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    raw.extend(data);
    raw.resize(raw.len().next_multiple_of(512), 0);
    raw
}

fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut raw: Vec<u8> = files
        .iter()
        .flat_map(|(name, data)| entry(b'0', name, data, false))
        .collect();
    raw.resize(raw.len() + 1024, 0);
    raw
}

fn hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

fn manifest(kind: &str, files: &[(&str, &[u8])]) -> String {
    let algorithm = match kind {
        "SHA1" => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        "SHA256" => &digest::SHA256,
        _ => &digest::SHA512,
    };
    files
        .iter()
        .map(|(name, data)| {
            let sum = hex(digest::digest(algorithm, data).as_ref());
            format!("{kind}({name})= {sum}\r\n")
        })
        .collect()
}

/// An export with the disk of these tests, whose length its ovf says.
fn parts() -> (String, Vec<u8>) {
    let disk = marked(&blocks(), DESCRIPTOR);
    let ovf = ESXI.replace(
        "ovf:size=\"14848\"",
        &format!("ovf:size=\"{}\"", disk.len()),
    );
    (ovf, disk)
}

fn read(ova: Vec<u8>) -> Result<(Plan, BTreeMap<String, u64>), Error> {
    let mut export = Export::open_ova(Cursor::new(ova))?;
    let mut data = BTreeMap::new();
    let found = export.unpack(|disk, _, bytes| {
        *data.entry(disk.to_owned()).or_insert(0) += bytes.len() as u64;
        Ok(())
    })?;
    let options = Options {
        networks: [("VM Network".to_owned(), "office".to_owned())].into(),
        name: Some("shop".to_owned()),
        ..Options::default()
    };
    Ok((Plan::of(&export.ovf.conf, &found, &options), data))
}

#[test]
fn an_ova_becomes_a_plan() {
    let (ovf, disk) = parts();
    let files = [
        ("shop.ovf", ovf.as_bytes()),
        ("shop-disk1.vmdk", disk.as_slice()),
    ];
    // Without a manifest, and with each kind of it, first or last.
    let mut plans = vec![read(tar(&files)).unwrap()];
    for kind in ["SHA1", "SHA256", "SHA512"] {
        let sums = manifest(kind, &files);
        let sums = ("shop.mf", sums.as_bytes());
        plans.push(read(tar(&[files[0], sums, files[1]])).unwrap());
        plans.push(read(tar(&[files[0], files[1], sums])).unwrap());
    }
    // Sizes in the two ways that a large disk needs.
    let big = [
        entry(b'0', "shop.ovf", ovf.as_bytes(), false),
        entry(b'0', "shop-disk1.vmdk", &disk, true),
    ];
    plans.push(read(big.concat()).unwrap());
    let size = format!("size={}\n", disk.len());
    let size = format!("{} {size}", size.len() + 3);
    let mut long = entry(b'0', "short", &disk, false);
    long[124..136].copy_from_slice(b"00000000000\0");
    long[148..156].fill(b' ');
    let sum: u32 = long[..512].iter().map(|b| u32::from(*b)).sum();
    long[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let path = "24 path=shop-disk1.vmdk\n";
    assert_eq!(path.len(), 24);
    let pax = [
        entry(b'g', "all", b"11 a=bcdef\n", false),
        entry(b'0', "shop.ovf", ovf.as_bytes(), false),
        entry(b'x', "next", format!("{size}{path}").as_bytes(), false),
        long,
    ];
    plans.push(read(pax.concat()).unwrap());
    // Only one had no manifest among those made with `files`, and says so.
    let unchecked: Vec<bool> = plans.iter().map(|p| p.0.unchecked).collect();
    assert_eq!(
        unchecked,
        [true, false, false, false, false, false, false, true, true]
    );
    let text = plans[0].0.text(80);
    assert!(text.contains(", with no manifest to check it against\n"));
    for plan in &mut plans {
        plan.0.unchecked = false;
    }
    for plan in &plans {
        assert_eq!(*plan, plans[0]);
    }

    let (plan, data) = &plans[0];
    assert!(plan.possible(), "{:?}", plan.blocked);
    assert_eq!(data["vmdisk1"], (4 * GRAIN + 512) as u64);
    let disks: Vec<_> = plan
        .disks
        .iter()
        .map(|d| (d.was.to_string(), d.size_gib, d.bus, d.boot))
        .collect();
    assert_eq!(
        disks,
        [
            ("scsi0".to_owned(), 40, Bus::Sata, true),
            ("scsi17".to_owned(), 200, Bus::Sata, false)
        ]
    );
    let text = plan.text(80);
    for line in [
        "shop, from an OVF export of \"Shop & Till\"\n",
        "The firmware's boot entries aren't in the export",
        "Secure Boot is off",
        "net0 is a virtio card, was vmxnet3",
        "net1 gets a new MAC address",
        "net1 is connected. Its cable was pulled before",
        "The disk scsi0 is on a SATA controller",
        "1 disk that wasn't attached",
        "The CD drive",
        "Its notes and tags",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    assert!(!text.contains("hunter2") && !text.contains("sesame"));
}

#[test]
fn a_changed_or_missing_file_is_named() {
    let (ovf, disk) = parts();
    let files = [
        ("shop.ovf", ovf.as_bytes()),
        ("shop-disk1.vmdk", disk.as_slice()),
    ];
    let sums = manifest("SHA256", &files);
    let error = |files: &[(&str, &[u8])]| read(tar(files)).unwrap_err().to_string();
    let mf = ("shop.mf", sums.as_bytes());

    // One bit, in a block, in what no reader looks at, and in a mark. The sum
    // is what is said, even where the disk makes no sense either.
    for at in [700, 1536, 1600, disk.len() - 1] {
        let mut changed = disk.clone();
        changed[at] ^= 4;
        let error = error(&[files[0], mf, ("shop-disk1.vmdk", &changed)]);
        assert!(
            error.contains("shop-disk1.vmdk isn't what the manifest says"),
            "{at}: {error}"
        );
    }
    let changed = ovf.replace("<rasd:VirtualQuantity>4<", "<rasd:VirtualQuantity>8<");
    let e = error(&[("shop.ovf", changed.as_bytes()), mf, files[1]]);
    assert!(e.contains("shop.ovf isn't what the manifest says"), "{e}");
    let short = &disk[..disk.len() - 512];
    let e = error(&[files[0], ("shop-disk1.vmdk", short)]);
    assert!(e.contains("another length than the ovf says"), "{e}");
    assert_eq!(error(&[files[0], mf]), "shop-disk1.vmdk is missing");
    let one = manifest("SHA256", &files[..1]);
    let e = error(&[files[0], ("shop.mf", one.as_bytes()), files[1]]);
    assert_eq!(e, "the manifest has no sum for shop-disk1.vmdk");
    for (sums, says) in [
        ("MD5(shop.ovf)= 00", "another kind"),
        ("SHA256(shop.ovf)= 00", "no sum"),
        ("SHA256(shop.ovf) 00", "no sum"),
        ("hello", "no sum"),
        ("SHA256(../shop.ovf)= 00", "no sum"),
        (&format!("{sums}{sums}"), "twice"),
    ] {
        let e = error(&[files[0], ("shop.mf", sums.as_bytes()), files[1]]);
        assert!(e.contains(says), "{e}");
    }
    assert_eq!(error(&[files[1]]), "there is no .ovf in this archive");
    let e = error(&[files[0], ("b.OVF", b"")]);
    assert_eq!(e, "there are several .ovf in this archive");
}

#[test]
fn an_archive_that_lies_is_refused() {
    let error = |raw: &[u8]| Archive::open(Cursor::new(raw)).unwrap_err().to_string();
    for name in ["../shop.ovf", "/etc/shop.ovf", "a/shop.ovf", "a\\b", ".."] {
        let e = error(&tar(&[(name, b"x")]));
        assert!(e.contains("isn't the name of a file but a path"), "{e}");
    }
    let path = "21 path=../shop.ovf\n";
    let raw = [
        entry(b'x', "a", format!("{}{}", 20, &path[2..]).as_bytes(), false),
        entry(b'0', "b", b"x", false),
    ];
    assert!(error(&raw.concat()).contains("a path"));
    let raw = [entry(b'L', "a", b"../b\0", false), tar(&[("b", b"x")])];
    assert!(error(&raw.concat()).contains("a path"));
    for kind in *b"123456S" {
        let e = error(&entry(kind, "a", b"", false));
        assert!(e.contains("a link, a folder or a device"), "{e}");
    }
    assert!(error(&tar(&[("a", b"x"), ("A", b"y")])).contains("twice"));
    let many: Vec<String> = (0..257).map(|n| n.to_string()).collect();
    let many: Vec<_> = many.iter().map(|n| (n.as_str(), &b""[..])).collect();
    assert!(error(&tar(&many)).contains("more than 256"));

    let whole = tar(&[("a", &[7; 700]), ("b", b"x")]);
    assert_eq!(
        error(&whole[..1000]),
        "it ends in the middle of a file: it was cut off"
    );
    let mut bad = whole.clone();
    bad[1536] ^= 1;
    assert_eq!(error(&bad), "the archive is damaged at byte 1536");
    for other in [&b""[..], &[0; 1024], &[7; 1024], &whole[..100]] {
        let e = error(other);
        assert!(e.contains("isn't an ova") || e.contains("cut off"), "{e}");
    }
    // A length that no file has.
    let mut huge = entry(b'0', "a", b"", true);
    huge[128..136].fill(0xff);
    huge[148..156].fill(b' ');
    let sum: u32 = huge.iter().map(|b| u32::from(*b)).sum();
    huge[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    assert!(error(&huge).contains("cut off"));
    for record in [
        "",
        "5 a",
        "999 a=b\n",
        "0 a=b\n",
        "x a=b\n",
        "6 a=bc",
        "7 size=x\n",
    ] {
        let raw = [
            entry(b'x', "a", record.as_bytes(), false),
            tar(&[("b", b"x")]),
        ];
        let is = Archive::open(Cursor::new(raw.concat())).is_ok();
        assert_eq!(is, record.is_empty(), "{record}");
    }
}

/// Any byte changed, with no manifest to find it: an error, or a result, and
/// never a panic or a disk that isn't as long as it says.
#[test]
fn no_damage_makes_it_panic() {
    let (ovf, _) = parts();
    let small = marked(&blocks()[..1], DESCRIPTOR);
    let ovf = ovf.replace("ovf:size=", "ovf:other=");
    let ova = tar(&[("shop.ovf", ovf.as_bytes()), ("shop-disk1.vmdk", &small)]);
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize % n
    };
    let (mut fine, mut refused) = (0, 0);
    for _ in 0..4000 {
        let mut raw = ova.clone();
        for _ in 0..=next(3) {
            let at = next(raw.len());
            raw[at] = [0, 0xff, b'<', b'"', next(256) as u8][next(5)];
        }
        match read(raw) {
            Ok(_) => fine += 1,
            Err(e) => {
                assert!(!e.to_string().is_empty());
                refused += 1;
            }
        }
    }
    assert!(fine > 100 && refused > 1000, "{fine} {refused}");
    for whole in [sparse(), stream()] {
        for _ in 0..500 {
            let mut raw = whole.clone();
            // Where the tables are.
            let at = next(40 * 512);
            raw[at] = next(256) as u8;
            let _ = vmdk::unpack(raw.as_slice(), |at, bytes| {
                assert!(at + bytes.len() as u64 <= 64 << 40);
                Ok(())
            });
        }
    }
}
