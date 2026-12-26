use std::collections::BTreeMap;
use std::io::{self, Read};

use super::build::{Cluster, File, clusters, disk, extent, head, sum};
use crate::vma::{Device, Error, Reader, Sink, Unpacked};

/// Disks in memory, that say so if a place is written twice.
#[derive(Default)]
struct Disks(BTreeMap<String, Vec<u8>>, u64);

impl Sink for Disks {
    fn write(&mut self, device: &Device, at: u64, bytes: &[u8]) -> io::Result<()> {
        let size = usize::try_from(device.size).unwrap();
        let disk = self
            .0
            .entry(device.name.clone())
            .or_insert_with(|| vec![0; size]);
        let at = usize::try_from(at).unwrap();
        let place = &mut disk[at..at + bytes.len()];
        assert!(place.iter().all(|b| *b == 0), "written twice");
        place.copy_from_slice(bytes);
        self.1 += bytes.len() as u64;
        Ok(())
    }
}

/// Gives a few bytes at a time, as a pipe does.
struct Trickle<'a>(&'a [u8], usize);

impl Read for Trickle<'_> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.1 = self.1 % 1021 + 1;
        let n = to.len().min(self.1).min(self.0.len());
        to[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

const A: usize = 300 * 1024 + 4096 + 512;
const B: usize = 5 * 65536;

/// Two disks and the memory of a running VM, mixed and out of order.
fn file() -> (File, Vec<u8>, Vec<u8>) {
    let (a, b) = (disk(A, 1), disk(B, 2));
    let mut mixed = clusters(1, &a);
    mixed.extend(clusters(3, &b));
    mixed.push(Cluster(7, 0, vec![9; 65536]));
    mixed.push(Cluster(7, 1, vec![8; 4096]));
    mixed.reverse();
    mixed.swap(2, 7);
    let extents = mixed.chunks(5).map(extent).collect();
    let head = head(
        &[
            ("qemu-server.conf", b"cores: 2\n"),
            ("qemu-server.fw", b"[OPTIONS]\n"),
        ],
        &[
            (1, "drive-scsi0", A as u64),
            (3, "drive-virtio1", B as u64),
            (7, "vmstate", 1 << 40),
        ],
    );
    (File { head, extents }, a, b)
}

fn unpack(raw: &[u8]) -> Result<(Disks, Unpacked), Error> {
    let mut disks = Disks::default();
    let done = Reader::open(raw)?.unpack(&mut disks)?;
    Ok((disks, done))
}

fn refused(raw: &[u8]) -> String {
    match unpack(raw) {
        Ok(_) => panic!("read"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn the_header_says_what_is_in_it() {
    let (file, _, _) = file();
    let raw = file.bytes();
    let reader = Reader::open(&raw[..]).unwrap();
    let header = reader.header();
    assert_eq!(header.taken, 1_798_146_240);
    assert_eq!(header.config("qemu-server.conf"), Some(&b"cores: 2\n"[..]));
    assert_eq!(header.config("other"), None);
    let devices: Vec<_> = header
        .devices
        .iter()
        .map(|d| (d.id, &*d.name, d.is_memory()))
        .collect();
    assert_eq!(
        devices,
        [
            (1, "drive-scsi0", false),
            (3, "drive-virtio1", false),
            (7, "vmstate", true)
        ]
    );
}

#[test]
fn every_disk_comes_out_as_it_went_in() {
    let (file, a, b) = file();
    let (disks, done) = unpack(&file.bytes()).unwrap();
    assert_eq!(disks.0.len(), 2, "the memory isn't a disk");
    assert!(disks.0["drive-scsi0"] == a && disks.0["drive-virtio1"] == b);
    assert_eq!(done.written, disks.1);
    assert_eq!(done.written + done.zeros, (A + B) as u64);
    assert!(done.zeros > 128 << 10);
}

#[test]
fn a_pipe_gives_the_same() {
    let (file, a, _) = file();
    let raw = file.bytes();
    let mut disks = Disks::default();
    Reader::open(Trickle(&raw, 0))
        .unwrap()
        .unpack(&mut disks)
        .unwrap();
    assert!(disks.0["drive-scsi0"] == a);
}

#[test]
fn a_file_cut_off_anywhere_is_refused() {
    let (file, _, _) = file();
    let raw = file.bytes();
    // Between two extents only the missing clusters tell.
    let whole = raw.len() - file.extents.last().unwrap().len();
    assert!(refused(&raw[..whole]).contains("pieces of drive-"));
    for cut in [
        5,
        100,
        12288,
        12300,
        file.head.len() + 1,
        whole - 1,
        whole + 511,
        whole + 513,
        raw.len() - 1,
    ] {
        assert_eq!(
            refused(&raw[..cut]),
            "the file ends in the middle: it was cut off",
            "{cut}"
        );
    }
    assert_eq!(
        refused(&raw[..file.head.len()]).split(':').next(),
        Some("the file is incomplete")
    );
    assert_eq!(refused(b""), "this isn't a vma file");
    assert_eq!(
        refused(b"\x28\xb5\x2f\xfd and so on"),
        "this isn't a vma file"
    );
}

/// Changes the header, sums it again, and gives what the reader says.
fn with_head(change: impl FnOnce(&mut Vec<u8>)) -> String {
    let (mut file, _, _) = file();
    change(&mut file.head);
    sum(&mut file.head, 32);
    refused(&file.bytes())
}

fn put32(raw: &mut [u8], at: usize, n: u32) {
    raw[at..at + 4].copy_from_slice(&n.to_be_bytes());
}

#[test]
fn a_header_that_lies_is_refused() {
    let len = |raw: &Vec<u8>| u32::try_from(raw.len()).unwrap();
    assert_eq!(with_head(|h| put32(h, 4, 2)), "vma version 2 isn't known");
    for (what, says) in [
        (with_head(|h| put32(h, 56, u32::MAX)), "larger than 4 MiB"),
        (with_head(|h| put32(h, 56, 0)), "its length"),
        (with_head(|h| put32(h, 56, 12289)), "its length"),
        (with_head(|h| put32(h, 48, 0)), "where its names are"),
        (with_head(|h| put32(h, 48, u32::MAX)), "where its names are"),
        (with_head(|h| put32(h, 52, u32::MAX)), "where its names are"),
        (
            with_head(|h| {
                let n = len(h);
                put32(h, 48, n)
            }),
            "where its names are",
        ),
        // A name past the names, one whose length runs past them, and one
        // with no zero at its end.
        (
            with_head(|h| put32(h, 2044, 9999)),
            "a configuration file's name",
        ),
        (
            with_head(|h| put32(h, 2044, u32::MAX)),
            "a configuration file's name",
        ),
        (
            with_head(|h| h[12289..12291].fill(0xff)),
            "a configuration file's name",
        ),
        (
            with_head(|h| h[12291 + 16] = b'x'),
            "a configuration file's name",
        ),
        (
            with_head(|h| put32(h, 3068, u32::MAX)),
            "a configuration file",
        ),
        (
            with_head(|h| h.copy_within(2044..2048, 2048)),
            "two configuration files with one name",
        ),
        (
            with_head(|h| put32(h, 4096 + 32, u32::MAX)),
            "a disk's name",
        ),
        (
            with_head(|h| h.copy_within(4128..4132, 4192)),
            "two disks with one name",
        ),
        (
            with_head(|h| h[4128 + 8..4128 + 16].fill(0)),
            "a disk's length",
        ),
        (
            with_head(|h| h[4128 + 8..4128 + 16].fill(0xff)),
            "a disk's length",
        ),
    ] {
        assert!(
            what.contains("the header is damaged") && what.contains(says),
            "{what} / {says}"
        );
    }
}

#[test]
fn damage_in_a_header_is_found() {
    let (file, _, _) = file();
    for at in [24, 40, 5000, 12400] {
        let mut raw = file.bytes();
        raw[at] ^= 1;
        assert!(refused(&raw).contains("checksum doesn't match"), "{at}");
    }
    let start = file.head.len();
    for at in [6, 30, 41, 500] {
        let mut raw = file.bytes();
        raw[start + at] ^= 1;
        assert_eq!(
            refused(&raw),
            format!("the file is damaged: the checksum at byte {start} doesn't match"),
            "{at}"
        );
    }
}

/// Changes the first extent's header, sums it again, and gives what the
/// reader says.
fn with_extent(change: impl FnOnce(&mut [u8])) -> String {
    let (mut file, _, _) = file();
    let head = &mut file.extents[0][..512];
    change(head);
    sum(head, 24);
    refused(&file.bytes())
}

#[test]
fn an_extent_that_lies_is_refused() {
    for (what, says) in [
        (
            with_extent(|e| e[0] = b'X'),
            "no piece of the backup starts here",
        ),
        (with_extent(|e| e[8] = b'X'), "a piece of another backup"),
        (with_extent(|e| e[7] ^= 1), "another number of blocks"),
        (with_extent(|e| e[43] = 0), "blocks of no disk"),
        (
            with_extent(|e| e[43] = 2),
            "blocks of a disk it doesn't list",
        ),
        // The third is of the second disk, which has 5 clusters.
        (
            with_extent(|e| put32(e, 44 + 24, 5)),
            "a piece past the end of a disk",
        ),
        (
            with_extent(|e| put32(e, 44 + 24, u32::MAX)),
            "a piece past the end of a disk",
        ),
        (
            with_extent(|e| e.copy_within(64..72, 72)),
            "the same piece of a disk twice",
        ),
    ] {
        assert!(what.contains(says), "{what} / {says}");
    }
}

#[test]
fn a_block_past_the_end_of_a_disk_is_refused() {
    let head = head(&[], &[(1, "drive-scsi0", 65536 + 100)]);
    let one = |last: Vec<u8>| File {
        head: head.clone(),
        extents: vec![extent(&[
            Cluster(1, 0, vec![1; 65536]),
            Cluster(1, 1, last),
        ])],
    };
    // The rest of the last block is padding, and is cut away.
    let (disks, _) = unpack(&one(vec![1; 4096]).bytes()).unwrap();
    assert!(disks.0["drive-scsi0"] == [1; 65636]);
    assert!(refused(&one(vec![1; 4097]).bytes()).contains("bytes past the end of a disk"));
    let mut hole = vec![0; 8192];
    hole[4096] = 1;
    assert!(refused(&one(hole).bytes()).contains("bytes past the end of a disk"));
}

#[test]
fn a_disk_that_cannot_be_written_stops_it() {
    struct Full;
    impl Sink for Full {
        fn write(&mut self, _: &Device, _: u64, _: &[u8]) -> io::Result<()> {
            Err(io::ErrorKind::StorageFull.into())
        }
    }
    let raw = file().0.bytes();
    let error = Reader::open(&raw[..])
        .unwrap()
        .unpack(&mut Full)
        .unwrap_err();
    assert!(matches!(error, Error::Sink(_)), "{error}");
}

/// Any change of a few bytes is refused or read, never a panic, and what is
/// read stays inside each disk (`Disks` indexes by the header's sizes).
#[test]
fn no_damage_makes_it_panic() {
    let (file, _, _) = file();
    let raw = file.bytes();
    let head_len = file.head.len();
    let mut n = 7_u32;
    let mut next = |below: usize| {
        n = n.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (n >> 8) as usize % below
    };
    for round in 0..3000 {
        let mut raw = raw.clone();
        for _ in 0..=next(4) {
            // The headers, where a change means something.
            let at = if round % 2 == 0 {
                next(head_len)
            } else {
                head_len + next(512)
            };
            raw[at] = [0, 1, 0xff, 0x7f, next(256) as u8][next(5)];
        }
        sum(&mut raw[..head_len], 32);
        sum(&mut raw[head_len..head_len + 512], 24);
        struct Inside;
        impl Sink for Inside {
            fn write(&mut self, device: &Device, at: u64, bytes: &[u8]) -> io::Result<()> {
                assert!(!bytes.is_empty() && at + bytes.len() as u64 <= device.size);
                Ok(())
            }
        }
        if let Ok(reader) = Reader::open(&raw[..]) {
            let _ = reader.unpack(&mut Inside);
        }
    }
}

/// Writes the backup that fx's tests read, to `$VM_IMPORT_FIXTURE`. It was
/// compressed with zstd and gzip themselves (tools/fx/tests/fixtures/vm-import).
#[test]
#[ignore = "writes a file"]
fn fixture() {
    let conf = b"#ask%20Ana for the password
bios: ovmf
boot: order=scsi0;net0
cipassword: hunter2-not-to-be-seen
cores: 2
efidisk0: local-lvm:vm-104-disk-0,efitype=4m,size=4M
memory: 2048
name: shop
net0: virtio=BC:24:11:0A:33:01,bridge=vmbr0,tag=20
scsi0: local-lvm:vm-104-disk-1,size=64M
scsihw: virtio-scsi-single
#qmdump#map:efidisk0:drive-efidisk0:local-lvm:raw:
#qmdump#map:scsi0:drive-scsi0:local-lvm:raw:
";
    let mut raw = vec![0; 64 << 20];
    raw[1 << 20..(1 << 20) + 20_000].copy_from_slice(&disk(20_000, 3));
    let mut vars = disk(20_000, 4);
    vars.resize(528 << 10, 0);
    let mut all = clusters(1, &vars);
    all.extend(clusters(2, &raw));
    let file = File {
        head: head(
            &[("qemu-server.conf", conf)],
            &[
                (1, "drive-efidisk0", 528 << 10),
                (2, "drive-scsi0", 64 << 20),
            ],
        ),
        extents: all.chunks(59).map(extent).collect(),
    };
    unpack(&file.bytes()).unwrap();
    std::fs::write(std::env::var("VM_IMPORT_FIXTURE").unwrap(), file.bytes()).unwrap();
}

/// Writes the seed that the fuzz target `vma` begins from.
#[test]
#[ignore = "writes a file: VM_IMPORT_SEED=fuzz/seeds/vma/small"]
fn seed() {
    let mut all = clusters(1, &disk(9000, 1));
    all.extend(clusters(2, &disk(5000, 2)));
    let conf = b"cores: 2\nmemory: 2048\nname: shop\nscsi0: a:1\nscsi1: a:2\n";
    let file = File {
        head: head(
            &[("qemu-server.conf", conf)],
            &[(1, "drive-scsi0", 9000), (2, "drive-scsi1", 5000)],
        ),
        extents: all.chunks(1).map(extent).collect(),
    };
    unpack(&file.bytes()).unwrap();
    std::fs::write(std::env::var("VM_IMPORT_SEED").unwrap(), file.bytes()).unwrap();
}
