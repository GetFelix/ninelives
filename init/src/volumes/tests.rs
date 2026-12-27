#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

const MIB: u64 = 1 << 20;

/// A superblock as `mkfs.xfs` leaves it: the magic, 4,096-byte sectors,
/// not in progress, and its checksum.
fn superblock() -> [u8; BLOCK] {
    let mut b = [0u8; BLOCK];
    b[..4].copy_from_slice(b"XFSB");
    b[4..8].copy_from_slice(&4096u32.to_be_bytes());
    b[102..104].copy_from_slice(&4096u16.to_be_bytes());
    b[300] = 7;
    let crc = crc32c(&b);
    b[224..228].copy_from_slice(&crc.to_le_bytes());
    b
}

fn template(size: u64) -> Template {
    let mut data = superblock().to_vec();
    data.extend(vec![1u8; BLOCK]);
    data.extend(vec![2u8; BLOCK]);
    Template {
        size,
        zero: vec![(1, 300), (400, 10)],
        blocks: vec![0, 350, 500],
        data,
    }
}

#[test]
fn crc32c_is_castagnoli() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(b""), 0);
}

#[test]
fn the_first_block_is_the_marker_a_superblock_or_neither() {
    let mut first = [0u8; BLOCK];
    first[..SECTOR].copy_from_slice(&marker());
    assert_eq!(found(&first), Found::Marker);
    assert_eq!(found(&superblock()), Found::Xfs);
    assert_eq!(found(&[0u8; BLOCK]), Found::Other);
    // An ext4: its superblock is at 1,024 with magic 0xEF53.
    let mut ext4 = [0u8; BLOCK];
    ext4[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
    assert_eq!(found(&ext4), Found::Other);
    // One bit changed anywhere in either is neither.
    for at in 0..BLOCK {
        let mut sb = superblock();
        sb[at] ^= 1;
        assert_eq!(found(&sb), Found::Other, "superblock byte {at}");
    }
    for at in 0..SECTOR {
        let mut m = first;
        m[at] ^= 0x20;
        assert_ne!(found(&m), Found::Marker, "marker byte {at}");
    }
    // A superblock still in mkfs, or with 512-byte sectors.
    for (at, value) in [(126usize, 1u8), (102, 0x02)] {
        let mut sb = superblock();
        sb[at] = value;
        sb[224..228].fill(0);
        let crc = crc32c(&sb);
        sb[224..228].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(found(&sb), Found::Other, "byte {at}");
    }
}

#[test]
fn only_the_marker_on_a_partition_never_made_is_written() {
    let big = 20 << 30;
    assert_eq!(decide(Found::Marker, Made::No, big), Action::Write);
    assert_eq!(
        decide(Found::Marker, Made::Yes, big),
        Action::Degraded(Degraded::LostWrite)
    );
    assert_eq!(
        decide(Found::Marker, Made::Unknown, big),
        Action::Degraded(Degraded::NoRecord)
    );
    assert_eq!(
        decide(Found::Marker, Made::No, 511 * MIB),
        Action::Degraded(Degraded::TooSmall)
    );
    assert_eq!(
        decide(Found::Xfs, Made::No, big),
        Action::Mount { record: true }
    );
    assert_eq!(
        decide(Found::Xfs, Made::Yes, big),
        Action::Mount { record: false }
    );
    assert_eq!(
        decide(Found::Xfs, Made::Unknown, big),
        Action::Mount { record: false }
    );
    for made in [Made::No, Made::Yes, Made::Unknown] {
        assert_eq!(
            decide(Found::Other, made, big),
            Action::Degraded(Degraded::NotOurs)
        );
    }
}

#[test]
fn the_largest_template_that_fits() {
    assert_eq!(pick(511 * MIB), None);
    assert_eq!(pick(512 * MIB), Some(29));
    assert_eq!(pick(700 * MIB), Some(29));
    assert_eq!(pick(20 << 30), Some(34));
    assert_eq!(pick(14 << 40), Some(42));
    assert_eq!(pick(u64::MAX), Some(42));
}

#[test]
fn a_template_reads_back_and_odd_ones_do_not() {
    let t = template(4 << 20);
    assert_eq!(Template::read(&t.encode()), Ok(t.clone()));
    let bad = |f: &dyn Fn(&mut Template)| {
        let mut t = template(4 << 20);
        f(&mut t);
        Template::read(&t.encode())
    };
    assert!(bad(&|t| t.blocks[0] = 2).is_err(), "block 0 first");
    assert!(bad(&|t| t.blocks.swap(1, 2)).is_err(), "ascending");
    assert!(bad(&|t| t.blocks[1] = 5).is_err(), "inside a zeroed range");
    assert!(bad(&|t| t.blocks[2] = 1024).is_err(), "past the size");
    assert!(
        bad(&|t| t.zero = vec![(400, 10), (1, 300)]).is_err(),
        "ranges ascending"
    );
    assert!(bad(&|t| t.zero.push((405, 1))).is_err(), "ranges apart");
    assert!(bad(&|t| t.zero[0].1 = 0).is_err(), "an empty range");
    assert!(bad(&|t| t.size = 4097).is_err(), "whole blocks");
    assert!(
        bad(&|t| t.data.pop().map(drop).unwrap_or(())).is_err(),
        "short"
    );
    let mut long = t.encode();
    long.push(0);
    assert!(Template::read(&long).is_err());
    let mut magic = t.encode();
    magic[0] = b'X';
    assert!(Template::read(&magic).is_err());
}

/// A partition in memory that stops after so many writes.
struct Disk {
    bytes: Vec<u8>,
    writes: usize,
    stop_after: Option<usize>,
    syncs: usize,
}

impl Partition for Disk {
    fn write_at(&mut self, at: u64, bytes: &[u8]) -> Result<(), i32> {
        if self.stop_after == Some(self.writes) {
            return Err(5);
        }
        let at = at as usize;
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
        self.writes += 1;
        Ok(())
    }
    fn sync(&mut self) -> Result<(), i32> {
        self.syncs += 1;
        Ok(())
    }
}

fn first(d: &Disk) -> [u8; BLOCK] {
    d.bytes[..BLOCK].try_into().unwrap()
}

#[test]
fn the_marker_stays_until_the_last_sector_is_written() {
    let t = template(4 << 20);
    let fresh = || {
        // Old bytes everywhere, and the marker.
        let mut bytes: Vec<u8> = (0..(4 << 20)).map(|i| (i % 251) as u8).collect();
        bytes[..SECTOR].copy_from_slice(&marker());
        bytes
    };
    let total = steps(&t)
        .iter()
        .filter(|s| !matches!(s, Step::Sync))
        .count();
    // The first sector is the last write, after a sync.
    let s = steps(&t);
    assert!(matches!(s[s.len() - 1], Step::Sync));
    assert!(matches!(s[s.len() - 2], Step::Bytes { at: 0, bytes } if bytes.len() == SECTOR));
    assert!(matches!(s[s.len() - 3], Step::Sync));
    for cut in 0..total {
        let mut d = Disk {
            bytes: fresh(),
            writes: 0,
            stop_after: Some(cut),
            syncs: 0,
        };
        assert_eq!(write(&mut d, &t), Err(5));
        assert_eq!(found(&first(&d)), Found::Marker, "cut after {cut}");
        // The next boot writes it all again.
        d.stop_after = None;
        write(&mut d, &t).unwrap();
        assert_eq!(found(&first(&d)), Found::Xfs);
    }
    let mut d = Disk {
        bytes: fresh(),
        writes: 0,
        stop_after: None,
        syncs: 0,
    };
    write(&mut d, &t).unwrap();
    assert_eq!(d.syncs, 3);
    // Zeroed where the template says, its blocks where it says, and the
    // rest as it was.
    assert!(d.bytes[BLOCK..301 * BLOCK].iter().all(|b| *b == 0));
    assert!(d.bytes[350 * BLOCK..351 * BLOCK].iter().all(|b| *b == 1));
    assert!(d.bytes[500 * BLOCK..501 * BLOCK].iter().all(|b| *b == 2));
    assert_eq!(d.bytes[301 * BLOCK], (301 * BLOCK % 251) as u8);
    assert_eq!(first(&d), superblock());
}

#[test]
fn zeros_go_in_pieces_of_a_mebibyte() {
    let t = Template {
        size: 8 << 20,
        zero: vec![(1, 600)],
        blocks: vec![0],
        data: superblock().to_vec(),
    };
    let zeros: Vec<u64> = steps(&t)
        .iter()
        .filter_map(|s| match s {
            Step::Zero { len, .. } => Some(*len),
            _ => None,
        })
        .collect();
    assert_eq!(zeros, [MIB, MIB, 88 * BLOCK as u64]);
}

use std::cell::RefCell;
use std::rc::Rc;

/// What the fake disk holds where `run` looks: the first block, and how
/// many writes and syncs reached it.
#[derive(Default)]
struct Seen {
    first: Vec<u8>,
    writes: usize,
    syncs: usize,
    open: bool,
}

struct Part(Rc<RefCell<Seen>>);

impl Partition for Part {
    fn write_at(&mut self, at: u64, bytes: &[u8]) -> Result<(), i32> {
        let mut s = self.0.borrow_mut();
        s.writes += 1;
        if at < BLOCK as u64 {
            let at = at as usize;
            let n = bytes.len().min(BLOCK - at);
            s.first[at..at + n].copy_from_slice(&bytes[..n]);
        }
        Ok(())
    }
    fn sync(&mut self) -> Result<(), i32> {
        self.0.borrow_mut().syncs += 1;
        Ok(())
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        self.0.borrow_mut().open = false;
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Did {
    Resized(u64),
    Template(u32),
    Record,
    Mount,
    Grow(u64),
    Dir(String),
    /// Sealing: the keys written, room made for the checksums' superblock, a
    /// device-mapper call (its request, the mapping, the target and its
    /// length), the encrypted device mounted.
    Keys,
    Cleared,
    Dm(u8, String, Option<(String, u64)>),
    MountSealed((u32, u32)),
}

struct Fake {
    disk: Rc<RefCell<Seen>>,
    /// The whole disk: its first MiB, its sectors, and what was written.
    whole: (Vec<u8>, u64),
    whole_seen: Rc<RefCell<Seen>>,
    resized: Result<(), i32>,
    /// None: the disk has no volumes partition.
    length: Option<u64>,
    made: Made,
    template: Result<Vec<u8>, i32>,
    record: Result<(), i32>,
    mount: Result<(), i32>,
    grow: Result<bool, i32>,
    dir: Result<(), i32>,
    did: Vec<Did>,
    switch: bool,
    /// The partition behind the volumes: its first sector.
    sums: Option<[u8; SECTOR]>,
    key_file: Option<Vec<u8>>,
    key_unread: bool,
    /// What the checksums offer once formatted, in sectors.
    provided: u64,
    /// The encrypted device.
    mapped: Rc<RefCell<Seen>>,
    dm_fails: Option<u8>,
}

impl Fake {
    fn new(first: &[u8]) -> Fake {
        let mut block = vec![0u8; BLOCK];
        block[..first.len()].copy_from_slice(first);
        Fake {
            disk: Rc::new(RefCell::new(Seen {
                first: block,
                ..Seen::default()
            })),
            whole: table::tests::image(3072),
            whole_seen: Rc::new(RefCell::new(Seen {
                first: vec![0; BLOCK],
                ..Seen::default()
            })),
            resized: Ok(()),
            length: Some(3 << 30),
            made: Made::No,
            template: Ok(template(2 << 30).encode()),
            record: Ok(()),
            mount: Ok(()),
            grow: Ok(true),
            dir: Ok(()),
            did: Vec::new(),
            switch: false,
            sums: None,
            key_file: None,
            key_unread: false,
            provided: (3 << 30) / 512 - 8,
            mapped: Rc::new(RefCell::new(Seen {
                first: vec![0x5a; BLOCK],
                ..Seen::default()
            })),
            dm_fails: None,
        }
    }
}

impl VolumesOps for Fake {
    fn open(&mut self) -> Result<Option<(Part, u64)>, i32> {
        Ok(self.length.map(|l| {
            self.disk.borrow_mut().open = true;
            (Part(self.disk.clone()), l)
        }))
    }
    fn disk(&mut self) -> Result<(Part, u64), i32> {
        Ok((Part(self.whole_seen.clone()), self.whole.1))
    }
    fn head(&mut self, _: &mut Part) -> Result<Vec<u8>, i32> {
        Ok(self.whole.0.clone())
    }
    fn resized(&mut self, _: &mut Part, plan: &table::Plan) -> Result<(), i32> {
        // Nothing is on the partition yet, and the table is on the disk.
        assert_eq!(self.disk.borrow().writes, 0);
        assert_eq!(self.whole_seen.borrow().syncs, 3);
        self.did.push(Did::Resized(plan.volumes.length));
        self.resized
    }
    fn first_block(&mut self, part: &mut Part) -> Result<[u8; BLOCK], i32> {
        Ok(part.0.borrow().first[..].try_into().unwrap())
    }
    fn made(&mut self) -> Made {
        self.made
    }
    fn template(&mut self, power: u32) -> Result<Vec<u8>, i32> {
        self.did.push(Did::Template(power));
        self.template.clone()
    }
    fn record_made(&mut self) -> Result<(), i32> {
        self.did.push(Did::Record);
        self.record
    }
    fn mount(&mut self, mapped: Option<(u32, u32)>) -> Result<(), i32> {
        // The partition is closed first: the mount wants it to itself.
        assert!(!self.disk.borrow().open);
        assert!(!self.mapped.borrow().open);
        self.did.push(mapped.map_or(Did::Mount, Did::MountSealed));
        self.mount
    }
    fn grow(&mut self, blocks: u64) -> Result<bool, i32> {
        self.did.push(Did::Grow(blocks));
        self.grow
    }
    fn dir(&mut self, dir: &Dir) -> Result<(), i32> {
        self.did.push(Did::Dir(dir.name.clone()));
        self.dir
    }
    fn switch(&mut self) -> bool {
        self.switch
    }
    fn sums(&mut self, _: Option<table::Span>) -> Result<Option<SumsPart>, i32> {
        Ok(self.sums.map(|first| SumsPart {
            first,
            dev: (259, 9),
        }))
    }
    fn number(&mut self, _: &Part) -> Result<(u32, u32), i32> {
        Ok((259, 8))
    }
    fn keys(&mut self) -> Result<Option<Vec<u8>>, i32> {
        if self.key_unread {
            return Err(5);
        }
        Ok(self.key_file.clone())
    }
    fn clear_sums(&mut self, dev: (u32, u32)) -> Result<(), i32> {
        assert_eq!(dev, (259, 9));
        self.sums = Some([0; SECTOR]);
        self.did.push(Did::Cleared);
        Ok(())
    }
    fn record_keys(&mut self, bytes: &[u8]) -> Result<(), i32> {
        assert!(self.key_file.is_none());
        assert!(!self.key_unread);
        self.key_file = Some(bytes.to_vec());
        self.did.push(Did::Keys);
        Ok(())
    }
    fn random(&mut self) -> Result<[u8; sealed::PART_KEY], i32> {
        Ok([7; sealed::PART_KEY])
    }
}

impl Mapper for Fake {
    type Part = Part;
    fn dm(&mut self, nr: u8, message: Vec<u8>) -> Result<Vec<u8>, i32> {
        // The volumes partition is closed before the device mapper claims it.
        assert!(!self.disk.borrow().open);
        let at = |i: usize| u32::from_ne_bytes(message[i..i + 4].try_into().unwrap()) as usize;
        let name_end = message[48..176].iter().position(|b| *b == 0).unwrap();
        let name = String::from_utf8(message[48..48 + name_end].to_vec()).unwrap();
        let target = (at(20) == 1).then(|| {
            let spec = &message[sealed::dm::HEADER..];
            let kind_end = spec[24..40].iter().position(|b| *b == 0).unwrap();
            let kind = String::from_utf8(spec[24..24 + kind_end].to_vec()).unwrap();
            (kind, u64::from_ne_bytes(spec[8..16].try_into().unwrap()))
        });
        self.did.push(Did::Dm(nr, name.clone(), target));
        if self.dm_fails == Some(nr) {
            return Err(6);
        }
        let mut answer = message;
        let minor: u64 = if name == sealed::CRYPT_NAME { 1 } else { 0 };
        answer[40..48].copy_from_slice(&((253u64 << 8) | minor).to_ne_bytes());
        if nr == sealed::dm::TABLE_STATUS {
            let line = format!("0 {} -\0", self.provided + 3);
            let at = sealed::dm::HEADER + 40;
            answer[at..at + line.len()].copy_from_slice(line.as_bytes());
            answer[12..16].copy_from_slice(&((at + line.len()) as u32).to_ne_bytes());
            answer[20..24].copy_from_slice(&1u32.to_ne_bytes());
        }
        Ok(answer)
    }
    fn mapped(&mut self, dev: (u32, u32)) -> Result<(Part, u64), i32> {
        assert_eq!(dev, (253, 1));
        self.mapped.borrow_mut().open = true;
        Ok((Part(self.mapped.clone()), self.provided * 512))
    }
}

mod sealing;

fn store() -> Dir {
    Dir {
        name: "store".to_owned(),
        uid: 952,
        gid: 952,
    }
}

#[test]
fn a_services_directory_is_made_after_the_grow() {
    let mut f = Fake::new(&marker());
    let got = run(&mut f, &[store()]);
    assert_eq!(
        got,
        Ok(Outcome::Made {
            grown: true,
            sealed: false
        })
    );
    assert_eq!(f.did.last(), Some(&Did::Dir("store".to_owned())));
    assert!(matches!(f.did[f.did.len() - 2], Did::Grow(_)));
}

#[test]
fn a_directory_that_cannot_be_made_is_degraded_with_the_partition_mounted() {
    let mut f = Fake::new(&marker());
    f.dir = Err(13);
    let got = run(&mut f, &[store()]);
    assert_eq!(
        got,
        Err(Failure {
            step: DIR,
            errno: 13
        })
    );
    assert!(f.did.contains(&Did::Mount));
}

#[test]
fn the_configs_volumes_dirs() {
    let text = format!(
        "{}{}",
        crate::config::tests::VALID,
        crate::config::tests::DIR_SERVICES
    );
    let c = crate::config::load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:?}"));
    assert_eq!(dirs(&c), [store()]);
}

#[test]
fn no_partition_is_nothing_to_do() {
    let mut f = Fake::new(&marker());
    f.length = None;
    assert_eq!(run(&mut f, &[]), Ok(Outcome::Absent));
    assert!(f.did.is_empty());
}

#[test]
fn the_marker_is_written_over_then_made_then_mounted_and_grown() {
    let mut f = Fake::new(&marker());
    assert_eq!(
        run(&mut f, &[]),
        Ok(Outcome::Made {
            grown: true,
            sealed: false
        })
    );
    // 3 GiB: the 2 GiB template, then grown to the partition.
    assert_eq!(
        f.did,
        [
            Did::Template(31),
            Did::Record,
            Did::Mount,
            Did::Grow((3 << 30) / BLOCK as u64)
        ]
    );
    let disk = f.disk.borrow();
    assert_eq!(&disk.first[..], &superblock()[..]);
    assert!(disk.syncs >= 3);
}

#[test]
fn a_new_partition_is_grown_to_the_disk_first() {
    let mut f = Fake::new(&marker());
    f.whole = (table::tests::image(3072).0, 20 << 21);
    f.template = Ok(template(16 << 30).encode());
    assert_eq!(
        run(&mut f, &[]),
        Ok(Outcome::Made {
            grown: true,
            sealed: false
        })
    );
    let [Did::Resized(length), rest @ ..] = &f.did[..] else {
        panic!("{:?}", f.did);
    };
    assert!((19 << 30..20 << 30).contains(length));
    assert_eq!(
        rest,
        [
            Did::Template(34),
            Did::Record,
            Did::Mount,
            Did::Grow(length / BLOCK as u64)
        ]
    );
}

#[test]
fn the_table_stays_once_the_partition_was_made() {
    let larger = || (table::tests::image(3072).0, 20 << 21);
    for (first, made) in [
        (&superblock()[..], Made::Yes),
        (&superblock()[..], Made::No),
        (&marker()[..], Made::Yes),
        (&marker()[..], Made::Unknown),
        (&[0u8; BLOCK][..], Made::No),
    ] {
        let mut f = Fake::new(first);
        f.whole = larger();
        f.made = made;
        let _ = run(&mut f, &[]);
        assert_eq!(f.whole_seen.borrow().writes, 0, "{made:?}");
        assert!(!f.did.iter().any(|d| matches!(d, Did::Resized(_))));
    }
}

#[test]
fn a_table_that_cannot_be_read_or_told_stops_before_the_partition() {
    let mut damaged = Fake::new(&marker());
    damaged.whole.0[530] ^= 1;
    let mut refused = Fake::new(&marker());
    refused.whole.1 = 20 << 21;
    refused.resized = Err(16);
    for (mut f, errno) in [(damaged, 117), (refused, 16)] {
        assert_eq!(run(&mut f, &[]), Err(Failure { step: TABLE, errno }));
        assert_eq!(f.disk.borrow().writes, 0);
    }
}

#[test]
fn a_file_system_there_is_mounted_and_made_recorded_if_missing() {
    for (made, record) in [(Made::No, true), (Made::Yes, false), (Made::Unknown, false)] {
        let mut f = Fake::new(&superblock());
        f.made = made;
        f.grow = Ok(false);
        assert_eq!(
            run(&mut f, &[]),
            Ok(Outcome::Mounted {
                grown: false,
                sealed: false
            }),
            "{made:?}"
        );
        let want: Vec<Did> = record
            .then_some(Did::Record)
            .into_iter()
            .chain([Did::Mount, Did::Grow((3 << 30) / BLOCK as u64)])
            .collect();
        assert_eq!(f.did, want, "{made:?}");
        assert_eq!(f.disk.borrow().writes, 0);
    }
}

#[test]
fn what_is_not_clearly_new_is_left_alone() {
    let cases = [
        (marker().to_vec(), Made::Yes, LOST_WRITE),
        (marker().to_vec(), Made::Unknown, NO_RECORD),
        (vec![0u8; BLOCK], Made::No, NOT_OURS),
        (b"some other disk".to_vec(), Made::No, NOT_OURS),
    ];
    for (first, made, step) in cases {
        let mut f = Fake::new(&first);
        f.made = made;
        assert_eq!(run(&mut f, &[]).map_err(|e| e.step), Err(step));
        assert!(f.did.is_empty(), "{step}");
        assert_eq!(f.disk.borrow().writes, 0, "{step}");
    }
    let mut f = Fake::new(&marker());
    f.length = Some(256 << 20);
    assert_eq!(run(&mut f, &[]).map_err(|e| e.step), Err(TOO_SMALL));
    assert_eq!(f.disk.borrow().writes, 0);
}

#[test]
fn a_bad_template_writes_nothing() {
    for bytes in [Ok(b"junk".to_vec()), Ok(template(1 << 30).encode()), Err(2)] {
        let mut f = Fake::new(&marker());
        f.template = bytes;
        assert_eq!(run(&mut f, &[]).map_err(|e| e.step), Err(TEMPLATE));
        assert_eq!(f.disk.borrow().writes, 0);
        assert_eq!(f.did, [Did::Template(31)]);
    }
}

#[test]
fn nothing_is_mounted_until_made_is_on_the_disk() {
    let mut f = Fake::new(&marker());
    f.record = Err(28);
    assert_eq!(
        run(&mut f, &[]),
        Err(Failure {
            step: RECORD,
            errno: 28
        })
    );
    assert!(!f.did.contains(&Did::Mount));
    let mut f = Fake::new(&superblock());
    f.record = Err(28);
    assert_eq!(run(&mut f, &[]).map_err(|e| e.step), Err(RECORD));
    assert!(!f.did.contains(&Did::Mount));
}

#[test]
fn a_mount_or_grow_that_fails_is_its_own_step() {
    let mut f = Fake::new(&superblock());
    f.made = Made::Yes;
    f.mount = Err(22);
    assert_eq!(
        run(&mut f, &[]),
        Err(Failure {
            step: MOUNT,
            errno: 22
        })
    );
    let mut f = Fake::new(&superblock());
    f.made = Made::Yes;
    f.grow = Err(28);
    assert_eq!(
        run(&mut f, &[]),
        Err(Failure {
            step: GROW,
            errno: 28
        })
    );
}

#[test]
fn a_boot_cut_after_the_write_mounts_what_it_wrote() {
    // The first boot wrote the file system and was cut before `made`; the
    // second finds a superblock and no `made`, records it and mounts.
    let mut f = Fake::new(&marker());
    f.record = Err(5);
    assert!(run(&mut f, &[]).is_err());
    let first = f.disk.borrow().first.clone();
    let mut again = Fake::new(&first);
    assert_eq!(
        run(&mut again, &[]),
        Ok(Outcome::Mounted {
            grown: true,
            sealed: false
        })
    );
    assert_eq!(again.did[0], Did::Record);
}
