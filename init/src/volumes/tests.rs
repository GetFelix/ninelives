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
