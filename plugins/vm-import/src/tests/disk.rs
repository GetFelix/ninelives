//! Disks given one by one: raw, and qcow2 as qemu-img wrote it.

use std::collections::BTreeSet;
use std::io::Cursor;

use super::export::{GRAIN, block, disk, inflated, sparse};
use crate::disk::{Format, unpack};

/// Clusters of 64 KiB, with a snapshot of the disk as it was, and since then
/// one cluster made zeros.
fn plain() -> Vec<u8> {
    inflated(include_bytes!("../../tests/fixtures/plain.qcow2.gz"))
}

/// Version 2, in compressed clusters of 4 KiB.
fn small() -> Vec<u8> {
    inflated(include_bytes!("../../tests/fixtures/small.qcow2.gz"))
}

fn read(format: Format, raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut disk = vec![0; 8 << 20];
    let mut seen = BTreeSet::new();
    let size = unpack(format, Cursor::new(raw), |at, bytes| {
        assert!(seen.insert(at), "each place once");
        disk[at as usize..][..bytes.len()].copy_from_slice(bytes);
        Ok(())
    });
    disk.truncate(size.map_err(|e| e.to_string())? as usize);
    Ok(disk)
}

#[test]
fn every_format_gives_the_disk() {
    assert!(read(Format::Raw, &disk()).unwrap() == disk());
    assert!(read(Format::Vmdk, &sparse()).unwrap() == disk());
    assert!(read(Format::Qcow2, &small()).unwrap() == disk());
    // As it is now, and not as the snapshot has it.
    let mut now = disk();
    assert_eq!(now[4 * GRAIN..][..GRAIN], block(4));
    now[4 * GRAIN..][..GRAIN].fill(0);
    assert!(read(Format::Qcow2, &plain()).unwrap() == now);
}

#[test]
fn a_raw_disk_leaves_out_its_zeros() {
    let mut places = Vec::new();
    let raw = disk();
    unpack(Format::Raw, Cursor::new(&raw), |at, bytes| {
        places.push((at as usize / GRAIN, bytes.len()));
        Ok(())
    })
    .unwrap();
    let whole = [0, 3, 4, 63].map(|n| (n, GRAIN));
    assert_eq!(places[..4], whole);
    assert_eq!(places[4..], [(80, 512)]);
}

#[test]
fn the_name_says_what_a_file_is() {
    for (name, format) in [
        ("/mnt/104/vm-104-disk-0.qcow2", Format::Qcow2),
        ("a.QCOW2", Format::Qcow2),
        ("a.vmdk", Format::Vmdk),
        ("a.raw", Format::Raw),
        ("/dev/pve/vm-104-disk-0", Format::Raw),
        ("qcow2", Format::Raw),
    ] {
        assert_eq!(Format::of(name), format, "{name}");
    }
    // A guest can write a header at the start of its raw disk, and its owner
    // can forget to say what a file is. Neither is guessed at.
    let error = read(Format::Raw, &plain()).unwrap_err();
    assert!(error.contains("begins as a .qcow2 file does"), "{error}");
    let error = read(Format::Raw, &sparse()).unwrap_err();
    assert!(error.contains("begins as a .vmdk file does"), "{error}");
    assert_eq!(
        read(Format::Qcow2, &disk()).unwrap_err(),
        "it isn't a qcow2 file"
    );
    assert_eq!(
        read(Format::Qcow2, b"QFI\xfb").unwrap_err(),
        "it isn't a qcow2 file"
    );
}

fn word(raw: &[u8], at: usize) -> usize {
    let place = u64::from_be_bytes(raw[at..at + 8].try_into().unwrap());
    (place & 0x00ff_ffff_ffff_fe00) as usize
}

fn with(raw: &[u8], at: usize, bytes: &[u8]) -> String {
    let mut raw = raw.to_vec();
    raw[at..at + bytes.len()].copy_from_slice(bytes);
    read(Format::Qcow2, &raw).unwrap_err()
}

#[test]
fn a_qcow2_that_points_elsewhere_is_refused() {
    let raw = plain();
    let backing = with(&raw, 8, &1024_u64.to_be_bytes());
    assert!(backing.contains("only what changed since"), "{backing}");
    let data = with(&raw, 72, &4_u64.to_be_bytes());
    assert!(data.contains("in another file"), "{data}");
    for (at, bytes, says) in [
        (4, &[0, 0, 0, 4][..], "newer version"),
        (32, &[0, 0, 0, 1], "encrypted"),
        (72, &[0, 0, 0, 0, 0, 0, 0, 2], "marked it as damaged"),
        (72, &[0, 0, 0, 0, 0, 0, 0, 16], "newer part"),
        (72, &[0x80, 0, 0, 0, 0, 0, 0, 0], "newer part"),
    ] {
        let error = with(&raw, at, bytes);
        assert!(error.contains(says), "{error}");
    }
    // In use when it was copied: its data is where it says.
    let mut dirty = raw.clone();
    dirty[79] = 1;
    assert!(read(Format::Qcow2, &dirty).is_ok());
}

#[test]
fn a_qcow2_that_lies_is_refused() {
    let raw = plain();
    let damaged = |at: usize| format!("it is damaged at byte {at}");
    for bits in [0_u32, 8, 22, 64, u32::MAX] {
        assert_eq!(with(&raw, 20, &bits.to_be_bytes()), damaged(0), "{bits}");
    }
    for size in [0_u64, (64 << 40) + 1, u64::MAX] {
        assert_eq!(with(&raw, 24, &size.to_be_bytes()), damaged(0), "{size}");
    }
    // Fewer tables than the disk needs, and a list that isn't there.
    assert_eq!(with(&raw, 36, &0_u32.to_be_bytes()), damaged(0));
    assert_eq!(with(&raw, 40, &(1_u64 << 40).to_be_bytes()), damaged(40));
    assert_eq!(with(&raw, 40, &7_u64.to_be_bytes()), damaged(0));

    let list = word(&raw, 40);
    let table = word(&raw, list);
    let first = word(&raw, table);
    assert_eq!(
        with(&raw, list, &(1_u64 << 40).to_be_bytes()),
        damaged(list)
    );
    let off = (first as u64 + 512).to_be_bytes();
    assert_eq!(with(&raw, table, &off), damaged(table));
    let past = with(&raw, table, &(1_u64 << 40).to_be_bytes());
    assert!(past.contains("cut off"), "{past}");

    // One cluster for the whole disk, and one table for a huge one: the file
    // would have to be as large as what it holds.
    let mut bomb = raw.clone();
    for n in 0..81 {
        bomb[table + n * 8..][..8].copy_from_slice(&(first as u64).to_be_bytes());
    }
    let error = read(Format::Qcow2, &bomb).unwrap_err();
    assert!(error.contains("damaged"), "{error}");
    let mut bomb = raw.clone();
    let tables = GRAIN / 8;
    bomb[24..32].copy_from_slice(&((tables * GRAIN / 8 * GRAIN) as u64).to_be_bytes());
    bomb[36..40].copy_from_slice(&(tables as u32).to_be_bytes());
    for n in 0..tables {
        bomb[list + n * 8..][..8].copy_from_slice(&(table as u64).to_be_bytes());
    }
    let error = unpack(Format::Qcow2, Cursor::new(&bomb), |_, _| Ok(()));
    assert!(error.unwrap_err().to_string().contains("damaged"));

    // A compressed cluster whose data isn't.
    let raw = small();
    let table = word(&raw, word(&raw, 40));
    let entry = u64::from_be_bytes(raw[table..table + 8].try_into().unwrap());
    assert!(entry & 1 << 62 != 0);
    let place = (entry & ((1 << 58) - 1)) as usize;
    assert_eq!(with(&raw, place, &[0xff; 16]), damaged(table));
}

#[test]
fn a_disk_cut_off_is_refused() {
    for (format, raw) in [(Format::Qcow2, plain()), (Format::Qcow2, small())] {
        let whole = read(format, &raw).unwrap();
        let mut refused = 0;
        for cut in (0..raw.len()).step_by(1021) {
            match read(format, &raw[..cut]) {
                Err(_) => refused += 1,
                // Only what nothing points at any more was missing.
                Ok(disk) => assert!(disk == whole, "{cut}"),
            }
        }
        assert!(refused * 1021 > raw.len() / 2);
    }
}

#[test]
fn no_damage_makes_it_panic() {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize % n
    };
    for whole in [plain(), small()] {
        // The header, the list and the tables, where a change matters.
        let list = word(&whole, 40);
        let spots = [(0, 112), (list, 16), (word(&whole, list), 81 * 8)];
        for _ in 0..1500 {
            let mut raw = whole.clone();
            for _ in 0..=next(2) {
                let (at, len) = spots[next(3)];
                raw[at + next(len)] = next(256) as u8;
            }
            let mut sent = 0;
            let _ = unpack(Format::Qcow2, Cursor::new(&raw), |_, bytes| {
                sent += bytes.len();
                Ok(())
            });
            assert!(sent <= 1100 * raw.len(), "no more than deflate can hold");
        }
    }
}
