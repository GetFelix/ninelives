#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use super::*;

const GIB: u64 = 2 * 1024 * MIB;

fn entry(e: &mut [u8], first: u64, last: u64, name: &str) {
    e[..16].fill(0x11);
    e[16..32].fill(0x22);
    put(e, 32, &first.to_le_bytes());
    put(e, 40, &last.to_le_bytes());
    for (i, u) in name.encode_utf16().enumerate() {
        put(e, 56 + 2 * i, &u.to_le_bytes());
    }
}

/// Sums the entries and the header as they stand in `head`.
fn sum(head: &mut [u8]) {
    let place = u64_at(head, 512 + 72).unwrap();
    let entries = crc32(sectors(head, place, ENTRIES).unwrap());
    put(head, 512 + 88, &entries.to_le_bytes());
    put(head, 512 + 16, &[0; 4]);
    let header = crc32(&head[512..512 + HEADER]);
    put(head, 512 + 16, &header.to_le_bytes());
}

/// The first MiB of an image as the build makes one, with what is before the
/// volumes as one partition, and its size in sectors.
pub(crate) fn image(volumes_mib: u64) -> (Vec<u8>, u64) {
    let mut head = vec![0u8; HEAD];
    let volumes = 700 * MIB;
    let sums = volumes + volumes_mib * MIB;
    let end = sums + volumes_mib.div_ceil(100) * MIB;
    let disk = end + ENTRY_SECTORS + 1;
    put(&mut head, 512, b"EFI PART");
    put(&mut head, 520, &0x0001_0000u32.to_le_bytes());
    put(&mut head, 524, &92u32.to_le_bytes());
    put(&mut head, 536, &1u64.to_le_bytes());
    put(&mut head, 544, &(disk - 1).to_le_bytes());
    put(&mut head, 552, &2048u64.to_le_bytes());
    put(&mut head, 560, &(end - 1).to_le_bytes());
    head[568..584].fill(0x33);
    put(&mut head, 584, &2u64.to_le_bytes());
    put(&mut head, 592, &128u32.to_le_bytes());
    put(&mut head, 596, &128u32.to_le_bytes());
    let e = &mut head[1024..];
    entry(e, 2048, volumes - 1, "ninelives-data");
    entry(&mut e[7 * ENTRY..], volumes, sums - 1, "ninelives-volumes");
    entry(&mut e[8 * ENTRY..], sums, end - 1, SUMS);
    sum(&mut head);
    (head, disk)
}

/// A disk that keeps its first MiB and its last 33 sectors, and every write.
#[derive(Clone)]
struct Disk {
    head: Vec<u8>,
    tail: Vec<u8>,
    sectors: u64,
    writes: Vec<(u64, usize)>,
    syncs: Vec<usize>,
}

impl Disk {
    fn new(head: &[u8], sectors: u64) -> Disk {
        Disk {
            head: head.to_vec(),
            tail: vec![0; 33 * SECTOR],
            sectors,
            writes: Vec::new(),
            syncs: Vec::new(),
        }
    }
}

impl Partition for Disk {
    fn write_at(&mut self, at: u64, bytes: &[u8]) -> Result<(), i32> {
        self.writes.push((at, bytes.len()));
        let tail = (self.sectors - 33) * 512;
        if at < HEAD as u64 {
            let at = at as usize;
            self.head[at..at + bytes.len()].copy_from_slice(bytes);
        } else {
            let at = (at - tail) as usize;
            self.tail[at..at + bytes.len()].copy_from_slice(bytes);
        }
        Ok(())
    }
    fn sync(&mut self) -> Result<(), i32> {
        self.syncs.push(self.writes.len());
        Ok(())
    }
}

fn places(head: &[u8]) -> Vec<(String, u64, u64)> {
    let place = u64_at(head, 512 + 72).unwrap();
    used(sectors(head, place, ENTRIES).unwrap())
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.first, e.last))
        .collect()
}

#[test]
fn both_partitions_grow_to_the_disk() {
    let (head, _) = image(512);
    for gib in [2u64, 20, 1000, 40_000] {
        let sectors = gib * GIB;
        let plan = plan(&head, sectors).unwrap().unwrap();
        let mut disk = Disk::new(&head, sectors);
        write(&mut disk, &plan.table).unwrap();
        let now = places(&disk.head);
        let (v, s) = (&now[1], &now[2]);
        assert_eq!(now[0], places(&head)[0]);
        assert_eq!((v.0.as_str(), v.1), ("ninelives-volumes", 700 * MIB));
        assert_eq!(s.0, SUMS);
        assert_eq!(s.1, v.2 + 1);
        let (vol, sums) = ((v.2 + 1 - v.1) / MIB, (s.2 + 1 - s.1) / MIB);
        assert_eq!(sums, vol.div_ceil(100));
        // Up to the copy's entries, but for less than two MiB.
        assert!(s.2 < sectors - 33 && sectors - 33 - s.2 < 2 * MIB, "{gib}");
        assert_eq!(plan.volumes.number, 8);
        assert_eq!(plan.volumes.start, 700 * MIB * 512);
        assert_eq!(plan.volumes.length, vol * MIB * 512);
        assert_eq!((plan.sums.number, plan.sums.start), (9, s.1 * 512));
        // Written once: it fills the disk now.
        assert_eq!(super::plan(&disk.head, sectors), Ok(None));
    }
}

#[test]
fn the_copy_at_the_end_is_the_same_table() {
    let (head, _) = image(512);
    let sectors = 20 * GIB;
    let mut disk = Disk::new(&head, sectors);
    write(&mut disk, &plan(&head, sectors).unwrap().unwrap().table).unwrap();
    let (entries, header) = disk.tail.split_at(ENTRIES);
    assert_eq!(super::sectors(&disk.head, 34, ENTRIES), Some(entries));
    let mut unsummed = header[..HEADER].to_vec();
    put(&mut unsummed, 16, &[0; 4]);
    assert_eq!(u32_at(header, 16), Some(crc32(&unsummed)));
    assert_eq!(u32_at(header, 88), Some(crc32(entries)));
    assert_eq!(u64_at(header, 24), Some(sectors - 1));
    assert_eq!(u64_at(header, 32), Some(1));
    assert_eq!(u64_at(header, 48), Some(sectors - 34));
    assert_eq!(u64_at(header, 72), Some(sectors - 33));
    // What isn't about the size is the image's.
    assert_eq!(header[56..72], head[568..584]);
    assert_eq!(u64_at(&disk.head, 512 + 32), Some(sectors - 1));
}

#[test]
fn a_cut_after_any_write_leaves_a_table_that_holds() {
    let (head, _) = image(512);
    let sectors = 20 * GIB;
    let plan = plan(&head, sectors).unwrap().unwrap();
    let pieces = [
        &plan.table.backup[0],
        &plan.table.backup[1],
        &plan.table.entries,
        &plan.table.header,
    ];
    let mut disk = Disk::new(&head, sectors);
    for piece in pieces {
        // The old table until the header, which is one sector.
        assert_eq!(places(&disk.head), places(&head));
        assert_eq!(super::plan(&disk.head, sectors), Ok(Some(plan.clone())));
        disk.write_at(piece.at, &piece.bytes).unwrap();
    }
    assert_ne!(places(&disk.head), places(&head));
    assert_eq!(super::plan(&disk.head, sectors), Ok(None));

    // Each step is on the disk before the next.
    let mut disk = Disk::new(&head, sectors);
    write(&mut disk, &plan.table).unwrap();
    assert_eq!(disk.syncs, [2, 3, 4]);
    assert_eq!(disk.writes[3], (512, 512));
}

#[test]
fn a_disk_that_grew_again_before_the_file_system_was_made() {
    let (head, _) = image(512);
    let mut disk = Disk::new(&head, 20 * GIB);
    write(&mut disk, &plan(&head, 20 * GIB).unwrap().unwrap().table).unwrap();
    let again = plan(&disk.head, 30 * GIB).unwrap().unwrap();
    // Back to the first place: the entries in use aren't written over.
    assert_eq!(
        (
            again.table.entries.at,
            plan(&head, 20 * GIB).unwrap().unwrap().table.entries.at
        ),
        (1024, 34 * 512)
    );
    let mut larger = Disk::new(&disk.head, 30 * GIB);
    write(&mut larger, &again.table).unwrap();
    assert_eq!(plan(&larger.head, 30 * GIB), Ok(None));
}

#[test]
fn an_image_on_a_disk_of_its_size_stays_as_it_is() {
    let (head, sectors) = image(512);
    for more in [0, 1, MIB - 1] {
        assert_eq!(plan(&head, sectors + more), Ok(None), "{more}");
    }
    assert_eq!(plan(&head, sectors - 1), Err(Bad("size")));
}

#[test]
fn only_the_last_two_grow() {
    let sectors = 20 * GIB;
    let with = |change: &dyn Fn(&mut [u8])| {
        let (mut head, _) = image(512);
        change(&mut head[1024..1024 + ENTRIES]);
        sum(&mut head);
        plan(&head, sectors)
    };
    let after = 700 * MIB + 518 * MIB;
    assert_eq!(
        with(&|e| entry(&mut e[9 * ENTRY..], after, after + 9, "more")),
        Ok(None)
    );
    assert_eq!(with(&|e| e[8 * ENTRY..9 * ENTRY].fill(0)), Ok(None));
    assert_eq!(
        with(&|e| put(e, 8 * ENTRY + 32, &(after - 1).to_le_bytes())),
        Ok(None)
    );
    // Two of the name: neither is it.
    assert_eq!(
        with(&|e| entry(&mut e[ENTRY..], 4096, 4097, "ninelives-volumes")),
        Ok(None)
    );
    // One that starts in the places for the entries.
    assert_eq!(
        with(&|e| entry(&mut e[ENTRY..], 40, 41, "low")),
        Err(Bad("entry"))
    );
}

#[test]
fn a_table_whose_checksums_do_not_hold_is_refused() {
    let (head, _) = image(512);
    // Every byte of the header, and one of each entry.
    let entries = (0..128).map(|i| 1024 + i * ENTRY + 33);
    for at in (512..512 + HEADER).chain(entries) {
        let mut bad = head.clone();
        bad[at] ^= 1;
        assert!(plan(&bad, 20 * GIB).is_err(), "{at}");
    }
    assert!(plan(&head[..4096], 20 * GIB).is_err());
    assert!(plan(&[0; HEAD], 20 * GIB).is_err());
}

#[test]
fn the_checksum_is_the_one_gpt_uses() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
}

/// An image whose last partition is the data partition, `mib` large.
pub(crate) fn data_image(mib: u64) -> (Vec<u8>, u64) {
    let (mut head, _) = image(512);
    let (first, end) = (700 * MIB, (700 + mib) * MIB);
    let e = &mut head[1024..];
    e[..ENTRIES].fill(0);
    entry(e, 2048, first - 1, "ninelives-config");
    entry(&mut e[6 * ENTRY..], first, end - 1, "ninelives-data");
    sum(&mut head);
    (head, end + ENTRY_SECTORS + 1)
}

#[test]
fn the_data_partition_grows_where_it_is_the_last() {
    let (head, image_sectors) = data_image(128);
    let of = |head: &[u8], disk| plan_last(head, disk, "ninelives-data").unwrap();
    // On a disk as large as the image there is nothing to write.
    let (span, table) = of(&head, image_sectors).unwrap();
    assert_eq!((span.number, span.length), (7, 128 << 20));
    assert_eq!(table, None);

    let mut disk = Disk::new(&head, 20 * GIB);
    let (span, table) = of(&head, 20 * GIB).unwrap();
    write(&mut disk, &table.unwrap()).unwrap();
    let now = places(&disk.head);
    assert_eq!(now[0], places(&head)[0]);
    assert_eq!((now[1].1, now[1].2), (700 * MIB, 20 * GIB - MIB - 1));
    assert_eq!(span.start, 700 * MIB * 512);
    assert_eq!(span.length, (20 * GIB - 701 * MIB) * 512);
    // The next boot reads the same size and writes nothing; a disk that was
    // made larger since is used too.
    assert_eq!(of(&disk.head, 20 * GIB), Some((span, None)));
    let (larger, table) = of(&disk.head, 30 * GIB).unwrap();
    assert!(table.is_some() && larger.length == span.length + 10 * GIB * 512);
}

#[test]
fn a_data_partition_with_others_behind_it_stays() {
    let (head, _) = image(512);
    assert_eq!(plan_last(&head, 20 * GIB, "ninelives-data"), Ok(None));
    let (head, _) = data_image(128);
    assert_eq!(plan_last(&head, 20 * GIB, "ninelives-dat"), Ok(None));
    // A disk that ends inside it isn't this table's.
    assert_eq!(
        plan_last(&head, 800 * MIB, "ninelives-data"),
        Err(Bad("size"))
    );
    let mut damaged = head;
    damaged[1024] ^= 1;
    assert_eq!(
        plan_last(&damaged, 20 * GIB, "ninelives-data"),
        Err(Bad("entries"))
    );
}
