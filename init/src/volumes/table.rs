//! The last partitions of the root's disk, grown to it: the volumes and the
//! one behind them (volumes-partition.md, "The partition table"), or the
//! data partition where it is the last (data.md, "Growing"). The image's table fits
//! the image, and a disk is larger. The new table is worked out here, from
//! the first MiB of the disk and its size, and written in three steps, each
//! on the disk before the next: a power cut at any point leaves a table
//! whose header and entries agree.

use super::Partition;

#[cfg(test)]
pub(crate) mod tests;

/// The partition behind the volumes, for checksums later (0033).
pub(crate) const SUMS: &str = "ninelives-volumes-sums";
/// What is read of the disk: the first MiB, where no partition starts.
pub(crate) const HEAD: usize = 1 << 20;
/// A sector, which is also what one write puts on a disk whole.
const SECTOR: usize = 512;
const SECTOR_BYTES: u64 = 512;
/// Sectors in a MiB.
const MIB: u64 = 2048;
/// The table's entries: 128 of 128 bytes, 32 sectors.
const ENTRY: usize = 128;
const ENTRIES: usize = 128 * ENTRY;
const ENTRY_SECTORS: u64 = 32;
/// The two places for them in the first MiB. The image uses the first; a
/// grown table the other, so the entries in use are never written over.
const PLACES: [u64; 2] = [2, 34];
/// The first sector behind both places.
const BEHIND: u64 = 66;
/// Bytes of the header that its checksum covers.
const HEADER: usize = 92;

/// The table isn't one this code can trust: a damaged header or entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Bad(pub(crate) &'static str);

/// Bytes for a place on the disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Piece {
    /// In bytes.
    pub(crate) at: u64,
    pub(crate) bytes: Vec<u8>,
}

/// The larger table, as it is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Written {
    /// The copy at the end of the disk: entries, then header.
    backup: [Piece; 2],
    /// The entries at the place that isn't in use.
    entries: Piece,
    /// The header, one sector: what makes the new table the table.
    header: Piece,
}

/// The larger table for the volumes, and what the kernel is told of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    pub(crate) table: Written,
    /// The volumes partition: its number, first byte and new length.
    pub(crate) volumes: Span,
    /// The one behind it, at its new place.
    pub(crate) sums: Span,
}

/// A partition: its number, first byte and length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) number: u32,
    pub(crate) start: u64,
    pub(crate) length: u64,
}

/// CRC-32 (IEEE), as a GPT checks its header and entries.
fn crc32(bytes: &[u8]) -> u32 {
    let mut c = u32::MAX;
    for b in bytes {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let b = bytes.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    if let Some(to) = at
        .checked_add(value.len())
        .and_then(|end| bytes.get_mut(at..end))
    {
        to.copy_from_slice(value);
    }
}

/// `count` sectors at `lba` in what was read.
fn sectors(head: &[u8], lba: u64, bytes: usize) -> Option<&[u8]> {
    let at = usize::try_from(lba.checked_mul(SECTOR_BYTES)?).ok()?;
    head.get(at..at.checked_add(bytes)?)
}

/// One entry in use: its place in the list, first and last sector, name.
struct Entry {
    index: usize,
    first: u64,
    last: u64,
    name: String,
}

fn used(entries: &[u8]) -> Result<Vec<Entry>, Bad> {
    let mut out = Vec::new();
    for (index, e) in entries.as_chunks::<ENTRY>().0.iter().enumerate() {
        if e.get(..16).is_none_or(|t| t.iter().all(|b| *b == 0)) {
            continue;
        }
        let (Some(first), Some(last)) = (u64_at(e, 32), u64_at(e, 40)) else {
            return Err(Bad("entry"));
        };
        if first < BEHIND || last < first {
            return Err(Bad("entry"));
        }
        let (units, _) = e.get(56..).unwrap_or(&[]).as_chunks::<2>();
        let units = units
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .take_while(|u| *u != 0);
        let name = char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        out.push(Entry {
            index,
            first,
            last,
            name,
        });
    }
    Ok(out)
}

/// The most whole MiB the volumes partition can have in `room` MiB, with 1%
/// of it behind it, rounded up; and that 1%.
fn split(room: u64) -> Option<(u64, u64)> {
    let mut volumes = room.checked_mul(100)?.checked_div(101)?;
    loop {
        let sums = volumes.div_ceil(100);
        if volumes.checked_add(sums)? <= room {
            return Some((volumes, sums));
        }
        volumes = volumes.checked_sub(1)?;
    }
}

/// The table as it is on the disk, its checksums right.
struct Table<'a> {
    header: &'a [u8],
    entries: &'a [u8],
    /// The place for entries that isn't in use.
    other: u64,
    all: Vec<Entry>,
}

const fn over() -> Bad {
    Bad("size")
}

fn before(n: u64) -> Result<u64, Bad> {
    n.checked_sub(1).ok_or(over())
}

fn bytes(sectors: u64) -> Result<u64, Bad> {
    sectors.checked_mul(SECTOR_BYTES).ok_or(over())
}

impl Entry {
    /// Where one of its fields is in the entries.
    fn field(&self, field: usize) -> usize {
        self.index.saturating_mul(ENTRY).saturating_add(field)
    }

    fn span(&self, first: u64, sectors: u64) -> Result<Span, Bad> {
        Ok(Span {
            number: u32::try_from(self.index)
                .ok()
                .and_then(|i| i.checked_add(1))
                .ok_or(over())?,
            start: bytes(first)?,
            length: bytes(sectors)?,
        })
    }
}

/// Where the copy goes on a disk of `disk` sectors: its entries, and its
/// header in the last sector.
fn copy_at(disk: u64) -> Result<(u64, u64), Bad> {
    let last = before(disk)?;
    Ok((last.checked_sub(ENTRY_SECTORS).ok_or(over())?, last))
}

impl Table<'_> {
    /// Reads the disk's first [`HEAD`] bytes. A table whose checksums don't
    /// hold is an error.
    fn read(head: &[u8]) -> Result<Table<'_>, Bad> {
        let header = sectors(head, 1, SECTOR).ok_or(Bad("short"))?;
        if header.get(..8) != Some(b"EFI PART") || u32_at(header, 12) != Some(92) {
            return Err(Bad("header"));
        }
        let mut unsummed = header.get(..HEADER).ok_or(Bad("short"))?.to_vec();
        put(&mut unsummed, 16, &[0; 4]);
        if u32_at(header, 16) != Some(crc32(&unsummed)) || u64_at(header, 24) != Some(1) {
            return Err(Bad("header"));
        }
        let count_and_size = (u32_at(header, 80), u32_at(header, 84));
        let first_usable = u64_at(header, 40).ok_or(Bad("short"))?;
        let place = u64_at(header, 72).ok_or(Bad("short"))?;
        if count_and_size != (Some(128), Some(128)) || first_usable < BEHIND {
            return Err(Bad("layout"));
        }
        let other = match PLACES {
            [a, b] if place == a => b,
            [a, b] if place == b => a,
            _ => return Err(Bad("layout")),
        };
        let entries = sectors(head, place, ENTRIES).ok_or(Bad("short"))?;
        if u32_at(header, 88) != Some(crc32(entries)) {
            return Err(Bad("entries"));
        }
        let all = used(entries)?;
        Ok(Table {
            header,
            entries,
            other,
            all,
        })
    }

    /// The one partition with this name, if there is exactly one.
    fn one(&self, name: &str) -> Option<&Entry> {
        let mut named = self.all.iter().filter(|e| e.name == name);
        named.next().filter(|_| named.next().is_none())
    }

    /// This table with `new` for its entries, on a disk of `disk` sectors.
    fn with(&self, new: Vec<u8>, disk: u64) -> Result<Written, Bad> {
        let (copy, last) = copy_at(disk)?;
        let sum = crc32(&new);
        let head_for = |own: u64, twin: u64, entries: u64| {
            let mut h = vec![0u8; SECTOR];
            put(&mut h, 0, self.header.get(..HEADER).unwrap_or(&[]));
            put(&mut h, 16, &[0; 4]);
            put(&mut h, 24, &own.to_le_bytes());
            put(&mut h, 32, &twin.to_le_bytes());
            put(&mut h, 48, &copy.saturating_sub(1).to_le_bytes());
            put(&mut h, 72, &entries.to_le_bytes());
            put(&mut h, 88, &sum.to_le_bytes());
            let own_sum = crc32(h.get(..HEADER).unwrap_or(&[]));
            put(&mut h, 16, &own_sum.to_le_bytes());
            h
        };
        Ok(Written {
            backup: [
                Piece {
                    at: bytes(copy)?,
                    bytes: new.clone(),
                },
                Piece {
                    at: bytes(last)?,
                    bytes: head_for(last, 1, copy),
                },
            ],
            header: Piece {
                at: bytes(1)?,
                bytes: head_for(1, last, self.other),
            },
            entries: Piece {
                at: bytes(self.other)?,
                bytes: new,
            },
        })
    }
}

/// The table for a disk of `disk` sectors, from its first [`HEAD`] bytes, or
/// `None` when the two partitions can't be larger than they are: they fill
/// the disk, or they aren't the last two on it. A table whose checksums
/// don't hold is an error, and nothing is written.
pub(crate) fn plan(head: &[u8], disk: u64) -> Result<Option<Plan>, Bad> {
    let table = Table::read(head)?;
    let (Some(volumes), Some(sums)) = (table.one(super::PARTITION), table.one(SUMS)) else {
        return Ok(None);
    };
    let last_two = volumes.last.checked_add(1) == Some(sums.first)
        && table
            .all
            .iter()
            .all(|e| e.index == sums.index || e.index == volumes.index || e.last < volumes.first);
    if !last_two {
        return Ok(None);
    }
    let (copy, _) = copy_at(disk)?;
    if copy <= sums.last {
        return Err(over());
    }
    let room = copy.checked_sub(volumes.first).ok_or(over())?;
    let Some((vol_mib, sums_mib)) = split(room.checked_div(MIB).unwrap_or(0)) else {
        return Ok(None);
    };
    let vol_sectors = vol_mib.checked_mul(MIB).ok_or(over())?;
    let sums_sectors = sums_mib.checked_mul(MIB).ok_or(over())?;
    let sums_first = volumes.first.checked_add(vol_sectors).ok_or(over())?;
    if sums_first <= sums.first || sums_mib == 0 {
        return Ok(None);
    }
    let sums_last = before(sums_first.checked_add(sums_sectors).ok_or(over())?)?;

    let mut new = table.entries.to_vec();
    let vol_last = before(sums_first)?;
    put(&mut new, volumes.field(40), &vol_last.to_le_bytes());
    put(&mut new, sums.field(32), &sums_first.to_le_bytes());
    put(&mut new, sums.field(40), &sums_last.to_le_bytes());
    Ok(Some(Plan {
        table: table.with(new, disk)?,
        volumes: volumes.span(volumes.first, vol_sectors)?,
        sums: sums.span(sums_first, sums_sectors)?,
    }))
}

/// The partition `name` where it is the last on a disk of `disk` sectors:
/// how large it is once the table given with it is written, or as it is
/// when there is none to write, since it fills the disk to less than a MiB.
/// `None` when it isn't the last one.
pub(crate) fn plan_last(
    head: &[u8],
    disk: u64,
    name: &str,
) -> Result<Option<(Span, Option<Written>)>, Bad> {
    let table = Table::read(head)?;
    let Some(it) = table.one(name) else {
        return Ok(None);
    };
    if table
        .all
        .iter()
        .any(|e| e.index != it.index && e.last >= it.first)
    {
        return Ok(None);
    }
    let (copy, _) = copy_at(disk)?;
    if copy <= it.last {
        return Err(over());
    }
    let room = copy.checked_sub(it.first).ok_or(over())?;
    let whole = room.checked_div(MIB).unwrap_or(0).saturating_mul(MIB);
    let now = it.last.saturating_sub(it.first).saturating_add(1);
    if whole <= now {
        return Ok(Some((it.span(it.first, now)?, None)));
    }
    let mut new = table.entries.to_vec();
    let last = before(it.first.checked_add(whole).ok_or(over())?)?;
    put(&mut new, it.field(40), &last.to_le_bytes());
    let span = it.span(it.first, whole)?;
    Ok(Some((span, Some(table.with(new, disk)?))))
}

/// Writes the table to the disk, in the order that leaves a whole one after
/// a cut: the copy, the entries, then the header that points to them.
pub(crate) fn write(disk: &mut impl Partition, table: &Written) -> Result<(), i32> {
    for piece in &table.backup {
        disk.write_at(piece.at, &piece.bytes)?;
    }
    disk.sync()?;
    disk.write_at(table.entries.at, &table.entries.bytes)?;
    disk.sync()?;
    disk.write_at(table.header.at, &table.header.bytes)?;
    disk.sync()
}
