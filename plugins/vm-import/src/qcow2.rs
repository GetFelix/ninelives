//! A `qcow2` file, QEMU's own disk format, versions 2 and 3.
//!
//! The disk as it is now is read, and the snapshots in the file aren't. One
//! that is the change to another file, or has its data in one, is refused:
//! the name of that file is in this one, and a guest or a stranger may have
//! written it.

use std::io::{self, Read, Seek, SeekFrom};

use crate::disk::{Error, Format};

pub(crate) const MAGIC: &[u8] = b"QFI\xfb";
/// The largest disk read: 64 TiB, as elsewhere.
const MAX_SIZE: u64 = 64 << 40;
/// QEMU's own limit on the list of tables.
const MAX_LIST: u64 = 32 << 20;
/// Bits 9 to 55 of an entry are a place in the file.
const PLACE: u64 = 0x00ff_ffff_ffff_fe00;
const COMPRESSED: u64 = 1 << 62;

struct Header {
    /// The length of a cluster, 512 bytes to 2 MiB, a power of two.
    cluster: u64,
    bits: u32,
    size: u64,
    /// The list of tables: how many, and where.
    tables: u64,
    list: u64,
    /// Version 3, where an entry can say that a cluster is zeros.
    zeros: bool,
}

impl Header {
    fn parse(raw: &[u8; 112]) -> Result<Header, Error> {
        if !raw.starts_with(MAGIC) {
            return Err(Error::Not(Format::Qcow2));
        }
        let small = |at| u32_at(raw, at).unwrap_or(u32::MAX);
        let large = |at| u64_at(raw, at).unwrap_or(u64::MAX);
        let version = small(4);
        if !(2..=3).contains(&version) {
            return Err(Error::Kind(Format::Qcow2, "it is of a newer version"));
        }
        if large(8) != 0 {
            return Err(Error::Elsewhere(
                Format::Qcow2,
                "it holds only what changed since another disk, as a linked clone does",
            ));
        }
        if small(32) != 0 {
            return Err(Error::Kind(Format::Qcow2, "it is encrypted"));
        }
        if version == 3 {
            let features = large(72);
            // Bit 0 says that it was in use, which leaves its counts of
            // references behind and never its data.
            if features & 1 << 1 != 0 {
                return Err(Error::Kind(Format::Qcow2, "QEMU marked it as damaged"));
            }
            if features & 1 << 2 != 0 {
                return Err(Error::Elsewhere(
                    Format::Qcow2,
                    "its data is in another file",
                ));
            }
            if features & !0b1001 != 0 || (features & 1 << 3 != 0 && raw.get(104) != Some(&0)) {
                return Err(Error::Kind(
                    Format::Qcow2,
                    "it uses a newer part of the format",
                ));
            }
        }
        let bits = small(20);
        let damaged = Error::Damaged(0);
        if !(9..=21).contains(&bits) {
            return Err(damaged);
        }
        let header = Header {
            cluster: 1_u64.checked_shl(bits).unwrap_or(1),
            bits,
            size: large(24),
            tables: u64::from(small(36)),
            list: large(40),
            zeros: version == 3,
        };
        let aligned = header.list.is_multiple_of(header.cluster);
        if !(1..=MAX_SIZE).contains(&header.size)
            || !aligned
            || header.tables < header.size.div_ceil(header.covers())
        {
            return Err(damaged);
        }
        Ok(header)
    }

    /// Entries in a table, which fills a cluster.
    fn entries(&self) -> u64 {
        self.cluster >> 3
    }

    /// The bytes of the disk that one table is for.
    fn covers(&self) -> u64 {
        self.cluster.saturating_mul(self.entries())
    }
}

/// Reads a disk. `sink` gets each cluster that the file holds, with its place
/// on the disk, in the disk's order. What it doesn't get is zeros. The result
/// is the disk's length.
pub fn unpack(
    mut from: impl Read + Seek,
    mut sink: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> Result<u64, Error> {
    let end = from.seek(SeekFrom::End(0))?;
    from.seek(SeekFrom::Start(0))?;
    // The header of version 2 is shorter, and what follows isn't looked at.
    let mut raw = [0; 112];
    from.read_exact(&mut raw).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => Error::Not(Format::Qcow2),
        _ => Error::Io(e),
    })?;
    let header = Header::parse(&raw)?;
    let mut file = File {
        from,
        header,
        // Nothing in a file is there twice. Without this, a small file could
        // give the same cluster for every place of a huge disk.
        left: end,
        packed: Vec::new(),
        cluster: Vec::new(),
    };
    file.disk(&mut sink)?;
    Ok(file.header.size)
}

struct File<R> {
    from: R,
    header: Header,
    /// The bytes of the file that nothing has claimed yet.
    left: u64,
    packed: Vec<u8>,
    cluster: Vec<u8>,
}

impl<R: Read + Seek> File<R> {
    fn disk(&mut self, sink: &mut impl FnMut(u64, &[u8]) -> io::Result<()>) -> Result<(), Error> {
        let (size, cluster) = (self.header.size, self.header.cluster);
        let tables = size.div_ceil(self.header.covers());
        let len = tables.checked_mul(8).filter(|len| *len <= MAX_LIST);
        let len = len.ok_or(Error::Damaged(24))?;
        let list = self.words(self.header.list, len, Error::Damaged(40))?;
        let mut start: u64 = 0;
        for (n, entry) in (0_u64..).zip(list) {
            let place = entry & PLACE;
            if place == 0 {
                start = start.saturating_add(self.header.covers());
                continue;
            }
            let at = self.header.list.saturating_add(n.saturating_mul(8));
            let table = self.words(place, cluster, Error::Damaged(at))?;
            for (n, entry) in (0_u64..).zip(table) {
                if start >= size {
                    break;
                }
                let at = place.saturating_add(n.saturating_mul(8));
                // The last one can go past the end of the disk.
                let needed = size.saturating_sub(start).min(cluster);
                if self.cluster(entry, needed, at)? {
                    sink(start, &self.cluster)?;
                }
                start = start.saturating_add(cluster);
            }
        }
        Ok(())
    }

    /// Reads the first `needed` bytes of the cluster of an entry, which is
    /// itself at `at`. False for one that is zeros.
    fn cluster(&mut self, entry: u64, needed: u64, at: u64) -> Result<bool, Error> {
        if entry & COMPRESSED != 0 {
            self.compressed(entry, at)?;
            let needed = usize::try_from(needed).unwrap_or(usize::MAX);
            self.cluster.truncate(needed);
            return Ok(true);
        }
        let place = entry & PLACE;
        let zeros = self.header.zeros && entry & 1 != 0;
        if place == 0 || zeros {
            return Ok(false);
        }
        if !place.is_multiple_of(self.header.cluster) {
            return Err(Error::Damaged(at));
        }
        self.claim(needed, at)?;
        self.from.seek(SeekFrom::Start(place))?;
        self.cluster.clear();
        let has = self
            .from
            .by_ref()
            .take(needed)
            .read_to_end(&mut self.cluster)?;
        match u64::try_from(has) == Ok(needed) {
            true => Ok(true),
            false => Err(Error::Cut),
        }
    }

    fn compressed(&mut self, entry: u64, at: u64) -> Result<(), Error> {
        let damaged = || Error::Damaged(at);
        // The fewer bits a cluster's length takes, the more there are for the
        // place: 62 bits for both.
        let split = 70_u32.checked_sub(self.header.bits).ok_or_else(damaged)?;
        let mask = |bits: u32| 1_u64.checked_shl(bits).unwrap_or(0).wrapping_sub(1);
        let place = entry & mask(split);
        let sectors = (entry & mask(62)).checked_shr(split).ok_or_else(damaged)?;
        let len = sectors.saturating_add(1).saturating_mul(512);
        let len = len.saturating_sub(place % 512);
        self.from.seek(SeekFrom::Start(place))?;
        self.packed.clear();
        // Its length is in whole sectors, so the last one can end after the
        // file does.
        self.from.by_ref().take(len).read_to_end(&mut self.packed)?;
        self.cluster.clear();
        let mut inflated =
            flate2::read::DeflateDecoder::new(self.packed.as_slice()).take(self.header.cluster);
        inflated
            .read_to_end(&mut self.cluster)
            .map_err(|_| damaged())?;
        // Not the sectors: several small ones share one.
        let used = inflated.into_inner().total_in();
        self.claim(used, at)?;
        match u64::try_from(self.cluster.len()) == Ok(self.header.cluster) {
            true => Ok(()),
            false => Err(damaged()),
        }
    }

    /// Takes `len` bytes off what the file can still hold.
    fn claim(&mut self, len: u64, at: u64) -> Result<(), Error> {
        let left = self.left.checked_sub(len);
        self.left = left.ok_or(Error::Damaged(at))?;
        Ok(())
    }

    /// Numbers of 8 bytes at `place`. Past the end of the file is `outside`.
    fn words(&mut self, place: u64, len: u64, outside: Error) -> Result<Vec<u64>, Error> {
        let Some(left) = self.left.checked_sub(len) else {
            return Err(outside);
        };
        self.left = left;
        self.from.seek(SeekFrom::Start(place))?;
        let mut raw = Vec::new();
        self.from.by_ref().take(len).read_to_end(&mut raw)?;
        if u64::try_from(raw.len()) != Ok(len) {
            return Err(outside);
        }
        let (words, _) = raw.as_chunks::<8>();
        Ok(words.iter().map(|w| u64::from_be_bytes(*w)).collect())
    }
}

fn u32_at(raw: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*raw.get(at..)?.first_chunk()?))
}

fn u64_at(raw: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(*raw.get(at..)?.first_chunk()?))
}
