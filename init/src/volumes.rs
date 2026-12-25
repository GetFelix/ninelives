//! The volumes partition (volumes-partition.md): an empty XFS that the build
//! made for 14 sizes and PID 1 writes, with no file system tool on the
//! machine. What is on the partition, whether to write, which template and
//! in what order are decided here, so they are tested on a file; `boot`
//! reads and writes the partition and mounts and grows it.
//!
//! The rule (V1): only a partition whose first sector is exactly the
//! [`MARKER`], and that `$DATA` doesn't say was made, is ever written.
//! Anything else, zeros and a damaged superblock too, is left as it is.
//!
//! Not wired into the boot yet: that comes with the partition in the image.

#![cfg_attr(not(test), allow(dead_code))]

#[cfg(test)]
mod tests;

/// The first 512 bytes of the partition as the image ships it.
pub(crate) const MARKER_TEXT: &[u8] = b"ninelives volumes partition, not formatted, v1\n";
/// One sector.
pub(crate) const SECTOR: usize = 512;
/// The file system's block and sector size.
pub(crate) const BLOCK: usize = 4096;
/// The smallest and largest template, as powers of two: 512 MiB to 4 TiB.
pub(crate) const SMALLEST: u32 = 29;
pub(crate) const LARGEST: u32 = 42;
/// `made`, in the init's own directory on `$DATA`.
pub(crate) const MADE: &str = "init/volumes-made";

/// A template's first bytes.
pub(crate) const MAGIC: &[u8; 8] = b"NLXFS1\0\0";
/// The most zeroed ranges and blocks a template holds, well above what
/// `mkfs.xfs` writes for 4 TiB.
pub(crate) const MAX_RANGES: usize = 4096;
pub(crate) const MAX_BLOCKS: usize = 1024;
/// The largest template file read.
pub(crate) const MAX_TEMPLATE: usize = 8 << 20;
/// Zeros are written this many blocks at a time.
pub(crate) const ZERO_CHUNK: u64 = 256;

/// The marker: [`MARKER_TEXT`] and zeros to the end of the sector.
pub(crate) fn marker() -> [u8; SECTOR] {
    let mut m = [0u8; SECTOR];
    if let Some(head) = m.get_mut(..MARKER_TEXT.len()) {
        head.copy_from_slice(MARKER_TEXT);
    }
    m
}

/// What the partition's first block is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// The marker: not formatted.
    Marker,
    /// An XFS superblock with the right magic, checksum and sector size,
    /// not in the middle of `mkfs`.
    Xfs,
    /// Anything else, zeros too.
    Other,
}

/// What `$DATA` says of the partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Made {
    /// `made` is there.
    Yes,
    /// The directory was read and doesn't have it.
    No,
    /// `$DATA` isn't there, or the directory couldn't be read.
    Unknown,
}

/// Why the partition is left as it is and the machine is `degraded`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Degraded {
    /// The marker, though `$DATA` says it was made: the disk confirmed a
    /// write and lost it.
    LostWrite,
    /// The marker, and whether it was made can't be read.
    NoRecord,
    /// Neither the marker nor a good superblock.
    NotOurs,
    /// Smaller than the smallest template.
    TooSmall,
}

/// What PID 1 does with the partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// Write the file system, then `made`, then mount and grow.
    Write,
    /// Mount and grow; write `made` first when `$DATA` lacks it.
    Mount {
        record: bool,
    },
    Degraded(Degraded),
}

/// What the first block is.
pub(crate) fn found(first: &[u8; BLOCK]) -> Found {
    if first.get(..SECTOR) == Some(&marker()[..]) {
        return Found::Marker;
    }
    let be16 = |at: usize| {
        first
            .get(at..at.saturating_add(2))
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
            .map(u16::from_be_bytes)
    };
    let magic = first.get(..4) == Some(b"XFSB");
    let sector = be16(102) == Some(4096);
    let in_progress = first.get(126).copied();
    let stored = first
        .get(224..228)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes);
    let mut zeroed = *first;
    if let Some(crc) = zeroed.get_mut(224..228) {
        crc.fill(0);
    }
    if magic && sector && in_progress == Some(0) && stored == Some(crc32c(&zeroed)) {
        Found::Xfs
    } else {
        Found::Other
    }
}

/// What to do, from the first block and `$DATA`.
pub(crate) fn decide(found: Found, made: Made, length: u64) -> Action {
    match (found, made) {
        (Found::Marker, Made::No) if pick(length).is_none() => Action::Degraded(Degraded::TooSmall),
        (Found::Marker, Made::No) => Action::Write,
        (Found::Marker, Made::Yes) => Action::Degraded(Degraded::LostWrite),
        (Found::Marker, Made::Unknown) => Action::Degraded(Degraded::NoRecord),
        (Found::Xfs, made) => Action::Mount {
            record: made == Made::No,
        },
        (Found::Other, _) => Action::Degraded(Degraded::NotOurs),
    }
}

/// The largest template that fits `length` bytes, as its power of two.
pub(crate) fn pick(length: u64) -> Option<u32> {
    (SMALLEST..=LARGEST)
        .rev()
        .find(|p| 1u64.checked_shl(*p).is_some_and(|size| size <= length))
}

/// CRC-32C (Castagnoli), as XFS checks its metadata.
pub(crate) fn crc32c(bytes: &[u8]) -> u32 {
    let mut c = u32::MAX;
    for b in bytes {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// What the build wrote for one size: the blocks `mkfs.xfs` zeroed, and
/// those that hold something, with their bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Template {
    /// The size it was made for, in bytes.
    pub(crate) size: u64,
    /// Zeroed ranges: first block and how many.
    pub(crate) zero: Vec<(u64, u64)>,
    /// Block numbers, ascending, block 0 first.
    pub(crate) blocks: Vec<u64>,
    /// Their bytes, [`BLOCK`] each.
    pub(crate) data: Vec<u8>,
}

/// Why a template didn't read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BadTemplate(pub(crate) &'static str);

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], BadTemplate> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(BadTemplate("short"))?;
        self.0 = rest;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32, BadTemplate> {
        let b = <[u8; 4]>::try_from(self.take(4)?).map_err(|_| BadTemplate("short"))?;
        Ok(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, BadTemplate> {
        let b = <[u8; 8]>::try_from(self.take(8)?).map_err(|_| BadTemplate("short"))?;
        Ok(u64::from_le_bytes(b))
    }
}

impl Template {
    /// The bytes of `/usr/lib/ninelives/volumes/<power>.tpl`, little-endian:
    /// [`MAGIC`], the size, the count of zeroed ranges and of blocks, each
    /// range's first block and length, each block's number, then the
    /// blocks' bytes. Everything is checked: blocks ascending from 0, in
    /// the size, outside every zeroed range, and the ranges ascending and
    /// apart.
    pub(crate) fn read(bytes: &[u8]) -> Result<Template, BadTemplate> {
        if bytes.len() > MAX_TEMPLATE {
            return Err(BadTemplate("too long"));
        }
        let mut r = Reader(bytes);
        if r.take(8)? != MAGIC {
            return Err(BadTemplate("magic"));
        }
        let size = r.u64()?;
        let ranges = usize::try_from(r.u32()?).map_err(|_| BadTemplate("ranges"))?;
        let count = usize::try_from(r.u32()?).map_err(|_| BadTemplate("blocks"))?;
        if ranges > MAX_RANGES || count == 0 || count > MAX_BLOCKS {
            return Err(BadTemplate("counts"));
        }
        let block = BLOCK as u64;
        if size == 0 || size.checked_rem(block) != Some(0) {
            return Err(BadTemplate("size"));
        }
        let total = size.checked_div(block).unwrap_or(0);
        let mut zero = Vec::with_capacity(ranges);
        let mut end = 0u64;
        for _ in 0..ranges {
            let (first, n) = (r.u64()?, r.u64()?);
            let last = first.checked_add(n).ok_or(BadTemplate("range"))?;
            if n == 0 || first < end || last > total {
                return Err(BadTemplate("range"));
            }
            end = last;
            zero.push((first, n));
        }
        let mut blocks = Vec::with_capacity(count);
        for i in 0..count {
            let b = r.u64()?;
            let ascending = blocks.last().is_none_or(|prev| *prev < b);
            let first_ok = i != 0 || b == 0;
            let in_zero = zero
                .iter()
                .any(|(f, n)| b >= *f && b < f.saturating_add(*n));
            if !ascending || !first_ok || b >= total || in_zero {
                return Err(BadTemplate("block"));
            }
            blocks.push(b);
        }
        let data = r.take(count.saturating_mul(BLOCK))?.to_vec();
        if !r.0.is_empty() {
            return Err(BadTemplate("left over"));
        }
        Ok(Template {
            size,
            zero,
            blocks,
            data,
        })
    }

    /// The bytes [`Template::read`] reads.
    #[cfg(test)]
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&u32::try_from(self.zero.len()).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&u32::try_from(self.blocks.len()).unwrap_or(0).to_le_bytes());
        for (f, n) in &self.zero {
            out.extend_from_slice(&f.to_le_bytes());
            out.extend_from_slice(&n.to_le_bytes());
        }
        for b in &self.blocks {
            out.extend_from_slice(&b.to_le_bytes());
        }
        out.extend_from_slice(&self.data);
        out
    }

    fn block(&self, i: usize) -> &[u8] {
        let at = i.saturating_mul(BLOCK);
        self.data.get(at..at.saturating_add(BLOCK)).unwrap_or(&[])
    }
}

/// One step of writing a template, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step<'a> {
    /// Zeros at this byte offset.
    Zero { at: u64, len: u64 },
    /// These bytes at this offset.
    Bytes { at: u64, bytes: &'a [u8] },
    /// `fsync` the partition.
    Sync,
}

/// The writes, in V2's order: the zeroed ranges and every block but the
/// first, sync; bytes 512 to 4,095 of the first block, sync; its first 512
/// bytes, which replace the marker with the superblock, sync.
pub(crate) fn steps(t: &Template) -> Vec<Step<'_>> {
    let mut out = Vec::new();
    let block = BLOCK as u64;
    for (first, n) in &t.zero {
        let mut at = *first;
        let end = first.saturating_add(*n);
        while at < end {
            let len = end.saturating_sub(at).min(ZERO_CHUNK);
            out.push(Step::Zero {
                at: at.saturating_mul(block),
                len: len.saturating_mul(block),
            });
            at = at.saturating_add(len);
        }
    }
    for (i, b) in t.blocks.iter().enumerate().skip(1) {
        out.push(Step::Bytes {
            at: b.saturating_mul(block),
            bytes: t.block(i),
        });
    }
    out.push(Step::Sync);
    let first = t.block(0);
    out.push(Step::Bytes {
        at: SECTOR as u64,
        bytes: first.get(SECTOR..).unwrap_or(&[]),
    });
    out.push(Step::Sync);
    out.push(Step::Bytes {
        at: 0,
        bytes: first.get(..SECTOR).unwrap_or(&[]),
    });
    out.push(Step::Sync);
    out
}

/// The partition as PID 1 writes it.
pub(crate) trait Partition {
    fn write_at(&mut self, at: u64, bytes: &[u8]) -> Result<(), i32>;
    fn sync(&mut self) -> Result<(), i32>;
}

/// Writes `t` to `p`, every step in order; the first error stops it, and
/// the marker is still there until the last sector is written.
pub(crate) fn write(p: &mut impl Partition, t: &Template) -> Result<(), i32> {
    let zeros = vec![
        0u8;
        usize::try_from(ZERO_CHUNK)
            .unwrap_or(0)
            .saturating_mul(BLOCK)
    ];
    for step in steps(t) {
        match step {
            Step::Zero { at, len } => {
                let len = usize::try_from(len).unwrap_or(0);
                p.write_at(at, zeros.get(..len).unwrap_or(&[]))?;
            }
            Step::Bytes { at, bytes } => p.write_at(at, bytes)?,
            Step::Sync => p.sync()?,
        }
    }
    Ok(())
}
