//! A `vmdk`, VMware's disk file, read once from its start to its end.
//!
//! Two kinds are read: the one that every export has, with its blocks
//! compressed and marked ("stream-optimized"), and the one that a VM runs from
//! in Workstation and VirtualBox, in one file ("sparse"). A `vmdk` can also
//! point at other files, for its data or for the disk that it is a change to.
//! Such a one is refused, wherever it points: an import would otherwise send a
//! file that nobody chose.

use std::fmt;
use std::io::{self, Read};

const SECTOR: u64 = 512;
/// The largest disk read: 64 TiB, as in a `vma`.
const MAX_SECTORS: u64 = (64 << 40) / SECTOR;
/// The most that can stand before the first block: the tables of a sparse disk
/// of 2 TiB, twice, and some room. Such a file can't be longer.
const MAX_FRONT: u64 = 300 << 20;
/// The largest block (a "grain"). They have 64 KiB everywhere.
const MAX_GRAIN: u64 = (2 << 20) / SECTOR;
const MAX_DESCRIPTOR: u64 = 64 << 10;
/// The tables come after the blocks.
const AT_END: u64 = u64::MAX;

/// Why a disk wasn't read.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    NotVmdk,
    /// Its end is missing.
    Cut,
    /// It doesn't add up at this byte.
    Damaged(u64),
    /// It has data in other files, or is only the change to another disk.
    Elsewhere(&'static str),
    /// It is of a kind that isn't read.
    Kind(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::NotVmdk => f.write_str("it isn't a vmdk"),
            Error::Cut => f.write_str("it ends in the middle: it was cut off"),
            Error::Damaged(at) => write!(f, "it is damaged at byte {at}"),
            Error::Elsewhere(what) => write!(
                f,
                "{what}, and other files aren't opened. Export the VM again, or turn the disk into one file with: qemu-img convert -O vmdk -o subformat=streamOptimized"
            ),
            Error::Kind(what) => write!(
                f,
                "{what}, which isn't read. This turns it into one that is: qemu-img convert -O vmdk -o subformat=streamOptimized"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::UnexpectedEof => Error::Cut,
            _ => Error::Io(e),
        }
    }
}

/// Reads a disk. `sink` gets each block that the file holds, with its place on
/// the disk, in any order and each place once. What it doesn't get is zeros.
/// The result is the disk's length in bytes.
///
/// `from` is read to its end.
pub fn unpack(
    from: impl Read,
    mut sink: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> Result<u64, Error> {
    let mut from = Counted { from, at: 0 };
    let mut raw = [0_u8; 512];
    from.read_exact(&mut raw).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => Error::NotVmdk,
        _ => Error::Io(e),
    })?;
    if raw.starts_with(b"# Disk Descript") {
        return Err(Error::Elsewhere("its data is in other files"));
    }
    if raw.starts_with(b"COWD") {
        return Err(Error::Kind("it is of an old kind"));
    }
    let header = Header::parse(&raw)?;
    let mut disk = Disk {
        size: header.capacity.saturating_mul(SECTOR),
        grain: header.grain,
        capacity: header.capacity,
        packed: Vec::new(),
        block: Vec::new(),
    };
    if header.tables == AT_END {
        // Everything before the first block, of which only this matters.
        let front = header.front.max(1);
        let descriptor = from.sectors(front.saturating_sub(1), 1 << 20)?;
        header.descriptor(&descriptor, 1)?;
        disk.marked(&mut from, &mut sink)?;
    } else {
        let front = from.sectors(header.front.saturating_sub(1), MAX_FRONT)?;
        header.descriptor(&front, 1)?;
        let places = header.places(&front)?;
        drop(front);
        disk.placed(&mut from, &places, header.packed, &mut sink)?;
    }
    io::copy(&mut from, &mut io::sink())?;
    Ok(disk.size)
}

/// Knows how far it has read.
struct Counted<R> {
    from: R,
    at: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        let n = self.from.read(to)?;
        self.at = self.at.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

impl<R: Read> Counted<R> {
    /// The next `n` sectors, if that is at most `max` bytes. The memory for
    /// them is taken as they arrive.
    fn sectors(&mut self, n: u64, max: u64) -> Result<Vec<u8>, Error> {
        let len = n.checked_mul(SECTOR).filter(|len| *len <= max);
        let len = len.ok_or(Error::Damaged(self.at))?;
        let mut raw = Vec::new();
        self.bytes(len, &mut raw)?;
        Ok(raw)
    }

    fn bytes(&mut self, len: u64, to: &mut Vec<u8>) -> Result<(), Error> {
        to.clear();
        let n = self.by_ref().take(len).read_to_end(to)?;
        match u64::try_from(n) == Ok(len) {
            true => Ok(()),
            false => Err(Error::Cut),
        }
    }

    fn skip(&mut self, len: u64) -> Result<(), Error> {
        match io::copy(&mut self.by_ref().take(len), &mut io::sink())? == len {
            true => Ok(()),
            false => Err(Error::Cut),
        }
    }
}

/// The first sector. Lengths and places are in sectors.
struct Header {
    capacity: u64,
    grain: u64,
    description: (u64, u64),
    /// Entries in one table.
    entries: u64,
    /// Where the list of tables is.
    tables: u64,
    /// Everything before the first block.
    front: u64,
    /// The blocks are compressed, each with a mark in front.
    packed: bool,
}

impl Header {
    fn parse(raw: &[u8; 512]) -> Result<Header, Error> {
        if !raw.starts_with(b"KDMV") {
            return Err(Error::NotVmdk);
        }
        let damaged = Error::Damaged(0);
        let (Some(version), Some(flags), Some(entries)) =
            (u32_at(raw, 4), u32_at(raw, 8), u32_at(raw, 44))
        else {
            return Err(damaged);
        };
        let at = |at| u64_at(raw, at).unwrap_or(u64::MAX);
        if !(1..=3).contains(&version) {
            return Err(Error::Kind("it is of a newer version"));
        }
        // A copy as text would have changed these.
        if flags & 1 != 0 && raw.get(73..77) != Some(b"\n \r\n") {
            return Err(damaged);
        }
        let packed = flags & (1 << 16) != 0;
        let marks = flags & (1 << 17) != 0;
        let method = raw.get(77..79);
        if packed != marks || (packed && method != Some(&[1, 0])) {
            return Err(Error::Kind("its blocks are compressed in another way"));
        }
        let header = Header {
            capacity: at(12),
            grain: at(20),
            description: (at(28), at(36)),
            entries: u64::from(entries),
            tables: at(56),
            front: at(64),
            packed,
        };
        if !(1..=MAX_SECTORS).contains(&header.capacity)
            || !(1..=MAX_GRAIN).contains(&header.grain)
            || !header.grain.is_power_of_two()
            || !(1..=512).contains(&header.entries)
            || (header.tables == AT_END && !packed)
        {
            return Err(damaged);
        }
        Ok(header)
    }

    /// Looks for other files in the description. `front` begins at the sector
    /// `first`.
    fn descriptor(&self, front: &[u8], first: u64) -> Result<(), Error> {
        let (at, len) = self.description;
        if at == 0 || len == 0 {
            // Then it is a part of a disk, whose description is elsewhere.
            return Err(Error::Elsewhere(
                "it is one part of a disk in several files",
            ));
        }
        let start = at.checked_sub(first).and_then(|s| s.checked_mul(SECTOR));
        let len = len.checked_mul(SECTOR).filter(|len| *len <= MAX_DESCRIPTOR);
        let text = start.zip(len).and_then(|(start, len)| {
            let start = usize::try_from(start).ok()?;
            front.get(start..start.checked_add(usize::try_from(len).ok()?)?)
        });
        let text = text.ok_or(Error::Damaged(28))?;
        let text = text.split(|b| *b == 0).next().unwrap_or_default();
        let text = String::from_utf8_lossy(text);
        let mut extents = 0_u32;
        for line in text.lines().map(str::trim) {
            let lower = line.to_ascii_lowercase();
            if let Some((key, value)) = lower.split_once('=') {
                let value = value.trim().trim_matches('"');
                let parent = match key.trim() {
                    "parentcid" => value != "ffffffff",
                    "parentfilenamehint" => true,
                    _ => false,
                };
                if parent {
                    return Err(Error::Elsewhere(
                        "it holds only what changed since another disk, as a snapshot does",
                    ));
                }
            }
            let mut words = lower.split_whitespace();
            if matches!(words.next(), Some("rw" | "rdonly" | "noaccess"))
                && words.next().is_some_and(|n| n.parse::<u64>().is_ok())
            {
                extents = extents.saturating_add(1);
                // The one that stands for the file itself. Its name is the one
                // it had when it was made.
                if words.next() != Some("sparse") || extents > 1 {
                    return Err(Error::Elsewhere("its data is in other files"));
                }
            }
        }
        match extents {
            0 => Err(Error::Elsewhere(
                "it is one part of a disk in several files",
            )),
            _ => Ok(()),
        }
    }

    /// Where in the file each block is, by the tables at its front: the sector
    /// and the block's number, in the file's order.
    fn places(&self, front: &[u8]) -> Result<Vec<(u32, u32)>, Error> {
        // `front` begins after the first sector.
        let table = |sector: u64, entries: u64| {
            let start = sector.checked_sub(1)?.checked_mul(SECTOR)?;
            let start = usize::try_from(start).ok()?;
            let len = usize::try_from(entries.checked_mul(4)?).ok()?;
            front.get(start..start.checked_add(len)?)
        };
        let words = |raw: &'_ [u8]| -> Vec<u32> {
            let (words, _) = raw.as_chunks::<4>();
            words.iter().map(|w| u32::from_le_bytes(*w)).collect()
        };
        let outside = Error::Kind("its tables aren't at its start");
        let grains = self.capacity.div_ceil(self.grain);
        let list = table(self.tables, grains.div_ceil(self.entries));
        let mut places = Vec::new();
        let mut number: u64 = 0;
        for at in words(list.ok_or(outside)?) {
            let here = self.entries.min(grains.saturating_sub(number));
            if at != 0 {
                let table = table(u64::from(at), here);
                let table = table.ok_or(Error::Kind("its tables aren't at its start"))?;
                for (grain, sector) in (number..).zip(words(table)) {
                    // 0 was never written, and 1 was written with zeros.
                    if sector > 1 {
                        let grain = u32::try_from(grain).map_err(|_| Error::Damaged(12))?;
                        places.push((sector, grain));
                    }
                }
            }
            number = number.saturating_add(here);
        }
        places.sort_unstable();
        Ok(places)
    }
}

/// The disk that the blocks belong to, and room for one of them.
struct Disk {
    size: u64,
    capacity: u64,
    grain: u64,
    packed: Vec<u8>,
    block: Vec<u8>,
}

impl Disk {
    /// The blocks of a file whose tables come after them. Each has a mark that
    /// says which one it is.
    fn marked(
        &mut self,
        from: &mut Counted<impl Read>,
        sink: &mut impl FnMut(u64, &[u8]) -> io::Result<()>,
    ) -> Result<(), Error> {
        // The first sector that no block has covered yet.
        let mut next = 0;
        loop {
            let at = from.at;
            let mut mark = [0; 512];
            from.read_exact(&mut mark)?;
            let (Some(sector), Some(len), Some(kind)) =
                (u64_at(&mark, 0), u32_at(&mark, 8), u32_at(&mark, 12))
            else {
                return Err(Error::Damaged(at));
            };
            if len != 0 {
                // They come in the disk's order, so none comes twice.
                if sector < next || !sector.is_multiple_of(self.grain) {
                    return Err(Error::Damaged(at));
                }
                self.inflate(from, &mark, at)?;
                self.put(sector, at, sink)?;
                next = sector.saturating_add(self.grain);
                continue;
            }
            match kind {
                // The end.
                0 if sector == 0 => return Ok(()),
                // A table, the list of tables, and the header once more: all
                // of it is in the marks already.
                1..=3 => from.skip(
                    sector
                        .checked_mul(SECTOR)
                        .filter(|len| *len <= MAX_FRONT)
                        .ok_or(Error::Damaged(at))?,
                )?,
                _ => return Err(Error::Damaged(at)),
            }
        }
    }

    /// The blocks of a file whose tables came first.
    fn placed(
        &mut self,
        from: &mut Counted<impl Read>,
        places: &[(u32, u32)],
        packed: bool,
        sink: &mut impl FnMut(u64, &[u8]) -> io::Result<()>,
    ) -> Result<(), Error> {
        for (place, grain) in places {
            let start = u64::from(*place).saturating_mul(SECTOR);
            // Two blocks in one place, or one in the tables.
            let gap = start.checked_sub(from.at);
            from.skip(gap.ok_or(Error::Damaged(start))?)?;
            let sector = u64::from(*grain).saturating_mul(self.grain);
            if packed {
                let mut mark = [0; 512];
                from.read_exact(&mut mark)?;
                if u64_at(&mark, 0) != Some(sector) {
                    return Err(Error::Damaged(start));
                }
                self.inflate(from, &mark, start)?;
            } else {
                // The last block may end where the disk does.
                let whole = self.grain.saturating_mul(SECTOR);
                self.block.clear();
                from.by_ref().take(whole).read_to_end(&mut self.block)?;
            }
            self.put(sector, start, sink)?;
        }
        Ok(())
    }

    /// Decompresses the block whose mark was read, and what pads it.
    fn inflate(
        &mut self,
        from: &mut Counted<impl Read>,
        mark: &[u8; 512],
        at: u64,
    ) -> Result<(), Error> {
        let damaged = || Error::Damaged(at);
        let whole = self.grain.saturating_mul(SECTOR);
        let len = u64::from(u32_at(mark, 8).ok_or_else(damaged)?);
        // What can't be made smaller gets a little longer.
        if len > whole.saturating_mul(2) {
            return Err(damaged());
        }
        // The data begins in the mark's own sector.
        let first = mark.get(12..).unwrap_or_default();
        let rest = len.saturating_sub(500).next_multiple_of(SECTOR);
        from.bytes(rest, &mut self.block)?;
        self.packed.clear();
        self.packed.extend_from_slice(first);
        self.packed.extend_from_slice(&self.block);
        self.packed
            .truncate(usize::try_from(len).map_err(|_| damaged())?);
        self.block.clear();
        flate2::read::ZlibDecoder::new(self.packed.as_slice())
            .take(whole.saturating_add(1))
            .read_to_end(&mut self.block)
            .map_err(|_| damaged())?;
        Ok(())
    }

    /// Hands on the block that was read, up to the end of the disk.
    fn put(
        &mut self,
        sector: u64,
        at: u64,
        sink: &mut impl FnMut(u64, &[u8]) -> io::Result<()>,
    ) -> Result<(), Error> {
        let left = self.capacity.checked_sub(sector).filter(|left| *left != 0);
        let left = left.ok_or(Error::Damaged(at))?;
        let whole = self.grain.saturating_mul(SECTOR);
        let len = self.grain.min(left).saturating_mul(SECTOR);
        let has = u64::try_from(self.block.len()).unwrap_or(u64::MAX);
        if has < len || has > whole {
            return Err(Error::Damaged(at));
        }
        let block = usize::try_from(len).ok().and_then(|n| self.block.get(..n));
        sink(
            sector.saturating_mul(SECTOR),
            block.ok_or(Error::Damaged(at))?,
        )?;
        Ok(())
    }
}

fn u32_at(raw: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*raw.get(at..)?.first_chunk()?))
}

fn u64_at(raw: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*raw.get(at..)?.first_chunk()?))
}
