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
//! [`run`] is boot step 5's part for it (init.md), after `$DATA`'s
//! directories and before the drop: only an image whose profile has the
//! partition (the compute image) has one on the root's disk, and on any
//! other [`run`] does nothing.

use crate::machine::Failure;

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;
pub(crate) mod table;

use crate::sealed::{self, Keys, Plan, Sums, Target};
#[cfg(test)]
mod tests;

/// The partition's GPT name, looked for on the root's disk only.
pub(crate) const PARTITION: &str = "ninelives-volumes";
/// Where it is mounted: an empty directory in the root of an image whose
/// profile has the partition (image_stage.py).
pub(crate) const MOUNT_DIR: &str = "/var/lib/ninelives-volumes";
/// Where the templates are, `<power>.tpl` each.
pub(crate) const TEMPLATES: &str = "/usr/lib/ninelives/volumes";
/// The step its records name.
pub(crate) const STEP: &str = "volumes";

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

/// The device mapper, for sealing: `linux` makes the calls.
pub(crate) trait Mapper {
    type Part: Partition;
    /// One device-mapper call: request `nr` with `message`; the answer.
    fn dm(&mut self, nr: u8, message: Vec<u8>) -> Result<Vec<u8>, i32>;
    /// The mapped device `major:minor`, opened for reading and writing and
    /// only by PID 1, with its length in bytes.
    fn mapped(&mut self, dev: (u32, u32)) -> Result<(Self::Part, u64), i32>;
}

/// What PID 1 needs for the partition; `linux` makes the system calls.
pub(crate) trait VolumesOps: Mapper {
    /// The root disk's partition named [`PARTITION`], opened for reading
    /// and writing and only by PID 1, with its length in bytes, or `None`
    /// when the disk has none.
    fn open(&mut self) -> Result<Option<(Self::Part, u64)>, i32>;
    /// The root's disk, opened for reading and writing, with its size in
    /// sectors of 512 bytes.
    fn disk(&mut self) -> Result<(Self::Part, u64), i32>;
    /// The disk's first [`table::HEAD`] bytes.
    fn head(&mut self, disk: &mut Self::Part) -> Result<Vec<u8>, i32>;
    /// Tells the kernel of the partitions the disk's new table has. It kept
    /// the old ones, since the root is on the same disk.
    fn resized(&mut self, disk: &mut Self::Part, plan: &table::Plan) -> Result<(), i32>;
    /// Its first block.
    fn first_block(&mut self, part: &mut Self::Part) -> Result<[u8; BLOCK], i32>;
    /// What `$DATA` says: [`MADE`] there, not there, or can't be told.
    fn made(&mut self) -> Made;
    /// The bytes of the template for `2^power` bytes.
    fn template(&mut self, power: u32) -> Result<Vec<u8>, i32>;
    /// Writes [`MADE`] and syncs it and its directory.
    fn record_made(&mut self) -> Result<(), i32>;
    /// Mounts the partition at [`MOUNT_DIR`], `nosuid`, `nodev`, `noexec`;
    /// the mapped device `major:minor` instead when it is sealed.
    fn mount(&mut self, mapped: Option<(u32, u32)>) -> Result<(), i32>;
    /// Grows the mounted file system to `blocks` of [`BLOCK`] bytes if it is
    /// smaller; whether it grew.
    fn grow(&mut self, blocks: u64) -> Result<bool, i32>;
    /// Makes `dir` on the mounted file system if it is missing, beneath the
    /// mount without following a link or crossing a mount, and gives it to
    /// its service, 0700.
    fn dir(&mut self, dir: &Dir) -> Result<(), i32>;

    // Sealing ([`sealed`], 0037).

    /// Whether the image asks for its volumes to be sealed
    /// ([`sealed::SWITCH`]).
    fn switch(&mut self) -> bool;
    /// The partition behind the volumes ([`table::SUMS`]): its first sector
    /// and its device's `major:minor`, or `None` when the disk has none.
    /// `added` is that partition when the table grew this boot: the kernel
    /// knows it by its number only until the next boot.
    fn sums(&mut self, added: Option<table::Span>) -> Result<Option<SumsPart>, i32>;
    /// The partition's device's `major:minor`.
    fn number(&mut self, part: &Self::Part) -> Result<(u32, u32), i32>;
    /// The key file's bytes ([`sealed::KEY_FILE`]), `None` when `$DATA`
    /// has none.
    fn keys(&mut self) -> Result<Option<Vec<u8>>, i32>;
    /// Zeros where dm-integrity's superblock goes on the partition behind,
    /// `major:minor`, and syncs it.
    fn clear_sums(&mut self, dev: (u32, u32)) -> Result<(), i32>;
    /// Writes `bytes` as the key file, 0400, synced and in one step, so that
    /// a power cut leaves none or a whole one.
    fn record_keys(&mut self, bytes: &[u8]) -> Result<(), i32>;
    /// [`sealed::PART_KEY`] bytes from the kernel's random source.
    fn random(&mut self) -> Result<[u8; sealed::PART_KEY], i32>;
}

/// The partition behind the volumes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SumsPart {
    pub(crate) first: [u8; SECTOR],
    pub(crate) dev: (u32, u32),
}

/// How the step ended, when it did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The root's disk has no volumes partition: an image of another profile.
    Absent,
    /// The file system was written from a template, then mounted; through
    /// the encryption when `sealed`.
    Made { grown: bool, sealed: bool },
    /// It was there and is mounted.
    Mounted { grown: bool, sealed: bool },
}

impl Outcome {
    /// What the record says.
    pub(crate) fn result(self) -> Option<&'static str> {
        match self {
            Outcome::Absent => None,
            Outcome::Made {
                grown: false,
                sealed: false,
            } => Some("made"),
            Outcome::Made {
                grown: true,
                sealed: false,
            } => Some("made and grown"),
            Outcome::Mounted {
                grown: false,
                sealed: false,
            } => Some("mounted"),
            Outcome::Mounted {
                grown: true,
                sealed: false,
            } => Some("mounted and grown"),
            Outcome::Made {
                grown: false,
                sealed: true,
            } => Some("sealed and made"),
            Outcome::Made {
                grown: true,
                sealed: true,
            } => Some("sealed, made and grown"),
            Outcome::Mounted {
                grown: false,
                sealed: true,
            } => Some("sealed and mounted"),
            Outcome::Mounted {
                grown: true,
                sealed: true,
            } => Some("sealed, mounted and grown"),
        }
    }
}

/// The steps a failure names; each leaves the machine `degraded`.
pub(crate) const OPEN: &str = "volumes: open";
pub(crate) const READ: &str = "volumes: read";
pub(crate) const TABLE: &str = "volumes: partition table";
pub(crate) const LOST_WRITE: &str = "volumes: marker after made";
pub(crate) const NO_RECORD: &str = "volumes: made unreadable";
pub(crate) const NOT_OURS: &str = "volumes: not ours";
pub(crate) const TOO_SMALL: &str = "volumes: too small";
pub(crate) const TEMPLATE: &str = "volumes: template";
pub(crate) const WRITE: &str = "volumes: write";
pub(crate) const RECORD: &str = "volumes: made";
pub(crate) const MOUNT: &str = "volumes: mount";
pub(crate) const GROW: &str = "volumes: grow";
/// A service's own directory on it (`volumes_dir`).
pub(crate) const DIR: &str = "volumes: directory";
/// Sealing (0037): the partition behind, the keys, the device mapper.
pub(crate) const SUMS: &str = "volumes: sums";
pub(crate) const KEYS: &str = "volumes: keys";
pub(crate) const MAP: &str = "volumes: device mapper";

/// A service's own directory on the mounted partition: `<MOUNT_DIR>/<name>`,
/// the service's, 0700 (`volumes_dir` in its config).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Dir {
    pub(crate) name: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// The directories the config asks for, in its order.
pub(crate) fn dirs(config: &crate::config::Config) -> Vec<Dir> {
    config
        .services
        .iter()
        .filter(|s| s.volumes_dir)
        .map(|s| Dir {
            name: s.name.clone(),
            uid: s.uid,
            gid: s.gid,
        })
        .collect()
}

const EIO: i32 = 5;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;
/// "Structure needs cleaning": what is there isn't the marker or our file system.
const EUCLEAN: i32 = 117;

impl Degraded {
    fn failure(self) -> Failure {
        let (step, errno) = match self {
            Degraded::LostWrite => (LOST_WRITE, EIO),
            Degraded::NoRecord => (NO_RECORD, EIO),
            Degraded::NotOurs => (NOT_OURS, EUCLEAN),
            Degraded::TooSmall => (TOO_SMALL, ENOSPC),
        };
        Failure { step, errno }
    }
}

/// The partition grown to its disk, once: only while it holds the marker and
/// was never made, so nothing on the disk behind it is moved after that. The
/// partition's length now, in bytes, and the partition behind it when it
/// moved.
fn fit<O: VolumesOps>(ops: &mut O, length: u64) -> Result<(u64, Option<table::Span>), Failure> {
    let fail = |errno| Failure { step: TABLE, errno };
    let (mut disk, sectors) = ops.disk().map_err(fail)?;
    let head = ops.head(&mut disk).map_err(fail)?;
    let Some(plan) = table::plan(&head, sectors).map_err(|_| fail(EUCLEAN))? else {
        return Ok((length, None));
    };
    table::write(&mut disk, &plan.table).map_err(fail)?;
    ops.resized(&mut disk, &plan).map_err(fail)?;
    Ok((plan.volumes.length, Some(plan.sums)))
}

/// Makes one mapping live: created, its table loaded, resumed. Its
/// `major:minor`.
fn map<O: Mapper>(ops: &mut O, name: &str, target: &Target) -> Result<(u32, u32), i32> {
    call(ops, sealed::dm::DEV_CREATE, name, 0, None)?;
    load(ops, name, target)
}

/// One call about the mapping `name`.
fn call<O: Mapper>(
    ops: &mut O,
    nr: u8,
    name: &str,
    flags: u32,
    target: Option<&Target>,
) -> Result<Vec<u8>, i32> {
    let targets = target.map_or(&[][..], std::slice::from_ref);
    let message = sealed::dm::message(name, flags, targets).map_err(|_| EINVAL)?;
    ops.dm(nr, message)
}

/// Loads `target` into the mapping `name`, which runs nothing or is
/// suspended, and starts it. Its `major:minor`.
fn load<O: Mapper>(ops: &mut O, name: &str, target: &Target) -> Result<(u32, u32), i32> {
    call(ops, sealed::dm::TABLE_LOAD, name, 0, Some(target))?;
    let answer = call(ops, sealed::dm::DEV_SUSPEND, name, 0, None)?;
    sealed::dm::dev(&answer).ok_or(EIO)
}

/// The encrypted device, open, its length in bytes, and its `major:minor`.
type Opened<P> = (P, u64, (u32, u32));

/// The mappings over the volumes partition, for `keys`: the checksums,
/// then the encryption. `provided` is what the checksums offer, from the
/// superblock when it was sealed before; `None` the first time, when the
/// first load formats it and its status says. That one is suspended before
/// the whole length is loaded: loading reads the superblock, which is only
/// written back whole then. The encrypted device, open, its length, and its
/// `major:minor`.
pub(crate) fn open_sealed<O: Mapper>(
    ops: &mut O,
    volumes: (u32, u32),
    sums: (u32, u32),
    keys: &Keys,
    provided: Option<u64>,
) -> Result<Opened<O::Part>, i32> {
    let name = sealed::INTEGRITY_NAME;
    let whole = |p| sealed::integrity(volumes, sums, Some(p), &keys.hmac);
    let (provided, under) = if let Some(p) = provided {
        (p, map(ops, name, &whole(p))?)
    } else {
        map(
            ops,
            name,
            &sealed::integrity(volumes, sums, None, &keys.hmac),
        )?;
        let answer = call(ops, sealed::dm::TABLE_STATUS, name, 0, None)?;
        let p = sealed::dm::status(&answer)
            .and_then(sealed::provided_by_status)
            .ok_or(EIO)?;
        call(
            ops,
            sealed::dm::DEV_SUSPEND,
            name,
            sealed::dm::SUSPEND,
            None,
        )?;
        (p, load(ops, name, &whole(p))?)
    };
    let over = map(
        ops,
        sealed::CRYPT_NAME,
        &sealed::crypt(under, provided, &keys.xts),
    )?;
    let (part, length) = ops.mapped(over)?;
    Ok((part, length, over))
}

/// The machine's keys from the key file's bytes, or, when it has none, ones
/// made now and written there before anything is sealed with them.
fn keys<O: VolumesOps>(ops: &mut O, file: Option<Vec<u8>>) -> Result<Keys, Failure> {
    let fail = |errno| Failure { step: KEYS, errno };
    if let Some(bytes) = file {
        return Keys::decode(&bytes).map_err(|_| fail(EUCLEAN));
    }
    let keys = Keys::from_random(&ops.random().map_err(fail)?);
    ops.record_keys(&keys.encode()).map_err(fail)?;
    Ok(keys)
}

/// [`decide`], for what the encryption shows: a first boot cut short
/// leaves something that is neither the marker nor our file system and no
/// `made`, and only the machine's own keys open it, so it is written again.
pub(crate) fn decide_sealed(found: Found, made: Made, length: u64) -> Action {
    match (found, made) {
        (Found::Other, Made::No) if pick(length).is_none() => Action::Degraded(Degraded::TooSmall),
        (Found::Other, Made::No) => Action::Write,
        (Found::Marker, _) => Action::Degraded(Degraded::NotOurs),
        _ => decide(found, made, length),
    }
}

/// The step: what is on the partition, what `$DATA` says, for one that is
/// new the partition table ([`fit`]); whether it is sealed, or is to be
/// ([`sealed::plan`]), and if so the mappings over it; then, as
/// [`decide`] says, the write (V2's order, then `made`), the mount and the
/// grow. Every failure stops it, leaves what is on the disk as it is, and
/// is the machine's reason to be `degraded`. The partition is closed before
/// the mount, which wants it to itself.
pub(crate) fn run(ops: &mut impl VolumesOps, dirs: &[Dir]) -> Result<Outcome, Failure> {
    let fail = |step| move |errno| Failure { step, errno };
    let Some((mut part, mut length)) = ops.open().map_err(fail(OPEN))? else {
        return Ok(Outcome::Absent);
    };
    let first = ops.first_block(&mut part).map_err(fail(READ))?;
    let made = ops.made();
    let mut found = found(&first);
    let new = (found, made) == (Found::Marker, Made::No);
    let mut added = None;
    if new {
        (length, added) = fit(ops, length)?;
    }
    let key_file = match ops.keys() {
        Ok(file) => file,
        // Without `$DATA` there is no telling: what is there in the clear is
        // mounted as before, and what isn't is left alone.
        Err(_) if made == Made::Unknown => None,
        Err(errno) => return Err(fail(KEYS)(errno)),
    };
    let plan = sealed::plan(ops.switch(), key_file.is_some(), new);
    let mut mapped = None;
    if plan != Plan::Plain {
        let sums = ops
            .sums(added)
            .and_then(|s| s.ok_or(ENODEV))
            .map_err(fail(SUMS))?;
        let provided = if plan == Plan::Open {
            if sealed::sums(&sums.first) != Sums::Sealed {
                return Err(fail(SUMS)(EUCLEAN));
            }
            Some(sealed::provided(&sums.first).ok_or(fail(SUMS)(EUCLEAN))?)
        } else {
            None
        };
        let keys = keys(ops, key_file)?;
        if provided.is_none() {
            ops.clear_sums(sums.dev).map_err(fail(SUMS))?;
        }
        let volumes = ops.number(&part).map_err(fail(OPEN))?;
        drop(part);
        let (mut p, l, dev) =
            open_sealed(ops, volumes, sums.dev, &keys, provided).map_err(fail(MAP))?;
        found = if provided.is_some() {
            self::found(&ops.first_block(&mut p).map_err(fail(READ))?)
        } else {
            // What the encryption shows of the marker.
            Found::Other
        };
        (part, length, mapped) = (p, l, Some(dev));
    }
    let action = if mapped.is_some() {
        decide_sealed(found, made, length)
    } else {
        decide(found, made, length)
    };
    let wrote = match action {
        Action::Degraded(why) => return Err(why.failure()),
        Action::Write => {
            let power = pick(length).ok_or(Degraded::TooSmall.failure())?;
            let bytes = ops.template(power).map_err(fail(TEMPLATE))?;
            let t = Template::read(&bytes).map_err(|_| fail(TEMPLATE)(EINVAL))?;
            if 1u64.checked_shl(power) != Some(t.size) {
                return Err(fail(TEMPLATE)(EINVAL));
            }
            write(&mut part, &t).map_err(fail(WRITE))?;
            ops.record_made().map_err(fail(RECORD))?;
            true
        }
        Action::Mount { record } => {
            if record {
                ops.record_made().map_err(fail(RECORD))?;
            }
            false
        }
    };
    drop(part);
    ops.mount(mapped).map_err(fail(MOUNT))?;
    let blocks = length.checked_div(BLOCK as u64).unwrap_or(0);
    let grown = ops.grow(blocks).map_err(fail(GROW))?;
    for dir in dirs {
        ops.dir(dir).map_err(fail(DIR))?;
    }
    let sealed = mapped.is_some();
    Ok(if wrote {
        Outcome::Made { grown, sealed }
    } else {
        Outcome::Mounted { grown, sealed }
    })
}
