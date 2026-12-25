//! A bounded reader for `vma`, the file `vzdump` writes on Proxmox.
//!
//! The file is a header, then extents to its end. The header holds the VM's
//! configuration files and a table of devices, one per disk. An extent is a
//! 512-byte header and up to 59 clusters of 64 KiB, each of any device and at
//! any place in it. Of a cluster only the 4 KiB blocks that aren't all zeros
//! are there. Numbers are big endian, but for the lengths in the header's blob
//! buffer, which are little endian whatever the specification says.
//!
//! [`Reader`] takes the file as a stream, since a backup is usually
//! compressed and may come through a pipe. It hands each run of bytes to a
//! [`Sink`] with its place, so memory stays small however large a disk is. A
//! block that the file leaves out is zeros, which a sink made of sparse files
//! has already.
//!
//! What it holds against the file: every length and place is checked before
//! use, a cluster comes once, and at the end every cluster has come. The last
//! is what finds a file that was cut off between two extents. The headers'
//! checksums find damage there; the blocks have none.

use std::fmt;
use std::io::{self, Read};

use crate::md5::md5;

const CLUSTER: u64 = 64 << 10;
const BLOCK: u64 = 4 << 10;
/// The header up to its blob buffer.
const FIXED: usize = 12288;
/// Up to 256 configuration files of up to 64 KiB would be 16 MiB. Proxmox
/// writes two or three of a few KiB.
const MAX_HEADER: usize = 4 << 20;
const EXTENT: usize = 512;
const CLUSTERS_PER_EXTENT: usize = 59;
/// The largest disk read: 64 TiB, which is 128 MiB of marks for the clusters
/// that have come.
pub const MAX_DEVICE: u64 = 64 << 40;

/// Why a file wasn't read.
#[derive(Debug)]
pub enum Error {
    /// It can't be read, or it ends early (`UnexpectedEof`).
    Io(io::Error),
    /// The sink refused a write.
    Sink(io::Error),
    /// It isn't a `vma` file.
    NotVma,
    /// A version this doesn't know.
    Version(u32),
    /// The header doesn't add up, and where.
    Header(&'static str),
    /// A checksum doesn't match: the header's, or the extent's that starts at
    /// this byte.
    Checksum(u64),
    /// The extent that starts at this byte doesn't add up, and how.
    Extent(u64, &'static str),
    /// The file ends and this many clusters of a device never came.
    Missing { device: String, clusters: u64 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                write!(f, "the file ends in the middle: it was cut off")
            }
            Error::Io(e) => write!(f, "the file can't be read: {e}"),
            Error::Sink(e) => write!(f, "a disk can't be written: {e}"),
            Error::NotVma => write!(f, "this isn't a vma file"),
            Error::Version(v) => write!(f, "vma version {v} isn't known"),
            Error::Header(what) => write!(f, "the header is damaged: {what}"),
            Error::Checksum(0) => write!(f, "the header is damaged: its checksum doesn't match"),
            Error::Checksum(at) => {
                write!(
                    f,
                    "the file is damaged: the checksum at byte {at} doesn't match"
                )
            }
            Error::Extent(at, what) => write!(f, "the file is damaged at byte {at}: {what}"),
            Error::Missing { device, clusters } => write!(
                f,
                "the file is incomplete: {clusters} pieces of {} never came",
                crate::printable(device, 64)
            ),
        }
    }
}

impl std::error::Error for Error {}

/// One disk in the backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its number in the file, 1 to 255.
    pub id: u8,
    /// As Proxmox names it, such as `drive-scsi0`.
    pub name: String,
    /// Its length in bytes.
    pub size: u64,
}

impl Device {
    /// The memory of a VM that was backed up while it ran. No disk, and never
    /// read.
    pub fn is_memory(&self) -> bool {
        self.name == "vmstate"
    }
}

/// What the file says of itself before its data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// When the backup was made, in seconds since the Unix epoch.
    pub taken: i64,
    /// The configuration files, by name, such as `qemu-server.conf`.
    pub configs: Vec<(String, Vec<u8>)>,
    pub devices: Vec<Device>,
}

impl Header {
    /// The configuration file with this name.
    pub fn config(&self, name: &str) -> Option<&[u8]> {
        let found = self.configs.iter().find(|(n, _)| n == name)?;
        Some(&found.1)
    }
}

/// Where the disks' bytes go. What is never written is zeros.
pub trait Sink {
    /// `bytes` of the device, from byte `at` on. In no order, never twice for
    /// one place, and never past the device's end.
    fn write(&mut self, device: &Device, at: u64, bytes: &[u8]) -> io::Result<()>;
}

/// What [`Reader::unpack`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Unpacked {
    /// Bytes handed to the sink.
    pub written: u64,
    /// Bytes of all disks that are zeros and weren't.
    pub zeros: u64,
}

/// A `vma` file whose header has been read and checked.
#[derive(Debug)]
pub struct Reader<R> {
    from: R,
    at: u64,
    uuid: [u8; 16],
    header: Header,
}

impl<R: Read> Reader<R> {
    /// Reads the header.
    pub fn open(mut from: R) -> Result<Self, Error> {
        let mut raw = vec![0; FIXED];
        // Four bytes first: anything else is some other file, however short.
        let (magic, rest) = raw.split_at_mut(4);
        match from.read_exact(magic) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(Error::NotVma),
            other => other.map_err(Error::Io)?,
        }
        if magic != b"VMA\0" {
            return Err(Error::NotVma);
        }
        from.read_exact(rest).map_err(Error::Io)?;
        let version = be32(&raw, 4);
        if version != 1 {
            return Err(Error::Version(version));
        }
        let blobs_at = size(be32(&raw, 48));
        let blobs_len = size(be32(&raw, 52));
        let len = size(be32(&raw, 56));
        if len > MAX_HEADER {
            return Err(Error::Header("it says it is larger than 4 MiB"));
        }
        if len < FIXED || !len.is_multiple_of(512) {
            return Err(Error::Header("its length"));
        }
        if blobs_at < FIXED || blobs_at.checked_add(blobs_len).is_none_or(|end| end > len) {
            return Err(Error::Header("where its names are"));
        }
        raw.resize(len, 0);
        from.read_exact(raw.get_mut(FIXED..).unwrap_or_default())
            .map_err(Error::Io)?;
        if !sum_matches(&mut raw, 32) {
            return Err(Error::Checksum(0));
        }
        let end = blobs_at.saturating_add(blobs_len);
        let blobs = raw.get(blobs_at..end).unwrap_or_default();

        let mut configs = Vec::new();
        for i in 0..256_usize {
            let i4 = i.saturating_mul(4);
            let name = size(be32(&raw, i4.saturating_add(2044)));
            let data = size(be32(&raw, i4.saturating_add(3068)));
            if name == 0 || data == 0 {
                continue;
            }
            let name = text(blobs, name).ok_or(Error::Header("a configuration file's name"))?;
            let data = blob(blobs, data).ok_or(Error::Header("a configuration file"))?;
            if configs.iter().any(|(n, _)| *n == name) {
                return Err(Error::Header("two configuration files with one name"));
            }
            configs.push((name, data.to_vec()));
        }
        let mut devices: Vec<Device> = Vec::new();
        for id in 1..=u8::MAX {
            let at = usize::from(id).saturating_mul(32).saturating_add(4096);
            let name = size(be32(&raw, at));
            let bytes = be64(&raw, at.saturating_add(8));
            if name == 0 {
                continue;
            }
            let name = text(blobs, name).ok_or(Error::Header("a disk's name"))?;
            if devices.iter().any(|d| d.name == name) {
                return Err(Error::Header("two disks with one name"));
            }
            let device = Device {
                id,
                name,
                size: bytes,
            };
            if !device.is_memory() && (bytes == 0 || bytes > MAX_DEVICE) {
                return Err(Error::Header("a disk's length"));
            }
            devices.push(device);
        }
        let mut uuid = [0; 16];
        uuid.copy_from_slice(raw.get(8..24).unwrap_or(&[0; 16]));
        Ok(Reader {
            from,
            at: u64::try_from(len).unwrap_or(u64::MAX),
            uuid,
            header: Header {
                taken: i64::from_be_bytes(be64(&raw, 24).to_be_bytes()),
                configs,
                devices,
            },
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Reads the rest of the file and hands every disk's bytes to `sink`.
    pub fn unpack(self, sink: &mut impl Sink) -> Result<Unpacked, Error> {
        let Reader {
            mut from,
            mut at,
            uuid,
            header,
        } = self;
        let mut come: Vec<Come> = header.devices.iter().map(Come::of).collect();
        let mut done = Unpacked::default();
        let mut head = [0; EXTENT];
        let cluster_len = usize::try_from(CLUSTER).unwrap_or(0);
        let mut cluster = vec![0; cluster_len];
        while next_extent(&mut from, &mut head)? {
            let start = at;
            if head.get(..4) != Some(b"VMAE") {
                return Err(Error::Extent(start, "no piece of the backup starts here"));
            }
            if head.get(8..24) != Some(&uuid[..]) {
                return Err(Error::Extent(start, "it is a piece of another backup"));
            }
            let said = u32::from(be16(&head, 6));
            if !sum_matches(&mut head, 24) {
                return Err(Error::Checksum(start));
            }
            at = start.saturating_add(EXTENT as u64);
            let mut blocks = 0_u32;
            for i in 0..CLUSTERS_PER_EXTENT {
                let info = i.saturating_mul(8).saturating_add(40);
                let mask = be16(&head, info);
                let id = head.get(info.saturating_add(3)).copied().unwrap_or(0);
                let number = u64::from(be32(&head, info.saturating_add(4)));
                if id == 0 {
                    if mask != 0 {
                        return Err(Error::Extent(start, "blocks of no disk"));
                    }
                    continue;
                }
                let of = come
                    .iter_mut()
                    .find(|c| c.device.id == id)
                    .ok_or(Error::Extent(start, "blocks of a disk it doesn't list"))?;
                let len = usize::try_from(mask.count_ones())
                    .unwrap_or(0)
                    .saturating_mul(BLOCK as usize);
                blocks = blocks.saturating_add(mask.count_ones());
                let bytes = cluster.get_mut(..len).unwrap_or_default();
                from.read_exact(bytes).map_err(Error::Io)?;
                at = at.saturating_add(len as u64);
                if of.device.is_memory() {
                    continue;
                }
                of.mark(number).map_err(|what| Error::Extent(start, what))?;
                let wrote = of.place(number, mask, bytes, sink).map_err(|e| match e {
                    Placed::Past => Error::Extent(start, "bytes past the end of a disk"),
                    Placed::Sink(e) => Error::Sink(e),
                })?;
                done.written = done.written.saturating_add(wrote);
            }
            if blocks != said {
                return Err(Error::Extent(start, "it says another number of blocks"));
            }
        }
        let mut total = 0_u64;
        for c in come.iter().filter(|c| !c.device.is_memory()) {
            if c.left != 0 {
                return Err(Error::Missing {
                    device: c.device.name.clone(),
                    clusters: c.left,
                });
            }
            total = total.saturating_add(c.device.size);
        }
        done.zeros = total.saturating_sub(done.written);
        Ok(done)
    }
}

/// Reads an extent's header, or says that the file ended before it.
fn next_extent(from: &mut impl Read, head: &mut [u8; EXTENT]) -> Result<bool, Error> {
    let mut have = 0;
    while have < head.len() {
        match from.read(head.get_mut(have..).unwrap_or_default()) {
            Ok(0) if have == 0 => return Ok(false),
            Ok(0) => return Err(Error::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => have = have.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(true)
}

/// Which clusters of a device have come.
struct Come<'a> {
    device: &'a Device,
    clusters: u64,
    left: u64,
    /// A bit per cluster, grown as they come, so a file that lies about a
    /// length costs no memory.
    marks: Vec<u64>,
}

enum Placed {
    Past,
    Sink(io::Error),
}

impl<'a> Come<'a> {
    fn of(device: &'a Device) -> Self {
        let clusters = device.size.div_ceil(CLUSTER);
        Come {
            device,
            clusters,
            left: clusters,
            marks: Vec::new(),
        }
    }

    fn mark(&mut self, number: u64) -> Result<(), &'static str> {
        if number >= self.clusters {
            return Err("a piece past the end of a disk");
        }
        let word = usize::try_from(number >> 6).map_err(|_| "a piece past the end of a disk")?;
        if self.marks.len() <= word {
            self.marks.resize(word.saturating_add(1), 0);
        }
        let bit = 1_u64 << (number & 63);
        let marks = self
            .marks
            .get_mut(word)
            .ok_or("a piece past the end of a disk")?;
        if *marks & bit != 0 {
            return Err("the same piece of a disk twice");
        }
        *marks |= bit;
        self.left = self.left.saturating_sub(1);
        Ok(())
    }

    /// Hands `bytes`, the blocks of cluster `number` that `mask` names, to the
    /// sink in as few runs as they make.
    fn place(
        &self,
        number: u64,
        mask: u16,
        bytes: &[u8],
        sink: &mut impl Sink,
    ) -> Result<u64, Placed> {
        let start = number.saturating_mul(CLUSTER);
        let mut wrote = 0_u64;
        let mut from = 0_usize;
        let mut bit = 0_u32;
        while bit < 16 {
            let run = (mask >> bit).trailing_ones();
            if run == 0 {
                bit = bit.saturating_add(1);
                continue;
            }
            let at = start.saturating_add(u64::from(bit).saturating_mul(BLOCK));
            let len = u64::from(run).saturating_mul(BLOCK);
            // A disk's last block may be shorter than 4 KiB: what is past the
            // end is padding. A block that starts past it is a lie.
            let last = at.saturating_add(len).saturating_sub(BLOCK);
            if last >= self.device.size {
                return Err(Placed::Past);
            }
            let keep = len.min(self.device.size.saturating_sub(at));
            let to = from.saturating_add(usize::try_from(keep).unwrap_or(0));
            sink.write(self.device, at, bytes.get(from..to).unwrap_or_default())
                .map_err(Placed::Sink)?;
            wrote = wrote.saturating_add(keep);
            from = from.saturating_add(usize::try_from(len).unwrap_or(0));
            bit = bit.saturating_add(run);
        }
        Ok(wrote)
    }
}

/// Whether the MD5 at `at` is that of `raw` with the sum itself as zeros.
/// Leaves the zeros.
fn sum_matches(raw: &mut [u8], at: usize) -> bool {
    let Some(place) = raw.get_mut(at..at.saturating_add(16)) else {
        return false;
    };
    let mut said = [0; 16];
    said.copy_from_slice(place);
    place.fill(0);
    md5(raw) == said
}

/// The blob at `at`: a little endian length, then that many bytes.
fn blob(blobs: &[u8], at: usize) -> Option<&[u8]> {
    let from = at.checked_add(2)?;
    let len = match blobs.get(at..from)? {
        [low, high] => usize::from(u16::from_le_bytes([*low, *high])),
        _ => return None,
    };
    blobs.get(from..from.checked_add(len)?)
}

/// The text at `at`: a blob that ends in a zero byte.
fn text(blobs: &[u8], at: usize) -> Option<String> {
    let (zero, bytes) = blob(blobs, at)?.split_last()?;
    let text = std::str::from_utf8(bytes).ok()?;
    (*zero == 0 && !text.is_empty() && !text.contains('\0')).then(|| text.to_owned())
}

fn be16(raw: &[u8], at: usize) -> u16 {
    number(raw, at, 2).try_into().unwrap_or(0)
}

fn be32(raw: &[u8], at: usize) -> u32 {
    number(raw, at, 4).try_into().unwrap_or(0)
}

fn be64(raw: &[u8], at: usize) -> u64 {
    number(raw, at, 8)
}

/// `len` bytes at `at` as a big endian number. Every caller has checked that
/// they are there.
fn number(raw: &[u8], at: usize, len: usize) -> u64 {
    raw.get(at..at.saturating_add(len))
        .unwrap_or_default()
        .iter()
        .fold(0, |n, b| (n << 8) | u64::from(*b))
}

fn size(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}
