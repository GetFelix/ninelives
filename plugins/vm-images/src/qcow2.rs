//! A qcow2 reader for `fx image upload` (vm-images.md, "fx"): versions 2 and
//! 3, zlib-compressed clusters, no backing file, no encryption, no external
//! data file, no extended L2 entries. It runs on the uploading computer, so
//! no cluster machine parses the format (G1).
//!
//! What a file can make it do is bounded by the file and the image's
//! declared size: the L1 table is read once, at most what the size needs;
//! each L2 table and each cluster at most one cluster; a compressed
//! cluster at most its declared length and the file's end, and inflated to
//! exactly one cluster. Every offset is checked against the file's length,
//! and none may point into the header's cluster.

#[cfg(test)]
mod tests;

use std::fmt;
use std::fs::File;
use std::io::{self, Read};

use miniz_oxide::inflate::TINFLStatus;
// Raw deflate: no TINFL_FLAG_PARSE_ZLIB_HEADER.
use miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress};

use crate::MAX_LENGTH;

const MAGIC: u32 = 0x5146_49fb;
/// Bits 9 to 55 of an L1 or standard L2 entry: a cluster's offset.
const OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
const COMPRESSED: u64 = 1 << 62;
/// A version 3 L2 entry's "reads as zeros" bit.
const ZERO: u64 = 1;
/// The incompatible features this reader takes: only "dirty", which says
/// the refcounts may be off, and refcounts are never read here.
const DIRTY: u64 = 1;
/// QEMU's own limit on the L1 table.
const MAX_L1_BYTES: u64 = 32 << 20;

/// A file read at offsets.
pub trait ReadAt {
    /// The file's length in bytes.
    fn file_len(&self) -> io::Result<u64>;
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
}

impl ReadAt for File {
    fn file_len(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    #[cfg(unix)]
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(self, buf, offset)
    }

    #[cfg(windows)]
    fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
        while !buf.is_empty() {
            match std::os::windows::fs::FileExt::seek_read(self, buf, offset) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    buf = buf.get_mut(n..).unwrap_or_default();
                    offset = offset.saturating_add(n as u64);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl ReadAt for [u8] {
    fn file_len(&self) -> io::Result<u64> {
        Ok(<[u8]>::len(self) as u64)
    }

    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let start = usize::try_from(offset).map_err(|_| io::ErrorKind::UnexpectedEof)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(self.get(start..end).ok_or(io::ErrorKind::UnexpectedEof)?);
        Ok(())
    }
}

impl<T: ReadAt + ?Sized> ReadAt for &T {
    fn file_len(&self) -> io::Result<u64> {
        (**self).file_len()
    }

    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        (**self).read_exact_at(buf, offset)
    }
}

/// Why a file is not read.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// No qcow2 magic.
    NotQcow2,
    /// A version other than 2 or 3.
    Version(u32),
    /// It names a backing file.
    Backing,
    /// It is encrypted.
    Encrypted,
    /// An incompatible feature other than "dirty": corrupt, an external
    /// data file, a compression other than zlib, extended L2 entries, or
    /// one this reader does not know.
    Features(u64),
    /// Clusters smaller than 512 bytes or larger than 2 MiB.
    ClusterBits(u32),
    /// A size of zero, past 2 TiB, or not whole 512-byte sectors.
    Size(u64),
    /// A table or a cluster outside the file, unaligned, or in the
    /// header's cluster.
    Layout(&'static str),
    /// A compressed cluster that does not inflate to exactly one cluster.
    Compression,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "reading the file: {e}"),
            Error::NotQcow2 => f.write_str("not a qcow2 file"),
            Error::Version(v) => write!(f, "qcow2 version {v}, not 2 or 3"),
            Error::Backing => f.write_str("it has a backing file; convert it standalone first"),
            Error::Encrypted => f.write_str("it is encrypted"),
            Error::Features(bits) => write!(f, "incompatible features {bits:#x}"),
            Error::ClusterBits(b) => write!(f, "cluster bits {b}, not 9 to 21"),
            Error::Size(s) => write!(f, "size {s}: zero, over 2 TiB, or not whole sectors"),
            Error::Layout(what) => write!(f, "{what} is not inside the file"),
            Error::Compression => f.write_str("a compressed cluster does not inflate to a cluster"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// An open qcow2 file.
pub struct Qcow2<F> {
    file: F,
    file_len: u64,
    cluster_bits: u32,
    version: u32,
    size: u64,
    l1: Vec<u64>,
    /// The last L2 table read, by its L1 index.
    l2: Option<(usize, Vec<u64>)>,
}

fn be32(header: &[u8], at: usize) -> u32 {
    let mut b = [0u8; 4];
    if let Some(s) = header.get(at..at.saturating_add(4)) {
        b.copy_from_slice(s);
    }
    u32::from_be_bytes(b)
}

fn be64(header: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    if let Some(s) = header.get(at..at.saturating_add(8)) {
        b.copy_from_slice(s);
    }
    u64::from_be_bytes(b)
}

impl<F: ReadAt> Qcow2<F> {
    pub fn open(file: F) -> Result<Self, Error> {
        let file_len = file.file_len()?;
        let mut header = [0u8; 105];
        let have = usize::try_from(file_len.min(header.len() as u64)).unwrap_or(0);
        if have < 72 {
            return Err(Error::NotQcow2);
        }
        file.read_exact_at(header.get_mut(..have).unwrap_or_default(), 0)?;
        if be32(&header, 0) != MAGIC {
            return Err(Error::NotQcow2);
        }
        let version = be32(&header, 4);
        if version != 2 && version != 3 {
            return Err(Error::Version(version));
        }
        if be64(&header, 8) != 0 {
            return Err(Error::Backing);
        }
        let cluster_bits = be32(&header, 20);
        if !(9..=21).contains(&cluster_bits) {
            return Err(Error::ClusterBits(cluster_bits));
        }
        let size = be64(&header, 24);
        if size == 0 || size > MAX_LENGTH || !size.is_multiple_of(512) {
            return Err(Error::Size(size));
        }
        if be32(&header, 32) != 0 {
            return Err(Error::Encrypted);
        }
        if version == 3 {
            if have < 104 {
                return Err(Error::Layout("the version 3 header"));
            }
            let incompatible = be64(&header, 72);
            if incompatible & !DIRTY != 0 {
                return Err(Error::Features(incompatible));
            }
        }
        let cluster = 1u64 << cluster_bits;
        // An L2 table is one cluster of eight-byte entries.
        let per_l2 = cluster / 8;
        let needed = size.div_ceil(cluster).div_ceil(per_l2);
        let l1_size = u64::from(be32(&header, 36));
        let l1_offset = be64(&header, 40);
        if l1_size < needed || needed.saturating_mul(8) > MAX_L1_BYTES {
            return Err(Error::Layout("the L1 table"));
        }
        let l1_bytes = needed.saturating_mul(8);
        if !l1_offset.is_multiple_of(cluster)
            || l1_offset < cluster
            || l1_offset
                .checked_add(l1_bytes)
                .is_none_or(|end| end > file_len)
        {
            return Err(Error::Layout("the L1 table"));
        }
        let mut raw =
            vec![0u8; usize::try_from(l1_bytes).map_err(|_| Error::Layout("the L1 table"))?];
        file.read_exact_at(&mut raw, l1_offset)?;
        let l1 = raw
            .as_chunks::<8>()
            .0
            .iter()
            .map(|e| u64::from_be_bytes(*e))
            .collect();
        Ok(Self {
            file,
            file_len,
            cluster_bits,
            version,
            size,
            l1,
            l2: None,
        })
    }

    /// The image's size in bytes, as the guest sees it.
    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn cluster_size(&self) -> usize {
        1usize << self.cluster_bits
    }

    fn cluster(&self) -> u64 {
        1u64 << self.cluster_bits
    }

    /// A whole cluster at `offset` in the file, past the header's cluster.
    fn check_cluster(&self, offset: u64, what: &'static str) -> Result<(), Error> {
        let cluster = self.cluster();
        if !offset.is_multiple_of(cluster)
            || offset < cluster
            || offset
                .checked_add(cluster)
                .is_none_or(|end| end > self.file_len)
        {
            return Err(Error::Layout(what));
        }
        Ok(())
    }

    /// The guest's cluster `index` into `out`, which is one cluster long.
    /// The last cluster is whole too; [`Raw`] cuts it to the size.
    pub fn read_cluster(&mut self, index: u64, out: &mut [u8]) -> Result<(), Error> {
        if out.len() != self.cluster_size() || index >= self.size.div_ceil(self.cluster()) {
            return Err(Error::Layout("a guest cluster"));
        }
        let per_l2_bits = self.cluster_bits.saturating_sub(3);
        let l1_index =
            usize::try_from(index >> per_l2_bits).map_err(|_| Error::Layout("a guest cluster"))?;
        let l2_index = usize::try_from(index & ((1u64 << per_l2_bits).saturating_sub(1)))
            .map_err(|_| Error::Layout("a guest cluster"))?;
        let l1_entry = *self.l1.get(l1_index).ok_or(Error::Layout("the L1 table"))?;
        let l2_offset = l1_entry & OFFSET_MASK;
        if l2_offset == 0 {
            out.fill(0);
            return Ok(());
        }
        if self.l2.as_ref().is_none_or(|(i, _)| *i != l1_index) {
            self.check_cluster(l2_offset, "an L2 table")?;
            let mut raw = vec![0u8; self.cluster_size()];
            self.file.read_exact_at(&mut raw, l2_offset)?;
            let table = raw
                .as_chunks::<8>()
                .0
                .iter()
                .map(|e| u64::from_be_bytes(*e))
                .collect();
            self.l2 = Some((l1_index, table));
        }
        let entry = self
            .l2
            .as_ref()
            .and_then(|(_, t)| t.get(l2_index).copied())
            .ok_or(Error::Layout("an L2 table"))?;
        if entry & COMPRESSED != 0 {
            return self.compressed(entry, out);
        }
        let offset = entry & OFFSET_MASK;
        if (self.version == 3 && entry & ZERO != 0) || offset == 0 {
            out.fill(0);
            return Ok(());
        }
        self.check_cluster(offset, "a data cluster")?;
        self.file.read_exact_at(out, offset)?;
        Ok(())
    }

    fn compressed(&self, entry: u64, out: &mut [u8]) -> Result<(), Error> {
        // The offset takes the low 62 - (cluster_bits - 8) bits, the count of
        // further 512-byte sectors the rest up to bit 61.
        let x = 62u32.saturating_sub(self.cluster_bits.saturating_sub(8));
        let offset = entry & ((1u64 << x).saturating_sub(1));
        let sectors = (entry & ((1u64 << 62).saturating_sub(1))) >> x;
        let declared = sectors
            .saturating_add(1)
            .saturating_mul(512)
            .saturating_sub(offset % 512);
        if offset < self.cluster() || offset >= self.file_len {
            return Err(Error::Layout("a compressed cluster"));
        }
        let len = declared.min(self.file_len.saturating_sub(offset));
        let mut input = vec![0u8; usize::try_from(len).map_err(|_| Error::Compression)?];
        self.file.read_exact_at(&mut input, offset)?;
        let mut state = DecompressorOxide::new();
        let flags = TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
        let (status, _, written) = decompress(&mut state, &input, out, 0, flags);
        // A stream that fills the cluster exactly may report it wants more
        // output room; either way the cluster must be full.
        match status {
            TINFLStatus::Done | TINFLStatus::HasMoreOutput if written == out.len() => Ok(()),
            _ => Err(Error::Compression),
        }
    }

    /// The guest's bytes in order, cut to the size.
    pub fn raw(self) -> Raw<F> {
        let cluster = vec![0u8; self.cluster_size()];
        Raw {
            image: self,
            cluster,
            index: 0,
            pos: 0,
            have: 0,
        }
    }
}

/// [`Qcow2::raw`]'s reader.
pub struct Raw<F> {
    image: Qcow2<F>,
    cluster: Vec<u8>,
    /// The next cluster to read.
    index: u64,
    /// Where in `cluster` the next byte comes from, and how much of it is
    /// the guest's.
    pos: usize,
    have: usize,
}

impl<F: ReadAt> Read for Raw<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.have {
            let cluster = self.image.cluster();
            let start = self.index.saturating_mul(cluster);
            if start >= self.image.size {
                return Ok(0);
            }
            self.image
                .read_cluster(self.index, &mut self.cluster)
                .map_err(|e| match e {
                    Error::Io(e) => e,
                    other => io::Error::new(io::ErrorKind::InvalidData, other),
                })?;
            let left = self.image.size.saturating_sub(start).min(cluster);
            self.have = usize::try_from(left).unwrap_or(0);
            self.pos = 0;
            self.index = self.index.saturating_add(1);
        }
        let from = self.cluster.get(self.pos..self.have).unwrap_or_default();
        let n = from.len().min(buf.len());
        if let (Some(to), Some(from)) = (buf.get_mut(..n), from.get(..n)) {
            to.copy_from_slice(from);
        }
        self.pos = self.pos.saturating_add(n);
        Ok(n)
    }
}
