//! NineLives' VM image library (docs/components/vm-images.md): the parts fx,
//! `nl-images` and storage-local share, with no I/O of their own.
//!
//! - [`ImageId`], [`Kind`] and [`Entry`]: an image named by the SHA-256 of
//!   its bytes, and its record, checked.
//! - [`present`]: which of an image's blocks hold data.
//! - [`library`]: the controller that keeps the records, and the requests about
//!   images, with nothing of an image's bytes (`library`).
//! - [`blocks`]: the image's encrypted 1 MiB blocks, which of them are
//!   present, its key wrapped under its namespace's, and the image's check.
//! - [`parts`]: the encrypted object's 256 MiB parts and their SHA-256s,
//!   which the store checks on upload and a fetch checks as it reads.
//! - [`record`]: what a fetch needs of the record, as text.
//! - [`links`]: asking `nl-links` for signed links, and its answer sealed
//!   to the asker (G6).
//! - [`qcow2`]: a bounded qcow2 reader, so fx converts on the person's
//!   computer and no cluster machine parses an image format (G1).
//! - [`flat`]: a container image flattened into one read-only EROFS disk
//!   (app-runner.md), on the person's computer or in the library's CI (R1).

#![deny(unsafe_code)]

#[cfg(feature = "bytes")]
pub mod blocks;
#[cfg(feature = "flat")]
pub mod flat;
#[cfg(feature = "library")]
pub mod library;
pub mod links;
pub mod parts;
pub mod present;
#[cfg(feature = "bytes")]
pub mod qcow2;
pub mod record;

use std::fmt;

/// The largest image: 2 TiB.
pub const MAX_LENGTH: u64 = 2 << 40;

/// An image's id: the SHA-256 of its bytes as the VM gets them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ImageId([u8; 32]);

impl ImageId {
    pub fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// Lower-case hex only, 64 characters, as the entry's key has it.
    pub fn parse(hex: &str) -> Option<Self> {
        if hex.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (byte, [hi, lo]) in out.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
            *byte = nibble(*hi)?.checked_mul(16)?.checked_add(nibble(*lo)?)?;
        }
        Some(Self(out))
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a').and_then(|n| n.checked_add(10)),
        _ => None,
    }
}

impl fmt::Display for ImageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for ImageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ImageId({self})")
    }
}

/// What a VM does with an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Raw bytes that become a VM's disk, as a copy.
    Disk,
    /// A read-only CD-ROM, shared by the VMs on a machine.
    Iso,
}

impl Kind {
    /// The length an image of this kind is a multiple of.
    pub fn block(self) -> u64 {
        match self {
            Kind::Disk => 512,
            Kind::Iso => 2048,
        }
    }
}

/// What was uploaded, when it was not the raw bytes themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub format: SourceFormat,
    /// The uploaded file's own SHA-256, as its publisher lists it.
    pub sha256: [u8; 32],
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFormat {
    Qcow2,
}

/// An image's desired entry, `images/<id>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: ImageId,
    pub name: String,
    pub kind: Kind,
    /// The raw length in bytes.
    pub length: u64,
    /// Which blocks hold data.
    pub present: present::Present,
    /// The image's key, wrapped under its namespace's images key.
    pub key: Vec<u8>,
    /// Each part of the encrypted object's SHA-256, in order
    /// ([`parts::PART`] bytes each).
    pub parts: Vec<[u8; 32]>,
    pub source: Option<Source>,
}

/// Why an entry does not check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryError {
    /// The label: 1 to 64 of `a-z`, `0-9`, `-`, `.`.
    Name,
    /// Zero, past [`MAX_LENGTH`], or not a multiple of the kind's block.
    Length,
    /// Not as many blocks or parts as the length has.
    Parts,
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EntryError::Name => "the name is not 1 to 64 of a-z, 0-9, - and ., or it is an id",
            EntryError::Length => "the length is zero, over 2 TiB, or not whole blocks",
            EntryError::Parts => "the parts do not fit the length",
        })
    }
}

impl std::error::Error for EntryError {}

/// A label: 1 to 64 of `a-z`, `0-9`, `-`, `.`, and not one that reads as an
/// id: who names an image by its id must not get another that is called so.
pub fn name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && ImageId::parse(name).is_none()
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
}

impl Entry {
    pub fn check(&self) -> Result<(), EntryError> {
        if !name_ok(&self.name) {
            return Err(EntryError::Name);
        }
        if self.length == 0
            || self.length > MAX_LENGTH
            || self.length.checked_rem(self.kind.block()) != Some(0)
        {
            return Err(EntryError::Length);
        }
        if self.present.blocks() != self.length.div_ceil(present::BLOCK)
            || parts::count(present::object_len(self.length, &self.present))
                != self.parts.len() as u64
        {
            return Err(EntryError::Parts);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
