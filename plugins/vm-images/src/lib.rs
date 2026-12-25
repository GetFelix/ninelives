//! NineLives' VM image library (docs/components/vm-images.md): the parts fx,
//! `nl-images` and storage-local share, with no I/O of their own.
//!
//! - [`ImageId`], [`Kind`] and [`Entry`]: an image named by the SHA-256 of
//!   its bytes, and its entry, checked.
//! - [`stream`]: the upload stream's messages, the check every reader of a
//!   stream applies, and the sender's side that makes them from raw bytes.
//! - [`qcow2`]: a bounded qcow2 reader, so fx converts on the person's
//!   computer and no cluster machine parses an image format (G1).

#![deny(unsafe_code)]

pub mod qcow2;
pub mod stream;

use std::fmt;

/// The chunk size of the upload stream: 1 MiB.
pub const CHUNK: u64 = 1 << 20;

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
    pub source: Option<Source>,
}

/// Why an entry does not check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryError {
    /// The label: 1 to 64 of `a-z`, `0-9`, `-`, `.`.
    Name,
    /// Zero, past [`MAX_LENGTH`], or not a multiple of the kind's block.
    Length,
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EntryError::Name => "the name is not 1 to 64 of a-z, 0-9, - and .",
            EntryError::Length => "the length is zero, over 2 TiB, or not whole blocks",
        })
    }
}

impl std::error::Error for EntryError {}

/// A label: 1 to 64 of `a-z`, `0-9`, `-`, `.`.
pub fn name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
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
        Ok(())
    }
}

#[cfg(test)]
mod tests;
