//! The parts of an image's object in the bucket (vm-images.md, "An image's
//! record"): 256 MiB of the encrypted object each, the last shorter, each
//! with its SHA-256 in the record, so the store checks each part on upload
//! and a fetch checks what it reads with [`Fetch`], in order, part by part.
//! The image's own SHA-256 is [`crate::blocks`]'.

#[cfg(feature = "bytes")]
mod read;
#[cfg(all(test, feature = "bytes"))]
mod tests;

#[cfg(feature = "bytes")]
pub use read::{Fetch, Refused};

use crate::ImageId;

/// The part size: 256 MiB, so 2 TiB is 8192 parts, under S3's 10000.
pub const PART: u64 = 256 << 20;

/// The most parts a record holds: a 2 TiB image's object, its blocks each
/// 16 bytes longer, under S3's 10000.
pub const MAX_PARTS: u64 = 8320;

/// The longest object: [`MAX_PARTS`] parts.
pub const MAX_OBJECT: u64 = MAX_PARTS * PART;

/// How many parts an image of `length` bytes has.
pub fn count(length: u64) -> u64 {
    length.div_ceil(PART)
}

/// The byte range of part `index` of an image of `length` bytes.
pub fn range(length: u64, index: u64) -> Option<(u64, u64)> {
    range_of(PART, length, index)
}

fn range_of(part: u64, length: u64, index: u64) -> Option<(u64, u64)> {
    let start = index.checked_mul(part)?;
    if start >= length {
        return None;
    }
    Some((start, start.saturating_add(part).min(length)))
}

/// An object's length and each part's SHA-256, as the record has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parts {
    /// The object's length.
    pub length: u64,
    /// The part size: [`PART`], but for tests.
    pub part: u64,
    pub parts: Vec<[u8; 32]>,
}

impl Parts {
    /// The record as text, for a step that takes it on a descriptor: `id`,
    /// `length` and `part` lines, then a `sha256` line per part, in order.
    pub fn to_text(&self) -> String {
        let mut out = format!("length {}\npart {}\n", self.length, self.part);
        for p in &self.parts {
            out.push_str("sha256 ");
            out.push_str(&ImageId::from_digest(*p).to_string());
            out.push('\n');
        }
        out
    }

    /// [`Parts::to_text`] read back; refused unless it [`Parts::check`]s.
    pub fn from_text(text: &str) -> Option<Self> {
        let mut lines = text.split_terminator('\n');
        let mut field = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix(' ');
        let length = field("length")?.parse().ok()?;
        let part = field("part")?.parse().ok()?;
        let mut parts = Vec::new();
        for line in lines {
            parts.push(*ImageId::parse(line.strip_prefix("sha256 ")?)?.bytes());
            if parts.len() as u64 > MAX_PARTS {
                return None;
            }
        }
        let p = Self {
            length,
            part,
            parts,
        };
        (text.ends_with('\n') && p.check()).then_some(p)
    }

    /// The parts fit the length: as many as [`count`] says.
    pub fn check(&self) -> bool {
        self.part == PART
            && self.length <= MAX_OBJECT
            && count(self.length) == self.parts.len() as u64
    }
}
