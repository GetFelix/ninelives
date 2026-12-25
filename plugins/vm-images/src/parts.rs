//! An image's parts (vm-images.md, "An image's record"): 256 MiB each, the
//! last shorter, each with its SHA-256 in the record. fx computes them with
//! [`Parts::of`]; a fetch checks what it reads with [`Fetch`], in order,
//! part by part, then the whole against the id.

#[cfg(test)]
mod tests;

use std::fmt;
use std::io::{self, Read};

use ring::digest::{Context, SHA256};

use crate::{ImageId, MAX_LENGTH};

/// The part size: 256 MiB, so 2 TiB is 8192 parts, under S3's 10000.
pub const PART: u64 = 256 << 20;

/// The most parts a record holds.
pub const MAX_PARTS: u64 = MAX_LENGTH / PART;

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

/// An image's id, length and each part's SHA-256, as the record has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parts {
    pub id: ImageId,
    pub length: u64,
    /// The part size: [`PART`], but for tests.
    pub part: u64,
    pub parts: Vec<[u8; 32]>,
}

fn digest(c: Context) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(c.finish().as_ref());
    out
}

impl Parts {
    /// As [`Parts::of`] with another part size: for tests of what reads a
    /// record, with small parts. Such a record does not [`Parts::check`].
    pub fn of_with_part(raw: impl Read, part_size: u64) -> io::Result<Self> {
        if part_size == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "part size 0"));
        }
        Self::of_parts(raw, part_size)
    }

    /// Reads `raw` once, to its end.
    pub fn of(raw: impl Read) -> io::Result<Self> {
        Self::of_parts(raw, PART)
    }

    fn of_parts(mut raw: impl Read, part_size: u64) -> io::Result<Self> {
        let mut whole = Context::new(&SHA256);
        let mut part = Context::new(&SHA256);
        let mut in_part = 0u64;
        let mut length = 0u64;
        let mut parts = Vec::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = match raw.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let mut bytes = buf.get(..n).unwrap_or_default();
            length = length.saturating_add(n as u64);
            if length > MAX_LENGTH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the image is over 2 TiB",
                ));
            }
            whole.update(bytes);
            while !bytes.is_empty() {
                let room = usize::try_from(part_size.saturating_sub(in_part)).unwrap_or(usize::MAX);
                let (now, rest) = bytes.split_at(room.min(bytes.len()));
                part.update(now);
                in_part = in_part.saturating_add(now.len() as u64);
                bytes = rest;
                if in_part == part_size {
                    parts.push(digest(std::mem::replace(&mut part, Context::new(&SHA256))));
                    in_part = 0;
                }
            }
        }
        if in_part > 0 {
            parts.push(digest(part));
        }
        Ok(Self {
            id: ImageId::from_digest(digest(whole)),
            length,
            part: part_size,
            parts,
        })
    }

    /// The record as text, for a step that takes it on a descriptor: `id`,
    /// `length` and `part` lines, then a `sha256` line per part, in order.
    pub fn to_text(&self) -> String {
        let mut out = format!(
            "id {}\nlength {}\npart {}\n",
            self.id, self.length, self.part
        );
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
        let id = ImageId::parse(field("id")?)?;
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
            id,
            length,
            part,
            parts,
        };
        (text.ends_with('\n') && p.check()).then_some(p)
    }

    /// The parts fit the length: as many as [`count`] says.
    pub fn check(&self) -> bool {
        self.part == PART
            && self.length <= MAX_LENGTH
            && count(self.length) == self.parts.len() as u64
    }
}

/// Why a fetch's bytes are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A range out of order, or past the length.
    Layout,
    /// Part `n`'s bytes are not its SHA-256.
    Part(u64),
    /// The whole is not the id.
    Checksum,
    /// The object ended before the length.
    Short,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Layout => f.write_str("a range out of order or past the image"),
            Refused::Part(n) => write!(f, "part {n} does not match its SHA-256"),
            Refused::Checksum => f.write_str("the image does not match its id"),
            Refused::Short => f.write_str("the object is shorter than the image"),
        }
    }
}

impl std::error::Error for Refused {}

/// The checks on a fetch, fed the object's bytes in order. A part that
/// does not match is reported as soon as it ends, so the fetch can read it
/// again: [`Fetch::rewind`] goes back to its start.
pub struct Fetch<'a> {
    record: &'a Parts,
    whole: Context,
    /// The whole's state at the start of the current part, for a rewind.
    whole_at_part: Context,
    part: Context,
    /// Where the current part starts.
    part_start: u64,
    at: u64,
}

impl<'a> Fetch<'a> {
    pub fn new(record: &'a Parts) -> Self {
        Self {
            record,
            whole: Context::new(&SHA256),
            whole_at_part: Context::new(&SHA256),
            part: Context::new(&SHA256),
            part_start: 0,
            at: 0,
        }
    }

    /// Where the next byte is expected.
    pub fn at(&self) -> u64 {
        self.at
    }

    /// The part being read: the one a rewind reads again.
    pub fn part(&self) -> u64 {
        self.part_start.checked_div(self.record.part).unwrap_or(0)
    }

    /// The next bytes of the object, from [`Fetch::at`].
    pub fn next(&mut self, mut bytes: &[u8]) -> Result<(), Refused> {
        let end = self
            .at
            .checked_add(bytes.len() as u64)
            .ok_or(Refused::Layout)?;
        if end > self.record.length {
            return Err(Refused::Layout);
        }
        let part = self.record.part.max(1);
        if self.at != self.part_start && self.at.is_multiple_of(part) {
            // A part that did not match and was not rewound.
            return Err(Refused::Layout);
        }
        while !bytes.is_empty() {
            let index = self.part_start.checked_div(part).unwrap_or(0);
            let (_, part_end) = range_of(part, self.record.length, index).ok_or(Refused::Layout)?;
            let room = usize::try_from(part_end.saturating_sub(self.at)).unwrap_or(usize::MAX);
            let (now, rest) = bytes.split_at(room.min(bytes.len()));
            self.part.update(now);
            self.whole.update(now);
            self.at = self.at.saturating_add(now.len() as u64);
            bytes = rest;
            if self.at == part_end {
                let got = digest(std::mem::replace(&mut self.part, Context::new(&SHA256)));
                let want = usize::try_from(index)
                    .ok()
                    .and_then(|i| self.record.parts.get(i));
                if want != Some(&got) {
                    return Err(Refused::Part(index));
                }
                self.whole_at_part = self.whole.clone();
                self.part_start = part_end;
            }
        }
        Ok(())
    }

    /// Back to the start of the current part, to read it again.
    pub fn rewind(&mut self) {
        self.at = self.part_start;
        self.part = Context::new(&SHA256);
        self.whole = self.whole_at_part.clone();
    }

    /// The object ended: every byte read, and the whole is the id.
    pub fn finish(self) -> Result<(), Refused> {
        if self.part_start != self.record.length || self.at != self.record.length {
            return Err(Refused::Short);
        }
        if digest(self.whole) != *self.record.id.bytes() {
            return Err(Refused::Checksum);
        }
        Ok(())
    }
}
