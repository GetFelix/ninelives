//! Reading an object: its parts' SHA-256s for the record, and the checks on a
//! fetch.

use std::fmt;
use std::io::{self, Read};

use ring::digest::{Context, SHA256};

use super::{MAX_OBJECT, PART, Parts, range_of};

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
            if length > MAX_OBJECT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the object is over its limit",
                ));
            }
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
            length,
            part: part_size,
            parts,
        })
    }
}

/// Why a fetch's bytes are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A range out of order, or past the length.
    Layout,
    /// Part `n`'s bytes are not its SHA-256.
    Part(u64),
    /// The image is not its id.
    Checksum,
    /// A block does not open under its image's key, id and index.
    Block(u64),
    /// The object ended before the length.
    Short,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Layout => f.write_str("a range out of order or past the image"),
            Refused::Part(n) => write!(f, "part {n} does not match its SHA-256"),
            Refused::Checksum => f.write_str("the image does not match its id"),
            Refused::Block(n) => write!(f, "block {n} does not open"),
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
    part: Context,
    /// Where the current part starts.
    part_start: u64,
    at: u64,
}

impl<'a> Fetch<'a> {
    pub fn new(record: &'a Parts) -> Self {
        Self {
            record,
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
                self.part_start = part_end;
            }
        }
        Ok(())
    }

    /// Back to the start of the current part, to read it again.
    pub fn rewind(&mut self) {
        self.at = self.part_start;
        self.part = Context::new(&SHA256);
    }

    /// The object ended: every byte read and every part checked.
    pub fn finish(self) -> Result<(), Refused> {
        if self.part_start != self.record.length || self.at != self.record.length {
            return Err(Refused::Short);
        }
        Ok(())
    }
}
