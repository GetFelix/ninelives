//! The upload stream `images.<id>` (vm-images.md, "The upload stream"):
//! one message per chunk of [`CHUNK`] bytes in offset order, all-zero
//! chunks left out, then a seal with the image's length.
//!
//! [`Check`] is what `nl-images` and storage-local's fetch both apply to a
//! stream; [`Sender`] is fx's side.

#[cfg(test)]
mod tests;

use std::fmt;
use std::io::{self, Read};

use sha2::{Digest, Sha256};

use crate::{CHUNK, ImageId, MAX_LENGTH};

/// The seal's offset.
const SEAL: u64 = u64::MAX;

/// One message of the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Chunk { offset: u64, data: Vec<u8> },
    Seal { length: u64 },
}

/// A message that does not read as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a chunk or a seal")
    }
}

impl std::error::Error for Malformed {}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Message::Chunk { offset, data } => {
                let mut out = Vec::with_capacity(data.len().saturating_add(8));
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(data);
                out
            }
            Message::Seal { length } => {
                let mut out = SEAL.to_le_bytes().to_vec();
                out.extend_from_slice(&length.to_le_bytes());
                out
            }
        }
    }

    /// A chunk carries 1 to [`CHUNK`] bytes; a seal exactly eight.
    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let (head, data) = bytes.split_first_chunk::<8>().ok_or(Malformed)?;
        let offset = u64::from_le_bytes(*head);
        if offset == SEAL {
            let length = data.try_into().map_err(|_| Malformed)?;
            return Ok(Message::Seal {
                length: u64::from_le_bytes(length),
            });
        }
        if data.is_empty() || data.len() as u64 > CHUNK {
            return Err(Malformed);
        }
        Ok(Message::Chunk {
            offset,
            data: data.to_vec(),
        })
    }
}

/// Why a stream is refused, as the image's observed entry names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A message out of order, unaligned, short before the last, or past
    /// the entry's length; or anything after the seal.
    Layout,
    /// The seal's length is not the entry's.
    Length,
    /// The bytes' SHA-256 is not the id.
    Checksum,
    /// The stream ended with no seal.
    Incomplete,
}

impl Refused {
    /// The reason as the observed entry spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Refused::Layout => "layout",
            Refused::Length => "length",
            Refused::Checksum => "checksum",
            Refused::Incomplete => "incomplete",
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for Refused {}

/// Where a stream stands after a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// More to come: the bytes checked so far.
    Reading(u64),
    /// Sealed, and the bytes are the image.
    Done,
}

/// The checks on one stream, read in order: each chunk aligned, after the
/// last, whole unless it is the last, inside the length; gaps hashed as
/// zeros; the seal's length and the SHA-256 compared with the entry.
pub struct Check {
    id: ImageId,
    length: u64,
    hasher: Sha256,
    /// Bytes hashed so far: the next chunk starts here or after.
    at: u64,
    /// A chunk shorter than [`CHUNK`] was seen: only the seal may follow.
    short: bool,
    done: bool,
}

impl Check {
    /// For the image `id` of `length` bytes, from its entry.
    pub fn new(id: ImageId, length: u64) -> Self {
        Self {
            id,
            length,
            hasher: Sha256::new(),
            at: 0,
            short: false,
            done: false,
        }
    }

    /// The next message. Once this returns an error or [`Progress::Done`],
    /// the stream is finished with; a message after either is `Layout`.
    pub fn next(&mut self, message: &Message) -> Result<Progress, Refused> {
        if self.done {
            return Err(Refused::Layout);
        }
        if self.length > MAX_LENGTH {
            return Err(Refused::Length);
        }
        match message {
            Message::Chunk { offset, data } => {
                let len = data.len() as u64;
                let end = offset.checked_add(len).ok_or(Refused::Layout)?;
                if self.short
                    || *offset < self.at
                    || offset.checked_rem(CHUNK) != Some(0)
                    || len == 0
                    || len > CHUNK
                    || end > self.length
                {
                    return Err(Refused::Layout);
                }
                self.zeros_to(*offset);
                self.hasher.update(data);
                self.at = end;
                self.short = len < CHUNK;
                Ok(Progress::Reading(self.at))
            }
            Message::Seal { length } => {
                self.done = true;
                if *length != self.length {
                    return Err(Refused::Length);
                }
                self.zeros_to(self.length);
                let digest: [u8; 32] = self.hasher.clone().finalize().into();
                if digest != *self.id.bytes() {
                    return Err(Refused::Checksum);
                }
                Ok(Progress::Done)
            }
        }
    }

    /// The stream ended here: refused unless it was sealed.
    pub fn end(&self) -> Result<(), Refused> {
        if self.done {
            Ok(())
        } else {
            Err(Refused::Incomplete)
        }
    }

    fn zeros_to(&mut self, to: u64) {
        static ZEROS: [u8; 64 * 1024] = [0; 64 * 1024];
        while self.at < to {
            let n = to.saturating_sub(self.at).min(ZEROS.len() as u64);
            self.hasher
                .update(ZEROS.get(..usize::try_from(n).unwrap_or(0)).unwrap_or(&[]));
            self.at = self.at.saturating_add(n);
        }
    }
}

/// fx's side: the raw bytes in, the stream's messages out, and the id.
///
/// The id has to be known before anything is sent (the entry names it), so
/// a sender reads its input twice: [`Sender::id`] over the whole of it
/// first, then [`Sender::messages`].
pub struct Sender;

impl Sender {
    /// The id and length of `raw`.
    pub fn id(mut raw: impl Read) -> io::Result<(ImageId, u64)> {
        let mut hasher = Sha256::new();
        let mut length = 0u64;
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = match raw.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            hasher.update(buf.get(..n).unwrap_or_default());
            length = length.saturating_add(n as u64);
            if length > MAX_LENGTH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the image is over 2 TiB",
                ));
            }
        }
        Ok((ImageId::from_digest(hasher.finalize().into()), length))
    }

    /// Each message in order, the seal last, all-zero chunks left out. `f`
    /// sends one; an error from it stops the upload.
    pub fn messages(
        mut raw: impl Read,
        mut f: impl FnMut(Message) -> io::Result<()>,
    ) -> io::Result<u64> {
        let mut offset = 0u64;
        let mut buf = vec![0u8; usize::try_from(CHUNK).unwrap_or(1 << 20)];
        loop {
            let n = fill(&mut raw, &mut buf)?;
            if n == 0 {
                break;
            }
            let data = buf.get(..n).unwrap_or_default();
            if data.iter().any(|b| *b != 0) {
                f(Message::Chunk {
                    offset,
                    data: data.to_vec(),
                })?;
            }
            offset = offset.saturating_add(n as u64);
            if n < buf.len() {
                break;
            }
        }
        f(Message::Seal { length: offset })?;
        Ok(offset)
    }
}

/// Reads until `buf` is full or the input ends.
fn fill(raw: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while let Some(rest) = buf.get_mut(n..) {
        if rest.is_empty() {
            break;
        }
        match raw.read(rest) {
            Ok(0) => break,
            Ok(m) => n = n.saturating_add(m),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}
