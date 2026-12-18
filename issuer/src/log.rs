//! The registry's log (issuer.md, "The registry"): entries one after
//! another, each a frame (a 4-byte big-endian length, then that many bytes
//! of records) followed by 32 bytes, the SHA-256 of the previous entry's 32
//! bytes and this entry's frame. The first chains from [`GENESIS`].
//!
//! [`read`] tells a torn tail, the strict prefix of one entry that a power
//! cut left before its `fdatasync` returned, from corruption, which is
//! anything else that does not read.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::entry::{Entry, EntryError, Hash};

/// What the first entry chains from.
pub const GENESIS: Hash = [0; 32];
/// The longest frame body.
pub const MAX_BODY: usize = 64 * 1024;

const LENGTH_LEN: usize = 4;
const HASH_LEN: usize = 32;

/// The hash that seals an entry: SHA-256 of the previous hash and the
/// entry's frame, length included.
#[must_use]
pub fn seal(previous: &Hash, frame: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(previous);
    h.update(frame);
    h.finalize().into()
}

/// Why an entry cannot be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwritable {
    /// It does not encode.
    Entry(EntryError),
    /// Its body is longer than [`MAX_BODY`].
    TooLong,
}

impl fmt::Display for Unwritable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entry(e) => write!(f, "{e}"),
            Self::TooLong => f.write_str("entry longer than 64 KiB"),
        }
    }
}

impl std::error::Error for Unwritable {}

/// One entry as it goes on disk, chained from `previous`, and its hash.
///
/// # Errors
///
/// The entry does not encode, or its body is longer than [`MAX_BODY`].
pub fn bytes(previous: &Hash, entry: &Entry) -> Result<(Vec<u8>, Hash), Unwritable> {
    let body = entry.encode().map_err(Unwritable::Entry)?;
    if body.len() > MAX_BODY {
        return Err(Unwritable::TooLong);
    }
    let length = u32::try_from(body.len()).map_err(|_| Unwritable::TooLong)?;
    let mut out = Vec::with_capacity(
        LENGTH_LEN
            .saturating_add(body.len())
            .saturating_add(HASH_LEN),
    );
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&body);
    let hash = seal(previous, &out);
    out.extend_from_slice(&hash);
    Ok((out, hash))
}

/// A log as read: its entries, each with the hash that sealed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    /// The entries, in order, each with its hash.
    pub entries: Vec<(Entry, Hash)>,
    /// Where the whole entries end. Past it is the torn tail, if any.
    pub end: usize,
    /// The last whole entry's hash, or [`GENESIS`].
    pub last: Hash,
    /// Whether a torn tail follows `end`.
    pub torn: bool,
}

/// Why a log does not read. Each names the offset of the entry at fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Corrupt {
    /// A length of zero or over [`MAX_BODY`].
    Length(usize),
    /// A hash that does not chain.
    Hash(usize),
    /// A frame that is not an entry this version reads.
    Entry(usize, EntryError),
}

impl fmt::Display for Corrupt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length(at) => write!(f, "registry entry at byte {at}: bad length"),
            Self::Hash(at) => write!(f, "registry entry at byte {at}: hash does not chain"),
            Self::Entry(at, e) => write!(f, "registry entry at byte {at}: {e}"),
        }
    }
}

impl std::error::Error for Corrupt {}

/// Reads a whole log.
///
/// A final entry that runs past the end of `bytes` is torn: it is left out,
/// and [`Log::torn`] says so. A short entry can only be the last, so
/// anything else that does not read is corruption.
///
/// A length damaged so that it runs past the end also reads as torn, and
/// the entries after it with it. The registry therefore keeps the torn
/// bytes before it cuts them ([`crate::registry::Disk::keep`]).
///
/// # Errors
///
/// The first entry that is not torn and does not read.
pub fn read(bytes: &[u8]) -> Result<Log, Corrupt> {
    let mut log = Log {
        entries: Vec::new(),
        end: 0,
        last: GENESIS,
        torn: false,
    };
    let mut rest = bytes;
    while !rest.is_empty() {
        let at = log.end;
        let Some((length, _)) = rest.split_first_chunk::<LENGTH_LEN>() else {
            log.torn = true;
            break;
        };
        let length =
            usize::try_from(u32::from_be_bytes(*length)).map_err(|_| Corrupt::Length(at))?;
        if length == 0 || length > MAX_BODY {
            return Err(Corrupt::Length(at));
        }
        let frame_len = LENGTH_LEN.saturating_add(length);
        let whole = frame_len.saturating_add(HASH_LEN);
        let (Some((frame, after_frame)), true) =
            (rest.split_at_checked(frame_len), rest.len() >= whole)
        else {
            log.torn = true;
            break;
        };
        let (hash, after) = after_frame
            .split_first_chunk::<HASH_LEN>()
            .ok_or(Corrupt::Length(at))?;
        if seal(&log.last, frame) != *hash {
            return Err(Corrupt::Hash(at));
        }
        let body = frame.get(LENGTH_LEN..).ok_or(Corrupt::Length(at))?;
        let entry = Entry::decode(body).map_err(|e| Corrupt::Entry(at, e))?;
        log.entries.push((entry, *hash));
        log.last = *hash;
        log.end = at.saturating_add(whole);
        rest = after;
    }
    Ok(log)
}

#[cfg(test)]
mod tests;
