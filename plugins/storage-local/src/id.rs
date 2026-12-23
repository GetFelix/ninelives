//! A volume's id and a step's idempotency key: the only names that reach a
//! path or a record, checked before either is used.

use std::fmt::{self, Write as _};

/// Longest volume id, in bytes.
const MAX_ID: usize = 64;
/// Longest idempotency key, in bytes.
const MAX_KEY: usize = 32;

/// Why a name was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    /// Empty, or longer than the limit.
    Length,
    /// A byte outside the allowed set, or a leading `-`.
    Character,
    /// A key's text was not lower-case hex of whole bytes.
    Hex,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length => f.write_str("empty or too long"),
            Self::Character => f.write_str(
                "not lower-case letters, digits and '-', starting with a letter or digit",
            ),
            Self::Hex => f.write_str("not lower-case hex of whole bytes"),
        }
    }
}

impl std::error::Error for IdError {}

/// A volume's id: 1 to 64 of `a-z`, `0-9` and `-`, not starting with `-`.
/// It names the volume's file and record, so it can never hold `/`, `.`
/// or anything else a path would read.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VolumeId(String);

impl VolumeId {
    /// Checks `s` and wraps it.
    pub fn new(s: &str) -> Result<Self, IdError> {
        if s.is_empty() || s.len() > MAX_ID {
            return Err(IdError::Length);
        }
        let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if s.starts_with('-') || !s.bytes().all(ok) {
            return Err(IdError::Character);
        }
        Ok(Self(s.to_owned()))
    }

    /// The id as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VolumeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A step's idempotency key (0013): 1 to 32 bytes the store deduplicates on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key(Vec<u8>);

impl Key {
    /// Wraps 1 to 32 bytes.
    pub fn new(bytes: &[u8]) -> Result<Self, IdError> {
        if bytes.is_empty() || bytes.len() > MAX_KEY {
            return Err(IdError::Length);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// The key as lower-case hex, as the record holds it.
    pub fn hex(&self) -> String {
        let mut out = String::with_capacity(self.0.len().saturating_mul(2));
        for b in &self.0 {
            // Writing to a String cannot fail.
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    /// Reads a key back from its hex.
    pub fn from_hex(s: &str) -> Result<Self, IdError> {
        if !s.len().is_multiple_of(2) {
            return Err(IdError::Hex);
        }
        let nibble = |c: u8| match c {
            b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
            b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
            _ => None,
        };
        let mut bytes = Vec::with_capacity(s.len() / 2);
        for [hi, lo] in s.as_bytes().as_chunks::<2>().0 {
            let (Some(hi), Some(lo)) = (nibble(*hi), nibble(*lo)) else {
                return Err(IdError::Hex);
            };
            bytes.push((hi << 4) | lo);
        }
        Self::new(&bytes)
    }
}
