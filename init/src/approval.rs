//! A core join's key fingerprint on the console (init.md, "The fingerprint
//! on the console"; join.md, "Core joins wait for an operator"). The
//! join's output goes to a file, never the console, so while a core join
//! waits for an operator it writes its fingerprint to
//! `$DATA/join/fingerprint`. After each run of the join that exits 75, the
//! worker reads that file and the machine puts it on the console as a
//! record.
//!
//! The join is a service like any other, and a compromised one could write
//! anything there. So only the exact form the join writes is shown: eight
//! groups of four lowercase hex digits, one space apart, with at most a
//! trailing newline. Anything else is recorded as malformed and never shown.

use std::fmt;

/// The join's exit status for "run me again", which is what it exits with
/// while it waits for an operator (join.md, "The binary").
pub(crate) const JOIN_RETRY: i32 = 75;

/// The file, beneath `$DATA`.
pub(crate) const FILE: &str = "join/fingerprint";

/// The most the file may hold. A larger file is malformed.
pub(crate) const FILE_MAX: usize = 64;

/// Eight groups of four, seven spaces between.
const LEN: usize = 39;

/// A fingerprint in the form the console shows, checked to be that form.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fingerprint([u8; LEN]);

impl Fingerprint {
    /// ASCII hex digits and spaces only.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(std::str::from_utf8(&self.0).unwrap_or("?"))
    }
}

/// The file's content as a fingerprint, or why it is not one.
pub(crate) fn parse(bytes: &[u8]) -> Result<Fingerprint, &'static str> {
    let line = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let Ok(line) = <[u8; LEN]>::try_from(line) else {
        return Err("fingerprint malformed");
    };
    let well_formed = line.iter().enumerate().all(|(i, b)| {
        if i % 5 == 4 {
            *b == b' '
        } else {
            b.is_ascii_digit() || (b'a'..=b'f').contains(b)
        }
    });
    if !well_formed {
        return Err("fingerprint malformed");
    }
    Ok(Fingerprint(line))
}

#[cfg(test)]
mod tests;
