//! An issuer's provisioning blocks on the console (init.md, "The
//! provisioning block on the console"; issuer.md, "Provisioning an
//! issuer"). Each `config_partition` service, `nl-issuer provision` and
//! `nl-people provision`, waits for the ceremony's answer by exiting 75,
//! and while it waits it writes the block the ceremony needs to
//! `<state_dir>/block`. Its output goes to a file, never the console, so
//! after each of those exits the worker reads that file and the machine
//! puts it on the console, one record a line.
//!
//! The service is as hostile as any, and could write anything there. So
//! only the exact form the program for its partition writes is shown: the
//! header line of that partition's program ([`header`]), one or more
//! base64url lines of 64 characters (the last may be shorter), and
//! `fingerprint ` with eight groups of four lowercase hex digits joined by
//! `-`, each line ending in a newline. Anything else, another partition's
//! header included, is recorded as malformed and never shown.

use std::fmt;

use crate::config_partition;

/// `nl-issuer provision`'s exit status while it waits for the answer.
pub(crate) const RETRY: i32 = 75;

/// The file, beneath the service's `state_dir`.
pub(crate) const FILE: &str = "block";

/// The most the file may hold (`nl-issuer`'s `install::MAX_BLOCK`; the
/// block it writes is 755 bytes). A larger file is malformed.
pub(crate) const FILE_MAX: usize = 1024;

/// The block's first line, by the partition its service holds: what
/// `nl-issuer` writes for the config partition and `nl-people` for its
/// own. Each service's block is shown only under its own header, so one
/// cannot put the other's on the console.
const HEADERS: [(&str, &[u8]); 2] = [
    (config_partition::LABEL, b"nl-issuer provisioning block v1"),
    (
        config_partition::PEOPLE_LABEL,
        b"nl-people provisioning block v1",
    ),
];

/// The header of the block the service holding `label` writes.
pub(crate) fn header(label: &str) -> Option<&'static [u8]> {
    HEADERS
        .iter()
        .find(|(l, _)| *l == label)
        .map(|(_, header)| *header)
}

/// A `config_partition` service's block: the `state_dir` it is written
/// in, and the header it must start with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Provisions {
    pub(crate) dir: &'static str,
    pub(crate) header: &'static [u8],
}

/// What starts the block's last line.
const FINGERPRINT: &[u8] = b"fingerprint ";

/// Eight groups of four, seven `-` between.
const FINGERPRINT_LEN: usize = 39;

/// The base64url lines' width, and so the longest line: the header and
/// the fingerprint line are shorter.
pub(crate) const WIDTH: usize = 64;

const MALFORMED: &str = "block malformed";

/// One line of a block in the form the console shows, checked to be that
/// form, and its place in the block, from 1.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Line {
    number: u8,
    len: u8,
    bytes: [u8; WIDTH],
}

impl Line {
    fn new(number: u8, text: &[u8]) -> Option<Line> {
        let mut bytes = [0u8; WIDTH];
        bytes.get_mut(..text.len())?.copy_from_slice(text);
        Some(Line {
            number,
            len: u8::try_from(text.len()).ok()?,
            bytes,
        })
    }

    /// Its place in the block: 1 is the header.
    pub(crate) fn number(&self) -> u8 {
        self.number
    }

    /// Printable ASCII only, no newline.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }
}

impl fmt::Debug for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}",
            self.number,
            std::str::from_utf8(self.as_bytes()).unwrap_or("?")
        )
    }
}

/// A whole block, every line checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block(Vec<Line>);

impl Block {
    /// Its lines in order, the header first and the fingerprint last.
    pub(crate) fn lines(&self) -> &[Line] {
        &self.0
    }
}

/// The file's content as a block under `header`, or why it is not one.
pub(crate) fn parse(bytes: &[u8], header_line: &[u8]) -> Result<Block, &'static str> {
    if bytes.len() > FILE_MAX {
        return Err(MALFORMED);
    }
    // Every line ends in a newline, the last included.
    let body = bytes.strip_suffix(b"\n").ok_or(MALFORMED)?;
    let lines: Vec<&[u8]> = body.split(|b| *b == b'\n').collect();
    let (&header, rest) = lines.split_first().ok_or(MALFORMED)?;
    let (&last, encoded) = rest.split_last().ok_or(MALFORMED)?;
    if header != header_line || encoded.is_empty() || !fingerprint_line(last) {
        return Err(MALFORMED);
    }
    let (&tail, full) = encoded.split_last().ok_or(MALFORMED)?;
    if full.iter().any(|l| l.len() != WIDTH)
        || tail.is_empty()
        || tail.len() > WIDTH
        || !encoded.iter().all(|l| l.iter().all(|b| base64url(*b)))
    {
        return Err(MALFORMED);
    }
    // Unpadded base64url never leaves one character over a group of four.
    let chars = full
        .len()
        .checked_mul(WIDTH)
        .and_then(|n| n.checked_add(tail.len()))
        .ok_or(MALFORMED)?;
    if chars % 4 == 1 {
        return Err(MALFORMED);
    }
    lines
        .iter()
        .zip(1u8..)
        .map(|(text, number)| Line::new(number, text).ok_or(MALFORMED))
        .collect::<Result<Vec<_>, _>>()
        .map(Block)
}

/// `fingerprint ` then eight groups of four lowercase hex digits, `-`
/// between: `nl-issuer`'s `Block::fingerprint`.
fn fingerprint_line(line: &[u8]) -> bool {
    line.strip_prefix(FINGERPRINT).is_some_and(|fp| {
        fp.len() == FINGERPRINT_LEN
            && fp.iter().enumerate().all(|(i, b)| {
                if i % 5 == 4 {
                    *b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(b)
                }
            })
    })
}

/// The URL-safe base64 alphabet (RFC 4648, section 5), without `=`.
fn base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

#[cfg(test)]
mod tests;
