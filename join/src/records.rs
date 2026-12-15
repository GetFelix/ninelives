//! Records: a 2-byte tag, a 2-byte length and that many bytes, big-endian,
//! in strictly increasing tag order (join.md, "The config partition"). The
//! config body and every message to and from the issuer use them, so one
//! small reader serves both ("The exchange with the issuer").
//!
//! This module only splits and orders. Which tags exist, how long each is
//! and how often it may come is for the caller, which checks every record.

use std::fmt;

/// One record, borrowing its content from the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    /// The tag.
    pub tag: u16,
    /// The content, exactly as long as the record said.
    pub content: &'a [u8],
}

/// Why a body is not a sequence of records in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// A record's header or content runs past the body.
    Truncated,
    /// Tag 0, or a tag past the caller's last.
    UnknownTag(u16),
    /// A tag after a higher one.
    OutOfOrder(u16),
    /// A tag that may appear once appears again.
    Duplicate(u16),
    /// Content too long for a 2-byte length.
    TooLong(u16),
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("a record runs past the end of the body"),
            Self::UnknownTag(t) => write!(f, "unknown record tag {t}"),
            Self::OutOfOrder(t) => write!(f, "record tag {t} out of order"),
            Self::Duplicate(t) => write!(f, "record tag {t} appears twice"),
            Self::TooLong(t) => write!(f, "record tag {t} is too long to encode"),
        }
    }
}

impl std::error::Error for RecordError {}

/// Splits `body` into records. Tags run from 1 to `last_tag`, strictly
/// increasing, except that a tag in `repeatable` may come again in the
/// records right after it. Nothing may be left over.
///
/// # Errors
///
/// The first record that breaks a rule, in the order the rules are listed
/// in [`RecordError`].
pub fn split<'a>(
    body: &'a [u8],
    last_tag: u16,
    repeatable: &[u16],
) -> Result<Vec<Record<'a>>, RecordError> {
    let mut out = Vec::new();
    let mut previous: u16 = 0;
    let mut rest = body;
    while !rest.is_empty() {
        let (tag, after) = rest
            .split_first_chunk::<2>()
            .ok_or(RecordError::Truncated)?;
        let (length, after) = after
            .split_first_chunk::<2>()
            .ok_or(RecordError::Truncated)?;
        let tag = u16::from_be_bytes(*tag);
        let length = usize::from(u16::from_be_bytes(*length));
        let (content, after) = after
            .split_at_checked(length)
            .ok_or(RecordError::Truncated)?;
        rest = after;

        if tag == 0 || tag > last_tag {
            return Err(RecordError::UnknownTag(tag));
        }
        if tag < previous {
            return Err(RecordError::OutOfOrder(tag));
        }
        if tag == previous && !repeatable.contains(&tag) {
            return Err(RecordError::Duplicate(tag));
        }
        previous = tag;
        out.push(Record { tag, content });
    }
    Ok(out)
}

/// Appends one record. The caller writes tags in order; [`split`] is what
/// holds the other side to it.
///
/// # Errors
///
/// The content is longer than 65535 bytes.
pub fn push(out: &mut Vec<u8>, tag: u16, content: &[u8]) -> Result<(), RecordError> {
    let length = u16::try_from(content.len()).map_err(|_| RecordError::TooLong(tag))?;
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(content);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (tag, content) in records {
            push(&mut out, *tag, content).unwrap();
        }
        out
    }

    #[test]
    fn records_split_back_as_written() {
        let b = body(&[(1, b"a"), (2, b""), (2, b"bc"), (5, &[0; 300])]);
        let r = split(&b, 5, &[2]).unwrap();
        assert_eq!(r.len(), 4);
        assert_eq!(
            r[0],
            Record {
                tag: 1,
                content: b"a"
            }
        );
        assert_eq!(r[1].content, b"");
        assert_eq!(r[2].content, b"bc");
        assert_eq!(r[3].content.len(), 300);
        assert!(split(&[], 5, &[]).unwrap().is_empty());
    }

    #[test]
    fn every_rule_is_held() {
        assert_eq!(
            split(&body(&[(0, b"")]), 5, &[]),
            Err(RecordError::UnknownTag(0))
        );
        assert_eq!(
            split(&body(&[(6, b"")]), 5, &[]),
            Err(RecordError::UnknownTag(6))
        );
        assert_eq!(
            split(&body(&[(2, b""), (1, b"")]), 5, &[]),
            Err(RecordError::OutOfOrder(1))
        );
        assert_eq!(
            split(&body(&[(2, b""), (2, b"")]), 5, &[]),
            Err(RecordError::Duplicate(2))
        );
        // A repeatable tag may only repeat in a run.
        assert_eq!(
            split(&body(&[(2, b""), (3, b""), (2, b"")]), 5, &[2]),
            Err(RecordError::OutOfOrder(2))
        );
        let b = body(&[(1, b"abc")]);
        for cut in 1..b.len() {
            assert_eq!(
                split(&b[..cut], 5, &[]),
                Err(RecordError::Truncated),
                "{cut}"
            );
        }
        assert_eq!(
            push(&mut Vec::new(), 1, &vec![0; 65536]),
            Err(RecordError::TooLong(1))
        );
    }
}
