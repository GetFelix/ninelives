//! The little DER the issuer writes and reads back: a writer for the one
//! certificate profile it signs, and a strict reader for the parts of a
//! certificate the join's reader does not hand back (the serial and the
//! extensions), so every signed certificate can be checked field by field
//! before it is sent (issuer.md I5).
//!
//! Both sides keep to the same rules as the join's reader: one-byte tags,
//! definite lengths in their shortest form, nothing left over at any level.

use std::fmt;

pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OID: u8 = 0x06;
pub(crate) const UTF8_STRING: u8 = 0x0c;
pub(crate) const PRINTABLE_STRING: u8 = 0x13;
pub(crate) const UTC_TIME: u8 = 0x17;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
/// `[0]` constructed: a certificate's version.
pub(crate) const VERSION: u8 = 0xa0;
/// `[3]` constructed: a certificate's extensions.
pub(crate) const EXTENSIONS: u8 = 0xa3;
/// `[0]` primitive: an AuthorityKeyIdentifier's keyIdentifier.
pub(crate) const KEY_ID: u8 = 0x80;
/// `[2]` primitive: a GeneralName's dNSName.
pub(crate) const DNS_NAME: u8 = 0x82;
/// `[6]` primitive: a GeneralName's uniformResourceIdentifier.
pub(crate) const URI: u8 = 0x86;
/// `[7]` primitive: a GeneralName's iPAddress.
pub(crate) const IP_ADDRESS: u8 = 0x87;

/// Not DER this module reads, or a value too large for it to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerError;

impl fmt::Display for DerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DER the issuer does not read or write")
    }
}

impl std::error::Error for DerError {}

/// One element: tag, length, content. Content longer than 65535 bytes is
/// never needed and is refused.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Result<Vec<u8>, DerError> {
    let n = content.len();
    let mut out = Vec::with_capacity(n.saturating_add(4));
    out.push(tag);
    if let Ok(short) = u8::try_from(n)
        && short < 0x80
    {
        out.push(short);
    } else if let Ok(one) = u8::try_from(n) {
        out.extend_from_slice(&[0x81, one]);
    } else {
        let two = u16::try_from(n).map_err(|_| DerError)?;
        out.push(0x82);
        out.extend_from_slice(&two.to_be_bytes());
    }
    out.extend_from_slice(content);
    Ok(out)
}

/// A SEQUENCE of already encoded parts.
pub(crate) fn seq(parts: &[&[u8]]) -> Result<Vec<u8>, DerError> {
    tlv(SEQUENCE, &parts.concat())
}

/// A non-negative INTEGER from big-endian bytes, in its shortest form.
pub(crate) fn unsigned(bytes: &[u8]) -> Result<Vec<u8>, DerError> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let digits = bytes.get(start..).ok_or(DerError)?;
    let mut content = Vec::with_capacity(digits.len().saturating_add(1));
    if digits.first().is_none_or(|b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(digits);
    tlv(INTEGER, &content)
}

/// Reads back what [`unsigned`] wrote as exactly `N` big-endian bytes.
pub(crate) fn read_unsigned<const N: usize>(content: &[u8]) -> Result<[u8; N], DerError> {
    let digits = match content {
        [0, next, ..] if next & 0x80 != 0 => content.get(1..).ok_or(DerError)?,
        [0, _, ..] => return Err(DerError),
        [first, ..] if first & 0x80 != 0 => return Err(DerError),
        [] => return Err(DerError),
        _ => content,
    };
    let pad = N.checked_sub(digits.len()).ok_or(DerError)?;
    let mut out = [0u8; N];
    out.get_mut(pad..).ok_or(DerError)?.copy_from_slice(digits);
    Ok(out)
}

/// A time as RFC 5280 4.1.2.5 asks: UTCTime through 2049, GeneralizedTime
/// from 2050. Seconds since the Unix epoch.
pub(crate) fn time(unix: u64) -> Result<Vec<u8>, DerError> {
    let (year, month, day) = civil(unix.checked_div(86_400).ok_or(DerError)?)?;
    let rest = unix.checked_rem(86_400).ok_or(DerError)?;
    let hour = rest.checked_div(3600).ok_or(DerError)?;
    let minute = rest
        .checked_rem(3600)
        .and_then(|r| r.checked_div(60))
        .ok_or(DerError)?;
    let second = rest.checked_rem(60).ok_or(DerError)?;
    let hms = format!("{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
    if year < 2050 {
        let yy = year.checked_rem(100).ok_or(DerError)?;
        tlv(UTC_TIME, format!("{yy:02}{hms}").as_bytes())
    } else if year <= 9999 {
        tlv(GENERALIZED_TIME, format!("{year:04}{hms}").as_bytes())
    } else {
        Err(DerError)
    }
}

fn leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

/// Days since 1970-01-01 to (year, month, day).
fn civil(mut days: u64) -> Result<(u64, u64, u64), DerError> {
    let mut year: u64 = 1970;
    loop {
        let length = if leap(year) { 366 } else { 365 };
        if days < length {
            break;
        }
        days = days.checked_sub(length).ok_or(DerError)?;
        year = year.checked_add(1).ok_or(DerError)?;
    }
    let lengths: [u64; 12] = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month: u64 = 1;
    for length in lengths {
        if days < length {
            return Ok((year, month, days.checked_add(1).ok_or(DerError)?));
        }
        days = days.checked_sub(length).ok_or(DerError)?;
        month = month.checked_add(1).ok_or(DerError)?;
    }
    Err(DerError)
}

/// One element read: its tag, its content and what follows it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
    pub(crate) rest: &'a [u8],
}

/// Reads one element, with the lengths [`tlv`] writes and no others.
pub(crate) fn read(input: &[u8]) -> Result<Tlv<'_>, DerError> {
    let (&tag, after) = input.split_first().ok_or(DerError)?;
    if tag & 0x1f == 0x1f {
        return Err(DerError);
    }
    let (&first, after) = after.split_first().ok_or(DerError)?;
    let (length, after) = match first {
        0..=0x7f => (usize::from(first), after),
        0x81 => {
            let (&n, after) = after.split_first().ok_or(DerError)?;
            if n < 0x80 {
                return Err(DerError);
            }
            (usize::from(n), after)
        }
        0x82 => {
            let (n, after) = after.split_first_chunk::<2>().ok_or(DerError)?;
            let n = u16::from_be_bytes(*n);
            if n < 0x100 {
                return Err(DerError);
            }
            (usize::from(n), after)
        }
        _ => return Err(DerError),
    };
    let (content, rest) = after.split_at_checked(length).ok_or(DerError)?;
    Ok(Tlv { tag, content, rest })
}

/// Reads one element with this tag.
pub(crate) fn expect(input: &[u8], tag: u8) -> Result<Tlv<'_>, DerError> {
    let t = read(input)?;
    if t.tag != tag {
        return Err(DerError);
    }
    Ok(t)
}

/// Reads one element with this tag and nothing after it; its content.
pub(crate) fn only(input: &[u8], tag: u8) -> Result<&[u8], DerError> {
    let t = expect(input, tag)?;
    if !t.rest.is_empty() {
        return Err(DerError);
    }
    Ok(t.content)
}

/// Every element in `input`, in order.
pub(crate) fn all(mut input: &[u8]) -> Result<Vec<Tlv<'_>>, DerError> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let t = read(input)?;
        input = t.rest;
        out.push(t);
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
