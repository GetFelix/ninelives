//! A small, strict DER reader for the parts of an X.509 certificate that the
//! join checks itself (join.md, "What the join checks in the answer").
//!
//! The chain and its signatures are rustls-webpki's work. This reads what
//! webpki does not hand back: the validity window, the public key, the
//! extended key usages, the CA flag and the subjectAltName, and for a root
//! the signed bytes and signature so the join can check that it signed itself. It reads only
//! version 3 certificates in DER: definite lengths in their shortest form,
//! one-byte tags, nothing left over at any level, no extension twice. A
//! certificate it cannot read is refused, never skipped.

use std::fmt;

const SEQUENCE: u8 = 0x30;
const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const VERSION: u8 = 0xa0;
const EXTENSIONS: u8 = 0xa3;

/// `id-ce-extKeyUsage`, 2.5.29.37.
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
/// `id-ce-basicConstraints`, 2.5.29.19.
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// `id-ce-subjectAltName`, 2.5.29.17.
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
/// A GeneralName's `dNSName`, `[2]` primitive.
const SAN_DNS: u8 = 0x82;
/// A GeneralName's `uniformResourceIdentifier`, `[6]` primitive.
const SAN_URI: u8 = 0x86;
/// A GeneralName's `iPAddress`, `[7]` primitive.
const SAN_IP: u8 = 0x87;
/// `id-kp-serverAuth`, 1.3.6.1.5.5.7.3.1.
pub const EKU_SERVER: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// `id-kp-clientAuth`, 1.3.6.1.5.5.7.3.2.
pub const EKU_CLIENT: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
/// The AlgorithmIdentifier content of `ecdsa-with-SHA256`, 1.2.840.10045.4.3.2,
/// with no parameters.
pub const ECDSA_WITH_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// The certificate is not one this reader accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerError;

impl fmt::Display for DerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a DER version 3 certificate")
    }
}

impl std::error::Error for DerError {}

/// The fields of one certificate, borrowed from its DER.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cert<'a> {
    /// The whole `tbsCertificate`: the bytes the signature covers.
    pub tbs: &'a [u8],
    /// The outer signature AlgorithmIdentifier's content.
    pub signature_alg: &'a [u8],
    /// The signature, the BIT STRING's bytes.
    pub signature: &'a [u8],
    /// The serial number INTEGER's content, as encoded (a leading zero
    /// byte where the top bit would be set).
    pub serial: &'a [u8],
    /// The whole issuer Name.
    pub issuer: &'a [u8],
    /// The whole subject Name.
    pub subject: &'a [u8],
    /// `notBefore`, in seconds since the Unix epoch.
    pub not_before: u64,
    /// `notAfter`, in seconds since the Unix epoch.
    pub not_after: u64,
    /// The whole SubjectPublicKeyInfo.
    pub spki: &'a [u8],
    /// The extended key usage OIDs' contents, in order, if the extension is
    /// there.
    pub ekus: Option<Vec<&'a [u8]>>,
    /// basicConstraints' `cA`, if the extension is there.
    pub ca: Option<bool>,
    /// The subjectAltName extension's value, the GeneralNames, if the
    /// extension is there. Read with [`sans`] when a check needs it.
    pub san: Option<&'a [u8]>,
}

/// One subjectAltName entry of the kinds the issuer writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum San<'a> {
    /// A dNSName.
    Dns(&'a [u8]),
    /// A uniformResourceIdentifier.
    Uri(&'a [u8]),
    /// An iPAddress: 4 or 16 bytes.
    Ip(std::net::IpAddr),
}

/// Reads a certificate's subjectAltName: its names in order, or none when
/// it has no such extension.
///
/// # Errors
///
/// GeneralNames that do not read, are empty, or hold a name of another
/// kind than these three, or an address of another length.
pub fn sans<'a>(cert: &Cert<'a>) -> Result<Vec<San<'a>>, DerError> {
    let Some(value) = cert.san else {
        return Ok(Vec::new());
    };
    let mut list = only(value, SEQUENCE)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let name = tlv(list)?;
        list = name.rest;
        out.push(match name.tag {
            SAN_DNS => San::Dns(name.content),
            SAN_URI => San::Uri(name.content),
            SAN_IP => match name.content.len() {
                4 => {
                    let a: [u8; 4] = name.content.try_into().map_err(|_| DerError)?;
                    San::Ip(std::net::IpAddr::from(a))
                }
                16 => {
                    let a: [u8; 16] = name.content.try_into().map_err(|_| DerError)?;
                    San::Ip(std::net::IpAddr::from(a))
                }
                _ => return Err(DerError),
            },
            _ => return Err(DerError),
        });
    }
    if out.is_empty() {
        return Err(DerError);
    }
    Ok(out)
}

/// One element: its tag, its content, the whole element, and what follows.
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    whole: &'a [u8],
    rest: &'a [u8],
}

fn tlv(input: &[u8]) -> Result<Tlv<'_>, DerError> {
    let (&tag, after) = input.split_first().ok_or(DerError)?;
    // Multi-byte tags are never needed here.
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
    let used = input.len().checked_sub(rest.len()).ok_or(DerError)?;
    let whole = input.get(..used).ok_or(DerError)?;
    Ok(Tlv {
        tag,
        content,
        whole,
        rest,
    })
}

fn expect(input: &[u8], tag: u8) -> Result<Tlv<'_>, DerError> {
    let t = tlv(input)?;
    if t.tag != tag {
        return Err(DerError);
    }
    Ok(t)
}

fn only(input: &[u8], tag: u8) -> Result<&[u8], DerError> {
    let t = expect(input, tag)?;
    if !t.rest.is_empty() {
        return Err(DerError);
    }
    Ok(t.content)
}

/// Reads a certificate.
///
/// # Errors
///
/// Anything but a version 3 certificate in DER, as the module says.
pub fn parse(der: &[u8]) -> Result<Cert<'_>, DerError> {
    let outer = only(der, SEQUENCE)?;
    let tbs = expect(outer, SEQUENCE)?;
    let alg = expect(tbs.rest, SEQUENCE)?;
    let bits = only(alg.rest, BIT_STRING)?;
    let signature = match bits.split_first() {
        Some((0, sig)) if !sig.is_empty() => sig,
        _ => return Err(DerError),
    };

    let version = expect(tbs.content, VERSION)?;
    if version.content != [INTEGER, 0x01, 0x02] {
        return Err(DerError);
    }
    let serial = expect(version.rest, INTEGER)?;
    if serial.content.is_empty() {
        return Err(DerError);
    }
    let inner_alg = expect(serial.rest, SEQUENCE)?;
    // RFC 5280 4.1.1.2: the two must be the same.
    if inner_alg.content != alg.content {
        return Err(DerError);
    }
    let issuer = expect(inner_alg.rest, SEQUENCE)?;
    let validity = expect(issuer.rest, SEQUENCE)?;
    let not_before = tlv(validity.content)?;
    let not_after = tlv(not_before.rest)?;
    if !not_after.rest.is_empty() {
        return Err(DerError);
    }
    let subject = expect(validity.rest, SEQUENCE)?;
    let spki = expect(subject.rest, SEQUENCE)?;

    let mut cert = Cert {
        serial: serial.content,
        tbs: tbs.whole,
        signature_alg: alg.content,
        signature,
        issuer: issuer.whole,
        subject: subject.whole,
        not_before: time(not_before.tag, not_before.content)?,
        not_after: time(not_after.tag, not_after.content)?,
        spki: spki.whole,
        ekus: None,
        ca: None,
        san: None,
    };
    if spki.rest.is_empty() {
        return Ok(cert);
    }
    // Unique identifiers ([1], [2]) are refused: only extensions may follow.
    let extensions = only(only(spki.rest, EXTENSIONS)?, SEQUENCE)?;
    if extensions.is_empty() {
        return Err(DerError);
    }
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut rest = extensions;
    while !rest.is_empty() {
        let ext = expect(rest, SEQUENCE)?;
        rest = ext.rest;
        let oid = expect(ext.content, OID)?;
        let mut after = oid.rest;
        if after.first() == Some(&BOOLEAN) {
            let critical = expect(after, BOOLEAN)?;
            // DER leaves out a FALSE default.
            if critical.content != [0xff] {
                return Err(DerError);
            }
            after = critical.rest;
        }
        let value = only(after, OCTET_STRING)?;
        if seen.contains(&oid.content) {
            return Err(DerError);
        }
        seen.push(oid.content);
        if oid.content == OID_EKU {
            cert.ekus = Some(ekus(value)?);
        } else if oid.content == OID_BASIC_CONSTRAINTS {
            cert.ca = Some(basic_constraints(value)?);
        } else if oid.content == OID_SAN {
            cert.san = Some(value);
        }
    }
    Ok(cert)
}

fn ekus(value: &[u8]) -> Result<Vec<&[u8]>, DerError> {
    let mut list = only(value, SEQUENCE)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let oid = expect(list, OID)?;
        if oid.content.is_empty() {
            return Err(DerError);
        }
        out.push(oid.content);
        list = oid.rest;
    }
    if out.is_empty() {
        return Err(DerError);
    }
    Ok(out)
}

fn basic_constraints(value: &[u8]) -> Result<bool, DerError> {
    let body = only(value, SEQUENCE)?;
    let mut ca = false;
    let mut rest = body;
    if rest.first() == Some(&BOOLEAN) {
        let b = expect(rest, BOOLEAN)?;
        if b.content != [0xff] {
            return Err(DerError);
        }
        ca = true;
        rest = b.rest;
    }
    if !rest.is_empty() {
        // pathLenConstraint, only on a CA.
        let n = only(rest, INTEGER)?;
        if !ca || n.is_empty() {
            return Err(DerError);
        }
    }
    Ok(ca)
}

/// Reads `UTCTime` (`YYMMDDHHMMSSZ`, 1950 to 2049) or `GeneralizedTime`
/// (`YYYYMMDDHHMMSSZ`) as seconds since the epoch. Times before 1970 are
/// refused.
fn time(tag: u8, content: &[u8]) -> Result<u64, DerError> {
    let (year, rest) = match (tag, content.len()) {
        (UTC_TIME, 13) => {
            let (yy, rest) = content.split_at_checked(2).ok_or(DerError)?;
            let yy = digits(yy)?;
            let year = if yy >= 50 { 1900 } else { 2000 };
            (year_plus(year, yy)?, rest)
        }
        (GENERALIZED_TIME, 15) => {
            let (yyyy, rest) = content.split_at_checked(4).ok_or(DerError)?;
            (digits(yyyy)?, rest)
        }
        _ => return Err(DerError),
    };
    let [m0, m1, d0, d1, h0, h1, n0, n1, s0, s1, b'Z'] = rest else {
        return Err(DerError);
    };
    let month = digits(&[*m0, *m1])?;
    let day = digits(&[*d0, *d1])?;
    let hour = digits(&[*h0, *h1])?;
    let minute = digits(&[*n0, *n1])?;
    let second = digits(&[*s0, *s1])?;
    if year < 1970 || hour > 23 || minute > 59 || second > 59 {
        return Err(DerError);
    }
    let days = days_since_epoch(year, month, day)?;
    let secs = days
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(hour.checked_mul(3600)?))
        .and_then(|s| s.checked_add(minute.checked_mul(60)?))
        .and_then(|s| s.checked_add(second))
        .ok_or(DerError)?;
    Ok(secs)
}

fn year_plus(base: u64, yy: u64) -> Result<u64, DerError> {
    base.checked_add(yy).ok_or(DerError)
}

fn digits(bytes: &[u8]) -> Result<u64, DerError> {
    let mut n: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(DerError);
        }
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(b.checked_sub(b'0')?)))
            .ok_or(DerError)?;
    }
    Ok(n)
}

fn leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_since_epoch(year: u64, month: u64, day: u64) -> Result<u64, DerError> {
    const MONTHS: [u64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let index = usize::try_from(month.checked_sub(1).ok_or(DerError)?).map_err(|_| DerError)?;
    let mut length = *MONTHS.get(index).ok_or(DerError)?;
    if index == 1 && leap(year) {
        length = 29;
    }
    if day == 0 || day > length {
        return Err(DerError);
    }
    let mut days: u64 = 0;
    for y in 1970..year {
        days = days
            .checked_add(if leap(y) { 366 } else { 365 })
            .ok_or(DerError)?;
    }
    for (i, &m) in MONTHS.iter().enumerate().take(index) {
        let m = if i == 1 && leap(year) { 29 } else { m };
        days = days.checked_add(m).ok_or(DerError)?;
    }
    days.checked_add(day.checked_sub(1).ok_or(DerError)?)
        .ok_or(DerError)
}

#[cfg(test)]
mod tests;
