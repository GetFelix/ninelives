//! Test-only X.509 certificates, built in DER by hand and signed with ring,
//! so the answer's checks can be tried on good chains and on each way a
//! chain can be wrong.
#![allow(clippy::arithmetic_side_effects)]

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

use crate::der::ECDSA_WITH_SHA256;
use crate::keys::SPKI_PREFIX;

pub(crate) const HOUR: u64 = 3600;
/// 2026-12-15T00:00:00Z.
pub(crate) const NOW: u64 = 1_765_756_800;

/// DER: a tag, its length and its content.
pub(crate) fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

fn name(cn: &str) -> Vec<u8> {
    let atv = seq(&[&der(0x06, &[0x55, 0x04, 0x03]), &der(0x0c, cn.as_bytes())]);
    seq(&[&der(0x31, &atv)])
}

/// A time as UTCTime before 2050, GeneralizedTime after, as RFC 5280 asks.
pub(crate) fn time(unix: u64) -> Vec<u8> {
    let days = unix / 86_400;
    let rest = unix % 86_400;
    let (y, m, d) = civil(days);
    let hms = format!(
        "{:02}{:02}{:02}{:02}{:02}Z",
        m,
        d,
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    );
    if y < 2050 {
        der(0x17, format!("{:02}{hms}", y % 100).as_bytes())
    } else {
        der(0x18, format!("{y:04}{hms}").as_bytes())
    }
}

/// Days since the epoch to (year, month, day), Howard Hinnant's algorithm.
fn civil(days: u64) -> (u64, u64, u64) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u64, m as u64, d as u64)
}

/// A key and its name, able to sign certificates.
pub(crate) struct Signer {
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
    pub(crate) name: String,
}

impl Signer {
    pub(crate) fn new(name: &str) -> Self {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng).unwrap();
        Self {
            pair,
            pkcs8: doc.as_ref().to_vec(),
            name: name.to_owned(),
        }
    }

    /// A signer over an existing PKCS#8 key.
    pub(crate) fn from_pkcs8(name: &str, pkcs8: &[u8]) -> Self {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng).unwrap();
        Self {
            pair,
            pkcs8: pkcs8.to_vec(),
            name: name.to_owned(),
        }
    }

    /// The private key as PKCS#8, for a test TLS server.
    pub(crate) fn pkcs8(&self) -> Vec<u8> {
        self.pkcs8.clone()
    }

    pub(crate) fn spki(&self) -> Vec<u8> {
        let mut out = SPKI_PREFIX.to_vec();
        out.extend_from_slice(self.pair.public_key().as_ref());
        out
    }
}

/// What goes in one certificate.
#[derive(Clone)]
pub(crate) struct Spec {
    pub(crate) subject: String,
    pub(crate) spki: Vec<u8>,
    pub(crate) not_before: u64,
    pub(crate) not_after: u64,
    pub(crate) ca: bool,
    pub(crate) ekus: Option<Vec<&'static [u8]>>,
    pub(crate) serial: u8,
    /// A 16-byte serial in place of `serial`, as the issuer writes them.
    pub(crate) long_serial: Option<[u8; 16]>,
    /// A subjectAltName dNSName, for a TLS server's leaf.
    pub(crate) dns: Option<String>,
    /// A subjectAltName iPAddress (IPv4), beside or instead of `dns`.
    pub(crate) ip: Option<[u8; 4]>,
}

impl Spec {
    pub(crate) fn ca(subject: &str, spki: Vec<u8>) -> Self {
        Self {
            subject: subject.to_owned(),
            spki,
            not_before: NOW - 24 * HOUR,
            not_after: NOW + 365 * 24 * HOUR,
            ca: true,
            ekus: None,
            serial: 1,
            long_serial: None,
            dns: None,
            ip: None,
        }
    }

    pub(crate) fn leaf(subject: &str, spki: Vec<u8>, ekus: &[&'static [u8]]) -> Self {
        Self {
            subject: subject.to_owned(),
            spki,
            not_before: NOW - 5 * 60,
            not_after: NOW + 24 * HOUR - 5 * 60,
            ca: false,
            ekus: Some(ekus.to_vec()),
            serial: 2,
            long_serial: None,
            dns: None,
            ip: None,
        }
    }
}

/// Signs `spec` as `issuer`.
pub(crate) fn sign(spec: &Spec, issuer: &Signer) -> Vec<u8> {
    let alg = der(0x30, ECDSA_WITH_SHA256);
    let mut exts = Vec::new();
    if spec.ca {
        // basicConstraints, critical, cA TRUE; keyUsage keyCertSign, cRLSign.
        exts.push(seq(&[
            &der(0x06, &[0x55, 0x1d, 0x13]),
            &der(0x01, &[0xff]),
            &der(0x04, &seq(&[&der(0x01, &[0xff])])),
        ]));
        exts.push(seq(&[
            &der(0x06, &[0x55, 0x1d, 0x0f]),
            &der(0x01, &[0xff]),
            &der(0x04, &der(0x03, &[0x01, 0x06])),
        ]));
    } else {
        // keyUsage digitalSignature.
        exts.push(seq(&[
            &der(0x06, &[0x55, 0x1d, 0x0f]),
            &der(0x01, &[0xff]),
            &der(0x04, &der(0x03, &[0x07, 0x80])),
        ]));
    }
    if let Some(ekus) = &spec.ekus {
        let list: Vec<Vec<u8>> = ekus.iter().map(|e| der(0x06, e)).collect();
        let list: Vec<&[u8]> = list.iter().map(Vec::as_slice).collect();
        exts.push(seq(&[
            &der(0x06, &[0x55, 0x1d, 0x25]),
            &der(0x04, &seq(&list)),
        ]));
    }
    let mut names = Vec::new();
    if let Some(dns) = &spec.dns {
        names.push(der(0x82, dns.as_bytes()));
    }
    if let Some(ip) = &spec.ip {
        names.push(der(0x87, ip));
    }
    if !names.is_empty() {
        let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        exts.push(seq(&[
            &der(0x06, &[0x55, 0x1d, 0x11]),
            &der(0x04, &seq(&names)),
        ]));
    }
    let exts: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = seq(&[
        &der(0xa0, &der(0x02, &[0x02])),
        &der(
            0x02,
            &spec
                .long_serial
                .map_or_else(|| vec![spec.serial], |s| s.to_vec()),
        ),
        &alg,
        &name(&issuer.name),
        &seq(&[&time(spec.not_before), &time(spec.not_after)]),
        &name(&spec.subject),
        &spec.spki,
        &der(0xa3, &seq(&exts)),
    ]);
    let sig = issuer.pair.sign(&SystemRandom::new(), &tbs).unwrap();
    let mut bits = vec![0];
    bits.extend_from_slice(sig.as_ref());
    seq(&[&tbs, &alg, &der(0x03, &bits)])
}
