//! The certificate reader on certificates built here, and on every way one
//! can be malformed.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::testcert::{self, HOUR, NOW, Signer, Spec, der};

fn root() -> (Signer, Vec<u8>) {
    let s = Signer::new("root");
    let cert = testcert::sign(&Spec::ca("root", s.spki()), &s);
    (s, cert)
}

#[test]
fn a_ca_reads_with_its_fields() {
    let (s, der) = root();
    let c = parse(&der).unwrap();
    assert_eq!(c.spki, s.spki().as_slice());
    assert_eq!(c.issuer, c.subject);
    assert_eq!(c.ca, Some(true));
    assert_eq!(c.ekus, None);
    assert_eq!(c.not_before, NOW - 24 * HOUR);
    assert_eq!(c.not_after, NOW + 365 * 24 * HOUR);
    assert_eq!(c.signature_alg, ECDSA_WITH_SHA256);
    assert!(der.windows(c.tbs.len()).any(|w| w == c.tbs));
}

#[test]
fn a_leaf_reads_its_ekus_in_order() {
    let (s, _) = root();
    let k = Signer::new("leaf");
    let spec = Spec::leaf("leaf", k.spki(), &[EKU_SERVER, EKU_CLIENT]);
    let c_der = testcert::sign(&spec, &s);
    let c = parse(&c_der).unwrap();
    assert_eq!(c.ekus, Some(vec![EKU_SERVER, EKU_CLIENT]));
    assert_eq!(c.ca, None);
    assert_ne!(c.issuer, c.subject);
}

#[test]
fn times_read_across_both_encodings() {
    for t in [
        0u64,
        951_782_400,   // 2000-02-29
        1_709_164_800, // 2024-02-29
        2_524_607_999, // 2049-12-31T23:59:59
        2_524_608_000, // 2050-01-01, GeneralizedTime
        4_107_542_400, // 2100-03-01
    ] {
        let enc = testcert::time(t);
        let (tag, content) = (enc[0], &enc[2..]);
        assert_eq!(time(tag, content), Ok(t), "{t}");
    }
}

#[test]
fn impossible_times_are_refused() {
    for (tag, s) in [
        (UTC_TIME, "260230000000Z"),     // February 30th
        (UTC_TIME, "250229000000Z"),     // not a leap year
        (UTC_TIME, "261301000000Z"),     // month 13
        (UTC_TIME, "261215240000Z"),     // hour 24
        (UTC_TIME, "261215006000Z"),     // minute 60
        (UTC_TIME, "2612150000000"),     // no Z
        (UTC_TIME, "26121500000Z"),      // short
        (UTC_TIME, "491215000000+0000"), // offset
        (GENERALIZED_TIME, "19691231235959Z"),
        (GENERALIZED_TIME, "2026121500000.Z"),
        (OCTET_STRING, "261215000000Z"),
    ] {
        assert_eq!(time(tag, s.as_bytes()), Err(DerError), "{s}");
    }
    assert_eq!(
        time(GENERALIZED_TIME, b"21000229000000Z"),
        Err(DerError),
        "2100 is not a leap year"
    );
}

#[test]
fn every_truncation_and_trailing_byte_is_refused() {
    let (_, der) = root();
    for n in 0..der.len() {
        assert_eq!(parse(&der[..n]), Err(DerError), "{n}");
    }
    let mut long = der.clone();
    long.push(0);
    assert_eq!(parse(&long), Err(DerError));
}

#[test]
fn single_byte_changes_never_panic() {
    let (_, der) = root();
    for i in 0..der.len() {
        for x in [0x01u8, 0x80, 0xff] {
            let mut d = der.clone();
            d[i] ^= x;
            let _ = parse(&d);
        }
    }
}

#[test]
fn lengths_must_be_shortest() {
    // 0x81 for a length under 128, 0x82 for one under 256.
    assert!(tlv(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_err());
    assert!(tlv(&[0x04, 0x82, 0x00, 0x80]).is_err());
    assert!(tlv(&[0x04, 0x80]).is_err());
    assert!(tlv(&[0x04, 0x83, 0, 0, 1, 0]).is_err());
    assert!(tlv(&[0x1f, 0x01, 0x00]).is_err());
    assert!(tlv(&[0x04, 0x01, 0x07]).is_ok());
}

/// Rebuilds a certificate with one part of its `tbsCertificate` changed;
/// the signature no longer matters to this reader.
fn with_tbs(parts: &[Vec<u8>]) -> Vec<u8> {
    let alg = der(0x30, ECDSA_WITH_SHA256);
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let tbs = der(0x30, &refs.concat());
    der(
        0x30,
        &[tbs.as_slice(), &alg, &der(0x03, &[0, 1, 2])].concat(),
    )
}

fn parts(spki: &[u8], ext: Option<Vec<u8>>) -> Vec<Vec<u8>> {
    let name = der(0x30, &[]);
    let mut v = vec![
        der(0xa0, &der(0x02, &[2])),
        der(0x02, &[1]),
        der(0x30, ECDSA_WITH_SHA256),
        name.clone(),
        der(
            0x30,
            &[testcert::time(NOW), testcert::time(NOW + HOUR)].concat(),
        ),
        name,
        spki.to_vec(),
    ];
    if let Some(e) = ext {
        v.push(der(0xa3, &der(0x30, &e)));
    }
    v
}

fn ext(oid: &[u8], critical: Option<u8>, value: &[u8]) -> Vec<u8> {
    let mut c = der(0x06, oid);
    if let Some(b) = critical {
        c.extend(der(0x01, &[b]));
    }
    c.extend(der(0x04, value));
    der(0x30, &c)
}

#[test]
fn the_shape_of_the_tbs_is_held() {
    let spki = Signer::new("k").spki();
    assert!(parse(&with_tbs(&parts(&spki, None))).is_ok());

    // Version 1 or 2.
    let mut p = parts(&spki, None);
    p[0] = der(0xa0, &der(0x02, &[1]));
    assert!(parse(&with_tbs(&p)).is_err());
    // No version.
    let mut p = parts(&spki, None);
    p.remove(0);
    assert!(parse(&with_tbs(&p)).is_err());
    // Inner algorithm not the outer one.
    let mut p = parts(&spki, None);
    p[2] = der(0x30, &der(0x06, &[0x2a]));
    assert!(parse(&with_tbs(&p)).is_err());
    // A unique identifier.
    let mut p = parts(&spki, None);
    p.push(der(0x81, &[0]));
    assert!(parse(&with_tbs(&p)).is_err());
    // An empty extensions list.
    assert!(parse(&with_tbs(&parts(&spki, Some(vec![])))).is_err());
}

#[test]
fn extensions_are_held_to_der() {
    let spki = Signer::new("k").spki();
    let eku = ext(
        &[0x55, 0x1d, 0x25],
        None,
        &der(0x30, &der(0x06, EKU_CLIENT)),
    );
    let ok = with_tbs(&parts(&spki, Some(eku.clone())));
    assert_eq!(parse(&ok).unwrap().ekus, Some(vec![EKU_CLIENT]));

    // Twice.
    let twice = [eku.clone(), eku.clone()].concat();
    assert!(parse(&with_tbs(&parts(&spki, Some(twice)))).is_err());
    // An explicit FALSE critical flag.
    let falsy = ext(
        &[0x55, 0x1d, 0x25],
        Some(0),
        &der(0x30, &der(0x06, EKU_CLIENT)),
    );
    assert!(parse(&with_tbs(&parts(&spki, Some(falsy)))).is_err());
    // An empty EKU list.
    let empty = ext(&[0x55, 0x1d, 0x25], None, &der(0x30, &[]));
    assert!(parse(&with_tbs(&parts(&spki, Some(empty)))).is_err());
    // basicConstraints: cA FALSE spelled out, a path length on a leaf.
    let spelled = ext(&[0x55, 0x1d, 0x13], None, &der(0x30, &der(0x01, &[0])));
    assert!(parse(&with_tbs(&parts(&spki, Some(spelled)))).is_err());
    let path_len = ext(&[0x55, 0x1d, 0x13], None, &der(0x30, &der(0x02, &[0])));
    assert!(parse(&with_tbs(&parts(&spki, Some(path_len)))).is_err());
    // An empty basicConstraints is a leaf.
    let leaf = ext(&[0x55, 0x1d, 0x13], None, &der(0x30, &[]));
    let c = with_tbs(&parts(&spki, Some(leaf)));
    assert_eq!(parse(&c).unwrap().ca, Some(false));
    // A CA with a path length.
    let ca = ext(
        &[0x55, 0x1d, 0x13],
        Some(0xff),
        &der(0x30, &[der(0x01, &[0xff]), der(0x02, &[0])].concat()),
    );
    let c = with_tbs(&parts(&spki, Some(ca)));
    assert_eq!(parse(&c).unwrap().ca, Some(true));
    // An unknown extension is read past.
    let other = ext(&[0x55, 0x1d, 0x0e], None, &der(0x04, &[1, 2, 3]));
    assert!(parse(&with_tbs(&parts(&spki, Some(other)))).is_ok());
}

#[test]
fn sans_read_dns_uri_and_ip_and_nothing_else() {
    let spki = Signer::new("k").spki();
    let names = [
        der(0x82, b"core-a"),
        der(0x86, b"felix:principal:raft-member:lab:2"),
        der(0x87, &[10, 0, 0, 11]),
        der(0x87, &[0xfd; 16]),
    ]
    .concat();
    let san = ext(&[0x55, 0x1d, 0x11], None, &der(0x30, &names));
    let c = with_tbs(&parts(&spki, Some(san)));
    let cert = parse(&c).unwrap();
    assert_eq!(
        sans(&cert).unwrap(),
        vec![
            San::Dns(b"core-a"),
            San::Uri(b"felix:principal:raft-member:lab:2"),
            San::Ip("10.0.0.11".parse().unwrap()),
            San::Ip(std::net::IpAddr::from([0xfd; 16])),
        ]
    );
    // No extension: no names.
    let none = with_tbs(&parts(&spki, None));
    assert_eq!(sans(&parse(&none).unwrap()).unwrap(), vec![]);
    // An address of another length, another kind of name, an empty list.
    for bad in [der(0x87, &[10, 0, 0]), der(0x81, b"a@b"), Vec::new()] {
        let san = ext(&[0x55, 0x1d, 0x11], None, &der(0x30, &bad));
        let c = with_tbs(&parts(&spki, Some(san)));
        assert!(sans(&parse(&c).unwrap()).is_err());
    }
}
