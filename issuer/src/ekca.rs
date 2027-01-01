//! Endorsement Key (EK) certificate and EK CA verification (attested-join.md,
//! #268): checks that a TPM's NV EK certificate binds to the EK public area
//! sent in Endorse and, when trusted EK CA roots are configured (such as a
//! CI/test-only EK CA or manufacturer CAs), chains to one of them.

use std::fmt;

use ninelives_join::der::{self, ECDSA_WITH_SHA256};
use ninelives_join::keys::SPKI_PREFIX;
use ninelives_join::pem;
use ninelives_join::tpm::{Key, Public};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, UnparsedPublicKey,
};

/// `ecdsa-with-SHA384`, 1.2.840.10045.4.3.3.
const ECDSA_WITH_SHA384: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
/// `sha256WithRSAEncryption`, 1.2.840.113549.1.1.11, with NULL parameters.
const RSA_WITH_SHA256_NULL: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];
/// `sha256WithRSAEncryption` without NULL parameters.
const RSA_WITH_SHA256_BARE: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
];
/// `sha384WithRSAEncryption`, 1.2.840.113549.1.1.12, with NULL parameters.
const RSA_WITH_SHA384_NULL: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00,
];
/// `sha384WithRSAEncryption` without NULL parameters.
const RSA_WITH_SHA384_BARE: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
];
/// `rsaEncryption` OID, 1.2.840.113549.1.1.1.
const OID_RSA_ENCRYPTION: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
];
/// SubjectPublicKeyInfo prefix for an uncompressed P-384 key.
const SPKI_P384_PREFIX: &[u8] = &[
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// Why an EK certificate or EK CA bundle was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EkCertError {
    /// The certificate or PEM bundle could not be parsed.
    Malformed,
    /// The EK certificate has `basicConstraints.cA = true`.
    IsCa,
    /// The EK certificate is not valid at the issuer's clock time.
    Expired,
    /// The EK certificate's public key does not match the EK `TPMT_PUBLIC`.
    KeyMismatch,
    /// The EK certificate does not chain to any configured trusted EK CA.
    Untrusted,
}

impl fmt::Display for EkCertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the EK certificate does not parse",
            Self::IsCa => "the EK certificate is a CA certificate",
            Self::Expired => "the EK certificate is outside its validity window",
            Self::KeyMismatch => "the EK certificate's public key does not match the EK",
            Self::Untrusted => "the EK certificate does not chain to any trusted EK CA",
        })
    }
}

impl std::error::Error for EkCertError {}

/// Loads one or more PEM `CERTIFICATE` blocks (accepting LF or CRLF line
/// endings) and checks that each parses as a DER v3 CA certificate.
///
/// # Errors
///
/// [`EkCertError::Malformed`] if no certificates are present or any block does
/// not decode as a DER v3 CA certificate.
pub fn load_pem_roots(pem_bytes: &[u8]) -> Result<Vec<Vec<u8>>, EkCertError> {
    // Normalize CRLF -> LF so PEM written on any tool/OS loads cleanly.
    let normalized: Vec<u8> = pem_bytes.iter().copied().filter(|&b| b != b'\r').collect();
    let certs = pem::decode_all(pem::CERTIFICATE, &normalized).ok_or(EkCertError::Malformed)?;
    for cert in &certs {
        let parsed = der::parse(cert).map_err(|_| EkCertError::Malformed)?;
        if parsed.ca != Some(true) {
            return Err(EkCertError::Malformed);
        }
    }
    Ok(certs)
}

/// Checks that `ek_cert_der` is a well-formed non-CA X.509 certificate whose
/// SubjectPublicKeyInfo matches `ek` (ECC P-256 or RSA 2048).
///
/// # Errors
///
/// See [`EkCertError`].
pub fn verify_key_match(ek: &Public, ek_cert_der: &[u8]) -> Result<(), EkCertError> {
    let cert = der::parse(ek_cert_der).map_err(|_| EkCertError::Malformed)?;
    if cert.ca == Some(true) {
        return Err(EkCertError::IsCa);
    }
    if !spki_matches_ek(cert.spki, ek) {
        return Err(EkCertError::KeyMismatch);
    }
    Ok(())
}

/// Verifies `ek_cert_der` against `ek`, the configured trusted EK CA roots
/// `cas` (DER), and `now_secs` (Unix timestamp in seconds).
///
/// Checks:
/// 1. Valid DER v3 certificate, not a CA (`cA != true`).
/// 2. Valid at `now_secs` (`not_before <= now_secs <= not_after`).
/// 3. Public key matches `ek` (`TPMT_PUBLIC`, ECC P-256 or RSA 2048).
/// 4. Chains to a valid CA root in `cas` whose subject equals `cert.issuer`
///    and whose key verifies `cert.signature` over `cert.tbs`.
///
/// # Errors
///
/// See [`EkCertError`].
pub fn verify(
    ek: &Public,
    ek_cert_der: &[u8],
    cas: &[Vec<u8>],
    now_secs: u64,
) -> Result<(), EkCertError> {
    let cert = der::parse(ek_cert_der).map_err(|_| EkCertError::Malformed)?;
    if cert.ca == Some(true) {
        return Err(EkCertError::IsCa);
    }
    if now_secs < cert.not_before || now_secs > cert.not_after {
        return Err(EkCertError::Expired);
    }
    if !spki_matches_ek(cert.spki, ek) {
        return Err(EkCertError::KeyMismatch);
    }
    for ca_der in cas {
        let Ok(ca) = der::parse(ca_der) else {
            continue;
        };
        if ca.ca != Some(true) || now_secs < ca.not_before || now_secs > ca.not_after {
            continue;
        }
        if cert.issuer != ca.subject {
            continue;
        }
        if verify_signature(ca.spki, cert.signature_alg, cert.tbs, cert.signature) {
            return Ok(());
        }
    }
    Err(EkCertError::Untrusted)
}

/// Checks whether an X.509 `SubjectPublicKeyInfo` matches a TPM `Public` EK.
fn spki_matches_ek(spki: &[u8], ek: &Public) -> bool {
    match &ek.key {
        Key::Ecc { .. } => {
            let Some(point) = ek.p256_point() else {
                return false;
            };
            spki.strip_prefix(SPKI_PREFIX.as_slice())
                .is_some_and(|rest| rest == point.as_slice())
        }
        Key::Rsa {
            exponent, modulus, ..
        } => {
            let Some(rsa_der) = extract_rsa_public_key_der(spki) else {
                return false;
            };
            let Some((cert_n, cert_e)) = parse_rsa_public_key(rsa_der) else {
                return false;
            };
            let ek_e = if *exponent == 0 { 65_537 } else { *exponent };
            let ek_n = strip_leading_zeros(modulus);
            cert_n == ek_n && cert_e == u64::from(ek_e)
        }
    }
}

/// Verifies `signature` over `tbs` using `ca_spki` and `signature_alg`.
fn verify_signature(ca_spki: &[u8], signature_alg: &[u8], tbs: &[u8], signature: &[u8]) -> bool {
    if signature_alg == ECDSA_WITH_SHA256 {
        let Some(point) = ca_spki.strip_prefix(SPKI_PREFIX.as_slice()) else {
            return false;
        };
        return UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(tbs, signature)
            .is_ok();
    }
    if signature_alg == ECDSA_WITH_SHA384 {
        let Some(point) = ca_spki.strip_prefix(SPKI_P384_PREFIX) else {
            return false;
        };
        return UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, point)
            .verify(tbs, signature)
            .is_ok();
    }
    if signature_alg == RSA_WITH_SHA256_NULL || signature_alg == RSA_WITH_SHA256_BARE {
        let Some(rsa_der) = extract_rsa_public_key_der(ca_spki) else {
            return false;
        };
        return UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, rsa_der)
            .verify(tbs, signature)
            .is_ok();
    }
    if signature_alg == RSA_WITH_SHA384_NULL || signature_alg == RSA_WITH_SHA384_BARE {
        let Some(rsa_der) = extract_rsa_public_key_der(ca_spki) else {
            return false;
        };
        return UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA384, rsa_der)
            .verify(tbs, signature)
            .is_ok();
    }
    false
}

/// Extracts the inner DER `RSAPublicKey` (`SEQUENCE { INTEGER n, INTEGER e }`)
/// from an RSA `SubjectPublicKeyInfo`.
fn extract_rsa_public_key_der(spki: &[u8]) -> Option<&[u8]> {
    let (tag, body, rest) = read_tlv(spki)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (alg_tag, alg_body, after_alg) = read_tlv(body)?;
    if alg_tag != 0x30 {
        return None;
    }
    // AlgorithmIdentifier must be rsaEncryption with NULL (or absent) params.
    let alg_tail = alg_body.strip_prefix(OID_RSA_ENCRYPTION)?;
    if !alg_tail.is_empty() && alg_tail != [0x05, 0x00] {
        return None;
    }
    let (bits_tag, bits_body, after_bits) = read_tlv(after_alg)?;
    if bits_tag != 0x03 || !after_bits.is_empty() {
        return None;
    }
    let (&unused, key_der) = bits_body.split_first()?;
    if unused != 0 {
        return None;
    }
    Some(key_der)
}

/// Parses `SEQUENCE { INTEGER modulus, INTEGER exponent }` and returns
/// `(modulus_without_leading_zeros, exponent)`.
pub(crate) fn parse_rsa_public_key(rsa_der: &[u8]) -> Option<(&[u8], u64)> {
    let (tag, body, rest) = read_tlv(rsa_der)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (n_tag, n_body, after_n) = read_tlv(body)?;
    let (e_tag, e_body, after_e) = read_tlv(after_n)?;
    if n_tag != 0x02 || e_tag != 0x02 || !after_e.is_empty() {
        return None;
    }
    // Positive DER integers cannot have the high bit set without a leading 0x00.
    let n = positive_der_int(n_body)?;
    let e_bytes = positive_der_int(e_body)?;
    if e_bytes.len() > 8 {
        return None;
    }
    let mut exp = 0u64;
    for &b in e_bytes {
        exp = exp.wrapping_shl(8) | u64::from(b);
    }
    Some((strip_leading_zeros(n), exp))
}

fn positive_der_int(bytes: &[u8]) -> Option<&[u8]> {
    let (&first, rest) = bytes.split_first()?;
    if first & 0x80 != 0 {
        return None;
    }
    if first == 0 {
        let (&second, _) = rest.split_first()?;
        if second & 0x80 == 0 {
            return None;
        }
        Some(rest)
    } else {
        Some(bytes)
    }
}

fn strip_leading_zeros(mut bytes: &[u8]) -> &[u8] {
    while let Some((&0, rest)) = bytes.split_first() {
        bytes = rest;
    }
    bytes
}

fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, after) = input.split_first()?;
    let (&first, after) = after.split_first()?;
    let (len, after) = match first {
        0..=0x7f => (usize::from(first), after),
        0x81 => {
            let (&n, after) = after.split_first()?;
            if n < 0x80 {
                return None;
            }
            (usize::from(n), after)
        }
        0x82 => {
            let (n, after) = after.split_first_chunk::<2>()?;
            let n = u16::from_be_bytes(*n);
            if n < 0x100 {
                return None;
            }
            (usize::from(n), after)
        }
        _ => return None,
    };
    let (content, rest) = after.split_at_checked(len)?;
    Some((tag, content, rest))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

    use super::*;
    use crate::cert::{BASIC_CONSTRAINTS_LEAF, OID_BASIC_CONSTRAINTS, OID_CN, extension};
    use crate::der as cert_der;
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
    };

    const EK_ECC: &[u8] = include_bytes!("../../join/src/tpm/vectors/ek.pub");
    const EK_RSA: &[u8] = include_bytes!("../../join/src/tpm/vectors/ekrsa.pub");
    const RSA_KEY_PKCS8: &[u8] = include_bytes!("vectors/idtoken-rsa-2048.der");
    const NOW: u64 = 1_770_000_000;

    fn cn_name(cn: &str) -> Vec<u8> {
        let attr = cert_der::tlv(
            cert_der::SEQUENCE,
            &[
                cert_der::tlv(cert_der::OID, OID_CN).unwrap(),
                cert_der::tlv(cert_der::UTF8_STRING, cn.as_bytes()).unwrap(),
            ]
            .concat(),
        )
        .unwrap();
        cert_der::tlv(
            cert_der::SEQUENCE,
            &cert_der::tlv(cert_der::SET, &attr).unwrap(),
        )
        .unwrap()
    }

    fn sign_cert_p256(
        ca_pair: &EcdsaKeyPair,
        issuer: &str,
        subject: &str,
        spki: &[u8],
        is_ca: bool,
        not_before: u64,
        not_after: u64,
    ) -> Vec<u8> {
        let alg = cert_der::tlv(cert_der::SEQUENCE, ECDSA_WITH_SHA256).unwrap();
        let bc = if is_ca {
            cert_der::tlv(
                cert_der::SEQUENCE,
                &cert_der::tlv(cert_der::BOOLEAN, &[0xff]).unwrap(),
            )
            .unwrap()
        } else {
            BASIC_CONSTRAINTS_LEAF.to_vec()
        };
        let exts = cert_der::tlv(
            cert_der::EXTENSIONS,
            &cert_der::tlv(
                cert_der::SEQUENCE,
                &extension(OID_BASIC_CONSTRAINTS, true, &bc).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let tbs = cert_der::tlv(
            cert_der::SEQUENCE,
            &[
                cert_der::tlv(
                    cert_der::VERSION,
                    &cert_der::tlv(cert_der::INTEGER, &[2]).unwrap(),
                )
                .unwrap(),
                cert_der::tlv(cert_der::INTEGER, &[1]).unwrap(),
                alg.clone(),
                cn_name(issuer),
                cert_der::tlv(
                    cert_der::SEQUENCE,
                    &[
                        cert_der::time(not_before).unwrap(),
                        cert_der::time(not_after).unwrap(),
                    ]
                    .concat(),
                )
                .unwrap(),
                cn_name(subject),
                spki.to_vec(),
                exts,
            ]
            .concat(),
        )
        .unwrap();
        let sig = ca_pair.sign(&SystemRandom::new(), &tbs).unwrap();
        cert_der::tlv(
            cert_der::SEQUENCE,
            &[
                tbs,
                alg,
                cert_der::tlv(cert_der::BIT_STRING, &[&[0][..], sig.as_ref()].concat()).unwrap(),
            ]
            .concat(),
        )
        .unwrap()
    }

    fn rsa_spki(modulus: &[u8], exponent: u32) -> Vec<u8> {
        let mut n_der = Vec::new();
        if modulus.first().is_some_and(|&b| b & 0x80 != 0) {
            n_der.push(0);
        }
        n_der.extend_from_slice(modulus);
        let e_raw = exponent.to_be_bytes();
        let e_trimmed = strip_leading_zeros(&e_raw);
        let rsa_pub = cert_der::tlv(
            cert_der::SEQUENCE,
            &[
                cert_der::tlv(cert_der::INTEGER, &n_der).unwrap(),
                cert_der::tlv(cert_der::INTEGER, e_trimmed).unwrap(),
            ]
            .concat(),
        )
        .unwrap();
        let alg = cert_der::tlv(
            cert_der::SEQUENCE,
            &[OID_RSA_ENCRYPTION, &[0x05, 0x00]].concat(),
        )
        .unwrap();
        cert_der::tlv(
            cert_der::SEQUENCE,
            &[
                alg,
                cert_der::tlv(cert_der::BIT_STRING, &[&[0][..], &rsa_pub].concat()).unwrap(),
            ]
            .concat(),
        )
        .unwrap()
    }

    fn sign_cert_rsa(
        ca_pair: &RsaKeyPair,
        issuer: &str,
        subject: &str,
        spki: &[u8],
        is_ca: bool,
        not_before: u64,
        not_after: u64,
    ) -> Vec<u8> {
        let alg = cert_der::tlv(cert_der::SEQUENCE, RSA_WITH_SHA256_NULL).unwrap();
        let bc = if is_ca {
            cert_der::tlv(
                cert_der::SEQUENCE,
                &cert_der::tlv(cert_der::BOOLEAN, &[0xff]).unwrap(),
            )
            .unwrap()
        } else {
            BASIC_CONSTRAINTS_LEAF.to_vec()
        };
        let exts = cert_der::tlv(
            cert_der::EXTENSIONS,
            &cert_der::tlv(
                cert_der::SEQUENCE,
                &extension(OID_BASIC_CONSTRAINTS, true, &bc).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let tbs = cert_der::tlv(
            cert_der::SEQUENCE,
            &[
                cert_der::tlv(
                    cert_der::VERSION,
                    &cert_der::tlv(cert_der::INTEGER, &[2]).unwrap(),
                )
                .unwrap(),
                cert_der::tlv(cert_der::INTEGER, &[2]).unwrap(),
                alg.clone(),
                cn_name(issuer),
                cert_der::tlv(
                    cert_der::SEQUENCE,
                    &[
                        cert_der::time(not_before).unwrap(),
                        cert_der::time(not_after).unwrap(),
                    ]
                    .concat(),
                )
                .unwrap(),
                cn_name(subject),
                spki.to_vec(),
                exts,
            ]
            .concat(),
        )
        .unwrap();
        let mut sig = vec![0u8; ca_pair.public().modulus_len()];
        ca_pair
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), &tbs, &mut sig)
            .unwrap();
        cert_der::tlv(
            cert_der::SEQUENCE,
            &[
                tbs,
                alg,
                cert_der::tlv(cert_der::BIT_STRING, &[&[0][..], &sig].concat()).unwrap(),
            ]
            .concat(),
        )
        .unwrap()
    }

    #[test]
    fn ecc_ek_cert_verifies_against_p256_ek_ca_and_rejects_mismatches() {
        let rng = SystemRandom::new();
        let ca_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ca_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_doc.as_ref(), &rng)
                .unwrap();
        let ca_spki = [SPKI_PREFIX.as_slice(), ca_pair.public_key().as_ref()].concat();
        let ca_cert = sign_cert_p256(
            &ca_pair,
            "NineLives CI Test EK CA",
            "NineLives CI Test EK CA",
            &ca_spki,
            true,
            NOW - 3600,
            NOW + 86_400,
        );

        let ek = Public::parse_sized(EK_ECC).unwrap();
        let ek_spki = [SPKI_PREFIX.as_slice(), &ek.p256_point().unwrap()].concat();
        let ek_cert = sign_cert_p256(
            &ca_pair,
            "NineLives CI Test EK CA",
            "vTPM EK",
            &ek_spki,
            false,
            NOW - 60,
            NOW + 3600,
        );

        assert_eq!(
            verify(&ek, &ek_cert, std::slice::from_ref(&ca_cert), NOW),
            Ok(())
        );
        assert_eq!(verify_key_match(&ek, &ek_cert), Ok(()));

        // PEM loading round-trip (with CRLF tolerance).
        let mut pem_buf = Vec::new();
        pem::push(&mut pem_buf, pem::CERTIFICATE, &ca_cert);
        let crlf: Vec<u8> = pem_buf
            .iter()
            .flat_map(|&b| {
                if b == b'\n' {
                    vec![b'\r', b'\n']
                } else {
                    vec![b]
                }
            })
            .collect();
        assert_eq!(load_pem_roots(&crlf), Ok(vec![ca_cert.clone()]));
        // Non-CA cert rejected as root.
        let mut leaf_pem = Vec::new();
        pem::push(&mut leaf_pem, pem::CERTIFICATE, &ek_cert);
        assert_eq!(load_pem_roots(&leaf_pem), Err(EkCertError::Malformed));

        // Expired certificate rejected.
        assert_eq!(
            verify(&ek, &ek_cert, std::slice::from_ref(&ca_cert), NOW + 7200),
            Err(EkCertError::Expired)
        );

        // Wrong EK public key rejected.
        let wrong_ek = Public::parse_sized(EK_RSA).unwrap();
        assert_eq!(
            verify(&wrong_ek, &ek_cert, std::slice::from_ref(&ca_cert), NOW),
            Err(EkCertError::KeyMismatch)
        );

        // Untrusted CA rejected.
        let other_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let other_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, other_doc.as_ref(), &rng)
                .unwrap();
        let other_spki = [SPKI_PREFIX.as_slice(), other_pair.public_key().as_ref()].concat();
        let other_ca = sign_cert_p256(
            &other_pair,
            "Other EK CA",
            "Other EK CA",
            &other_spki,
            true,
            NOW - 3600,
            NOW + 86_400,
        );
        assert_eq!(
            verify(&ek, &ek_cert, &[other_ca], NOW),
            Err(EkCertError::Untrusted)
        );

        // EK cert with cA=true rejected.
        let ca_ek_cert = sign_cert_p256(
            &ca_pair,
            "NineLives CI Test EK CA",
            "vTPM EK",
            &ek_spki,
            true,
            NOW - 60,
            NOW + 3600,
        );
        assert_eq!(
            verify(&ek, &ca_ek_cert, &[ca_cert], NOW),
            Err(EkCertError::IsCa)
        );
    }

    #[test]
    fn rsa_ek_cert_verifies_against_rsa_ek_ca() {
        let ca_pair = RsaKeyPair::from_der(RSA_KEY_PKCS8).unwrap();
        let (ca_n, ca_e) = parse_rsa_public_key(ca_pair.public_key().as_ref()).unwrap();
        let ca_spki = rsa_spki(ca_n, u32::try_from(ca_e).unwrap());
        let ca_cert = sign_cert_rsa(
            &ca_pair,
            "swtpm-localca RSA EK CA",
            "swtpm-localca RSA EK CA",
            &ca_spki,
            true,
            NOW - 3600,
            NOW + 86_400,
        );

        let ek = Public::parse_sized(EK_RSA).unwrap();
        let Key::Rsa { modulus, .. } = &ek.key else {
            panic!("not RSA");
        };
        let ek_cert = sign_cert_rsa(
            &ca_pair,
            "swtpm-localca RSA EK CA",
            "vTPM RSA EK",
            &rsa_spki(modulus, 65_537),
            false,
            NOW - 60,
            NOW + 3600,
        );

        assert_eq!(
            verify(&ek, &ek_cert, std::slice::from_ref(&ca_cert), NOW),
            Ok(())
        );
        // Tampered signature fails.
        let mut tampered = ek_cert;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            verify(&ek, &tampered, &[ca_cert], NOW),
            Err(EkCertError::Untrusted)
        );
    }
}
