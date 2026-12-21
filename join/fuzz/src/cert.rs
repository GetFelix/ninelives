//! The join's certificate reader, `der`, against two other parsers.
//!
//! The join checks a certificate's chain with webpki and reads the fields it
//! decides on with `der`. If the two saw different fields in the same bytes,
//! the checks would be about different certificates. webpki gives back only
//! the names and the key, so x509-cert, which shares no code with either, is
//! compared on the rest.
//!
//! One parser refusing what another accepts is not a finding: `der` refuses
//! much that is legal, and leaves what it does not read to webpki.

use ninelives_join::der::{self, Cert};
use rustls_pki_types::CertificateDer;
use webpki::EndEntityCert;
use x509_cert::Certificate;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage};
use x509_cert::name::Name;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::peak;

/// Room for the reader's small lists.
const SLACK: usize = 1024;
/// How many bytes the reader may hold for each byte of the certificate. It
/// only borrows: an extended key usage of 3 bytes or more, or an extension of
/// 6, costs a 16-byte slice in a list that may have twice the room it needs.
const PER_BYTE: usize = 12;
/// 9999-12-31T23:59:59Z, the last time a certificate can hold.
const LAST_TIME: u64 = 253_402_300_799;

/// Which parsers accepted the bytes. Neither other parser is asked when the
/// join's refuses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accepted {
    /// The join's.
    pub join: bool,
    /// webpki, which checks the chain.
    pub webpki: bool,
    /// x509-cert, the extensions `der` reads included.
    pub x509_cert: bool,
}

/// Reads `data` as a certificate.
///
/// # Panics
///
/// The reader panics, holds too much memory, or reads a field differently
/// from a parser that also accepts the certificate.
pub fn check(data: &[u8]) -> Accepted {
    let (parsed, held) = peak(|| der::parse(data));
    let bound = data.len() * PER_BYTE + SLACK;
    assert!(held <= bound, "reading held {held} bytes, over {bound}");
    let Ok(cert) = parsed else {
        return Accepted::default();
    };
    assert!(cert.not_before <= LAST_TIME && cert.not_after <= LAST_TIME);
    Accepted {
        join: true,
        webpki: agrees_with_webpki(data, &cert),
        x509_cert: agrees_with_x509_cert(data, &cert).is_some(),
    }
}

/// False if webpki refuses the certificate.
fn agrees_with_webpki(data: &[u8], cert: &Cert<'_>) -> bool {
    let der = CertificateDer::from(data);
    let Ok(theirs) = EndEntityCert::try_from(&der) else {
        return false;
    };
    assert_eq!(content(cert.issuer), theirs.issuer(), "issuer");
    assert_eq!(content(cert.subject), theirs.subject(), "subject");
    assert_eq!(
        cert.spki,
        theirs.subject_public_key_info().as_ref(),
        "public key"
    );
    true
}

/// A SEQUENCE without its tag and length. `der` checked both.
fn content(whole: &[u8]) -> &[u8] {
    let header = match whole[1] {
        0x81 => 3,
        0x82 => 4,
        _ => 2,
    };
    &whole[header..]
}

/// `None` if x509-cert refuses the certificate, or one of the two extensions
/// `der` reads, which it decodes only when asked.
fn agrees_with_x509_cert(data: &[u8], cert: &Cert<'_>) -> Option<()> {
    let theirs = Certificate::from_der(data).ok()?;
    let tbs = theirs.tbs_certificate();

    // Each slice, read on its own, is the value the whole certificate has.
    assert_eq!(
        x509_cert::TbsCertificate::from_der(cert.tbs).as_ref(),
        Ok(tbs),
        "tbsCertificate"
    );
    assert_eq!(
        Name::from_der(cert.issuer).as_ref(),
        Ok(tbs.issuer()),
        "issuer"
    );
    assert_eq!(
        Name::from_der(cert.subject).as_ref(),
        Ok(tbs.subject()),
        "subject"
    );
    assert_eq!(
        SubjectPublicKeyInfoOwned::from_der(cert.spki).as_ref(),
        Ok(tbs.subject_public_key_info()),
        "public key"
    );
    let algorithm = [&header(cert.signature_alg.len())[..], cert.signature_alg].concat();
    assert_eq!(
        AlgorithmIdentifierOwned::from_der(&algorithm).as_ref(),
        Ok(theirs.signature_algorithm()),
        "signature algorithm"
    );
    assert_eq!(cert.signature, theirs.signature().raw_bytes(), "signature");

    let validity = tbs.validity();
    assert_eq!(
        cert.not_before,
        validity.not_before.to_unix_duration().as_secs(),
        "notBefore"
    );
    assert_eq!(
        cert.not_after,
        validity.not_after.to_unix_duration().as_secs(),
        "notAfter"
    );

    // Last, so a certificate with an extension x509-cert refuses still has
    // its other fields compared.
    let ekus = tbs.get_extension::<ExtendedKeyUsage>().ok()?;
    let constraints = tbs.get_extension::<BasicConstraints>().ok()?;
    let ekus = ekus.as_ref().map(|(_, usage)| {
        usage
            .0
            .iter()
            .map(|oid| oid.as_bytes())
            .collect::<Vec<&[u8]>>()
    });
    assert_eq!(cert.ekus, ekus, "extended key usages");
    assert_eq!(cert.ca, constraints.map(|(_, c)| c.ca), "cA");
    Some(())
}

/// A SEQUENCE's tag and length.
fn header(length: usize) -> Vec<u8> {
    let [high, low] = u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes();
    match length {
        0..=0x7f => vec![0x30, low],
        0x80..=0xff => vec![0x30, 0x81, low],
        _ => vec![0x30, 0x82, high, low],
    }
}
