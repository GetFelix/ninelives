//! The one certificate `nl-people` signs (sign-in.md, "The flow", step 3,
//! and "Operators' certificates"): a client certificate under the People
//! intermediate with no CN or DNS name, one URI `felix:principal:<id>`,
//! EKU clientAuth only. A person's lives 12 hours, an operator's one.
//!
//! The subject is empty, so the subjectAltName is critical (RFC 5280,
//! 4.2.1.6). Every certificate is read back and checked field by field, and
//! its chain as Felix's listeners will check it, before it leaves (as the
//! issuer's I5).

use std::fmt;

use ninelives_join::der::{self as join_der, ECDSA_WITH_SHA256, EKU_CLIENT, San};
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ring::rand::SecureRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use rustls_pki_types::{CertificateDer, UnixTime};
use webpki::{EndEntityCert, KeyUsage, VerifiedPath};

use crate::cert::{
    BASIC_CONSTRAINTS_LEAF, CaKey, KEY_USAGE_DIGITAL_SIGNATURE, OID_BASIC_CONSTRAINTS, OID_EKU,
    OID_KEY_USAGE, OID_SAN, PRINCIPAL_URI_PREFIX, SignError, extension,
};
use crate::der::{self, DerError, EXTENSIONS, INTEGER, KEY_ID, OID, SEQUENCE, URI, VERSION};
use crate::entry::Id;

/// How far before `nl-people`'s time a certificate starts, as the issuer's.
pub const BACKDATE: u64 = crate::cert::BACKDATE;
/// An operator's certificate: one hour (sign-in.md, "Operators'
/// certificates").
pub const OPERATOR_LIFETIME: u64 = 3600;
/// A person's: 12 hours, the session (sign-in.md, choice 2).
pub const PERSON_LIFETIME: u64 = 12 * 3600;

/// The authorityKeyIdentifier's OID.
const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23];

/// One certificate to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Felix's principal id: 64 lowercase hex digits.
    pub principal: String,
    /// The key it certifies.
    pub spki: [u8; SPKI_LEN],
    /// A serial from [`crate::cert::fresh_serial`].
    pub serial: Id,
    /// `nl-people`'s time, seconds since the epoch.
    pub now: u64,
    /// [`OPERATOR_LIFETIME`] or [`PERSON_LIFETIME`].
    pub lifetime: u64,
}

/// A principal id as Felix writes it: 64 lowercase hex digits.
#[must_use]
pub fn valid_principal(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The validity of a certificate signed at `now` for `lifetime`: from
/// [`BACKDATE`] before, until `lifetime` after but never past the
/// intermediate.
///
/// # Errors
///
/// [`SignError::Expired`] when the intermediate is not valid now;
/// [`SignError::Values`] for a time at either end of the range.
pub fn window(now: u64, lifetime: u64, ca: &CaKey) -> Result<(u64, u64), SignError> {
    if now < ca.not_before() || now >= ca.not_after() {
        return Err(SignError::Expired);
    }
    let not_before = now.checked_sub(BACKDATE).ok_or(SignError::Values)?;
    let not_after = now
        .checked_add(lifetime)
        .ok_or(SignError::Values)?
        .min(ca.not_after());
    Ok((not_before, not_after))
}

fn tbs(grant: &Grant, ca: &CaKey, not_before: u64, not_after: u64) -> Result<Vec<u8>, DerError> {
    let uri = format!("{PRINCIPAL_URI_PREFIX}{}", grant.principal);
    let extensions = der::seq(&[
        &extension(OID_BASIC_CONSTRAINTS, true, BASIC_CONSTRAINTS_LEAF)?,
        &extension(OID_KEY_USAGE, true, KEY_USAGE_DIGITAL_SIGNATURE)?,
        &extension(OID_EKU, false, &der::seq(&[&der::tlv(OID, EKU_CLIENT)?])?)?,
        &extension(
            OID_SAN,
            true,
            &der::seq(&[&der::tlv(URI, uri.as_bytes())?])?,
        )?,
        &extension(
            OID_AKI,
            false,
            &der::seq(&[&der::tlv(KEY_ID, ca.key_id())?])?,
        )?,
    ])?;
    der::seq(&[
        &der::tlv(VERSION, &der::tlv(INTEGER, &[2])?)?,
        &der::unsigned(&grant.serial)?,
        &der::tlv(SEQUENCE, ECDSA_WITH_SHA256)?,
        ca.subject(),
        &der::seq(&[&der::time(not_before)?, &der::time(not_after)?])?,
        // No CN or any other attribute: an empty Name.
        &der::seq(&[])?,
        &grant.spki,
        &der::tlv(EXTENSIONS, &extensions)?,
    ])
}

/// Signs one certificate and checks it read back.
///
/// # Errors
///
/// [`SignError`]: a principal that is not 64 hex digits, a serial or time
/// that does not fit, an intermediate not valid now, a failed signature, or
/// [`SignError::Check`] for a certificate that is not the one meant, after
/// which `nl-people` stops.
pub fn sign(grant: &Grant, ca: &CaKey, rng: &dyn SecureRandom) -> Result<Vec<u8>, SignError> {
    if !valid_principal(&grant.principal)
        || !grant.spki.starts_with(&SPKI_PREFIX)
        || grant.serial.first().is_none_or(|b| b & 0x80 != 0)
        || grant.serial.iter().all(|b| *b == 0)
        || !(1..=PERSON_LIFETIME).contains(&grant.lifetime)
    {
        return Err(SignError::Values);
    }
    let (not_before, not_after) = window(grant.now, grant.lifetime, ca)?;
    let tbs = tbs(grant, ca, not_before, not_after)?;
    let cert = ca.sign_tbs(&tbs, rng)?;
    check(&cert, grant, ca, not_before, not_after).map_err(|()| SignError::Check)?;
    Ok(cert)
}

/// The principal id a People certificate names, if it is one: exactly one
/// subjectAltName, a URI `felix:principal:<64 hex>`.
#[must_use]
pub fn principal_of(cert: &[u8]) -> Option<String> {
    let c = join_der::parse(cert).ok()?;
    match join_der::sans(&c).ok()?.as_slice() {
        [San::Uri(uri)] => {
            let id = std::str::from_utf8(uri)
                .ok()?
                .strip_prefix(PRINCIPAL_URI_PREFIX)?;
            valid_principal(id).then(|| id.to_owned())
        }
        _ => None,
    }
}

fn check(
    cert: &[u8],
    grant: &Grant,
    ca: &CaKey,
    not_before: u64,
    not_after: u64,
) -> Result<(), ()> {
    let c = join_der::parse(cert).map_err(|_| ())?;
    if c.signature_alg != ECDSA_WITH_SHA256
        || c.issuer != ca.subject()
        || c.subject != [0x30, 0x00]
        || c.not_before != not_before
        || c.not_after != not_after
        || c.not_after.saturating_sub(c.not_before) > PERSON_LIFETIME.saturating_add(BACKDATE)
        || c.spki != grant.spki.as_slice()
        || c.ca != Some(false)
        || c.ekus.as_deref() != Some(&[EKU_CLIENT][..])
    {
        return Err(());
    }
    if der::read_unsigned::<16>(c.serial).map_err(|_| ())? != grant.serial {
        return Err(());
    }
    if principal_of(cert).as_deref() != Some(grant.principal.as_str()) {
        return Err(());
    }
    let point = join_der::parse(ca.intermediate())
        .map_err(|_| ())?
        .spki
        .strip_prefix(&SPKI_PREFIX)
        .ok_or(())?
        .to_vec();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
        .verify(c.tbs, c.signature)
        .map_err(|_| ())?;
    // The chain, as a broker's client listener or the control-plane API
    // checks it: the People root as the anchor, through the intermediate,
    // for client authentication.
    let root = CertificateDer::from(ca.root());
    let anchors = [webpki::anchor_from_trusted_cert(&root).map_err(|_| ())?];
    let leaf = CertificateDer::from(cert);
    let ee = EndEntityCert::try_from(&leaf).map_err(|_| ())?;
    let intermediates = [CertificateDer::from(ca.intermediate())];
    let through_intermediate = |path: &VerifiedPath<'_>| {
        if path.intermediate_certificates().count() == 1 {
            Ok(())
        } else {
            Err(webpki::Error::UnknownIssuer)
        }
    };
    let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(grant.now));
    ee.verify_for_usage(
        &[webpki::ring::ECDSA_P256_SHA256],
        &anchors,
        &intermediates,
        now,
        KeyUsage::client_auth(),
        None,
        Some(&through_intermediate),
    )
    .map_err(|_| ())?;
    Ok(())
}

impl fmt::Display for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "principal {}", self.principal)
    }
}

#[cfg(test)]
mod tests;
