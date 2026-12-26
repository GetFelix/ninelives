//! Person's checks (sign-in.md, "`nl-people`", **Person**): whether an ID
//! token from a registered identity provider lets `nl-people` certify the
//! key of a CSR, and for which principal. A pure function of the token, the
//! CSR, the salt, the provider's registration, the cluster issuer's name and
//! the time, so every refusal is tested without a network.
//!
//! All must hold, else the refusal names the first that does not:
//!
//! - the provider is registered for the tenant (the caller looks it up by
//!   tenant and `iss`), and `iss` is not the cluster issuer's name, so
//!   Person never certifies a principal of the cluster issuer: only Certify
//!   does, for a listed operator ([`super::certify`]);
//! - the header names `kid` and `alg` ES256 or RS256, and the signature
//!   verifies with that provider's inline key of that id and type; a header
//!   with `crit` is refused, since it names rules this does not know (RFC
//!   7515, 4.1.11);
//! - `aud` holds the registered client id;
//! - `exp` is in the future, `iat` within 10 minutes and not ahead of the
//!   clock by more than the 60 seconds of skew allowed, and `exp - iat`
//!   within the provider's bound;
//! - `nonce` is `b64url(SHA-256(salt ‖ SPKI))` for the CSR's key, whose
//!   self-signature verifies; the salt is 32 bytes and the key P-256;
//! - the provider's two-factor rule holds;
//! - `auth_time` is within 12 hours;
//! - `sub` is a non-empty string.
//!
//! The registry the provider comes from is [`super::idps`], and Person on
//! the wire, with its limits, is [`super::serve`]'s.

use std::fmt;

use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256,
    RsaPublicKeyComponents, UnparsedPublicKey,
};
use sha2::{Digest, Sha256};

use super::json::{self, Value};
use crate::cert::principal_id;
use crate::der::{self, BIT_STRING, INTEGER, SEQUENCE};

/// The salt's length.
pub const SALT_LEN: usize = 32;
/// How old `iat` may be, in seconds.
pub const MAX_AGE: u64 = 10 * 60;
/// How far ahead of `nl-people`'s clock a time may be, in seconds.
pub const SKEW: u64 = 60;
/// How old `auth_time` may be, in seconds: the session (choice 2).
pub const MAX_AUTH_AGE: u64 = 12 * 3600;
/// The longest token read: the longest a Person carries
/// ([`ninelives_join::wire::MAX_ID_TOKEN`], 16 KiB), which holds an Entra ID
/// token with its 200 groups.
pub const MAX_TOKEN: usize = ninelives_join::wire::MAX_ID_TOKEN;
/// The fewest bits an RSA key may have.
const MIN_RSA_BITS: usize = 2048;

/// One of a provider's inline signing keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    /// A P-256 key: its uncompressed point.
    Es256 {
        /// Its `kid`.
        kid: String,
        /// `04 ‖ x ‖ y`.
        point: Vec<u8>,
    },
    /// An RSA key of at least 2048 bits.
    Rs256 {
        /// Its `kid`.
        kid: String,
        /// The modulus, big-endian.
        n: Vec<u8>,
        /// The exponent, big-endian.
        e: Vec<u8>,
    },
}

impl Key {
    /// Its `kid`.
    #[must_use]
    pub fn kid(&self) -> &str {
        match self {
            Key::Es256 { kid, .. } | Key::Rs256 { kid, .. } => kid,
        }
    }

    /// Its RFC 7638 thumbprint: SHA-256 of the key's required members in
    /// lexical order, which `fx idp` shows beside each `kid`.
    #[must_use]
    pub fn thumbprint(&self) -> [u8; 32] {
        let b64 = crate::assertion::base64url;
        let text = match self {
            Key::Es256 { point, .. } => format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
                b64(point.get(1..33).unwrap_or_default()),
                b64(point.get(33..65).unwrap_or_default()),
            ),
            Key::Rs256 { n, e, .. } => {
                format!(r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#, b64(e), b64(n))
            }
        };
        Sha256::digest(text.as_bytes()).into()
    }
}

/// What a provider asserts about a second factor, and what `nl-people`
/// requires of it (choice 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TwoFactor {
    /// `amr` holds one of these.
    Amr(Vec<String>),
    /// `acr` is one of these.
    Acr(Vec<String>),
    /// The provider asserts neither; an operator recorded that it enforces
    /// a second factor itself.
    EnforcedByIdp,
}

/// A registered provider, as Trust IdP records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider {
    /// Its `iss`.
    pub issuer: String,
    /// The client id registered for NineLives alone.
    pub client_id: String,
    /// Its inline keys.
    pub keys: Vec<Key>,
    /// The longest `exp - iat` taken, in seconds.
    pub max_lifetime: u64,
    /// Its two-factor rule.
    pub two_factor: TwoFactor,
}

/// Why a Person was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The token is not three base64url parts of JSON objects, or its
    /// header has `crit`.
    Malformed,
    /// `iss` is not the registered provider's.
    Issuer,
    /// `iss` is the cluster issuer's name.
    ClusterIssuer,
    /// No `kid`, an `alg` other than ES256 or RS256, or no key of that id
    /// and type.
    Key,
    /// The signature does not verify.
    Signature,
    /// `aud` does not hold the client id.
    Audience,
    /// `exp` passed, `iat` too old or ahead, or `exp - iat` past the bound.
    Time,
    /// The salt or the CSR is not the one the nonce commits to.
    Nonce,
    /// The CSR does not read, its key is not P-256, or its signature does
    /// not verify.
    Csr,
    /// The two-factor rule does not hold.
    TwoFactor,
    /// No `auth_time`, or it is more than 12 hours old.
    AuthTime,
    /// No `sub`, or an empty one.
    Subject,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the ID token does not read",
            Self::Issuer => "the ID token is not from the registered issuer",
            Self::ClusterIssuer => "the ID token names the cluster issuer",
            Self::Key => "the ID token names no registered key",
            Self::Signature => "the ID token's signature does not verify",
            Self::Audience => "the ID token is not for this client",
            Self::Time => "the ID token is out of date",
            Self::Nonce => "the nonce does not commit to this key",
            Self::Csr => "the certificate request does not read or verify",
            Self::TwoFactor => "the ID token shows no second factor",
            Self::AuthTime => "the sign-in is older than 12 hours",
            Self::Subject => "the ID token has no subject",
        })
    }
}

/// A Person that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    /// Felix's principal id of `iss` and `sub`.
    pub principal: String,
    /// The key to certify: the CSR's.
    pub spki: [u8; SPKI_LEN],
}

/// Reads a provider's JWKS: each key with a `kid`, EC on P-256 or RSA of
/// at least 2048 bits, not marked for encryption. A `kid` twice, or no key,
/// is refused.
///
/// # Errors
///
/// [`Refusal::Key`].
pub fn keys(jwks: &str) -> Result<Vec<Key>, Refusal> {
    let doc = json::parse(jwks).map_err(|_| Refusal::Key)?;
    let list = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(Refusal::Key)?;
    let mut out: Vec<Key> = Vec::new();
    for k in list {
        let text = |name: &str| k.get(name).and_then(Value::as_str);
        let bytes = |name: &str| text(name).and_then(base64url_decode).ok_or(Refusal::Key);
        if text("use").is_some_and(|u| u != "sig") {
            continue;
        }
        let kid = text("kid")
            .filter(|k| !k.is_empty())
            .ok_or(Refusal::Key)?
            .to_owned();
        let key = match (text("kty"), text("crv")) {
            (Some("EC"), Some("P-256")) => {
                let (x, y) = (bytes("x")?, bytes("y")?);
                if x.len() != 32 || y.len() != 32 {
                    return Err(Refusal::Key);
                }
                let mut point = Vec::with_capacity(65);
                point.push(4);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                Key::Es256 { kid, point }
            }
            (Some("RSA"), _) => {
                let n = bytes("n")?;
                let significant = n.iter().skip_while(|b| **b == 0).count();
                if significant.saturating_mul(8) < MIN_RSA_BITS {
                    return Err(Refusal::Key);
                }
                Key::Rs256 {
                    kid,
                    n,
                    e: bytes("e")?,
                }
            }
            _ => continue,
        };
        if out.iter().any(|o| o.kid() == key.kid()) {
            return Err(Refusal::Key);
        }
        out.push(key);
    }
    if out.is_empty() {
        return Err(Refusal::Key);
    }
    Ok(out)
}

/// The `iss` an ID token claims, read without checking anything, only to
/// pick the registered provider whose keys [`check`] then verifies it with.
/// `None` for a token that does not read.
#[must_use]
pub fn claimed_issuer(token: &str) -> Option<String> {
    if token.len() > MAX_TOKEN {
        return None;
    }
    let claims = token.split('.').nth(1)?;
    let text = String::from_utf8(base64url_decode(claims)?).ok()?;
    json::parse(&text)
        .ok()?
        .get("iss")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// The nonce a person's client sends for `salt` and `spki`.
#[must_use]
pub fn nonce(salt: &[u8; SALT_LEN], spki: &[u8; SPKI_LEN]) -> String {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(spki);
    crate::assertion::base64url(&h.finalize())
}

/// Runs every check, at `now` in seconds.
///
/// # Errors
///
/// [`Refusal`]: the first check that does not hold.
pub fn check(
    token: &str,
    csr: &[u8],
    salt: &[u8],
    provider: &Provider,
    cluster_issuer: &str,
    now: u64,
) -> Result<Person, Refusal> {
    if token.len() > MAX_TOKEN {
        return Err(Refusal::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(h64), Some(c64), Some(s64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::Malformed);
    };
    let object = |part: &str| -> Result<Value, Refusal> {
        let bytes = base64url_decode(part).ok_or(Refusal::Malformed)?;
        let text = String::from_utf8(bytes).map_err(|_| Refusal::Malformed)?;
        match json::parse(&text) {
            Ok(v @ Value::Object(_)) => Ok(v),
            _ => Err(Refusal::Malformed),
        }
    };
    let header = object(h64)?;
    let claims = object(c64)?;
    let signature = base64url_decode(s64).ok_or(Refusal::Malformed)?;

    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(Refusal::Issuer)?;
    if iss == cluster_issuer {
        return Err(Refusal::ClusterIssuer);
    }
    if iss != provider.issuer {
        return Err(Refusal::Issuer);
    }

    if header.get("crit").is_some() {
        return Err(Refusal::Malformed);
    }
    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(Refusal::Key)?;
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(Refusal::Key)?;
    let key = provider
        .keys
        .iter()
        .find(|k| k.kid() == kid)
        .ok_or(Refusal::Key)?;
    let signed_len = h64.len().saturating_add(1).saturating_add(c64.len());
    let signed = token
        .as_bytes()
        .get(..signed_len)
        .ok_or(Refusal::Malformed)?;
    match (alg, key) {
        ("ES256", Key::Es256 { point, .. }) => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(signed, &signature)
                .map_err(|_| Refusal::Signature)?;
        }
        ("RS256", Key::Rs256 { n, e, .. }) => {
            RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, signed, &signature)
                .map_err(|_| Refusal::Signature)?;
        }
        _ => return Err(Refusal::Key),
    }

    let aud_ok = match claims.get("aud") {
        Some(Value::Str(a)) => *a == provider.client_id,
        Some(Value::Array(list)) => list
            .iter()
            .any(|a| a.as_str() == Some(provider.client_id.as_str())),
        _ => false,
    };
    if !aud_ok {
        return Err(Refusal::Audience);
    }

    let time = |name: &str| {
        claims
            .get(name)
            .and_then(Value::as_int)
            .and_then(|t| u64::try_from(t).ok())
    };
    let (exp, iat) = (
        time("exp").ok_or(Refusal::Time)?,
        time("iat").ok_or(Refusal::Time)?,
    );
    if exp <= now
        || iat > now.saturating_add(SKEW)
        || now.saturating_sub(iat) > MAX_AGE
        || exp
            .checked_sub(iat)
            .is_none_or(|life| life > provider.max_lifetime)
    {
        return Err(Refusal::Time);
    }

    let spki = csr_key(csr).ok_or(Refusal::Csr)?;
    let salt: &[u8; SALT_LEN] = salt.try_into().map_err(|_| Refusal::Nonce)?;
    if claims.get("nonce").and_then(Value::as_str) != Some(nonce(salt, &spki).as_str()) {
        return Err(Refusal::Nonce);
    }

    let two_factor = match &provider.two_factor {
        TwoFactor::Amr(allowed) => claims
            .get("amr")
            .and_then(Value::as_array)
            .is_some_and(|amr| {
                amr.iter()
                    .any(|m| m.as_str().is_some_and(|m| allowed.iter().any(|a| a == m)))
            }),
        TwoFactor::Acr(allowed) => claims
            .get("acr")
            .and_then(Value::as_str)
            .is_some_and(|acr| allowed.iter().any(|a| a == acr)),
        TwoFactor::EnforcedByIdp => true,
    };
    if !two_factor {
        return Err(Refusal::TwoFactor);
    }

    let auth_time = time("auth_time").ok_or(Refusal::AuthTime)?;
    if auth_time > now.saturating_add(SKEW) || now.saturating_sub(auth_time) > MAX_AUTH_AGE {
        return Err(Refusal::AuthTime);
    }

    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(Refusal::Subject)?;
    Ok(Person {
        principal: principal_id(iss, sub),
        spki,
    })
}

/// The key of a PKCS#10 certificate request, if it is P-256 and the
/// request's ECDSA-with-SHA256 signature verifies with it.
#[must_use]
pub fn csr_key(csr: &[u8]) -> Option<[u8; SPKI_LEN]> {
    let outer = der::only(csr, SEQUENCE).ok()?;
    let info = der::read(outer).ok()?;
    if info.tag != SEQUENCE {
        return None;
    }
    let info_der = outer.get(..outer.len().checked_sub(info.rest.len())?)?;
    let alg = der::expect(info.rest, SEQUENCE).ok()?;
    if alg.content != ninelives_join::der::ECDSA_WITH_SHA256.get(..)? {
        return None;
    }
    let bits = der::only(alg.rest, BIT_STRING).ok()?;
    let (unused, signature) = bits.split_first()?;
    if *unused != 0 {
        return None;
    }
    let version = der::expect(info.content, INTEGER).ok()?;
    if version.content != [0] {
        return None;
    }
    let subject = der::expect(version.rest, SEQUENCE).ok()?;
    let key = der::read(subject.rest).ok()?;
    let key_der = subject
        .rest
        .get(..subject.rest.len().checked_sub(key.rest.len())?)?;
    let spki: [u8; SPKI_LEN] = key_der.try_into().ok()?;
    let point = spki.strip_prefix(&SPKI_PREFIX)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .verify(info_der, signature)
        .ok()?;
    Some(spki)
}

/// Decodes base64url without padding, strictly: any other character, a
/// length no encoding has, or stray bits in the last character is `None`.
#[must_use]
pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        let v = match c {
            b'A'..=b'Z' => c.checked_sub(b'A')?,
            b'a'..=b'z' => c.checked_sub(b'a')?.checked_add(26)?,
            b'0'..=b'9' => c.checked_sub(b'0')?.checked_add(52)?,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        Some(u32::from(v))
    };
    let mut out = Vec::with_capacity(text.len().saturating_mul(3).checked_div(4).unwrap_or(0));
    for chunk in text.as_bytes().chunks(4) {
        let mut acc: u32 = 0;
        for &c in chunk {
            acc = acc.checked_shl(6)? | value(c)?;
        }
        let [_, b1, b2, b3] = match chunk.len() {
            4 => acc.to_be_bytes(),
            3 => {
                if acc & 0x3 != 0 {
                    return None;
                }
                acc.checked_shr(2)?.checked_shl(8)?.to_be_bytes()
            }
            2 => {
                if acc & 0xf != 0 {
                    return None;
                }
                acc.checked_shr(4)?.checked_shl(16)?.to_be_bytes()
            }
            _ => return None,
        };
        let n = chunk.len().checked_sub(1)?;
        out.extend([b1, b2, b3].into_iter().take(n));
    }
    Some(out)
}

#[cfg(test)]
mod tests;
