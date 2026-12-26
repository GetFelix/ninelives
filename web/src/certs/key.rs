//! The keys: one for this machine's account with an authority, and one for each
//! host name. All are ECDSA P-256, made here, and only what is signed with them
//! goes out.

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair,
    EcdsaSigningAlgorithm, KeyPair as _,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::Error;

/// A key pair, as its PKCS#8 document.
pub struct Key {
    pkcs8: Zeroizing<Vec<u8>>,
    /// Its public point: 4, then x and y.
    point: [u8; 65],
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key").finish_non_exhaustive()
    }
}

/// The start of a P-256 SubjectPublicKeyInfo, up to its point.
const SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

impl Key {
    pub fn make() -> Result<Key, Error> {
        let made =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| Error::Machine("no randomness for a key".into()))?;
        Key::from_pkcs8(made.as_ref())
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Key, Error> {
        let pair = pair(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)?;
        let point = pair.public_key().as_ref().try_into();
        Ok(Key {
            pkcs8: Zeroizing::new(pkcs8.to_vec()),
            point: point.map_err(|_| Error::Machine("a kept key isn't a P-256 key".into()))?,
        })
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// Its public half as a certificate has it.
    pub fn spki(&self) -> Vec<u8> {
        [&SPKI[..], &self.point].concat()
    }

    fn sign(&self, how: &'static EcdsaSigningAlgorithm, what: &[u8]) -> Result<Vec<u8>, Error> {
        let signature = pair(how, &self.pkcs8)?.sign(&SystemRandom::new(), what);
        let signature = signature.map_err(|_| Error::Machine("no randomness to sign".into()))?;
        Ok(signature.as_ref().to_vec())
    }

    /// The public key as a JWK (RFC 7517). The members are in the order that
    /// the thumbprint needs, which is also the order of their names.
    fn jwk(&self) -> String {
        let (x, y) = self.point.get(1..).unwrap_or_default().split_at(32);
        let (x, y) = (base64url(x), base64url(y));
        format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#)
    }

    /// The answer to a challenge with this token (RFC 8555, 8.1): it says that
    /// whoever holds this account asked for it. It isn't secret.
    pub fn authorization(&self, token: &str) -> String {
        let thumbprint = base64url(&Sha256::digest(self.jwk()));
        format!("{token}.{thumbprint}")
    }

    /// A signed request (RFC 8555, 6.2) for `url`. `account` is the account's
    /// URL, or `None` where the authority doesn't know the key yet. A `payload`
    /// of `None` asks for something without changing it.
    pub fn request(
        &self,
        url: &str,
        nonce: &str,
        account: Option<&str>,
        payload: Option<&Value>,
    ) -> Result<String, Error> {
        let mut head = json!({"alg": "ES256", "nonce": nonce, "url": url});
        if let Some(head) = head.as_object_mut() {
            match account {
                Some(account) => head.insert("kid".into(), account.into()),
                None => {
                    let jwk = serde_json::from_str(&self.jwk());
                    head.insert("jwk".into(), jwk.unwrap_or_default())
                }
            };
        }
        let protected = base64url(head.to_string().as_bytes());
        let payload = payload.map_or(String::new(), |p| base64url(p.to_string().as_bytes()));
        let signed = format!("{protected}.{payload}");
        let signature = self.sign(&ECDSA_P256_SHA256_FIXED_SIGNING, signed.as_bytes())?;
        Ok(json!({
            "protected": protected,
            "payload": payload,
            "signature": base64url(&signature),
        })
        .to_string())
    }

    /// A certificate request (PKCS#10, RFC 2986) for one host name, signed with
    /// this key. The name is in the extension alone: the subject is empty.
    pub fn certificate_request(&self, host: &str) -> Result<Vec<u8>, Error> {
        /// `extensionRequest`, 1.2.840.113549.1.9.14.
        const EXTENSION_REQUEST: &[u8] = &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
        ];
        /// `subjectAltName`, 2.5.29.17.
        const SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
        /// `ecdsa-with-SHA256`, 1.2.840.10045.4.3.2.
        const ECDSA_WITH_SHA256: &[u8] =
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        const SEQUENCE: u8 = 0x30;
        const SET: u8 = 0x31;
        const OCTET_STRING: u8 = 0x04;
        const BIT_STRING: u8 = 0x03;
        /// `[0]`, the attributes.
        const ATTRIBUTES: u8 = 0xa0;
        /// `[2]`, a name that is a host's.
        const DNS_NAME: u8 = 0x82;
        const VERSION_1: &[u8] = &[0x02, 0x01, 0x00];

        let names = tlv(SEQUENCE, &[&tlv(DNS_NAME, &[host.as_bytes()])?])?;
        let extension = tlv(
            SEQUENCE,
            &[SUBJECT_ALT_NAME, &tlv(OCTET_STRING, &[&names])?],
        )?;
        let extensions = tlv(SET, &[&tlv(SEQUENCE, &[&extension])?])?;
        let attribute = tlv(SEQUENCE, &[EXTENSION_REQUEST, &extensions])?;
        let info = tlv(
            SEQUENCE,
            &[
                VERSION_1,
                &tlv(SEQUENCE, &[])?,
                &self.spki(),
                &tlv(ATTRIBUTES, &[&attribute])?,
            ],
        )?;
        let signature = self.sign(&ECDSA_P256_SHA256_ASN1_SIGNING, &info)?;
        tlv(
            SEQUENCE,
            &[
                &info,
                &tlv(SEQUENCE, &[ECDSA_WITH_SHA256])?,
                &tlv(BIT_STRING, &[&[0], &signature])?,
            ],
        )
    }
}

fn pair(how: &'static EcdsaSigningAlgorithm, pkcs8: &[u8]) -> Result<EcdsaKeyPair, Error> {
    EcdsaKeyPair::from_pkcs8(how, pkcs8, &SystemRandom::new())
        .map_err(|_| Error::Machine("a kept key isn't a P-256 key".into()))
}

/// One DER element of already encoded parts. A host name is at most 253 bytes,
/// so none is near the end of a two byte length.
fn tlv(tag: u8, parts: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let content = parts.concat();
    let length = u16::try_from(content.len())
        .map_err(|_| Error::Machine("a certificate request is too long".into()))?;
    let [high, low] = length.to_be_bytes();
    let mut out = vec![tag];
    match length {
        0..0x80 => out.push(low),
        0x80..0x100 => out.extend([0x81, low]),
        _ => out.extend([0x82, high, low]),
    }
    out.extend(content);
    Ok(out)
}

/// Base64 in the alphabet for URLs, with no padding (RFC 7515).
pub(super) fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 4];
        for (slot, byte) in group.iter_mut().skip(1).zip(chunk) {
            *slot = *byte;
        }
        let bits = u32::from_be_bytes(group);
        // One byte gives two letters, two give three.
        let letters = chunk.len().saturating_add(1);
        for shift in [18u32, 12, 6, 0].into_iter().take(letters) {
            let index = usize::try_from(bits.wrapping_shr(shift) & 63).unwrap_or_default();
            out.push(char::from(ALPHABET.get(index).copied().unwrap_or(b'A')));
        }
    }
    out
}
