//! What the `nl-people` tests share: an issuer root that signs operator
//! lists, a People CA, two operators' keys and their self-signed
//! certificates, at the certificate tests' time.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::roster::{Cluster, Roster};
use crate::cert::CaKey;
use crate::cert::tests::{CaSpec, DAY, Key, NOW, TestCa, ca_cert};
use crate::entry::Hash;
use crate::operators::tests::Root;

/// The cluster's issuer name, as [`Root::start`] has it.
pub(crate) const ISSUER: &str = "issuer.lab.example";
/// Now, in milliseconds.
pub(crate) const NOW_MS: u64 = NOW * 1000;

pub(crate) struct Fixture {
    pub(crate) root: Root,
    pub(crate) people: TestCa,
    pub(crate) ana: Key,
    pub(crate) bo: Key,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self {
            root: Root::new(),
            people: TestCa::new("people"),
            ana: Key::new(),
            bo: Key::new(),
        }
    }

    pub(crate) fn cluster(&self) -> Cluster {
        Cluster {
            issuer: ISSUER.to_owned(),
            issuer_root: self.root.hash(),
        }
    }

    pub(crate) fn ops(&self) -> Vec<(&'static str, Hash)> {
        vec![
            ("ana", self.ana.fingerprint()),
            ("bo", self.bo.fingerprint()),
        ]
    }

    /// A list of ana and bo, sequence `sequence`, running a year.
    pub(crate) fn list(&self, sequence: u64) -> Vec<u8> {
        self.root
            .list(sequence, NOW_MS + 365 * DAY * 1000, &self.ops())
    }

    pub(crate) fn roster(&self) -> Roster {
        Roster::first(&self.cluster(), &self.list(1), NOW_MS).unwrap()
    }

    pub(crate) fn ca(&self) -> CaKey {
        self.people.ca_key()
    }
}

/// An operator's self-signed certificate for `key`, as fx makes it.
pub(crate) fn operator_cert(key: &Key) -> Vec<u8> {
    ca_cert(&CaSpec {
        subject: "operator",
        key,
        issuer: "operator",
        signer: key,
        not_before: NOW - DAY,
        not_after: NOW + 3650 * DAY,
        ski: None,
        ca: false,
    })
}

/// A stand-in identity provider for tests: an ES256 key it signs ID tokens
/// with, and its key set. Nothing here reaches a network.
pub(crate) struct TestIdp {
    pub(crate) issuer: String,
    ec: ring::signature::EcdsaKeyPair,
    pub(crate) kid: String,
}

impl TestIdp {
    pub(crate) fn new(issuer: &str, kid: &str) -> Self {
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
        let rng = ring::rand::SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        Self {
            issuer: issuer.to_owned(),
            ec: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng)
                .unwrap(),
            kid: kid.to_owned(),
        }
    }

    /// The key set, as an operator's fx sends it.
    pub(crate) fn jwks(&self) -> String {
        use ring::signature::KeyPair;
        let point = self.ec.public_key().as_ref();
        format!(
            r#"{{"keys":[{{"kty":"EC","kid":"{}","use":"sig","crv":"P-256","x":"{}","y":"{}"}}]}}"#,
            self.kid,
            crate::assertion::base64url(&point[1..33]),
            crate::assertion::base64url(&point[33..65]),
        )
    }

    /// An ES256 token of `claims`, signed with this provider's key.
    pub(crate) fn sign(&self, claims: &str) -> String {
        let header = format!(r#"{{"alg":"ES256","kid":"{}","typ":"JWT"}}"#, self.kid);
        let signed = format!(
            "{}.{}",
            crate::assertion::base64url(header.as_bytes()),
            crate::assertion::base64url(claims.as_bytes())
        );
        let sig = self
            .ec
            .sign(&ring::rand::SystemRandom::new(), signed.as_bytes())
            .unwrap();
        format!("{signed}.{}", crate::assertion::base64url(sig.as_ref()))
    }

    /// A good ID token for `sub` at the certificate tests' time, for the
    /// client `client`, whose nonce commits to `salt` and `device`'s key.
    pub(crate) fn token(
        &self,
        client: &str,
        sub: &str,
        salt: &[u8; 32],
        device: &Device,
    ) -> String {
        self.token_at(client, sub, salt, device, NOW)
    }

    /// As [`TestIdp::token`], at `now` in seconds.
    pub(crate) fn token_at(
        &self,
        client: &str,
        sub: &str,
        salt: &[u8; 32],
        device: &Device,
        now: u64,
    ) -> String {
        self.sign(&format!(
            r#"{{"iss":"{}","sub":"{sub}","aud":"{client}","exp":{},"iat":{},"auth_time":{},"nonce":"{}","amr":["pwd","mfa"]}}"#,
            self.issuer,
            now + 600,
            now - 10,
            now - 60,
            super::idtoken::nonce(salt, &device.spki),
        ))
    }
}

/// A person's device key and its PKCS#10 request, as a client makes them.
pub(crate) struct Device {
    pub(crate) spki: [u8; ninelives_join::keys::SPKI_LEN],
    pub(crate) csr: Vec<u8>,
    pub(crate) pkcs8: Vec<u8>,
}

impl Device {
    pub(crate) fn new() -> Self {
        use crate::der::{self, BIT_STRING, INTEGER, SEQUENCE, tlv};
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng).unwrap();
        let spki: [u8; ninelives_join::keys::SPKI_LEN] = [
            ninelives_join::keys::SPKI_PREFIX.as_slice(),
            pair.public_key().as_ref(),
        ]
        .concat()
        .try_into()
        .unwrap();
        let info = der::seq(&[
            &tlv(INTEGER, &[0]).unwrap(),
            &der::seq(&[]).unwrap(),
            &spki,
            &tlv(0xa0, &[]).unwrap(),
        ])
        .unwrap();
        let sig = pair.sign(&rng, &info).unwrap();
        let mut bits = vec![0];
        bits.extend_from_slice(sig.as_ref());
        let csr = der::seq(&[
            &info,
            &tlv(SEQUENCE, ninelives_join::der::ECDSA_WITH_SHA256).unwrap(),
            &tlv(BIT_STRING, &bits).unwrap(),
        ])
        .unwrap();
        Self {
            spki,
            csr,
            pkcs8: doc.as_ref().to_vec(),
        }
    }
}
