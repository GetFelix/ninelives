//! Certificates and what is signed with them.
//!
//! A person signs with the key that they sign in with, a core machine with its
//! `credentials` certificate and a service with one of its machine. All of it
//! is ECDSA P-256 over bytes that begin with [`PREFIX`], so a signature can be
//! taken for nothing else that the key signs.

use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use webpki::aws_lc_rs::ECDSA_P256_SHA256;
use webpki::{EndEntityCert, KeyUsage};

use crate::codec::{In, Out, Unreadable};

const PREFIX: &[u8] = b"ninelives credential v1\0";
/// The longest certificate and signature.
const MAX_CERT: usize = 4 << 10;
const MAX_SIGNATURE: usize = 80;
/// How far ahead of ours the clock of whoever signed may be, in seconds.
pub(crate) const SKEW_S: u64 = 300;

/// What certificates of one kind chain to: one root, or two while the old one
/// is being replaced. Without any, nobody is believed.
#[derive(Debug, Clone)]
pub struct Root(Vec<TrustAnchor<'static>>);

impl Root {
    pub fn new<'a>(ders: impl IntoIterator<Item = &'a [u8]>) -> Option<Root> {
        let anchor = |der: &[u8]| {
            let der = CertificateDer::from(der);
            let anchor = webpki::anchor_from_trusted_cert(&der).ok()?;
            Some(anchor.to_owned())
        };
        let anchors = ders.into_iter().map(anchor);
        anchors.collect::<Option<_>>().map(Root)
    }
}

/// The names in a certificate that was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    pub dns: Vec<String>,
    pub uris: Vec<String>,
}

impl Names {
    /// A machine's certificate names its node, and that alone.
    pub fn node(&self) -> Option<&str> {
        match (self.dns.as_slice(), self.uris.as_slice()) {
            ([node], []) => Some(node),
            _ => None,
        }
    }

    /// A person's names the principal, by Felix's id of it, and that alone.
    pub fn principal(&self) -> Option<&str> {
        match (self.dns.as_slice(), self.uris.as_slice()) {
            ([], [uri]) => uri.strip_prefix("felix:principal:"),
            _ => None,
        }
    }
}

/// Why a signature isn't believed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Untrusted {
    /// The certificate doesn't chain to the root, isn't valid now or isn't for
    /// a client.
    Certificate,
    /// It is another certificate's, or of other bytes.
    Signature,
    /// The certificate names something else than it should.
    Name,
    /// From the future, or too old.
    Time,
}

/// A signature with the certificates that say whose it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The signer's own first, as DER.
    chain: Vec<Vec<u8>>,
    signature: Vec<u8>,
}

impl Signature {
    /// Who signed `message`, if a certificate that is valid at `now_s` says so.
    pub fn check(&self, root: &Root, message: &[u8], now_s: u64) -> Result<Names, Untrusted> {
        let bad = |_| Untrusted::Certificate;
        let chain: Vec<_> = self
            .chain
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        let (leaf, between) = chain.split_first().ok_or(Untrusted::Certificate)?;
        let leaf = EndEntityCert::try_from(leaf).map_err(bad)?;
        let now = UnixTime::since_unix_epoch(Duration::from_secs(now_s));
        leaf.verify_for_usage(
            &[ECDSA_P256_SHA256],
            &root.0,
            between,
            now,
            KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(bad)?;
        leaf.verify_signature(ECDSA_P256_SHA256, &prefixed(message), &self.signature)
            .map_err(|_| Untrusted::Signature)?;
        Ok(Names {
            dns: leaf.valid_dns_names().map(str::to_owned).collect(),
            uris: leaf.valid_uri_names().map(str::to_owned).collect(),
        })
    }

    pub(crate) fn write(&self, out: &mut Out) {
        crate::target::count(out, self.chain.len());
        for cert in &self.chain {
            out.bytes(cert);
        }
        out.bytes(&self.signature);
    }

    pub(crate) fn read(from: &mut In<'_>) -> Result<Signature, Unreadable> {
        let most = |bytes: &[u8], max: usize| match bytes.len() <= max {
            true => Ok(bytes.to_vec()),
            false => Err(Unreadable),
        };
        Ok(Signature {
            chain: from.list((1, 3), |from| most(from.bytes()?, MAX_CERT))?,
            signature: most(from.bytes()?, MAX_SIGNATURE)?,
        })
    }
}

/// A key with its certificates.
pub struct Signer {
    key: EcdsaKeyPair,
    chain: Vec<Vec<u8>>,
}

impl Signer {
    /// `pkcs8` is the key, and `chain` its certificate and those between it and
    /// the root.
    pub fn new(pkcs8: &[u8], chain: Vec<Vec<u8>>) -> Option<Signer> {
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8).ok()?;
        Some(Signer { key, chain })
    }

    /// `None` only if the machine has no randomness.
    pub fn sign(&self, message: &[u8]) -> Option<Signature> {
        let signature = self.key.sign(&SystemRandom::new(), &prefixed(message));
        Some(Signature {
            chain: self.chain.clone(),
            signature: signature.ok()?.as_ref().to_vec(),
        })
    }
}

fn prefixed(message: &[u8]) -> Vec<u8> {
    [PREFIX, message].concat()
}
