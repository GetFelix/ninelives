//! Signed trust-set bundle format, canonical encoding, and M-of-N Ed25519
//! quorum verification (`nl-trust`, #107).
//!
//! A [`SignedBundle`] carries a [`TrustPayload`] (cluster identity, monotonic
//! `generation`, validity window `[not_before, expires_at]`, authorized next
//! signers and quorum `threshold`, CA PEM files, and optional revocation lists)
//! together with one or more Ed25519 [`Signature`] entries.
//!
//! Every transition from an active generation to a candidate generation is
//! verified against the **active** generation's authorized signers and
//! threshold:
//!
//! 1. Bundle size, JSON schema, and field bounds are checked.
//! 2. Filenames are validated as bare, safe names with no path separators,
//!    traversal segments, leading dots, or reserved names.
//! 3. Every CA file is parsed strictly as RFC 7468 PEM `CERTIFICATE` blocks
//!    whose DER certificates have `BasicConstraints` `CA:TRUE`; every
//!    revocation file is validated as `X509 CRL` PEM or valid JSON.
//! 4. The cluster name must match the active trust set.
//! 5. Anti-rollback: `candidate.generation > current.generation`.
//! 6. Validity window: `not_before <= now <= expires_at`.
//! 7. Quorum: at least `current.threshold` distinct authorized signers from
//!    `current.signers` must have valid Ed25519 signatures over
//!    [`canonical_payload_bytes`], with zero unknown, duplicate, or invalid
//!    signatures.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ninelives_join::{der, pem};
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Supported bundle format version.
pub const BUNDLE_VERSION: u32 = 1;

/// Domain-separation prefix prepended to canonical payload bytes before
/// Ed25519 signing and verification.
pub const BUNDLE_DOMAIN: &[u8] = b"ninelives trust-bundle v1\0";

/// Maximum serialized bundle size read from disk (256 KiB).
pub const MAX_BUNDLE_BYTES: usize = 256 * 1024;

/// Maximum cluster / issuer name length (DNS limit).
pub const MAX_CLUSTER_NAME: usize = 253;

/// Maximum number of authorized signers in one trust set.
pub const MAX_SIGNERS: usize = 32;

/// Maximum number of signatures attached to one bundle.
pub const MAX_SIGNATURES: usize = 64;

/// Maximum number of CA files in one bundle.
pub const MAX_CA_FILES: usize = 32;

/// Maximum number of certificates inside a single CA PEM file.
pub const MAX_CERTS_PER_FILE: usize = 8;

/// Maximum number of revocation files in one bundle.
pub const MAX_REVOCATION_FILES: usize = 32;

/// Maximum length of a signer identifier.
pub const MAX_SIGNER_ID: usize = 64;

/// Maximum length of a filename inside a generation directory.
pub const MAX_FILENAME: usize = 64;

/// PEM label for X.509 Certificate Revocation Lists.
pub const PEM_X509_CRL: &str = "X509 CRL";

/// Reserved metadata filename inside each `gen-<N>` directory.
pub const BUNDLE_METADATA_FILE: &str = "bundle.json";

/// Ed25519 public key length in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Ed25519 signature length in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// An authorized Ed25519 trust-set signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    /// Human-readable unique identifier for this signer (e.g. `"offline-root-1"`).
    pub id: String,
    /// Lowercase hex-encoded 32-byte Ed25519 public key.
    pub public_key_hex: String,
}

/// The signed payload of a trust-set bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPayload {
    /// Format version; must be [`BUNDLE_VERSION`].
    pub version: u32,
    /// Cluster or issuer identifier; prevents cross-cluster replay.
    pub cluster: String,
    /// Strictly monotonic trust generation number (`new > current`).
    pub generation: u64,
    /// Start of bundle validity window, Unix timestamp in seconds.
    pub not_before: u64,
    /// End of bundle validity window, Unix timestamp in seconds.
    pub expires_at: u64,
    /// Minimum distinct authorized signers required to sign the next generation (`M` of `N`).
    pub threshold: u32,
    /// Authorized Ed25519 signers for the next generation (`N` signers).
    pub signers: Vec<Signer>,
    /// CA root bundles keyed by bare filename (e.g. `cluster.pem`, `internal.pem`,
    /// `client-ca.pem`, `issuer.pem`).
    pub ca_files: BTreeMap<String, String>,
    /// Optional revocation lists keyed by bare filename (e.g. `revocations.pem`,
    /// `revocations.json`).
    #[serde(default)]
    pub revocations: BTreeMap<String, String>,
}

/// A single Ed25519 signature over [`canonical_payload_bytes`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    /// Identifier of the signer in the active generation's `signers` list.
    pub signer_id: String,
    /// Lowercase hex-encoded 64-byte Ed25519 signature.
    pub signature_hex: String,
}

/// A complete trust-set update bundle: payload plus M-of-N signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBundle {
    /// The trust-set payload.
    pub payload: TrustPayload,
    /// Signatures from the active generation's authorized signers.
    #[serde(default)]
    pub signatures: Vec<Signature>,
}

/// Result of a verified bundle or transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBundle {
    /// Generation of the verified bundle.
    pub generation: u64,
    /// SHA-256 fingerprint of the canonical payload bytes.
    pub fingerprint: [u8; 32],
    /// Signer IDs whose signatures verified against the active signer set.
    pub verified_signers: Vec<String>,
}

/// Why a bundle was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleError {
    /// Serialized bundle exceeds [`MAX_BUNDLE_BYTES`] or is empty.
    TooLarge(usize),
    /// Malformed JSON or unknown fields.
    MalformedJson(String),
    /// Unsupported bundle version.
    UnsupportedVersion(u32),
    /// Empty or overlong cluster name.
    InvalidCluster,
    /// Candidate bundle is for a different cluster than the active generation.
    ClusterMismatch {
        /// Active cluster name.
        expected: String,
        /// Candidate cluster name.
        got: String,
    },
    /// Candidate generation is not strictly greater than active generation.
    Rollback {
        /// Currently active generation.
        current: u64,
        /// Rejected candidate generation.
        candidate: u64,
    },
    /// `expires_at <= not_before`.
    InvalidWindow {
        /// Start timestamp.
        not_before: u64,
        /// Expiry timestamp.
        expires_at: u64,
    },
    /// `now < not_before`.
    NotYetValid {
        /// Current timestamp.
        now: u64,
        /// Start timestamp.
        not_before: u64,
    },
    /// `now > expires_at`.
    Expired {
        /// Current timestamp.
        now: u64,
        /// Expiry timestamp.
        expires_at: u64,
    },
    /// Invalid signer list or threshold (`threshold == 0`, `threshold > N`,
    /// duplicate signer ID/key, or malformed Ed25519 key).
    InvalidSignerSet(String),
    /// Invalid or unsafe filename (traversal, separator, reserved name, wrong extension).
    InvalidFilename(String),
    /// CA files map is empty, too large, or contains invalid PEM/DER CA certificates.
    InvalidCaFile {
        /// Offending filename.
        file: String,
        /// Reason.
        reason: &'static str,
    },
    /// Revocation file is malformed or collides with a CA file.
    InvalidRevocationFile {
        /// Offending filename.
        file: String,
        /// Reason.
        reason: &'static str,
    },
    /// Too many signatures attached to the bundle.
    TooManySignatures(usize),
    /// A signer signed the bundle more than once.
    DuplicateSigner(String),
    /// A signature names a signer not present in the active authorized signer set.
    UnknownSigner(String),
    /// Signature hex or cryptographic Ed25519 verification failed.
    InvalidSignature(String),
    /// Fewer than `threshold` valid distinct authorized signatures were present.
    InsufficientQuorum {
        /// Required M-of-N threshold.
        required: u32,
        /// Number of valid distinct signatures found.
        valid: u32,
    },
    /// Internal key generation or encoding failure.
    Crypto(String),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "bundle size {n} is outside 1..={MAX_BUNDLE_BYTES}"),
            Self::MalformedJson(e) => write!(f, "malformed bundle JSON: {e}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported bundle version {v}"),
            Self::InvalidCluster => f.write_str("cluster name is empty or invalid"),
            Self::ClusterMismatch { expected, got } => {
                write!(f, "cluster mismatch: expected `{expected}`, got `{got}`")
            }
            Self::Rollback { current, candidate } => write!(
                f,
                "rollback refused: candidate generation {candidate} is not greater than active generation {current}"
            ),
            Self::InvalidWindow {
                not_before,
                expires_at,
            } => write!(
                f,
                "invalid validity window: expires_at ({expires_at}) must exceed not_before ({not_before})"
            ),
            Self::NotYetValid { now, not_before } => {
                write!(
                    f,
                    "bundle is not yet valid: now={now} < not_before={not_before}"
                )
            }
            Self::Expired { now, expires_at } => {
                write!(f, "bundle has expired: now={now} > expires_at={expires_at}")
            }
            Self::InvalidSignerSet(why) => write!(f, "invalid signer set: {why}"),
            Self::InvalidFilename(name) => write!(f, "unsafe or invalid filename `{name}`"),
            Self::InvalidCaFile { file, reason } => write!(f, "invalid CA file `{file}`: {reason}"),
            Self::InvalidRevocationFile { file, reason } => {
                write!(f, "invalid revocation file `{file}`: {reason}")
            }
            Self::TooManySignatures(n) => {
                write!(f, "too many signatures ({n} > {MAX_SIGNATURES})")
            }
            Self::DuplicateSigner(id) => write!(f, "duplicate signature from signer `{id}`"),
            Self::UnknownSigner(id) => write!(f, "unknown signer `{id}`"),
            Self::InvalidSignature(id) => write!(f, "invalid Ed25519 signature from signer `{id}`"),
            Self::InsufficientQuorum { required, valid } => write!(
                f,
                "insufficient signature quorum: need {required}, got {valid}"
            ),
            Self::Crypto(why) => write!(f, "cryptographic error: {why}"),
        }
    }
}

impl std::error::Error for BundleError {}

/// Parses a serialized JSON [`SignedBundle`] within [`MAX_BUNDLE_BYTES`].
///
/// # Errors
///
/// [`BundleError::TooLarge`] or [`BundleError::MalformedJson`].
pub fn parse_json(bytes: &[u8]) -> Result<SignedBundle, BundleError> {
    if bytes.is_empty() || bytes.len() > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(bytes.len()));
    }
    serde_json::from_slice(bytes).map_err(|e| BundleError::MalformedJson(e.to_string()))
}

/// Serializes a [`SignedBundle`] to pretty canonical JSON.
///
/// # Errors
///
/// [`BundleError::MalformedJson`] if serialization fails.
pub fn to_json_pretty(bundle: &SignedBundle) -> Result<Vec<u8>, BundleError> {
    serde_json::to_vec_pretty(bundle).map_err(|e| BundleError::MalformedJson(e.to_string()))
}

/// Validates a bare filename inside a generation directory.
///
/// Refuses path separators, traversal segments, leading dots, NUL bytes,
/// reserved names (`bundle.json`, `current`, `set`, `gen-*`), and characters
/// outside `[a-zA-Z0-9._-]`.
///
/// # Errors
///
/// [`BundleError::InvalidFilename`].
pub fn validate_filename(name: &str) -> Result<(), BundleError> {
    let bad = || BundleError::InvalidFilename(name.to_owned());
    if name.is_empty() || name.len() > MAX_FILENAME {
        return Err(bad());
    }
    if name.starts_with('.') || name.contains("..") {
        return Err(bad());
    }
    if !name
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
    {
        return Err(bad());
    }
    if name == BUNDLE_METADATA_FILE
        || name == "current"
        || name == "set"
        || name.starts_with("gen-")
    {
        return Err(bad());
    }
    Ok(())
}

/// Validates a signer identifier.
fn validate_signer_id(id: &str) -> Result<(), BundleError> {
    if id.is_empty()
        || id.len() > MAX_SIGNER_ID
        || !id
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
    {
        return Err(BundleError::InvalidSignerSet(format!(
            "invalid signer id `{id}`"
        )));
    }
    Ok(())
}

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(h));
            out.push(char::from(l));
        }
    }
    out
}

/// Decodes an exact-length lowercase or uppercase hex string.
///
/// # Errors
///
/// Returns `None` if length mismatches or any character is not valid hex.
#[must_use]
pub fn hex_decode_fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let expected = N.checked_mul(2)?;
    if hex.len() != expected {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let offset = idx.checked_mul(2)?;
        let hi = hex_nibble(*bytes.get(offset)?)?;
        let lo = hex_nibble(*bytes.get(offset.checked_add(1)?)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

/// Decodes a variable-length hex string.
#[must_use]
pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = hex_nibble(*bytes.get(i)?)?;
        let lo = hex_nibble(*bytes.get(i.checked_add(1)?)?)?;
        out.push((hi << 4) | lo);
        i = i.checked_add(2)?;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// Validates a signer list and quorum threshold, returning a map from signer ID
/// to raw 32-byte Ed25519 public key.
fn validate_signers(
    signers: &[Signer],
    threshold: u32,
) -> Result<BTreeMap<String, [u8; ED25519_PUBLIC_KEY_LEN]>, BundleError> {
    if signers.is_empty() || signers.len() > MAX_SIGNERS {
        return Err(BundleError::InvalidSignerSet(format!(
            "signer count {} is outside 1..={MAX_SIGNERS}",
            signers.len()
        )));
    }
    let count_u32 = u32::try_from(signers.len())
        .map_err(|_| BundleError::InvalidSignerSet("too many signers".to_owned()))?;
    if threshold == 0 || threshold > count_u32 {
        return Err(BundleError::InvalidSignerSet(format!(
            "threshold {threshold} must be within 1..={count_u32}"
        )));
    }
    let mut by_id = BTreeMap::new();
    let mut seen_keys = BTreeSet::new();
    for signer in signers {
        validate_signer_id(&signer.id)?;
        let key = hex_decode_fixed::<ED25519_PUBLIC_KEY_LEN>(&signer.public_key_hex).ok_or_else(
            || {
                BundleError::InvalidSignerSet(format!(
                    "signer `{}` has an invalid 32-byte hex public key",
                    signer.id
                ))
            },
        )?;
        if !seen_keys.insert(key) {
            return Err(BundleError::InvalidSignerSet(format!(
                "duplicate public key for signer `{}`",
                signer.id
            )));
        }
        if by_id.insert(signer.id.clone(), key).is_some() {
            return Err(BundleError::InvalidSignerSet(format!(
                "duplicate signer id `{}`",
                signer.id
            )));
        }
    }
    Ok(by_id)
}

/// Validates the structure, filenames, PEM certificates, CRLs, signers, and
/// validity window bounds of a [`TrustPayload`].
///
/// # Errors
///
/// Returns the first validation error found.
pub fn validate_payload(payload: &TrustPayload) -> Result<(), BundleError> {
    if payload.version != BUNDLE_VERSION {
        return Err(BundleError::UnsupportedVersion(payload.version));
    }
    if payload.cluster.is_empty()
        || payload.cluster.len() > MAX_CLUSTER_NAME
        || !payload
            .cluster
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
    {
        return Err(BundleError::InvalidCluster);
    }
    if payload.expires_at <= payload.not_before {
        return Err(BundleError::InvalidWindow {
            not_before: payload.not_before,
            expires_at: payload.expires_at,
        });
    }
    let _ = validate_signers(&payload.signers, payload.threshold)?;

    if payload.ca_files.is_empty() || payload.ca_files.len() > MAX_CA_FILES {
        return Err(BundleError::InvalidCaFile {
            file: String::new(),
            reason: "ca_files count must be within 1..=32",
        });
    }
    for (name, pem_text) in &payload.ca_files {
        validate_filename(name)?;
        if !name.ends_with(".pem") {
            return Err(BundleError::InvalidFilename(name.clone()));
        }
        let certs = pem::decode_all(pem::CERTIFICATE, pem_text.as_bytes()).ok_or_else(|| {
            BundleError::InvalidCaFile {
                file: name.clone(),
                reason: "not valid RFC 7468 CERTIFICATE PEM",
            }
        })?;
        if certs.is_empty() || certs.len() > MAX_CERTS_PER_FILE {
            return Err(BundleError::InvalidCaFile {
                file: name.clone(),
                reason: "certificate count outside 1..=8",
            });
        }
        for cert_der in &certs {
            let parsed = der::parse(cert_der).map_err(|_| BundleError::InvalidCaFile {
                file: name.clone(),
                reason: "certificate DER failed strict X.509 parsing",
            })?;
            if parsed.ca != Some(true) {
                return Err(BundleError::InvalidCaFile {
                    file: name.clone(),
                    reason: "certificate does not carry BasicConstraints CA:TRUE",
                });
            }
        }
    }

    if payload.revocations.len() > MAX_REVOCATION_FILES {
        return Err(BundleError::InvalidRevocationFile {
            file: String::new(),
            reason: "revocations count exceeds 32",
        });
    }
    for (name, content) in &payload.revocations {
        validate_filename(name)?;
        if payload.ca_files.contains_key(name) {
            return Err(BundleError::InvalidRevocationFile {
                file: name.clone(),
                reason: "revocation filename collides with a CA file",
            });
        }
        if name.ends_with(".pem") || name.ends_with(".crl") {
            let crls = pem::decode_all(PEM_X509_CRL, content.as_bytes()).ok_or_else(|| {
                BundleError::InvalidRevocationFile {
                    file: name.clone(),
                    reason: "not valid RFC 7468 X509 CRL PEM",
                }
            })?;
            if crls.is_empty() || crls.iter().any(|c| c.first() != Some(&0x30)) {
                return Err(BundleError::InvalidRevocationFile {
                    file: name.clone(),
                    reason: "CRL DER is empty or not an ASN.1 SEQUENCE",
                });
            }
        } else if name.ends_with(".json") {
            let value: serde_json::Value =
                serde_json::from_str(content).map_err(|_| BundleError::InvalidRevocationFile {
                    file: name.clone(),
                    reason: "not valid JSON",
                })?;
            if !value.is_object() && !value.is_array() {
                return Err(BundleError::InvalidRevocationFile {
                    file: name.clone(),
                    reason: "JSON revocation list must be an object or array",
                });
            }
        } else {
            return Err(BundleError::InvalidFilename(name.clone()));
        }
    }
    Ok(())
}

/// Checks that `now` lies within `[payload.not_before, payload.expires_at]`.
///
/// # Errors
///
/// [`BundleError::NotYetValid`] or [`BundleError::Expired`].
pub fn check_window(payload: &TrustPayload, now: u64) -> Result<(), BundleError> {
    if now < payload.not_before {
        return Err(BundleError::NotYetValid {
            now,
            not_before: payload.not_before,
        });
    }
    if now > payload.expires_at {
        return Err(BundleError::Expired {
            now,
            expires_at: payload.expires_at,
        });
    }
    Ok(())
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), BundleError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| BundleError::Crypto("field exceeds u32 length".to_owned()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Produces the deterministic, domain-separated canonical byte representation
/// of `payload` that Ed25519 signers sign and verify.
///
/// # Errors
///
/// [`BundleError::InvalidSignerSet`] if a signer key is malformed, or
/// [`BundleError::Crypto`] if a field exceeds `u32::MAX`.
pub fn canonical_payload_bytes(payload: &TrustPayload) -> Result<Vec<u8>, BundleError> {
    let mut out = Vec::with_capacity(4096);
    out.extend_from_slice(BUNDLE_DOMAIN);
    out.extend_from_slice(&payload.version.to_be_bytes());
    push_len_prefixed(&mut out, payload.cluster.as_bytes())?;
    out.extend_from_slice(&payload.generation.to_be_bytes());
    out.extend_from_slice(&payload.not_before.to_be_bytes());
    out.extend_from_slice(&payload.expires_at.to_be_bytes());
    out.extend_from_slice(&payload.threshold.to_be_bytes());

    let signer_count = u32::try_from(payload.signers.len())
        .map_err(|_| BundleError::InvalidSignerSet("too many signers".to_owned()))?;
    out.extend_from_slice(&signer_count.to_be_bytes());
    for signer in &payload.signers {
        let key = hex_decode_fixed::<ED25519_PUBLIC_KEY_LEN>(&signer.public_key_hex).ok_or_else(
            || {
                BundleError::InvalidSignerSet(format!(
                    "signer `{}` has an invalid public key",
                    signer.id
                ))
            },
        )?;
        push_len_prefixed(&mut out, signer.id.as_bytes())?;
        out.extend_from_slice(&key);
    }

    let ca_count = u32::try_from(payload.ca_files.len())
        .map_err(|_| BundleError::Crypto("too many CA files".to_owned()))?;
    out.extend_from_slice(&ca_count.to_be_bytes());
    for (name, pem_text) in &payload.ca_files {
        push_len_prefixed(&mut out, name.as_bytes())?;
        push_len_prefixed(&mut out, pem_text.as_bytes())?;
    }

    let rev_count = u32::try_from(payload.revocations.len())
        .map_err(|_| BundleError::Crypto("too many revocation files".to_owned()))?;
    out.extend_from_slice(&rev_count.to_be_bytes());
    for (name, text) in &payload.revocations {
        push_len_prefixed(&mut out, name.as_bytes())?;
        push_len_prefixed(&mut out, text.as_bytes())?;
    }
    Ok(out)
}

/// Computes the SHA-256 fingerprint of a payload's canonical bytes.
///
/// # Errors
///
/// Same as [`canonical_payload_bytes`].
pub fn payload_fingerprint(payload: &TrustPayload) -> Result<[u8; 32], BundleError> {
    let bytes = canonical_payload_bytes(payload)?;
    Ok(Sha256::digest(&bytes).into())
}

/// Verifies `M`-of-`N` Ed25519 signatures over `canonical` against
/// `authorized_signers` and `threshold`.
///
/// Rejects duplicate signers, unknown signers, malformed or invalid
/// signatures, and any quorum shortfall.
fn verify_signatures(
    canonical: &[u8],
    signatures: &[Signature],
    authorized_signers: &[Signer],
    threshold: u32,
) -> Result<Vec<String>, BundleError> {
    if signatures.len() > MAX_SIGNATURES {
        return Err(BundleError::TooManySignatures(signatures.len()));
    }
    let allowed = validate_signers(authorized_signers, threshold)?;
    let mut seen_ids = BTreeSet::new();
    let mut seen_keys = BTreeSet::new();
    let mut verified = Vec::with_capacity(signatures.len());

    for sig in signatures {
        if !seen_ids.insert(sig.signer_id.as_str()) {
            return Err(BundleError::DuplicateSigner(sig.signer_id.clone()));
        }
        let Some(&pk) = allowed.get(&sig.signer_id) else {
            return Err(BundleError::UnknownSigner(sig.signer_id.clone()));
        };
        if !seen_keys.insert(pk) {
            return Err(BundleError::DuplicateSigner(sig.signer_id.clone()));
        }
        let raw_sig = hex_decode_fixed::<ED25519_SIGNATURE_LEN>(&sig.signature_hex)
            .ok_or_else(|| BundleError::InvalidSignature(sig.signer_id.clone()))?;
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(canonical, &raw_sig)
            .map_err(|_| BundleError::InvalidSignature(sig.signer_id.clone()))?;
        verified.push(sig.signer_id.clone());
    }

    let valid_u32 = u32::try_from(verified.len()).unwrap_or(u32::MAX);
    if valid_u32 < threshold {
        return Err(BundleError::InsufficientQuorum {
            required: threshold,
            valid: valid_u32,
        });
    }
    Ok(verified)
}

/// Validates an initial bootstrap bundle (generation 0 or higher) before
/// installing into an empty trust directory.
///
/// Generation 0 may be unsigned (matching an initial join bootstrap) or
/// self-signed by its own quorum. If signatures are attached, or if
/// `generation > 0`, M-of-N self-signatures against `bundle.payload.signers`
/// are strictly verified.
///
/// # Errors
///
/// Any structural, validity-window, or signature error.
pub fn verify_initial(bundle: &SignedBundle, now: u64) -> Result<VerifiedBundle, BundleError> {
    validate_payload(&bundle.payload)?;
    check_window(&bundle.payload, now)?;
    let canonical = canonical_payload_bytes(&bundle.payload)?;
    let fingerprint: [u8; 32] = Sha256::digest(&canonical).into();
    let verified_signers = if bundle.payload.generation == 0 && bundle.signatures.is_empty() {
        Vec::new()
    } else {
        verify_signatures(
            &canonical,
            &bundle.signatures,
            &bundle.payload.signers,
            bundle.payload.threshold,
        )?
    };
    Ok(VerifiedBundle {
        generation: bundle.payload.generation,
        fingerprint,
        verified_signers,
    })
}

/// Verifies a candidate update bundle against the currently active trust
/// payload.
///
/// Enforces:
/// - full structural & PEM/DER/CRL validation of `candidate`,
/// - exact cluster match,
/// - strictly increasing generation (`candidate.generation > current.generation`),
/// - validity window (`not_before <= now <= expires_at`),
/// - M-of-N Ed25519 quorum verification against **`current.signers`** and
///   **`current.threshold`** (enabling secure key rotation to
///   `candidate.payload.signers`).
///
/// # Errors
///
/// The first failing security check.
pub fn verify_transition(
    current: &TrustPayload,
    candidate: &SignedBundle,
    now: u64,
) -> Result<VerifiedBundle, BundleError> {
    validate_payload(current)?;
    validate_payload(&candidate.payload)?;

    if candidate.payload.cluster != current.cluster {
        return Err(BundleError::ClusterMismatch {
            expected: current.cluster.clone(),
            got: candidate.payload.cluster.clone(),
        });
    }
    if candidate.payload.generation <= current.generation {
        return Err(BundleError::Rollback {
            current: current.generation,
            candidate: candidate.payload.generation,
        });
    }
    check_window(&candidate.payload, now)?;

    let canonical = canonical_payload_bytes(&candidate.payload)?;
    let verified_signers = verify_signatures(
        &canonical,
        &candidate.signatures,
        &current.signers,
        current.threshold,
    )?;
    let fingerprint: [u8; 32] = Sha256::digest(&canonical).into();
    Ok(VerifiedBundle {
        generation: candidate.payload.generation,
        fingerprint,
        verified_signers,
    })
}

/// On-disk key file format produced by `nl-trust keygen` and read by
/// `nl-trust sign`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerKeyFile {
    /// Signer identifier.
    pub signer_id: String,
    /// Lowercase hex-encoded 32-byte Ed25519 public key.
    pub public_key_hex: String,
    /// Lowercase hex-encoded PKCS#8 Ed25519 private key.
    pub pkcs8_hex: String,
}

impl fmt::Debug for SignerKeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerKeyFile")
            .field("signer_id", &self.signer_id)
            .field("public_key_hex", &self.public_key_hex)
            .field("pkcs8_hex", &"<redacted>")
            .finish()
    }
}

/// An Ed25519 trust-set signer holding a private key in memory.
pub struct Ed25519Signer {
    id: String,
    pair: Ed25519KeyPair,
}

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("id", &self.id)
            .field("public_key_hex", &self.public_key_hex())
            .finish()
    }
}

impl Ed25519Signer {
    /// Generates a fresh Ed25519 keypair from OS randomness and returns the
    /// signer along with its zeroizing PKCS#8 encoding.
    ///
    /// # Errors
    ///
    /// [`BundleError::InvalidSignerSet`] if `id` is invalid, or
    /// [`BundleError::Crypto`] if key generation fails.
    pub fn generate(id: impl Into<String>) -> Result<(Self, Zeroizing<Vec<u8>>), BundleError> {
        let id = id.into();
        validate_signer_id(&id)?;
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| BundleError::Crypto("Ed25519 key generation failed".to_owned()))?;
        let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| BundleError::Crypto("generated PKCS#8 did not parse".to_owned()))?;
        Ok((Self { id, pair }, pkcs8))
    }

    /// Loads an Ed25519 signer from PKCS#8 bytes.
    ///
    /// # Errors
    ///
    /// [`BundleError::InvalidSignerSet`] or [`BundleError::Crypto`].
    pub fn from_pkcs8(id: impl Into<String>, pkcs8: &[u8]) -> Result<Self, BundleError> {
        let id = id.into();
        validate_signer_id(&id)?;
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|_| BundleError::Crypto("invalid Ed25519 PKCS#8 private key".to_owned()))?;
        Ok(Self { id, pair })
    }

    /// Loads an Ed25519 signer from a 32-byte raw seed (useful for
    /// deterministic test keys).
    ///
    /// # Errors
    ///
    /// [`BundleError::InvalidSignerSet`] or [`BundleError::Crypto`].
    pub fn from_seed(id: impl Into<String>, seed: &[u8; 32]) -> Result<Self, BundleError> {
        let id = id.into();
        validate_signer_id(&id)?;
        let pair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| BundleError::Crypto("invalid Ed25519 seed".to_owned()))?;
        Ok(Self { id, pair })
    }

    /// Loads an Ed25519 signer from a [`SignerKeyFile`].
    ///
    /// # Errors
    ///
    /// [`BundleError::InvalidSignerSet`] or [`BundleError::Crypto`].
    pub fn from_key_file(
        file: &SignerKeyFile,
        override_id: Option<&str>,
    ) -> Result<Self, BundleError> {
        let id = override_id.unwrap_or(&file.signer_id);
        let pkcs8 = Zeroizing::new(
            hex_decode(&file.pkcs8_hex)
                .ok_or_else(|| BundleError::Crypto("invalid pkcs8_hex in key file".to_owned()))?,
        );
        let signer = Self::from_pkcs8(id, &pkcs8)?;
        if !file.public_key_hex.is_empty() && signer.public_key_hex() != file.public_key_hex {
            return Err(BundleError::Crypto(
                "key file public_key_hex does not match PKCS#8 key".to_owned(),
            ));
        }
        Ok(signer)
    }

    /// This signer's identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Lowercase hex-encoded 32-byte Ed25519 public key.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex_encode(self.pair.public_key().as_ref())
    }

    /// Public [`Signer`] descriptor suitable for embedding in [`TrustPayload::signers`].
    #[must_use]
    pub fn signer_spec(&self) -> Signer {
        Signer {
            id: self.id.clone(),
            public_key_hex: self.public_key_hex(),
        }
    }

    /// Signs `payload` deterministically with Ed25519.
    ///
    /// # Errors
    ///
    /// Same as [`canonical_payload_bytes`].
    pub fn sign_payload(&self, payload: &TrustPayload) -> Result<Signature, BundleError> {
        let canonical = canonical_payload_bytes(payload)?;
        let sig = self.pair.sign(&canonical);
        Ok(Signature {
            signer_id: self.id.clone(),
            signature_hex: hex_encode(sig.as_ref()),
        })
    }

    /// Signs `bundle.payload` and appends the signature to `bundle.signatures`
    /// (refusing to duplicate an existing signature from the same `signer_id`).
    ///
    /// # Errors
    ///
    /// [`BundleError::DuplicateSigner`] if this signer already signed `bundle`,
    /// or any error from [`Self::sign_payload`].
    pub fn sign_bundle(&self, bundle: &mut SignedBundle) -> Result<(), BundleError> {
        if bundle.signatures.iter().any(|s| s.signer_id == self.id) {
            return Err(BundleError::DuplicateSigner(self.id.clone()));
        }
        let sig = self.sign_payload(&bundle.payload)?;
        bundle.signatures.push(sig);
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Generates a minimal valid self-signed P-256 CA certificate PEM using
    /// `ring` + minimal DER construction, so tests require zero external tools.
    pub(crate) fn make_ca_pem(cn: &str) -> String {
        let der_cert = make_ca_der(cn, true);
        let mut pem_bytes = Vec::new();
        pem::push(&mut pem_bytes, pem::CERTIFICATE, &der_cert);
        String::from_utf8(pem_bytes).unwrap()
    }

    /// Generates a non-CA leaf certificate PEM (for negative testing).
    pub(crate) fn make_leaf_pem(cn: &str) -> String {
        let der_cert = make_ca_der(cn, false);
        let mut pem_bytes = Vec::new();
        pem::push(&mut pem_bytes, pem::CERTIFICATE, &der_cert);
        String::from_utf8(pem_bytes).unwrap()
    }

    /// Generates a minimal valid X.509 CRL PEM.
    pub(crate) fn make_crl_pem() -> String {
        // Minimal DER SEQUENCE { INTEGER 1 }
        let crl_der = [0x30, 0x03, 0x02, 0x01, 0x01];
        let mut pem_bytes = Vec::new();
        pem::push(&mut pem_bytes, PEM_X509_CRL, &crl_der);
        String::from_utf8(pem_bytes).unwrap()
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() < 256 {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        tlv(0x30, &body)
    }

    fn make_ca_der(cn: &str, is_ca: bool) -> Vec<u8> {
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();

        let version = tlv(0xa0, &tlv(0x02, &[2]));
        let serial = tlv(0x02, &[1]);
        // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
        let sig_alg = seq(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
        // CN OID: 2.5.4.3
        let atv = seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]);
        let name = seq(&[tlv(0x31, &atv)]);
        let validity = seq(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")]);
        let mut spki = ninelives_join::keys::SPKI_PREFIX.to_vec();
        spki.extend_from_slice(pair.public_key().as_ref());

        // BasicConstraints OID: 2.5.29.19
        let bc_val = if is_ca {
            seq(&[tlv(0x01, &[0xff])])
        } else {
            seq(&[])
        };
        let bc_ext = seq(&[
            tlv(0x06, &[0x55, 0x1d, 0x13]),
            tlv(0x01, &[0xff]),
            tlv(0x04, &bc_val),
        ]);
        let exts = tlv(0xa3, &seq(&[bc_ext]));

        let tbs = seq(&[
            version,
            serial,
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            spki,
            exts,
        ]);
        let sig = pair.sign(&rng, &tbs).unwrap();
        let mut bit_string = vec![0u8];
        bit_string.extend_from_slice(sig.as_ref());
        seq(&[tbs, sig_alg, tlv(0x03, &bit_string)])
    }

    pub(crate) fn test_signers(prefix: &str, count: usize) -> Vec<Ed25519Signer> {
        (0..count)
            .map(|i| {
                let mut seed = [0u8; 32];
                let digest = Sha256::digest(format!("{prefix}-{i}"));
                seed.copy_from_slice(&digest);
                Ed25519Signer::from_seed(format!("{prefix}-{i}"), &seed).unwrap()
            })
            .collect()
    }

    pub(crate) fn base_payload(
        generation: u64,
        signers: &[Ed25519Signer],
        threshold: u32,
    ) -> TrustPayload {
        let mut ca_files = BTreeMap::new();
        ca_files.insert("cluster.pem".to_owned(), make_ca_pem("cluster-ca"));
        ca_files.insert("internal.pem".to_owned(), make_ca_pem("internal-ca"));
        ca_files.insert("client-ca.pem".to_owned(), make_ca_pem("client-ca"));
        ca_files.insert("issuer.pem".to_owned(), make_ca_pem("issuer-ca"));
        let mut revocations = BTreeMap::new();
        revocations.insert("revocations.pem".to_owned(), make_crl_pem());
        TrustPayload {
            version: BUNDLE_VERSION,
            cluster: "issuer.lab".to_owned(),
            generation,
            not_before: 1_700_000_000,
            expires_at: 1_800_000_000,
            threshold,
            signers: signers.iter().map(Ed25519Signer::signer_spec).collect(),
            ca_files,
            revocations,
        }
    }

    #[test]
    fn valid_m_of_n_rotation_gen0_to_gen1_to_gen2_with_signer_rotation() {
        let now = 1_750_000_000;
        let s0 = test_signers("gen0", 3);
        let s1 = test_signers("gen1", 3);

        // Generation 0 (2-of-3 quorum).
        let gen0_payload = base_payload(0, &s0, 2);
        let gen0_bundle = SignedBundle {
            payload: gen0_payload.clone(),
            signatures: Vec::new(),
        };
        let v0 = verify_initial(&gen0_bundle, now).unwrap();
        assert_eq!(v0.generation, 0);

        // Generation 1 rotates CA roots AND rotates signer set to s1 (signed by 2 of s0).
        let mut gen1_bundle = SignedBundle {
            payload: base_payload(1, &s1, 2),
            signatures: Vec::new(),
        };
        s0[0].sign_bundle(&mut gen1_bundle).unwrap();
        s0[2].sign_bundle(&mut gen1_bundle).unwrap();
        let v1 = verify_transition(&gen0_payload, &gen1_bundle, now).unwrap();
        assert_eq!(v1.generation, 1);
        assert_eq!(v1.verified_signers, vec!["gen0-0", "gen0-2"]);

        // Generation 2 signed by old gen0 signers MUST be rejected!
        let mut gen2_old = SignedBundle {
            payload: base_payload(2, &s1, 2),
            signatures: Vec::new(),
        };
        s0[0].sign_bundle(&mut gen2_old).unwrap();
        s0[1].sign_bundle(&mut gen2_old).unwrap();
        assert!(matches!(
            verify_transition(&gen1_bundle.payload, &gen2_old, now),
            Err(BundleError::UnknownSigner(_))
        ));

        // Generation 2 signed by 2 of s1 succeeds!
        let mut gen2_new = SignedBundle {
            payload: base_payload(2, &s1, 2),
            signatures: Vec::new(),
        };
        s1[1].sign_bundle(&mut gen2_new).unwrap();
        s1[2].sign_bundle(&mut gen2_new).unwrap();
        let v2 = verify_transition(&gen1_bundle.payload, &gen2_new, now).unwrap();
        assert_eq!(v2.generation, 2);
        assert_eq!(v2.verified_signers, vec!["gen1-1", "gen1-2"]);
    }

    #[test]
    fn rejects_rollback_duplicates_below_quorum_tampering_expiry_and_bad_files() {
        let now = 1_750_000_000;
        let s0 = test_signers("root", 3);
        let stranger = test_signers("stranger", 1);
        let current = base_payload(5, &s0, 2);

        // 1. Rollback: gen == current and gen < current.
        for bad_gen in [0, 4, 5] {
            let mut b = SignedBundle {
                payload: base_payload(bad_gen, &s0, 2),
                signatures: Vec::new(),
            };
            s0[0].sign_bundle(&mut b).unwrap();
            s0[1].sign_bundle(&mut b).unwrap();
            assert_eq!(
                verify_transition(&current, &b, now),
                Err(BundleError::Rollback {
                    current: 5,
                    candidate: bad_gen
                })
            );
        }

        // 2. Duplicate signer signature (even if threshold=2).
        let mut dup = SignedBundle {
            payload: base_payload(6, &s0, 2),
            signatures: Vec::new(),
        };
        let sig0 = s0[0].sign_payload(&dup.payload).unwrap();
        dup.signatures.push(sig0.clone());
        dup.signatures.push(sig0);
        assert_eq!(
            verify_transition(&current, &dup, now),
            Err(BundleError::DuplicateSigner("root-0".to_owned()))
        );

        // 3. Below quorum (1 of 2).
        let mut short = SignedBundle {
            payload: base_payload(6, &s0, 2),
            signatures: Vec::new(),
        };
        s0[0].sign_bundle(&mut short).unwrap();
        assert_eq!(
            verify_transition(&current, &short, now),
            Err(BundleError::InsufficientQuorum {
                required: 2,
                valid: 1
            })
        );

        // 4. Unknown signer.
        let mut unknown = SignedBundle {
            payload: base_payload(6, &s0, 2),
            signatures: Vec::new(),
        };
        s0[0].sign_bundle(&mut unknown).unwrap();
        stranger[0].sign_bundle(&mut unknown).unwrap();
        assert_eq!(
            verify_transition(&current, &unknown, now),
            Err(BundleError::UnknownSigner("stranger-0".to_owned()))
        );

        // 5. Tampered CA PEM after signing.
        let mut tampered = SignedBundle {
            payload: base_payload(6, &s0, 2),
            signatures: Vec::new(),
        };
        s0[0].sign_bundle(&mut tampered).unwrap();
        s0[1].sign_bundle(&mut tampered).unwrap();
        tampered
            .payload
            .ca_files
            .insert("cluster.pem".to_owned(), make_ca_pem("evil-ca"));
        assert!(matches!(
            verify_transition(&current, &tampered, now),
            Err(BundleError::InvalidSignature(_))
        ));

        // 6. Expired and not-yet-valid bundles.
        let mut valid_bundle = SignedBundle {
            payload: base_payload(6, &s0, 2),
            signatures: Vec::new(),
        };
        s0[0].sign_bundle(&mut valid_bundle).unwrap();
        s0[1].sign_bundle(&mut valid_bundle).unwrap();
        assert!(matches!(
            verify_transition(&current, &valid_bundle, 1_900_000_000),
            Err(BundleError::Expired { .. })
        ));
        assert!(matches!(
            verify_transition(&current, &valid_bundle, 1_600_000_000),
            Err(BundleError::NotYetValid { .. })
        ));

        // 7. Cluster mismatch.
        let mut other_cluster = SignedBundle {
            payload: base_payload(6, &s0, 2),
            signatures: Vec::new(),
        };
        other_cluster.payload.cluster = "other.cluster".to_owned();
        s0[0].sign_bundle(&mut other_cluster).unwrap();
        s0[1].sign_bundle(&mut other_cluster).unwrap();
        assert!(matches!(
            verify_transition(&current, &other_cluster, now),
            Err(BundleError::ClusterMismatch { .. })
        ));

        // 8. Symlink traversal / bad filenames.
        for bad_name in [
            "../evil.pem",
            "sub/dir.pem",
            ".hidden.pem",
            "bundle.json",
            "current",
            "gen-1",
            "cluster.txt",
        ] {
            let mut bad_file = base_payload(6, &s0, 2);
            bad_file
                .ca_files
                .insert(bad_name.to_owned(), make_ca_pem("x"));
            assert!(
                matches!(
                    validate_payload(&bad_file),
                    Err(BundleError::InvalidFilename(_))
                ),
                "expected InvalidFilename for {bad_name}"
            );
        }

        // 9. Non-CA leaf cert and malformed PEM rejected.
        let mut leaf_bundle = base_payload(6, &s0, 2);
        leaf_bundle
            .ca_files
            .insert("cluster.pem".to_owned(), make_leaf_pem("leaf"));
        assert!(matches!(
            validate_payload(&leaf_bundle),
            Err(BundleError::InvalidCaFile { .. })
        ));

        let mut bad_pem = base_payload(6, &s0, 2);
        bad_pem
            .ca_files
            .insert("cluster.pem".to_owned(), "not a pem".to_owned());
        assert!(matches!(
            validate_payload(&bad_pem),
            Err(BundleError::InvalidCaFile { .. })
        ));

        // 10. Malformed JSON rejected.
        assert!(matches!(
            parse_json(b"{not json"),
            Err(BundleError::MalformedJson(_))
        ));
        assert!(matches!(parse_json(b""), Err(BundleError::TooLarge(0))));
    }
}
