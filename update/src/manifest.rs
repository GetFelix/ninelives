//! Authenticated, fresh, anti-rollback update manifests and artifact
//! verification (S13, S15, S22, T49, T50, T51; #8, #66).
//!
//! A [`SignedUpdate`] carries an [`UpdateManifest`] together with M-of-N
//! Ed25519 [`Signature`] entries over [`canonical_manifest_bytes`].
//!
//! Verification enforces, fail-closed:
//! 1. Bounded manifest/field sizes and exact format version (`MANIFEST_VERSION`).
//! 2. Trust policy sanity (non-zero threshold `<= signers.len()`, unique
//!    signer IDs and public keys).
//! 3. M-of-N Ed25519 threshold verification over domain-separated canonical
//!    bytes (`ninelives update-manifest v1\0`), rejecting unknown signers,
//!    duplicate signers, and any invalid signature.
//! 4. Strict freshness against authenticated time `now` (S15):
//!    `issued_at <= now <= expires_at` and `expires_at - issued_at <= max_age`.
//! 5. Production-vs-development separation (T49 / S22): production policies
//!    refuse `ImageVariant::Development`.
//! 6. Target architecture and role profile match (`core`, `storage`,
//!    `compute`, `issuer`).
//! 7. Strict anti-rollback (S13): `security_epoch >= current_min_epoch` (and
//!    `min_security_epoch <= security_epoch`).
//! 8. Felix data-partition schema compatibility (T51 / S22):
//!    `min_data_format <= local_data_format <= max_data_format`.
//! 9. Streaming SHA-256 and byte-size bounds verification of rootfs
//!    (erofs/squashfs), kernel/UKI, optional initrd, and `dm-verity` hash tree,
//!    plus valid non-zero 32-byte `dm-verity` root hash.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Supported update manifest format version.
pub const MANIFEST_VERSION: u32 = 1;

/// Domain-separation prefix prepended to canonical manifest bytes prior to
/// Ed25519 signing and verification.
pub const MANIFEST_DOMAIN: &[u8] = b"ninelives update-manifest v1\0";

/// Maximum serialized signed-update JSON file size (256 KiB).
pub const MAX_SIGNED_UPDATE_BYTES: usize = 256 * 1024;

/// Maximum serialized trust policy JSON file size (64 KiB).
pub const MAX_POLICY_BYTES: usize = 64 * 1024;

/// Maximum number of release signers in a trust policy.
pub const MAX_SIGNERS: usize = 32;

/// Maximum number of attached signatures on one update bundle.
pub const MAX_SIGNATURES: usize = 64;

/// Maximum length of a signer identifier.
pub const MAX_SIGNER_ID: usize = 64;

/// Maximum length of a release version string.
pub const MAX_VERSION_LEN: usize = 64;

/// Maximum length of a bare artifact filename.
pub const MAX_FILENAME_LEN: usize = 128;

/// Default maximum manifest lifetime (7 days, matching TUF snapshot guidance).
pub const DEFAULT_MAX_MANIFEST_AGE_SECS: u64 = 7 * 24 * 60 * 60;

/// S9 patch deadline for critical/high advisories (72 hours).
pub const S9_HIGH_DEADLINE_SECS: u64 = 72 * 60 * 60;

/// S9 patch deadline for normal advisories (7 days).
pub const S9_NORMAL_DEADLINE_SECS: u64 = 7 * 24 * 60 * 60;

/// Ed25519 public key length in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Ed25519 signature length in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// SHA-256 digest length in bytes.
pub const SHA256_LEN: usize = 32;

/// Streaming read buffer size for artifact hashing (64 KiB).
const HASH_BUF_LEN: usize = 64 * 1024;

/// Target CPU architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// 64-bit x86 (`x86_64`).
    X86_64,
    /// 64-bit ARM (`aarch64`).
    Aarch64,
}

impl Arch {
    /// Canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target NineLives machine role profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleProfile {
    /// Raft control-plane + internal broker core node.
    Core,
    /// Replicated/local storage node.
    Storage,
    /// Compute / workload / VM worker node.
    Compute,
    /// Offline-rooted certificate issuer node.
    Issuer,
}

impl RoleProfile {
    /// Canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RoleProfile::Core => "core",
            RoleProfile::Storage => "storage",
            RoleProfile::Compute => "compute",
            RoleProfile::Issuer => "issuer",
        }
    }
}

impl fmt::Display for RoleProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Image variant (T49 / S22: production machines refuse development images).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageVariant {
    /// Hardened production image (no interactive shell).
    Production,
    /// Development / test image (may include console shell or probes).
    Development,
}

impl ImageVariant {
    /// Canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ImageVariant::Production => "production",
            ImageVariant::Development => "development",
        }
    }
}

impl fmt::Display for ImageVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Rootfs filesystem image format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootfsFormat {
    /// Uncompressed read-only EROFS (NineLives default).
    Erofs,
    /// Read-only SquashFS.
    Squashfs,
}

impl RootfsFormat {
    /// Canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RootfsFormat::Erofs => "erofs",
            RootfsFormat::Squashfs => "squashfs",
        }
    }
}

/// Felix data-partition schema compatibility range (T51 / S22).
///
/// A machine running data-partition format version `v` accepts an update or
/// rollback only if `min_data_format <= v <= max_data_format`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataFormatCompat {
    /// Oldest `$DATA` schema version this image's Felix can read.
    pub min_data_format: u32,
    /// Newest `$DATA` schema version this image's Felix can read.
    pub max_data_format: u32,
}

impl DataFormatCompat {
    /// Returns `true` when this compatibility range is well-formed and includes `version`.
    #[must_use]
    pub const fn supports(self, version: u32) -> bool {
        self.min_data_format > 0
            && self.min_data_format <= self.max_data_format
            && version >= self.min_data_format
            && version <= self.max_data_format
    }
}

/// Expected cryptographic digest and size bounds for a single update artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDigest {
    /// Bare filename inside the artifacts directory (no path separators).
    pub filename: String,
    /// Exact lowercase hex SHA-256 of the artifact bytes (64 hex chars).
    pub sha256_hex: String,
    /// Exact expected byte length.
    pub size_bytes: u64,
    /// Minimum permitted byte length (defense against truncated/empty images).
    pub min_size_bytes: u64,
    /// Maximum permitted byte length (partition budget bound).
    pub max_size_bytes: u64,
}

/// All artifacts required to populate an inactive A/B root slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateArtifacts {
    /// Filesystem format of the rootfs image (`erofs` or `squashfs`).
    pub rootfs_format: RootfsFormat,
    /// Read-only root filesystem image (`ninelives-root-{a,b}`).
    pub rootfs: ArtifactDigest,
    /// Signed kernel / Unified Kernel Image (`UKI`).
    pub kernel: ArtifactDigest,
    /// Optional initrd image (omitted for UKI-without-initrd boots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd: Option<ArtifactDigest>,
    /// `dm-verity` hash tree image (`ninelives-verity-{a,b}`).
    pub verity_hash_tree: ArtifactDigest,
    /// Expected 32-byte `dm-verity` root hash in lowercase hex.
    pub verity_root_hash_hex: String,
    /// Expected `dm-verity` salt in lowercase hex (1..=64 bytes).
    pub verity_salt_hex: String,
}

/// An authorized Ed25519 release-signing key in the machine's pinned trust policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSigner {
    /// Unique signer identifier (e.g. `"release-root-1"`).
    pub id: String,
    /// Lowercase hex-encoded 32-byte Ed25519 public key.
    pub public_key_hex: String,
}

/// Machine-local update trust policy (pinned root of trust for S22).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPolicy {
    /// Required minimum number of distinct valid release signers (`M` of `N`).
    pub threshold: u32,
    /// Authorized Ed25519 release signers (`N` signers).
    pub signers: Vec<ReleaseSigner>,
    /// Maximum allowed manifest lifetime (`expires_at - issued_at`) and age
    /// (`now - issued_at`) in seconds.
    pub max_manifest_age_secs: u64,
    /// Whether `ImageVariant::Development` images are allowed.
    /// Production machines MUST keep this `false` (T49 / S22).
    pub allow_dev_images: bool,
    /// Expected CPU architecture of this machine.
    pub expected_arch: Arch,
    /// Expected NineLives role profile of this machine.
    pub expected_profile: RoleProfile,
}

/// Signed release manifest payload describing an A/B image update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateManifest {
    /// Manifest schema version; must equal [`MANIFEST_VERSION`].
    pub format_version: u32,
    /// Human-readable release version (e.g. `"0.4.0"`).
    pub release_version: String,
    /// Strictly monotonic S13 security epoch for this image.
    pub security_epoch: u64,
    /// Minimum S13 security epoch floor asserted by offline targets metadata.
    /// Must satisfy `min_security_epoch <= security_epoch`.
    pub min_security_epoch: u64,
    /// Unix timestamp (seconds) when this update metadata was issued.
    pub issued_at: u64,
    /// Unix timestamp (seconds) after which this metadata MUST be rejected.
    pub expires_at: u64,
    /// Optional S9 patch deadline timestamp (Unix seconds) for compliance tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_deadline_at: Option<u64>,
    /// Target CPU architecture.
    pub arch: Arch,
    /// Target machine role profile.
    pub profile: RoleProfile,
    /// Production or development image marker (T49).
    pub variant: ImageVariant,
    /// Supported Felix data-partition schema version range (T51).
    pub felix_data_compat: DataFormatCompat,
    /// Cryptographic digests, bounds, and verity parameters for slot artifacts.
    pub artifacts: UpdateArtifacts,
}

/// A single Ed25519 signature over [`canonical_manifest_bytes`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    /// Signer identifier matching a [`ReleaseSigner::id`] in [`TrustPolicy`].
    pub signer_id: String,
    /// Lowercase hex-encoded 64-byte Ed25519 signature.
    pub sig_hex: String,
}

/// An [`UpdateManifest`] accompanied by M-of-N release signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUpdate {
    /// Release metadata payload.
    pub manifest: UpdateManifest,
    /// Detached Ed25519 signatures over [`canonical_manifest_bytes`].
    pub signatures: Vec<Signature>,
}

/// Serialized Ed25519 release-signer key file (`0600`) for `nl-update keygen` / `sign`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerKeyFile {
    /// Signer identifier.
    pub signer_id: String,
    /// Lowercase hex-encoded 32-byte Ed25519 public key.
    pub public_key_hex: String,
    /// Lowercase hex-encoded PKCS#8 v2 Ed25519 private key bytes.
    pub pkcs8_hex: String,
}

/// In-memory Ed25519 release signer whose PKCS#8 material is zeroized on drop.
pub struct Ed25519Signer {
    signer_id: String,
    pkcs8: Zeroizing<Vec<u8>>,
    public_key: [u8; ED25519_PUBLIC_KEY_LEN],
}

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("signer_id", &self.signer_id)
            .field("public_key_hex", &hex_encode(&self.public_key))
            .finish_non_exhaustive()
    }
}

/// Summary produced when an update bundle passes S22 verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedUpdate {
    /// Release version string.
    pub release_version: String,
    /// Monotonic security epoch.
    pub security_epoch: u64,
    /// Minimum security epoch carried by the manifest.
    pub min_security_epoch: u64,
    /// SHA-256 of [`canonical_manifest_bytes`] in lowercase hex.
    pub manifest_sha256_hex: String,
    /// Distinct authorized signer IDs whose signatures verified.
    pub verified_signers: Vec<String>,
    /// Verified artifact file hashes if artifact verification was executed.
    pub artifacts_verified: bool,
    /// Optional Secure Boot UKI & `dbx` verification summary (#9, S13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure_boot: Option<crate::secure_boot::UkiVerification>,
}

/// S9 patch-deadline compliance state for a running machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchDeadlineStatus {
    /// Whether the machine is currently past its S9 patch deadline.
    pub overdue: bool,
    /// Seconds past the deadline (`0` if compliant or no deadline set).
    pub overdue_secs: u64,
    /// Configured deadline timestamp, if any.
    pub deadline_at: Option<u64>,
}

/// Errors returned by manifest parsing, signing, verification, and artifact hashing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    /// Input exceeded maximum permitted byte size.
    Oversized { actual: usize, max: usize },
    /// JSON parsing or serialization error.
    Json(String),
    /// Unsupported manifest format version.
    UnsupportedVersion(u32),
    /// Invalid field value (e.g. empty version, invalid hex, bad filename).
    InvalidField { field: &'static str, detail: String },
    /// Invalid trust policy configuration.
    InvalidPolicy(String),
    /// Manifest validity window is malformed (`issued_at >= expires_at` or exceeds max age).
    InvalidValidityWindow {
        issued_at: u64,
        expires_at: u64,
        max_age_secs: u64,
    },
    /// Manifest is not yet valid (`now < issued_at`).
    NotYetValid { now: u64, issued_at: u64 },
    /// Manifest has expired (`now > expires_at`) — S22 stale/replay rejection.
    Expired { now: u64, expires_at: u64 },
    /// Manifest age exceeds trust policy `max_manifest_age_secs`.
    TooOld { age_secs: u64, max_age_secs: u64 },
    /// Production machine refused a development image (T49 / S22).
    DevelopmentImageRefused,
    /// Architecture mismatch between manifest and machine policy.
    ArchMismatch { expected: Arch, actual: Arch },
    /// Role profile mismatch between manifest and machine policy.
    ProfileMismatch {
        expected: RoleProfile,
        actual: RoleProfile,
    },
    /// S13 anti-rollback refusal: candidate epoch is below local floor.
    RollbackRefused {
        candidate_epoch: u64,
        min_epoch: u64,
    },
    /// T51 refusal: candidate Felix cannot read the machine's data partition.
    DataFormatIncompatible {
        local_format: u32,
        supported_min: u32,
        supported_max: u32,
    },
    /// Signature list contains an unknown signer ID.
    UnknownSigner(String),
    /// Signature list contains duplicate entries for the same signer ID.
    DuplicateSigner(String),
    /// Ed25519 signature verification failed for a listed signer.
    InvalidSignature(String),
    /// Fewer than `threshold` valid distinct signatures were verified.
    InsufficientQuorum { valid: usize, required: u32 },
    /// Artifact size violated expected or min/max bounds.
    ArtifactSizeMismatch {
        artifact: &'static str,
        actual: u64,
        expected: u64,
        min: u64,
        max: u64,
    },
    /// Artifact SHA-256 did not match the signed manifest digest.
    ArtifactHashMismatch {
        artifact: &'static str,
        expected: String,
        actual: String,
    },
    /// Cryptographic key generation or signing error.
    Crypto(String),
    /// Filesystem I/O error reading an artifact or manifest.
    Io(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::Oversized { actual, max } => {
                write!(f, "input size {actual} exceeds maximum {max} bytes")
            }
            ManifestError::Json(msg) => write!(f, "json error: {msg}"),
            ManifestError::UnsupportedVersion(v) => {
                write!(f, "unsupported manifest format version {v}")
            }
            ManifestError::InvalidField { field, detail } => {
                write!(f, "invalid field `{field}`: {detail}")
            }
            ManifestError::InvalidPolicy(msg) => write!(f, "invalid trust policy: {msg}"),
            ManifestError::InvalidValidityWindow {
                issued_at,
                expires_at,
                max_age_secs,
            } => write!(
                f,
                "invalid validity window [{issued_at}, {expires_at}] (max age {max_age_secs}s)"
            ),
            ManifestError::NotYetValid { now, issued_at } => {
                write!(
                    f,
                    "manifest not yet valid: now={now} < issued_at={issued_at}"
                )
            }
            ManifestError::Expired { now, expires_at } => {
                write!(f, "manifest expired: now={now} > expires_at={expires_at}")
            }
            ManifestError::TooOld {
                age_secs,
                max_age_secs,
            } => write!(
                f,
                "manifest age {age_secs}s exceeds policy maximum {max_age_secs}s"
            ),
            ManifestError::DevelopmentImageRefused => {
                write!(f, "production machine refuses development image (T49/S22)")
            }
            ManifestError::ArchMismatch { expected, actual } => {
                write!(
                    f,
                    "architecture mismatch: expected {expected}, got {actual}"
                )
            }
            ManifestError::ProfileMismatch { expected, actual } => {
                write!(f, "profile mismatch: expected {expected}, got {actual}")
            }
            ManifestError::RollbackRefused {
                candidate_epoch,
                min_epoch,
            } => write!(
                f,
                "anti-rollback refusal (S13): candidate security_epoch {candidate_epoch} < floor {min_epoch}"
            ),
            ManifestError::DataFormatIncompatible {
                local_format,
                supported_min,
                supported_max,
            } => write!(
                f,
                "data format incompatible (T51): local format {local_format} outside supported [{supported_min}, {supported_max}]"
            ),
            ManifestError::UnknownSigner(id) => write!(f, "unknown release signer `{id}`"),
            ManifestError::DuplicateSigner(id) => write!(f, "duplicate release signer `{id}`"),
            ManifestError::InvalidSignature(id) => {
                write!(f, "invalid Ed25519 signature from signer `{id}`")
            }
            ManifestError::InsufficientQuorum { valid, required } => {
                write!(
                    f,
                    "insufficient release signing quorum: {valid} valid < {required} required"
                )
            }
            ManifestError::ArtifactSizeMismatch {
                artifact,
                actual,
                expected,
                min,
                max,
            } => write!(
                f,
                "artifact `{artifact}` size {actual} violates expected={expected}, bounds=[{min}, {max}]"
            ),
            ManifestError::ArtifactHashMismatch {
                artifact,
                expected,
                actual,
            } => write!(
                f,
                "artifact `{artifact}` SHA-256 mismatch: expected {expected}, got {actual}"
            ),
            ManifestError::Crypto(msg) => write!(f, "crypto error: {msg}"),
            ManifestError::Io(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for ManifestError {}

impl Ed25519Signer {
    /// Generates a fresh Ed25519 release signing keypair.
    ///
    /// # Errors
    ///
    /// Returns [`ManifestError::InvalidField`] if `signer_id` is invalid, or
    /// [`ManifestError::Crypto`] if key generation fails.
    pub fn generate(signer_id: impl Into<String>) -> Result<Self, ManifestError> {
        let signer_id = signer_id.into();
        validate_signer_id(&signer_id)?;
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| ManifestError::Crypto("Ed25519 keygen failed".to_owned()))?;
        let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
        let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| ManifestError::Crypto("failed to parse generated PKCS#8".to_owned()))?;
        let mut public_key = [0u8; ED25519_PUBLIC_KEY_LEN];
        let pk_bytes = kp.public_key().as_ref();
        if pk_bytes.len() != ED25519_PUBLIC_KEY_LEN {
            return Err(ManifestError::Crypto(
                "unexpected Ed25519 public key length".to_owned(),
            ));
        }
        public_key.copy_from_slice(pk_bytes);
        Ok(Self {
            signer_id,
            pkcs8,
            public_key,
        })
    }

    /// Loads a signer from a parsed [`SignerKeyFile`].
    ///
    /// # Errors
    ///
    /// Returns an error if the signer ID, hex encoding, or PKCS#8 bytes are invalid,
    /// or if the stored public key does not match the private key.
    pub fn from_key_file(file: &SignerKeyFile) -> Result<Self, ManifestError> {
        validate_signer_id(&file.signer_id)?;
        let pkcs8_raw =
            hex_decode(&file.pkcs8_hex).map_err(|detail| ManifestError::InvalidField {
                field: "pkcs8_hex",
                detail,
            })?;
        let pkcs8 = Zeroizing::new(pkcs8_raw);
        let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| ManifestError::Crypto("invalid Ed25519 PKCS#8 key".to_owned()))?;
        let expected_pk =
            decode_fixed_hex::<ED25519_PUBLIC_KEY_LEN>(&file.public_key_hex, "public_key_hex")?;
        let actual_pk = kp.public_key().as_ref();
        if actual_pk != expected_pk {
            return Err(ManifestError::Crypto(
                "key file public_key_hex does not match private key".to_owned(),
            ));
        }
        Ok(Self {
            signer_id: file.signer_id.clone(),
            pkcs8,
            public_key: expected_pk,
        })
    }

    /// Exports this signer as a serializable [`SignerKeyFile`].
    #[must_use]
    pub fn to_key_file(&self) -> SignerKeyFile {
        SignerKeyFile {
            signer_id: self.signer_id.clone(),
            public_key_hex: hex_encode(&self.public_key),
            pkcs8_hex: hex_encode(&self.pkcs8),
        }
    }

    /// Returns the public [`ReleaseSigner`] entry for trust policies.
    #[must_use]
    pub fn release_signer(&self) -> ReleaseSigner {
        ReleaseSigner {
            id: self.signer_id.clone(),
            public_key_hex: hex_encode(&self.public_key),
        }
    }

    /// Returns the signer's identifier.
    #[must_use]
    pub fn signer_id(&self) -> &str {
        &self.signer_id
    }

    /// Produces a detached Ed25519 [`Signature`] over [`canonical_manifest_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the manifest fails structural validation or signing fails.
    pub fn sign_manifest(&self, manifest: &UpdateManifest) -> Result<Signature, ManifestError> {
        let canonical = canonical_manifest_bytes(manifest)?;
        let kp = Ed25519KeyPair::from_pkcs8(&self.pkcs8)
            .map_err(|_| ManifestError::Crypto("failed to load PKCS#8 key".to_owned()))?;
        let sig = kp.sign(&canonical);
        Ok(Signature {
            signer_id: self.signer_id.clone(),
            sig_hex: hex_encode(sig.as_ref()),
        })
    }
}

/// Signs `manifest` with all provided `signers` and returns a [`SignedUpdate`].
///
/// # Errors
///
/// Returns an error if `manifest` is structurally invalid or any signer fails.
pub fn sign_update(
    manifest: UpdateManifest,
    signers: &[&Ed25519Signer],
) -> Result<SignedUpdate, ManifestError> {
    let mut signatures = Vec::with_capacity(signers.len());
    for signer in signers {
        signatures.push(signer.sign_manifest(&manifest)?);
    }
    Ok(SignedUpdate {
        manifest,
        signatures,
    })
}

/// Parses a [`SignedUpdate`] from bounded JSON bytes.
///
/// # Errors
///
/// Returns [`ManifestError::Oversized`] or [`ManifestError::Json`].
pub fn parse_signed_update(bytes: &[u8]) -> Result<SignedUpdate, ManifestError> {
    if bytes.len() > MAX_SIGNED_UPDATE_BYTES {
        return Err(ManifestError::Oversized {
            actual: bytes.len(),
            max: MAX_SIGNED_UPDATE_BYTES,
        });
    }
    serde_json::from_slice(bytes).map_err(|e| ManifestError::Json(e.to_string()))
}

/// Parses a [`TrustPolicy`] from bounded JSON bytes and validates it.
///
/// # Errors
///
/// Returns [`ManifestError::Oversized`], [`ManifestError::Json`], or [`ManifestError::InvalidPolicy`].
pub fn parse_trust_policy(bytes: &[u8]) -> Result<TrustPolicy, ManifestError> {
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(ManifestError::Oversized {
            actual: bytes.len(),
            max: MAX_POLICY_BYTES,
        });
    }
    let policy: TrustPolicy =
        serde_json::from_slice(bytes).map_err(|e| ManifestError::Json(e.to_string()))?;
    validate_policy(&policy)?;
    Ok(policy)
}

/// Validates a [`TrustPolicy`] for well-formed signers, unique IDs/keys, and valid quorum.
///
/// # Errors
///
/// Returns [`ManifestError::InvalidPolicy`] or [`ManifestError::InvalidField`].
pub fn validate_policy(policy: &TrustPolicy) -> Result<(), ManifestError> {
    if policy.signers.is_empty() {
        return Err(ManifestError::InvalidPolicy(
            "signers list must not be empty".to_owned(),
        ));
    }
    if policy.signers.len() > MAX_SIGNERS {
        return Err(ManifestError::InvalidPolicy(format!(
            "too many signers: {} > {MAX_SIGNERS}",
            policy.signers.len()
        )));
    }
    if policy.threshold == 0 {
        return Err(ManifestError::InvalidPolicy(
            "threshold must be at least 1".to_owned(),
        ));
    }
    let signer_count = u32::try_from(policy.signers.len()).unwrap_or(u32::MAX);
    if policy.threshold > signer_count {
        return Err(ManifestError::InvalidPolicy(format!(
            "threshold {} exceeds signer count {}",
            policy.threshold, signer_count
        )));
    }
    if policy.max_manifest_age_secs == 0 {
        return Err(ManifestError::InvalidPolicy(
            "max_manifest_age_secs must be positive".to_owned(),
        ));
    }
    let mut seen_ids = BTreeSet::new();
    let mut seen_keys = BTreeSet::new();
    for signer in &policy.signers {
        validate_signer_id(&signer.id)?;
        let pk = decode_fixed_hex::<ED25519_PUBLIC_KEY_LEN>(
            &signer.public_key_hex,
            "signers.public_key_hex",
        )?;
        if !seen_ids.insert(signer.id.as_str()) {
            return Err(ManifestError::InvalidPolicy(format!(
                "duplicate signer id `{}`",
                signer.id
            )));
        }
        if !seen_keys.insert(pk) {
            return Err(ManifestError::InvalidPolicy(format!(
                "duplicate public key for signer `{}`",
                signer.id
            )));
        }
    }
    Ok(())
}

/// Validates structural invariants of an [`UpdateManifest`] independent of signatures or time.
///
/// # Errors
///
/// Returns [`ManifestError`] describing the first violation found.
pub fn validate_manifest_structure(manifest: &UpdateManifest) -> Result<(), ManifestError> {
    if manifest.format_version != MANIFEST_VERSION {
        return Err(ManifestError::UnsupportedVersion(manifest.format_version));
    }
    if manifest.release_version.is_empty()
        || manifest.release_version.len() > MAX_VERSION_LEN
        || !manifest
            .release_version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(ManifestError::InvalidField {
            field: "release_version",
            detail: "must be 1..=64 ASCII [A-Za-z0-9._+-] characters".to_owned(),
        });
    }
    if manifest.security_epoch == 0 {
        return Err(ManifestError::InvalidField {
            field: "security_epoch",
            detail: "must be >= 1".to_owned(),
        });
    }
    if manifest.min_security_epoch > manifest.security_epoch {
        return Err(ManifestError::InvalidField {
            field: "min_security_epoch",
            detail: format!(
                "{} exceeds manifest security_epoch {}",
                manifest.min_security_epoch, manifest.security_epoch
            ),
        });
    }
    if manifest.issued_at >= manifest.expires_at {
        return Err(ManifestError::InvalidValidityWindow {
            issued_at: manifest.issued_at,
            expires_at: manifest.expires_at,
            max_age_secs: 0,
        });
    }
    if manifest.felix_data_compat.min_data_format == 0
        || manifest.felix_data_compat.min_data_format > manifest.felix_data_compat.max_data_format
    {
        return Err(ManifestError::InvalidField {
            field: "felix_data_compat",
            detail: "must satisfy 1 <= min_data_format <= max_data_format".to_owned(),
        });
    }
    validate_artifact_digest("artifacts.rootfs", &manifest.artifacts.rootfs)?;
    validate_artifact_digest("artifacts.kernel", &manifest.artifacts.kernel)?;
    if let Some(initrd) = &manifest.artifacts.initrd {
        validate_artifact_digest("artifacts.initrd", initrd)?;
    }
    validate_artifact_digest(
        "artifacts.verity_hash_tree",
        &manifest.artifacts.verity_hash_tree,
    )?;
    let root_hash = decode_fixed_hex::<SHA256_LEN>(
        &manifest.artifacts.verity_root_hash_hex,
        "artifacts.verity_root_hash_hex",
    )?;
    if root_hash == [0u8; SHA256_LEN] {
        return Err(ManifestError::InvalidField {
            field: "artifacts.verity_root_hash_hex",
            detail: "verity root hash must not be all zeros".to_owned(),
        });
    }
    let salt = hex_decode(&manifest.artifacts.verity_salt_hex).map_err(|detail| {
        ManifestError::InvalidField {
            field: "artifacts.verity_salt_hex",
            detail,
        }
    })?;
    if salt.is_empty() || salt.len() > 64 {
        return Err(ManifestError::InvalidField {
            field: "artifacts.verity_salt_hex",
            detail: "verity salt must be 1..=64 bytes".to_owned(),
        });
    }
    Ok(())
}

/// Encodes `manifest` into deterministic, length-prefixed, domain-separated
/// canonical bytes for Ed25519 signing and verification.
///
/// # Errors
///
/// Returns an error if the manifest fails [`validate_manifest_structure`].
pub fn canonical_manifest_bytes(manifest: &UpdateManifest) -> Result<Vec<u8>, ManifestError> {
    validate_manifest_structure(manifest)?;
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(MANIFEST_DOMAIN);
    put_u32(&mut out, manifest.format_version);
    put_str(&mut out, &manifest.release_version);
    put_u64(&mut out, manifest.security_epoch);
    put_u64(&mut out, manifest.min_security_epoch);
    put_u64(&mut out, manifest.issued_at);
    put_u64(&mut out, manifest.expires_at);
    match manifest.patch_deadline_at {
        Some(ts) => {
            out.push(1);
            put_u64(&mut out, ts);
        }
        None => out.push(0),
    }
    put_str(&mut out, manifest.arch.as_str());
    put_str(&mut out, manifest.profile.as_str());
    put_str(&mut out, manifest.variant.as_str());
    put_u32(&mut out, manifest.felix_data_compat.min_data_format);
    put_u32(&mut out, manifest.felix_data_compat.max_data_format);
    put_str(&mut out, manifest.artifacts.rootfs_format.as_str());
    put_artifact(&mut out, &manifest.artifacts.rootfs);
    put_artifact(&mut out, &manifest.artifacts.kernel);
    match &manifest.artifacts.initrd {
        Some(initrd) => {
            out.push(1);
            put_artifact(&mut out, initrd);
        }
        None => out.push(0),
    }
    put_artifact(&mut out, &manifest.artifacts.verity_hash_tree);
    put_str(&mut out, &manifest.artifacts.verity_root_hash_hex);
    put_str(&mut out, &manifest.artifacts.verity_salt_hex);
    Ok(out)
}

/// Verifies a [`SignedUpdate`] against the machine's pinned [`TrustPolicy`],
/// authenticated current time `now` (S15), locally persisted S13 anti-rollback
/// `min_epoch_floor`, and optional `local_data_format` version (T51).
///
/// # Errors
///
/// Fails closed on any policy, signature, freshness, variant, arch/profile,
/// anti-rollback, or data-format violation.
pub fn verify_update(
    signed: &SignedUpdate,
    policy: &TrustPolicy,
    now: u64,
    min_epoch_floor: u64,
    local_data_format: Option<u32>,
) -> Result<VerifiedUpdate, ManifestError> {
    validate_policy(policy)?;
    let canonical = canonical_manifest_bytes(&signed.manifest)?;

    // 1. Check signature list bounds and M-of-N Ed25519 quorum BEFORE accepting
    //    any claims inside the manifest.
    if signed.signatures.len() > MAX_SIGNATURES {
        return Err(ManifestError::InvalidField {
            field: "signatures",
            detail: format!(
                "too many signatures: {} > {MAX_SIGNATURES}",
                signed.signatures.len()
            ),
        });
    }
    let mut authorized: BTreeMap<&str, [u8; ED25519_PUBLIC_KEY_LEN]> = BTreeMap::new();
    for s in &policy.signers {
        let pk = decode_fixed_hex::<ED25519_PUBLIC_KEY_LEN>(
            &s.public_key_hex,
            "signers.public_key_hex",
        )?;
        authorized.insert(s.id.as_str(), pk);
    }

    let mut verified_signers = Vec::new();
    let mut seen_signers = BTreeSet::new();
    for sig in &signed.signatures {
        validate_signer_id(&sig.signer_id)?;
        if !seen_signers.insert(sig.signer_id.as_str()) {
            return Err(ManifestError::DuplicateSigner(sig.signer_id.clone()));
        }
        let Some(pk) = authorized.get(sig.signer_id.as_str()) else {
            return Err(ManifestError::UnknownSigner(sig.signer_id.clone()));
        };
        let sig_bytes =
            decode_fixed_hex::<ED25519_SIGNATURE_LEN>(&sig.sig_hex, "signatures.sig_hex")?;
        let verifier = UnparsedPublicKey::new(&ED25519, pk);
        verifier
            .verify(&canonical, &sig_bytes)
            .map_err(|_| ManifestError::InvalidSignature(sig.signer_id.clone()))?;
        verified_signers.push(sig.signer_id.clone());
    }
    let required_usize = usize::try_from(policy.threshold).unwrap_or(usize::MAX);
    if verified_signers.len() < required_usize {
        return Err(ManifestError::InsufficientQuorum {
            valid: verified_signers.len(),
            required: policy.threshold,
        });
    }

    let m = &signed.manifest;

    // 2. Freshness against S15 authenticated time.
    let window = m.expires_at.saturating_sub(m.issued_at);
    if window == 0 || window > policy.max_manifest_age_secs {
        return Err(ManifestError::InvalidValidityWindow {
            issued_at: m.issued_at,
            expires_at: m.expires_at,
            max_age_secs: policy.max_manifest_age_secs,
        });
    }
    if now < m.issued_at {
        return Err(ManifestError::NotYetValid {
            now,
            issued_at: m.issued_at,
        });
    }
    if now > m.expires_at {
        return Err(ManifestError::Expired {
            now,
            expires_at: m.expires_at,
        });
    }
    let age_secs = now.saturating_sub(m.issued_at);
    if age_secs > policy.max_manifest_age_secs {
        return Err(ManifestError::TooOld {
            age_secs,
            max_age_secs: policy.max_manifest_age_secs,
        });
    }

    // 3. T49: Production refuses development images.
    if m.variant == ImageVariant::Development && !policy.allow_dev_images {
        return Err(ManifestError::DevelopmentImageRefused);
    }

    // 4. Architecture and role profile match.
    if m.arch != policy.expected_arch {
        return Err(ManifestError::ArchMismatch {
            expected: policy.expected_arch,
            actual: m.arch,
        });
    }
    if m.profile != policy.expected_profile {
        return Err(ManifestError::ProfileMismatch {
            expected: policy.expected_profile,
            actual: m.profile,
        });
    }

    // 5. S13 anti-rollback security epoch floor.
    if m.security_epoch < min_epoch_floor {
        return Err(ManifestError::RollbackRefused {
            candidate_epoch: m.security_epoch,
            min_epoch: min_epoch_floor,
        });
    }

    // 6. T51 Felix data-partition format compatibility.
    if let Some(local_fmt) = local_data_format
        && !m.felix_data_compat.supports(local_fmt)
    {
        return Err(ManifestError::DataFormatIncompatible {
            local_format: local_fmt,
            supported_min: m.felix_data_compat.min_data_format,
            supported_max: m.felix_data_compat.max_data_format,
        });
    }

    let manifest_sha256_hex = sha256_hex(&canonical);
    Ok(VerifiedUpdate {
        release_version: m.release_version.clone(),
        security_epoch: m.security_epoch,
        min_security_epoch: m.min_security_epoch,
        manifest_sha256_hex,
        verified_signers,
        artifacts_verified: false,
        secure_boot: None,
    })
}

/// Verifies all artifact files referenced by `manifest` inside `artifacts_dir`
/// using streaming SHA-256 and exact byte-size / bounds checks.
///
/// # Errors
///
/// Returns [`ManifestError`] on any missing file, symlink, size mismatch, or
/// SHA-256 mismatch.
pub fn verify_artifacts_dir(
    manifest: &UpdateManifest,
    artifacts_dir: &Path,
) -> Result<(), ManifestError> {
    validate_manifest_structure(manifest)?;
    verify_artifact_file(
        "rootfs",
        &artifacts_dir.join(&manifest.artifacts.rootfs.filename),
        &manifest.artifacts.rootfs,
    )?;
    verify_artifact_file(
        "kernel",
        &artifacts_dir.join(&manifest.artifacts.kernel.filename),
        &manifest.artifacts.kernel,
    )?;
    if let Some(initrd) = &manifest.artifacts.initrd {
        verify_artifact_file("initrd", &artifacts_dir.join(&initrd.filename), initrd)?;
    }
    verify_artifact_file(
        "verity_hash_tree",
        &artifacts_dir.join(&manifest.artifacts.verity_hash_tree.filename),
        &manifest.artifacts.verity_hash_tree,
    )?;
    Ok(())
}

/// Streams `path` (refusing symlinks on Unix), checks exact byte length and
/// `[min_size_bytes, max_size_bytes]`, and verifies SHA-256 against `expected`.
///
/// # Errors
///
/// Returns [`ManifestError::Io`], [`ManifestError::ArtifactSizeMismatch`], or
/// [`ManifestError::ArtifactHashMismatch`].
pub fn verify_artifact_file(
    artifact: &'static str,
    path: &Path,
    expected: &ArtifactDigest,
) -> Result<u64, ManifestError> {
    let mut file = open_regular_nofollow(path)?;
    let meta = file
        .metadata()
        .map_err(|e| ManifestError::Io(format!("{}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(ManifestError::Io(format!(
            "{}: not a regular file",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_LEN];
    let mut total: u64 = 0;
    let hard_cap = expected.max_size_bytes.saturating_add(1);
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| ManifestError::Io(format!("{}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or(&[]);
        hasher.update(chunk);
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > hard_cap {
            return Err(ManifestError::ArtifactSizeMismatch {
                artifact,
                actual: total,
                expected: expected.size_bytes,
                min: expected.min_size_bytes,
                max: expected.max_size_bytes,
            });
        }
    }
    if total < expected.min_size_bytes
        || total > expected.max_size_bytes
        || total != expected.size_bytes
    {
        return Err(ManifestError::ArtifactSizeMismatch {
            artifact,
            actual: total,
            expected: expected.size_bytes,
            min: expected.min_size_bytes,
            max: expected.max_size_bytes,
        });
    }
    let actual_hex = hex_encode(&hasher.finalize());
    if actual_hex != expected.sha256_hex {
        return Err(ManifestError::ArtifactHashMismatch {
            artifact,
            expected: expected.sha256_hex.clone(),
            actual: actual_hex,
        });
    }
    Ok(total)
}

/// Computes the SHA-256 hex digest and byte length of a regular file on disk.
///
/// # Errors
///
/// Returns [`ManifestError::Io`] if the path is missing, a symlink, or unreadable.
pub fn hash_file(path: &Path) -> Result<(String, u64), ManifestError> {
    let mut file = open_regular_nofollow(path)?;
    let meta = file
        .metadata()
        .map_err(|e| ManifestError::Io(format!("{}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(ManifestError::Io(format!(
            "{}: not a regular file",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_LEN];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| ManifestError::Io(format!("{}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or(&[]));
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok((hex_encode(&hasher.finalize()), total))
}

/// Evaluates S9 patch-deadline compliance against authenticated time `now`.
#[must_use]
pub fn evaluate_patch_deadline(deadline_at: Option<u64>, now: u64) -> PatchDeadlineStatus {
    match deadline_at {
        Some(deadline) if now > deadline => PatchDeadlineStatus {
            overdue: true,
            overdue_secs: now.saturating_sub(deadline),
            deadline_at: Some(deadline),
        },
        other => PatchDeadlineStatus {
            overdue: false,
            overdue_secs: 0,
            deadline_at: other,
        },
    }
}

/// Computes lowercase hex SHA-256 of an in-memory slice.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&h), Some(&l)) = (TABLE.get(hi), TABLE.get(lo)) {
            out.push(char::from(h));
            out.push(char::from(l));
        }
    }
    out
}

/// Decodes a strict lowercase hexadecimal string into bytes.
///
/// # Errors
///
/// Returns an error message on odd length or non-lowercase-hex characters.
pub fn hex_decode(input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err("hex string must have even length".to_owned());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while let (Some(&hi_b), Some(&lo_b)) = (bytes.get(i), bytes.get(i.saturating_add(1))) {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
        i = i.saturating_add(2);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b.saturating_sub(b'0')),
        b'a'..=b'f' => Ok(b.saturating_sub(b'a').saturating_add(10)),
        _ => Err("must be lowercase hexadecimal [0-9a-f]".to_owned()),
    }
}

fn decode_fixed_hex<const N: usize>(
    input: &str,
    field: &'static str,
) -> Result<[u8; N], ManifestError> {
    let raw = hex_decode(input).map_err(|detail| ManifestError::InvalidField { field, detail })?;
    let expected_len = N;
    if raw.len() != expected_len {
        return Err(ManifestError::InvalidField {
            field,
            detail: format!("expected {expected_len} bytes, got {}", raw.len()),
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn validate_signer_id(id: &str) -> Result<(), ManifestError> {
    if id.is_empty()
        || id.len() > MAX_SIGNER_ID
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ManifestError::InvalidField {
            field: "signer_id",
            detail: "must be 1..=64 ASCII [A-Za-z0-9._-] characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_bare_filename(field: &'static str, name: &str) -> Result<(), ManifestError> {
    if name.is_empty()
        || name.len() > MAX_FILENAME_LEN
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(ManifestError::InvalidField {
            field,
            detail: format!("unsafe artifact filename `{name}`"),
        });
    }
    Ok(())
}

fn validate_artifact_digest(
    field: &'static str,
    digest: &ArtifactDigest,
) -> Result<(), ManifestError> {
    validate_bare_filename(field, &digest.filename)?;
    let _ = decode_fixed_hex::<SHA256_LEN>(&digest.sha256_hex, field)?;
    if digest.min_size_bytes == 0
        || digest.min_size_bytes > digest.max_size_bytes
        || digest.size_bytes < digest.min_size_bytes
        || digest.size_bytes > digest.max_size_bytes
    {
        return Err(ManifestError::InvalidField {
            field,
            detail: format!(
                "invalid size bounds: size={}, min={}, max={}",
                digest.size_bytes, digest.min_size_bytes, digest.max_size_bytes
            ),
        });
    }
    Ok(())
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    put_u32(out, len);
    out.extend_from_slice(s.as_bytes());
}

fn put_artifact(out: &mut Vec<u8>, a: &ArtifactDigest) {
    put_str(out, &a.filename);
    put_str(out, &a.sha256_hex);
    put_u64(out, a.size_bytes);
    put_u64(out, a.min_size_bytes);
    put_u64(out, a.max_size_bytes);
}

pub(crate) fn open_regular_nofollow(path: &Path) -> Result<File, ManifestError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .map_err(|e| ManifestError::Io(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy_and_signers() -> (TrustPolicy, Ed25519Signer, Ed25519Signer, Ed25519Signer) {
        let s1 = Ed25519Signer::generate("release-1").unwrap();
        let s2 = Ed25519Signer::generate("release-2").unwrap();
        let s3 = Ed25519Signer::generate("release-3").unwrap();
        let policy = TrustPolicy {
            threshold: 2,
            signers: vec![
                s1.release_signer(),
                s2.release_signer(),
                s3.release_signer(),
            ],
            max_manifest_age_secs: DEFAULT_MAX_MANIFEST_AGE_SECS,
            allow_dev_images: false,
            expected_arch: Arch::X86_64,
            expected_profile: RoleProfile::Core,
        };
        (policy, s1, s2, s3)
    }

    fn sample_manifest() -> UpdateManifest {
        UpdateManifest {
            format_version: MANIFEST_VERSION,
            release_version: "0.2.0".to_owned(),
            security_epoch: 2,
            min_security_epoch: 2,
            issued_at: 1_800_000_000,
            expires_at: 1_800_000_000 + 86_400,
            patch_deadline_at: Some(1_800_000_000 + S9_HIGH_DEADLINE_SECS),
            arch: Arch::X86_64,
            profile: RoleProfile::Core,
            variant: ImageVariant::Production,
            felix_data_compat: DataFormatCompat {
                min_data_format: 1,
                max_data_format: 2,
            },
            artifacts: UpdateArtifacts {
                rootfs_format: RootfsFormat::Erofs,
                rootfs: ArtifactDigest {
                    filename: "rootfs.erofs".to_owned(),
                    sha256_hex: sha256_hex(b"rootfs-v2"),
                    size_bytes: 9,
                    min_size_bytes: 1,
                    max_size_bytes: 1024,
                },
                kernel: ArtifactDigest {
                    filename: "ninelives.efi".to_owned(),
                    sha256_hex: sha256_hex(b"kernel-v2"),
                    size_bytes: 9,
                    min_size_bytes: 1,
                    max_size_bytes: 1024,
                },
                initrd: None,
                verity_hash_tree: ArtifactDigest {
                    filename: "verity.img".to_owned(),
                    sha256_hex: sha256_hex(b"verity-v2"),
                    size_bytes: 9,
                    min_size_bytes: 1,
                    max_size_bytes: 1024,
                },
                verity_root_hash_hex: sha256_hex(b"roothash-v2"),
                verity_salt_hex: hex_encode(&[0xab; 16]),
            },
        }
    }

    #[test]
    fn valid_2_of_3_signed_manifest_verifies() {
        let (policy, s1, s2, _s3) = sample_policy_and_signers();
        let manifest = sample_manifest();
        let signed = sign_update(manifest, &[&s1, &s2]).unwrap();
        let verified = verify_update(&signed, &policy, 1_800_000_500, 1, Some(1)).unwrap();
        assert_eq!(verified.release_version, "0.2.0");
        assert_eq!(verified.security_epoch, 2);
        assert_eq!(verified.verified_signers, vec!["release-1", "release-2"]);
    }

    #[test]
    fn rejects_insufficient_quorum() {
        let (policy, s1, _s2, _s3) = sample_policy_and_signers();
        let signed = sign_update(sample_manifest(), &[&s1]).unwrap();
        let err = verify_update(&signed, &policy, 1_800_000_500, 1, Some(1)).unwrap_err();
        assert_eq!(
            err,
            ManifestError::InsufficientQuorum {
                valid: 1,
                required: 2
            }
        );
    }

    #[test]
    fn rejects_duplicate_signer() {
        let (policy, s1, _s2, _s3) = sample_policy_and_signers();
        let signed = sign_update(sample_manifest(), &[&s1, &s1]).unwrap();
        let err = verify_update(&signed, &policy, 1_800_000_500, 1, Some(1)).unwrap_err();
        assert_eq!(err, ManifestError::DuplicateSigner("release-1".to_owned()));
    }

    #[test]
    fn rejects_unknown_signer() {
        let (policy, s1, _s2, _s3) = sample_policy_and_signers();
        let rogue = Ed25519Signer::generate("rogue-signer").unwrap();
        let signed = sign_update(sample_manifest(), &[&s1, &rogue]).unwrap();
        let err = verify_update(&signed, &policy, 1_800_000_500, 1, Some(1)).unwrap_err();
        assert_eq!(err, ManifestError::UnknownSigner("rogue-signer".to_owned()));
    }

    #[test]
    fn rejects_tampered_manifest_after_signing() {
        let (policy, s1, s2, _s3) = sample_policy_and_signers();
        let mut signed = sign_update(sample_manifest(), &[&s1, &s2]).unwrap();
        signed.manifest.artifacts.rootfs.sha256_hex = sha256_hex(b"tampered");
        let err = verify_update(&signed, &policy, 1_800_000_500, 1, Some(1)).unwrap_err();
        assert_eq!(err, ManifestError::InvalidSignature("release-1".to_owned()));
    }

    #[test]
    fn rejects_expired_replay_manifest() {
        let (policy, s1, s2, _s3) = sample_policy_and_signers();
        let signed = sign_update(sample_manifest(), &[&s1, &s2]).unwrap();
        let err = verify_update(&signed, &policy, 1_800_086_401, 1, Some(1)).unwrap_err();
        assert_eq!(
            err,
            ManifestError::Expired {
                now: 1_800_086_401,
                expires_at: 1_800_086_400
            }
        );
    }

    #[test]
    fn rejects_development_image_on_production_policy() {
        let (policy, s1, s2, _s3) = sample_policy_and_signers();
        let mut manifest = sample_manifest();
        manifest.variant = ImageVariant::Development;
        let signed = sign_update(manifest, &[&s1, &s2]).unwrap();
        let err = verify_update(&signed, &policy, 1_800_000_500, 1, Some(1)).unwrap_err();
        assert_eq!(err, ManifestError::DevelopmentImageRefused);
    }

    #[test]
    fn rejects_downgrade_below_s13_floor() {
        let (policy, s1, s2, _s3) = sample_policy_and_signers();
        let signed = sign_update(sample_manifest(), &[&s1, &s2]).unwrap();
        let err = verify_update(&signed, &policy, 1_800_000_500, 3, Some(1)).unwrap_err();
        assert_eq!(
            err,
            ManifestError::RollbackRefused {
                candidate_epoch: 2,
                min_epoch: 3
            }
        );
    }

    #[test]
    fn rejects_arch_and_profile_mismatch() {
        let (policy, s1, s2, _s3) = sample_policy_and_signers();
        let mut m1 = sample_manifest();
        m1.arch = Arch::Aarch64;
        let signed1 = sign_update(m1, &[&s1, &s2]).unwrap();
        assert_eq!(
            verify_update(&signed1, &policy, 1_800_000_500, 1, Some(1)).unwrap_err(),
            ManifestError::ArchMismatch {
                expected: Arch::X86_64,
                actual: Arch::Aarch64
            }
        );

        let mut m2 = sample_manifest();
        m2.profile = RoleProfile::Compute;
        let signed2 = sign_update(m2, &[&s1, &s2]).unwrap();
        assert_eq!(
            verify_update(&signed2, &policy, 1_800_000_500, 1, Some(1)).unwrap_err(),
            ManifestError::ProfileMismatch {
                expected: RoleProfile::Core,
                actual: RoleProfile::Compute
            }
        );
    }

    #[test]
    fn rejects_incompatible_felix_data_format() {
        let (policy, s1, s2, _s3) = sample_policy_and_signers();
        let signed = sign_update(sample_manifest(), &[&s1, &s2]).unwrap();
        let err = verify_update(&signed, &policy, 1_800_000_500, 1, Some(5)).unwrap_err();
        assert_eq!(
            err,
            ManifestError::DataFormatIncompatible {
                local_format: 5,
                supported_min: 1,
                supported_max: 2
            }
        );
    }

    #[test]
    fn evaluates_s9_patch_deadline() {
        let ok = evaluate_patch_deadline(Some(1_000), 999);
        assert!(!ok.overdue);
        assert_eq!(ok.overdue_secs, 0);

        let late = evaluate_patch_deadline(Some(1_000), 1_500);
        assert!(late.overdue);
        assert_eq!(late.overdue_secs, 500);
    }
}
