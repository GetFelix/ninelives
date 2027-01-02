//! Bridge between `nl-trust` and `ninelives_join`'s binary signed trust-set
//! format and `$DATA/trust-inbox/<service>/` machinery
//! (`docs/components/trust-updater.md`, `join/src/trustset.rs`,
//! `join/src/trustdir.rs`).

use std::fmt;
use std::io;
use std::path::Path;
use std::time::Duration;

use ninelives_join::data::DataDir;
use ninelives_join::trustdir::{self, Installed};
use ninelives_join::trustset::{self, Ca, Outcome};
use serde::Serialize;

use crate::bundle::hex_encode;

/// Structured status of a NineLives binary trust-set directory (`$DATA/trust/g<N>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BinaryTrustStatus {
    /// Active format identifier (`"ninelives-trustset-v1"`).
    pub format: &'static str,
    /// Cluster issuer name.
    pub cluster: String,
    /// Installed generation number.
    pub generation: u64,
    /// Active directory target (`g<N>`).
    pub current_dir: String,
    /// Whether the installed set carries a signature (false only on unsigned gen 1).
    pub signed: bool,
    /// Lowercase hex SHA-256 of the next authorized P-256 issuer root SPKI.
    pub next_signer_spki_sha256: String,
    /// Lowercase hex SHA-256 fingerprint of the installed set's signed bytes.
    pub fingerprint_sha256: String,
    /// Number of certificates installed for each of the six CAs.
    pub ca_root_counts: Vec<(String, usize)>,
}

/// Structured result of verifying a binary trust set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BinaryVerifyResult {
    /// Verification outcome (`"install"` or `"same"`).
    pub outcome: &'static str,
    /// Candidate generation.
    pub generation: u64,
    /// Cluster issuer name.
    pub cluster: String,
    /// SHA-256 fingerprint of the candidate's signed bytes.
    pub fingerprint_sha256: String,
}

/// Structured result of applying a binary trust set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BinaryApplyResult {
    /// Outcome (`"installed"` or `"same"`).
    pub outcome: &'static str,
    /// Active generation after the operation.
    pub generation: u64,
    /// Active directory target (`g<N>`).
    pub current_dir: String,
}

/// Structured result for one inbox file taken during a pass over
/// `$DATA/trust-inbox/<service>/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InboxItemReport {
    /// Renewal helper service name.
    pub service: String,
    /// Outcome (`"installed"`, `"same"`, or `"refused"`).
    pub outcome: &'static str,
    /// Active generation when installed or unchanged.
    pub generation: Option<u64>,
    /// Failure reason when refused.
    pub error: Option<String>,
    /// Whether the inbox file was removed after processing.
    pub removed: bool,
}

/// Errors from binary trust-set / inbox operations.
#[derive(Debug)]
pub enum InboxError {
    /// Trust directory or trust-set verification error.
    TrustDir(trustdir::Error),
    /// Filesystem I/O error.
    Io(io::Error),
}

impl fmt::Display for InboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TrustDir(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for InboxError {}

impl From<trustdir::Error> for InboxError {
    fn from(e: trustdir::Error) -> Self {
        Self::TrustDir(e)
    }
}

impl From<io::Error> for InboxError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Returns `true` when `dir` is a `$DATA` directory whose `trust/current`
/// symlink points at a NineLives `g<N>` generation directory.
#[must_use]
pub fn is_binary_data_dir(dir: &Path) -> bool {
    let Ok(target) = std::fs::read_link(dir.join(trustdir::CURRENT)) else {
        return false;
    };
    target
        .to_str()
        .is_some_and(|s| trustdir::parse_generation_dir(s).is_some())
}

/// Inspects the installed NineLives binary trust set under `$DATA/trust/current`.
///
/// # Errors
///
/// [`InboxError`] if `$DATA` cannot be opened or `trust/current` is invalid.
pub fn status_binary(data_dir: &Path) -> Result<BinaryTrustStatus, InboxError> {
    let data = DataDir::open(data_dir)?;
    let st = trustdir::status(&data)?;
    let next_spki_fp = trustset::fingerprint(&st.set.next_signer);
    let ca_root_counts = Ca::ALL
        .iter()
        .map(|&ca| (ca.file().to_owned(), st.set.roots(ca).len()))
        .collect();
    Ok(BinaryTrustStatus {
        format: "ninelives-trustset-v1",
        cluster: String::from_utf8_lossy(&st.set.issuer_name).into_owned(),
        generation: st.generation,
        current_dir: trustdir::generation_dir(st.generation),
        signed: st.set.is_signed(),
        next_signer_spki_sha256: hex_encode(&next_spki_fp),
        fingerprint_sha256: hex_encode(&st.fingerprint),
        ca_root_counts,
    })
}

/// Dry-run verification of a binary trust-set candidate against `$DATA/trust/current`.
///
/// # Errors
///
/// [`InboxError`] if verification fails or `$DATA` cannot be read.
pub fn verify_binary(
    data_dir: &Path,
    candidate: &[u8],
    now: Duration,
) -> Result<BinaryVerifyResult, InboxError> {
    let data = DataDir::open(data_dir)?;
    let (outcome, set) = trustdir::verify(&data, candidate, now)?;
    let fp = trustset::fingerprint(set.signed_bytes(candidate));
    Ok(BinaryVerifyResult {
        outcome: match outcome {
            Outcome::Install => "install",
            Outcome::Same => "same",
        },
        generation: set.generation,
        cluster: String::from_utf8_lossy(&set.issuer_name).into_owned(),
        fingerprint_sha256: hex_encode(&fp),
    })
}

/// Applies a binary trust-set candidate to `$DATA/trust/` atomically via
/// [`trustdir::install`].
///
/// # Errors
///
/// [`InboxError`] if checks fail or disk I/O fails.
pub fn apply_binary(
    data_dir: &Path,
    candidate: &[u8],
    now: Duration,
) -> Result<BinaryApplyResult, InboxError> {
    let data = DataDir::open(data_dir)?;
    let installed = trustdir::install(&data, candidate, now)?;
    let (outcome, generation) = match installed {
        Installed::New(g) => ("installed", g),
        Installed::Same(g) => ("same", g),
    };
    Ok(BinaryApplyResult {
        outcome,
        generation,
        current_dir: trustdir::generation_dir(generation),
    })
}

/// Initializes generation 1 (or a signed initial generation) in an empty
/// `$DATA/trust/` directory via [`trustdir::install_first`].
///
/// # Errors
///
/// [`InboxError`] if a set is already installed or the candidate is invalid.
pub fn init_binary(data_dir: &Path, bytes: &[u8]) -> Result<BinaryApplyResult, InboxError> {
    let data = DataDir::open(data_dir)?;
    trustdir::install_first(&data, bytes)?;
    let (generation, _) = trustdir::current(&data)?;
    Ok(BinaryApplyResult {
        outcome: "installed",
        generation,
        current_dir: trustdir::generation_dir(generation),
    })
}

/// Processes every waiting trust set in `$DATA/trust-inbox/<service>/` once
/// using [`trustdir::take_inboxes`].
///
/// # Errors
///
/// [`InboxError`] if `$DATA` cannot be opened or the inbox root cannot be listed.
pub fn process_inboxes(data_dir: &Path, now: Duration) -> Result<Vec<InboxItemReport>, InboxError> {
    let data = DataDir::open(data_dir)?;
    let taken = trustdir::take_inboxes(&data, now)?;
    let mut reports = Vec::with_capacity(taken.len());
    for item in taken {
        let removed = item.removed.is_ok();
        match item.result {
            Ok(Installed::New(g)) => reports.push(InboxItemReport {
                service: item.service,
                outcome: "installed",
                generation: Some(g),
                error: None,
                removed,
            }),
            Ok(Installed::Same(g)) => reports.push(InboxItemReport {
                service: item.service,
                outcome: "same",
                generation: Some(g),
                error: None,
                removed,
            }),
            Err(e) => reports.push(InboxItemReport {
                service: item.service,
                outcome: "refused",
                generation: None,
                error: Some(e.to_string()),
                removed,
            }),
        }
    }
    Ok(reports)
}
