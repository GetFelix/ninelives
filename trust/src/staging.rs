//! Atomic generation directory staging (`gen-<N>`) and `current` symlink swap
//! for `nl-trust` (#107).
//!
//! Layout inside `--trust-dir`:
//!
//! ```text
//! <trust-dir>/
//!   gen-<N>/
//!     cluster.pem       (0644)
//!     internal.pem      (0644)
//!     client-ca.pem     (0644)
//!     issuer.pem        (0644)
//!     revocations.pem   (0644, optional)
//!     bundle.json       (0644, signed bundle metadata)
//!   current -> gen-<N>  (atomically replaced via renameat)
//! ```
//!
//! Every path resolution inside `<trust-dir>` uses `openat2` with
//! `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS`,
//! so a planted symlink or mount point is never followed. Staging writes into
//! a hidden temporary directory `.gen-<N>.staging.<pid>.<seq>` guarded by a
//! [`Drop`] cleanup guard, `fsync`s every file and the directory, renames it
//! into `gen-<N>`, atomically swaps `.current.tmp -> gen-<N>` over `current`,
//! `fsync`s the parent directory, and retains the previous generation for safe
//! inspection or rollback while pruning older generations.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags};
use serde::Serialize;

use crate::bundle::{
    self, BUNDLE_METADATA_FILE, BUNDLE_VERSION, BundleError, MAX_BUNDLE_BYTES, SignedBundle,
    Signer, TrustPayload, VerifiedBundle, hex_encode,
};

/// Symlink name inside `<trust-dir>` pointing at the active generation.
pub const CURRENT_LINK: &str = "current";

/// Directory permission mode for `gen-<N>` (world-readable so services read CA files).
pub const MODE_GEN_DIR: u32 = 0o755;

/// File permission mode for CA PEMs, revocations, and `bundle.json`.
pub const MODE_TRUST_FILE: u32 = 0o644;

/// Maximum directory entries listed inside `<trust-dir>` or `gen-<N>`.
const MAX_LIST_ENTRIES: usize = 256;

const RESOLVE_STRICT: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV)
    .union(ResolveFlags::NO_MAGICLINKS);

/// Formats a generation directory name (`gen-0`, `gen-1`, ...).
#[must_use]
pub fn gen_dir_name(generation: u64) -> String {
    format!("gen-{generation}")
}

/// Parses a strict generation directory name (`gen-<N>` with no leading zeros
/// except `gen-0`).
#[must_use]
pub fn parse_gen_dir(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("gen-")?;
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Errors returned by trust directory staging, inspection, or updates.
#[derive(Debug)]
pub enum StagingError {
    /// Bundle parsing or security verification failed; disk was not modified.
    Bundle(BundleError),
    /// Trust directory layout is missing, corrupt, or inconsistent.
    Layout(String),
    /// Filesystem I/O failure.
    Io(io::Error),
}

impl fmt::Display for StagingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bundle(e) => write!(f, "bundle rejected: {e}"),
            Self::Layout(msg) => write!(f, "trust directory layout error: {msg}"),
            Self::Io(e) => write!(f, "filesystem I/O error: {e}"),
        }
    }
}

impl std::error::Error for StagingError {}

impl From<BundleError> for StagingError {
    fn from(e: BundleError) -> Self {
        Self::Bundle(e)
    }
}

impl From<io::Error> for StagingError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rustix::io::Errno> for StagingError {
    fn from(e: rustix::io::Errno) -> Self {
        Self::Io(e.into())
    }
}

/// Structured summary of an active trust directory (`nl-trust status`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TrustStatus {
    /// Active format identifier (`"quorum-bundle"`).
    pub format: &'static str,
    /// Cluster name from the active trust payload.
    pub cluster: String,
    /// Active generation number.
    pub generation: u64,
    /// Active directory target (`gen-<N>`).
    pub current_dir: String,
    /// Validity window start (Unix seconds).
    pub not_before: u64,
    /// Validity window end (Unix seconds).
    pub expires_at: u64,
    /// Required M-of-N quorum threshold for the next update.
    pub threshold: u32,
    /// Authorized signer IDs for the next update.
    pub signers: Vec<Signer>,
    /// Lowercase hex SHA-256 fingerprint of the active canonical payload.
    pub fingerprint_sha256: String,
    /// Sorted list of CA PEM filenames in the active generation.
    pub ca_files: Vec<String>,
    /// Sorted list of revocation filenames in the active generation.
    pub revocations: Vec<String>,
    /// Generations currently retained on disk (sorted ascending).
    pub retained_generations: Vec<u64>,
}

/// Structured outcome of an `apply` or `init` operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApplyResult {
    /// Cluster name.
    pub cluster: String,
    /// Previously active generation, if any.
    pub previous_generation: Option<u64>,
    /// Newly active generation.
    pub generation: u64,
    /// Target directory name (`gen-<N>`).
    pub current_dir: String,
    /// SHA-256 fingerprint of the installed canonical payload.
    pub fingerprint_sha256: String,
    /// Signer IDs whose signatures verified this transition.
    pub verified_signers: Vec<String>,
    /// CA files installed.
    pub ca_files: Vec<String>,
    /// Revocation files installed.
    pub revocations: Vec<String>,
}

/// Optional fault-injection hook for atomic staging tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StageFault {
    None,
    FailOnFile(&'static str),
    FailBeforeSwap,
}

#[cfg(not(test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StageFault {
    None,
}

/// Opens `<trust-dir>` as a directory descriptor without following a trailing
/// symlink.
fn open_trust_dir(path: &Path) -> Result<OwnedFd, StagingError> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(fd)
}

/// Reads the `current` symlink target inside `root_fd`, returning `None` if
/// absent.
fn read_current_link(root_fd: &OwnedFd) -> Result<Option<String>, StagingError> {
    match rustix::fs::readlinkat(root_fd, CURRENT_LINK, Vec::new()) {
        Ok(raw) => String::from_utf8(raw.into_bytes())
            .map(Some)
            .map_err(|_| StagingError::Layout("current symlink target is not UTF-8".to_owned())),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(rustix::io::Errno::INVAL) => Err(StagingError::Layout(
            "current exists but is not a symlink".to_owned(),
        )),
        Err(e) => Err(e.into()),
    }
}

/// Reads a regular file beneath `dir_fd` strictly without following symlinks
/// and bounded to `limit` bytes.
fn read_bounded(dir_fd: &OwnedFd, rel_path: &str, limit: usize) -> Result<Vec<u8>, StagingError> {
    let fd = rustix::fs::openat2(
        dir_fd,
        rel_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE_STRICT,
    )?;
    let stat = rustix::fs::fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(StagingError::Layout(format!(
            "`{rel_path}` is not a regular file"
        )));
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match rustix::io::read(&fd, &mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                out.extend_from_slice(buf.get(..n).unwrap_or_default());
                if out.len() > limit {
                    return Err(StagingError::Io(io::Error::from(
                        io::ErrorKind::FileTooLarge,
                    )));
                }
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

fn write_all(fd: impl AsFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match rustix::io::write(&fd, bytes) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => bytes = bytes.get(n..).unwrap_or_default(),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Writes a regular file inside `dir_fd` with `mode`, calls `fchmod` and
/// `fsync` before closing.
fn write_file_synced(dir_fd: &OwnedFd, name: &str, bytes: &[u8], mode: u32) -> io::Result<()> {
    let fmode = Mode::from_bits_truncate(mode & 0o777);
    let fd = rustix::fs::openat(
        dir_fd,
        name,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::TRUNC
            | OFlags::NOFOLLOW
            | OFlags::NOCTTY
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        fmode,
    )?;
    let stat = rustix::fs::fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target is not a regular file",
        ));
    }
    rustix::fs::fchmod(&fd, fmode)?;
    write_all(&fd, bytes)?;
    rustix::fs::fsync(&fd)?;
    Ok(())
}

/// Lists entry names (excluding `.` and `..`) inside `dir_fd`.
fn list_dir_fd(dir_fd: &OwnedFd) -> Result<Vec<String>, StagingError> {
    // Reopen via "." with openat2 so reading directory entries does not share
    // an offset across calls on `dir_fd`.
    let dup = rustix::fs::openat2(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE_STRICT,
    )?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&dup)? {
        let entry = entry?;
        let raw = entry.file_name().to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        if names.len() >= MAX_LIST_ENTRIES {
            return Err(StagingError::Layout(
                "directory exceeds maximum entry count".to_owned(),
            ));
        }
        names.push(String::from_utf8_lossy(raw).into_owned());
    }
    names.sort();
    Ok(names)
}

/// Removes a directory and its regular files beneath `root_fd` without
/// following symlinks.
fn remove_flat_dir(root_fd: &OwnedFd, name: &str) -> io::Result<()> {
    let dir_fd = match rustix::fs::openat2(
        root_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE_STRICT,
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let entries = list_dir_fd(&dir_fd).map_err(|e| io::Error::other(e.to_string()))?;
    for file in entries {
        match rustix::fs::unlinkat(&dir_fd, file.as_str(), AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
    }
    drop(dir_fd);
    match rustix::fs::unlinkat(root_fd, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    rustix::fs::fsync(root_fd)?;
    Ok(())
}

/// Drop guard that deletes a temporary staging directory if staging fails
/// before the atomic rename commits it.
struct StagingGuard<'a> {
    root_fd: &'a OwnedFd,
    dir_name: Option<String>,
}

impl<'a> StagingGuard<'a> {
    fn new(root_fd: &'a OwnedFd, dir_name: String) -> Self {
        Self {
            root_fd,
            dir_name: Some(dir_name),
        }
    }

    fn disarm(&mut self) {
        self.dir_name = None;
    }
}

impl Drop for StagingGuard<'_> {
    fn drop(&mut self) {
        if let Some(ref name) = self.dir_name {
            let _ = remove_flat_dir(self.root_fd, name);
        }
    }
}

/// Reads the currently active `(generation, SignedBundle)` from `<trust-dir>/current`.
///
/// # Errors
///
/// [`StagingError::Layout`] if `current` is absent, does not point to a
/// `gen-<N>` directory, or its `bundle.json` does not match `N`.
pub fn read_active(trust_dir: &Path) -> Result<(u64, SignedBundle), StagingError> {
    let root_fd = open_trust_dir(trust_dir)?;
    read_active_fd(&root_fd)
}

fn read_active_fd(root_fd: &OwnedFd) -> Result<(u64, SignedBundle), StagingError> {
    let target = read_current_link(root_fd)?.ok_or_else(|| {
        StagingError::Layout("no `current` symlink in trust directory".to_owned())
    })?;
    let generation = parse_gen_dir(&target).ok_or_else(|| {
        StagingError::Layout(format!(
            "`current` target `{target}` is not a valid gen-<N> directory"
        ))
    })?;
    let rel = format!("{target}/{BUNDLE_METADATA_FILE}");
    let bytes = read_bounded(root_fd, &rel, MAX_BUNDLE_BYTES)?;
    let bundle = bundle::parse_json(&bytes)?;
    bundle::validate_payload(&bundle.payload)?;
    if bundle.payload.generation != generation {
        return Err(StagingError::Layout(format!(
            "active directory `{target}` holds generation {}",
            bundle.payload.generation
        )));
    }
    Ok((generation, bundle))
}

/// Inspects the active trust directory without modifying disk (`nl-trust status`).
///
/// # Errors
///
/// [`StagingError`] if the trust directory cannot be opened or is inconsistent.
pub fn read_status(trust_dir: &Path) -> Result<TrustStatus, StagingError> {
    let root_fd = open_trust_dir(trust_dir)?;
    let (generation, active) = read_active_fd(&root_fd)?;
    let fp = bundle::payload_fingerprint(&active.payload)?;
    let mut retained: Vec<u64> = list_dir_fd(&root_fd)?
        .into_iter()
        .filter_map(|name| parse_gen_dir(&name))
        .collect();
    retained.sort_unstable();
    Ok(TrustStatus {
        format: "quorum-bundle",
        cluster: active.payload.cluster,
        generation,
        current_dir: gen_dir_name(generation),
        not_before: active.payload.not_before,
        expires_at: active.payload.expires_at,
        threshold: active.payload.threshold,
        signers: active.payload.signers,
        fingerprint_sha256: hex_encode(&fp),
        ca_files: active.payload.ca_files.keys().cloned().collect(),
        revocations: active.payload.revocations.keys().cloned().collect(),
        retained_generations: retained,
    })
}

/// Dry-run verification of `candidate` against the active generation in
/// `trust_dir` without modifying disk (`nl-trust verify`).
///
/// # Errors
///
/// [`StagingError`] if the active trust set cannot be read or verification
/// fails.
pub fn verify_bundle(
    trust_dir: &Path,
    candidate: &SignedBundle,
    now: u64,
) -> Result<VerifiedBundle, StagingError> {
    let (_gen, active) = read_active(trust_dir)?;
    let verified = bundle::verify_transition(&active.payload, candidate, now)?;
    Ok(verified)
}

/// Initializes an empty `trust_dir` with an initial generation bundle (e.g.
/// generation 0). Refuses to overwrite an already initialized trust directory.
///
/// # Errors
///
/// [`StagingError::Layout`] if `current` already exists, or any bundle / I/O
/// error.
pub fn init_bundle(
    trust_dir: &Path,
    bundle: &SignedBundle,
    now: u64,
) -> Result<ApplyResult, StagingError> {
    let verified = bundle::verify_initial(bundle, now)?;
    let root_fd = open_trust_dir(trust_dir)?;
    if read_current_link(&root_fd)?.is_some() {
        return Err(StagingError::Layout(
            "trust directory is already initialized (`current` exists)".to_owned(),
        ));
    }
    stage_and_swap_fd(&root_fd, bundle, None, StageFault::None)?;
    Ok(ApplyResult {
        cluster: bundle.payload.cluster.clone(),
        previous_generation: None,
        generation: verified.generation,
        current_dir: gen_dir_name(verified.generation),
        fingerprint_sha256: hex_encode(&verified.fingerprint),
        verified_signers: verified.verified_signers,
        ca_files: bundle.payload.ca_files.keys().cloned().collect(),
        revocations: bundle.payload.revocations.keys().cloned().collect(),
    })
}

/// Verifies `candidate` against the active generation in `trust_dir`, stages
/// `gen-<N>` atomically, swaps `current`, and prunes generations older than
/// `[previous, new]` (`nl-trust apply`).
///
/// # Errors
///
/// [`StagingError`] on verification or filesystem error; `current` is left
/// completely untouched and any partial staging directory is cleaned up.
pub fn apply_bundle(
    trust_dir: &Path,
    candidate: &SignedBundle,
    now: u64,
) -> Result<ApplyResult, StagingError> {
    apply_bundle_with_fault(trust_dir, candidate, now, StageFault::None)
}

fn apply_bundle_with_fault(
    trust_dir: &Path,
    candidate: &SignedBundle,
    now: u64,
    fault: StageFault,
) -> Result<ApplyResult, StagingError> {
    let root_fd = open_trust_dir(trust_dir)?;
    let (prev_gen, active) = read_active_fd(&root_fd)?;
    let verified = bundle::verify_transition(&active.payload, candidate, now)?;
    stage_and_swap_fd(&root_fd, candidate, Some(prev_gen), fault)?;
    Ok(ApplyResult {
        cluster: candidate.payload.cluster.clone(),
        previous_generation: Some(prev_gen),
        generation: verified.generation,
        current_dir: gen_dir_name(verified.generation),
        fingerprint_sha256: hex_encode(&verified.fingerprint),
        verified_signers: verified.verified_signers,
        ca_files: candidate.payload.ca_files.keys().cloned().collect(),
        revocations: candidate.payload.revocations.keys().cloned().collect(),
    })
}

fn stage_and_swap_fd(
    root_fd: &OwnedFd,
    bundle: &SignedBundle,
    previous_gen: Option<u64>,
    fault: StageFault,
) -> Result<(), StagingError> {
    #[cfg(not(test))]
    let _ = fault;
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let generation = bundle.payload.generation;
    let target_name = gen_dir_name(generation);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_name = format!(".{target_name}.staging.{}.{seq}", std::process::id());
    let dir_mode = Mode::from_bits_truncate(MODE_GEN_DIR);

    rustix::fs::mkdirat(root_fd, stage_name.as_str(), dir_mode)?;
    let mut guard = StagingGuard::new(root_fd, stage_name.clone());

    let stage_fd = rustix::fs::openat2(
        root_fd,
        stage_name.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE_STRICT,
    )?;
    rustix::fs::fchmod(&stage_fd, dir_mode)?;

    for (name, pem_text) in &bundle.payload.ca_files {
        #[cfg(test)]
        if matches!(fault, StageFault::FailOnFile(target) if target == name.as_str()) {
            return Err(StagingError::Io(io::Error::from(
                io::ErrorKind::StorageFull,
            )));
        }
        write_file_synced(&stage_fd, name, pem_text.as_bytes(), MODE_TRUST_FILE)?;
    }
    for (name, content) in &bundle.payload.revocations {
        #[cfg(test)]
        if matches!(fault, StageFault::FailOnFile(target) if target == name.as_str()) {
            return Err(StagingError::Io(io::Error::from(
                io::ErrorKind::StorageFull,
            )));
        }
        write_file_synced(&stage_fd, name, content.as_bytes(), MODE_TRUST_FILE)?;
    }

    let serialized = bundle::to_json_pretty(bundle)?;
    #[cfg(test)]
    if fault == StageFault::FailOnFile(BUNDLE_METADATA_FILE) {
        return Err(StagingError::Io(io::Error::from(
            io::ErrorKind::StorageFull,
        )));
    }
    write_file_synced(
        &stage_fd,
        BUNDLE_METADATA_FILE,
        &serialized,
        MODE_TRUST_FILE,
    )?;
    rustix::fs::fsync(&stage_fd)?;
    drop(stage_fd);

    #[cfg(test)]
    if fault == StageFault::FailBeforeSwap {
        return Err(StagingError::Io(io::Error::from(
            io::ErrorKind::StorageFull,
        )));
    }

    // If an inactive stale target directory exists from an interrupted run,
    // remove it before renaming the freshly fsynced staging directory into place.
    if read_current_link(root_fd)?.as_deref() == Some(target_name.as_str()) {
        return Err(StagingError::Layout(format!(
            "target directory `{target_name}` is already active"
        )));
    }
    remove_flat_dir(root_fd, &target_name)?;

    rustix::fs::renameat(root_fd, stage_name.as_str(), root_fd, target_name.as_str())?;
    rustix::fs::fsync(root_fd)?;
    guard.disarm();

    // Atomic symlink swap: create `.current.tmp` -> `gen-<N>`, rename over `current`, fsync parent.
    let tmp_link = format!(".{CURRENT_LINK}.tmp");
    match rustix::fs::unlinkat(root_fd, tmp_link.as_str(), AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    rustix::fs::symlinkat(target_name.as_str(), root_fd, tmp_link.as_str())?;
    rustix::fs::renameat(root_fd, tmp_link.as_str(), root_fd, CURRENT_LINK)?;
    rustix::fs::fsync(root_fd)?;

    // Keep previous generation + new generation; prune older ones best-effort.
    let _ = prune_old(root_fd, previous_gen, generation);
    Ok(())
}

/// Removes generation directories other than `keep_prev` and `keep_new`.
fn prune_old(root_fd: &OwnedFd, keep_prev: Option<u64>, keep_new: u64) -> Result<(), StagingError> {
    for name in list_dir_fd(root_fd)? {
        let Some(gen_num) = parse_gen_dir(&name) else {
            continue;
        };
        if gen_num == keep_new || keep_prev == Some(gen_num) {
            continue;
        }
        let _ = remove_flat_dir(root_fd, &name);
    }
    Ok(())
}

/// Bootstraps generation 0 in `target_trust_dir` from CA PEM files written by
/// `nl-join` in `join_trust_dir` (either under `join_trust_dir/current/*.pem`
/// or flat `join_trust_dir/*.pem`).
///
/// This bridges a freshly joined machine into `nl-trust`'s generation-0 layout
/// so subsequent rotations (`gen-0` -> `gen-1` -> `gen-2`) work seamlessly.
///
/// # Errors
///
/// [`StagingError`] if no valid CA PEM files exist in `join_trust_dir` or if
/// initialization fails.
pub fn bootstrap_from_join(
    join_trust_dir: &Path,
    target_trust_dir: &Path,
    cluster: &str,
    signers: Vec<Signer>,
    threshold: u32,
    now: u64,
    validity_secs: u64,
) -> Result<SignedBundle, StagingError> {
    let join_fd = open_trust_dir(join_trust_dir)?;
    let source_dir_fd = match read_current_link(&join_fd)? {
        Some(target) => rustix::fs::openat2(
            &join_fd,
            target.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_STRICT,
        )?,
        None => join_fd,
    };

    let mut ca_files = BTreeMap::new();
    for name in list_dir_fd(&source_dir_fd)? {
        if !name.ends_with(".pem") || bundle::validate_filename(&name).is_err() {
            continue;
        }
        let bytes = read_bounded(&source_dir_fd, &name, MAX_BUNDLE_BYTES)?;
        let text = String::from_utf8(bytes).map_err(|_| {
            StagingError::Layout(format!("join CA file `{name}` is not valid UTF-8"))
        })?;
        ca_files.insert(name, text);
    }
    if ca_files.is_empty() {
        return Err(StagingError::Layout(
            "no CA PEM files found in join trust directory".to_owned(),
        ));
    }

    let expires_at = now
        .checked_add(validity_secs)
        .ok_or_else(|| StagingError::Layout("validity timestamp overflow".to_owned()))?;
    let bundle = SignedBundle {
        payload: TrustPayload {
            version: BUNDLE_VERSION,
            cluster: cluster.to_owned(),
            generation: 0,
            not_before: now,
            expires_at,
            threshold,
            signers,
            ca_files,
            revocations: BTreeMap::new(),
        },
        signatures: Vec::new(),
    };
    let _ = init_bundle(target_trust_dir, &bundle, now)?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::bundle::tests::{base_payload, make_ca_pem, test_signers};

    struct TempTrust(PathBuf);

    impl TempTrust {
        fn new(label: &str) -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let n = N.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir()
                .join(format!("nl-trust-stage-{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn entries(&self) -> Vec<String> {
            let mut out: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            out.sort();
            out
        }

        fn current_target(&self) -> String {
            fs::read_link(self.0.join(CURRENT_LINK))
                .unwrap()
                .to_string_lossy()
                .into_owned()
        }
    }

    impl Drop for TempTrust {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn atomic_swap_preserves_previous_gen_and_sets_modes() {
        let now = 1_750_000_000;
        let t = TempTrust::new("swap");
        let s0 = test_signers("g0", 3);
        let s1 = test_signers("g1", 3);

        // Init gen-0.
        let b0 = SignedBundle {
            payload: base_payload(0, &s0, 2),
            signatures: Vec::new(),
        };
        let r0 = init_bundle(&t.0, &b0, now).unwrap();
        assert_eq!(r0.generation, 0);
        assert_eq!(t.current_target(), "gen-0");

        let mode = |rel: &str| fs::metadata(t.0.join(rel)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("gen-0"), MODE_GEN_DIR);
        assert_eq!(mode("gen-0/cluster.pem"), MODE_TRUST_FILE);
        assert_eq!(mode("gen-0/bundle.json"), MODE_TRUST_FILE);

        // Apply gen-1 (rotates signers to s1).
        let mut b1 = SignedBundle {
            payload: base_payload(1, &s1, 2),
            signatures: Vec::new(),
        };
        s0[0].sign_bundle(&mut b1).unwrap();
        s0[1].sign_bundle(&mut b1).unwrap();
        let r1 = apply_bundle(&t.0, &b1, now).unwrap();
        assert_eq!(r1.previous_generation, Some(0));
        assert_eq!(r1.generation, 1);
        assert_eq!(t.current_target(), "gen-1");
        assert_eq!(t.entries(), ["current", "gen-0", "gen-1"]);

        // Apply gen-2 (signed by s1); gen-0 is pruned, gen-1 kept!
        let mut b2 = SignedBundle {
            payload: base_payload(2, &s1, 2),
            signatures: Vec::new(),
        };
        s1[0].sign_bundle(&mut b2).unwrap();
        s1[2].sign_bundle(&mut b2).unwrap();
        let r2 = apply_bundle(&t.0, &b2, now).unwrap();
        assert_eq!(r2.previous_generation, Some(1));
        assert_eq!(r2.generation, 2);
        assert_eq!(t.current_target(), "gen-2");
        assert_eq!(t.entries(), ["current", "gen-1", "gen-2"]);

        let st = read_status(&t.0).unwrap();
        assert_eq!(st.generation, 2);
        assert_eq!(st.retained_generations, vec![1, 2]);
        assert!(st.ca_files.contains(&"cluster.pem".to_owned()));
        assert!(st.revocations.contains(&"revocations.pem".to_owned()));
    }

    #[test]
    fn failed_staging_leaves_current_untouched_and_cleans_up_temp_dir() {
        let now = 1_750_000_000;
        let t = TempTrust::new("fault");
        let s0 = test_signers("fault", 3);
        let b0 = SignedBundle {
            payload: base_payload(0, &s0, 2),
            signatures: Vec::new(),
        };
        init_bundle(&t.0, &b0, now).unwrap();

        let mut b1 = SignedBundle {
            payload: base_payload(1, &s0, 2),
            signatures: Vec::new(),
        };
        s0[0].sign_bundle(&mut b1).unwrap();
        s0[1].sign_bundle(&mut b1).unwrap();

        // Inject failure mid-file write and right before rename/swap.
        for fault in [
            StageFault::FailOnFile("internal.pem"),
            StageFault::FailOnFile(BUNDLE_METADATA_FILE),
            StageFault::FailBeforeSwap,
        ] {
            let err = apply_bundle_with_fault(&t.0, &b1, now, fault).unwrap_err();
            assert!(matches!(err, StagingError::Io(_)));
            // `current` is completely untouched and no staging dir remains!
            assert_eq!(t.current_target(), "gen-0");
            assert_eq!(t.entries(), ["current", "gen-0"]);
        }

        // Subsequent honest apply succeeds cleanly.
        let r1 = apply_bundle(&t.0, &b1, now).unwrap();
        assert_eq!(r1.generation, 1);
        assert_eq!(t.current_target(), "gen-1");
    }

    #[test]
    fn rejects_symlink_traversal_in_current_target() {
        let t = TempTrust::new("symlink");
        symlink("../escape", t.0.join(CURRENT_LINK)).unwrap();
        assert!(matches!(read_status(&t.0), Err(StagingError::Layout(_))));
    }

    #[test]
    fn bootstrap_from_join_flat_layout_rotates_gen0_to_gen1_to_gen2() {
        let now = 1_750_000_000;
        let join_dir = TempTrust::new("join-src");
        let target_dir = TempTrust::new("join-dst");

        // Simulate `nl-join` flat trust files.
        for name in [
            "issuer.pem",
            "cluster.pem",
            "internal.pem",
            "raft.pem",
            "storage.pem",
            "credentials.pem",
            "client-ca.pem",
        ] {
            fs::write(join_dir.0.join(name), make_ca_pem(name)).unwrap();
        }

        let s0 = test_signers("join-g0", 3);
        let s1 = test_signers("join-g1", 3);
        let gen0 = bootstrap_from_join(
            &join_dir.0,
            &target_dir.0,
            "issuer.lab",
            s0.iter()
                .map(crate::bundle::Ed25519Signer::signer_spec)
                .collect(),
            2,
            now,
            86_400,
        )
        .unwrap();
        assert_eq!(gen0.payload.generation, 0);
        assert_eq!(gen0.payload.ca_files.len(), 7);
        assert_eq!(target_dir.current_target(), "gen-0");

        // Rotate to gen-1 (rotating signers to s1).
        let mut gen1 = SignedBundle {
            payload: base_payload(1, &s1, 2),
            signatures: Vec::new(),
        };
        s0[0].sign_bundle(&mut gen1).unwrap();
        s0[1].sign_bundle(&mut gen1).unwrap();
        apply_bundle(&target_dir.0, &gen1, now).unwrap();
        assert_eq!(target_dir.current_target(), "gen-1");

        // Gen-2 signed by s0 must fail; signed by s1 succeeds.
        let mut gen2_bad = SignedBundle {
            payload: base_payload(2, &s1, 2),
            signatures: Vec::new(),
        };
        s0[0].sign_bundle(&mut gen2_bad).unwrap();
        s0[1].sign_bundle(&mut gen2_bad).unwrap();
        assert!(matches!(
            apply_bundle(&target_dir.0, &gen2_bad, now),
            Err(StagingError::Bundle(BundleError::UnknownSigner(_)))
        ));

        let mut gen2_ok = SignedBundle {
            payload: base_payload(2, &s1, 2),
            signatures: Vec::new(),
        };
        s1[0].sign_bundle(&mut gen2_ok).unwrap();
        s1[2].sign_bundle(&mut gen2_ok).unwrap();
        apply_bundle(&target_dir.0, &gen2_ok, now).unwrap();
        assert_eq!(target_dir.current_target(), "gen-2");
    }

    #[test]
    fn gen_dir_name_parsing_is_strict() {
        assert_eq!(parse_gen_dir("gen-0"), Some(0));
        assert_eq!(parse_gen_dir("gen-42"), Some(42));
        for bad in ["gen-", "gen-01", "gen--1", "g1", "../gen-1", "current"] {
            assert_eq!(parse_gen_dir(bad), None, "{bad}");
        }
    }
}
