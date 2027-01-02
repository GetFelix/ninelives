//! A/B root partition slot state machine, atomic persistence, inactive-slot
//! staging, boot-trial counting, and automatic rollback (#8, #66, S13, S22, T51).
//!
//! ## Safety invariants
//!
//! - **Never overwrite the active slot:** [`stage_update`] writes exclusively
//!   to `state.booted_slot.other()`.
//! - **Verify before flipping:** every written artifact (rootfs, kernel/UKI,
//!   optional initrd, `dm-verity` hash tree) is `fsync`ed and re-read from the
//!   destination slot to verify exact SHA-256 match before updating
//!   `next_boot_slot`.
//! - **Atomic boot-state persistence:** `boot-state.json` is written to a
//!   temporary file, `fsync`ed, atomically `rename`d into place, and its parent
//!   directory is `fsync`ed, with an integrity SHA-256 digest and a verified
//!   backup copy (`boot-state.json.bak`).
//! - **Automatic rollback on failed trial boots:** staging sets the inactive
//!   slot to [`SlotStatus::PendingTrial`] with `DEFAULT_TRIAL_ATTEMPTS` (3).
//!   Each boot calls [`begin_boot`], which decrements the remaining trial
//!   counter before services start. On the final attempt (`remaining == 1 -> 0`),
//!   `next_boot_slot` is preemptively armed back to the previous `Good` slot so
//!   a crash/kernel panic automatically reboots into the last known good image.
//!   Once exhausted, the trial slot is marked [`SlotStatus::Bad`].
//! - **S13 floor advancement on confirmation:** [`confirm_boot`] marks the
//!   booted trial slot [`SlotStatus::Good`], locks `next_boot_slot` to it, and
//!   monotonically raises `min_security_epoch` so the older vulnerable slot can
//!   never be re-installed or rolled back to afterwards.
//! - **T51 data compatibility on rollback:** rollback refuses to target a slot
//!   whose `felix_data_compat` cannot read `state.data_format_version`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest::{
    ArtifactDigest, DataFormatCompat, ManifestError, SignedUpdate, TrustPolicy, VerifiedUpdate,
    hex_encode, open_regular_nofollow, verify_artifact_file, verify_artifacts_dir, verify_update,
};

/// Boot state schema version.
pub const BOOT_STATE_VERSION: u32 = 1;

/// Default number of trial boot attempts before automatic rollback (#8).
pub const DEFAULT_TRIAL_ATTEMPTS: u8 = 3;

/// Primary atomic boot-state filename inside `state_dir`.
pub const BOOT_STATE_FILE: &str = "boot-state.json";

/// Verified backup boot-state filename inside `state_dir`.
pub const BOOT_STATE_BACKUP_FILE: &str = "boot-state.json.bak";

/// Maximum serialized boot-state JSON size (64 KiB).
pub const MAX_BOOT_STATE_BYTES: usize = 64 * 1024;

/// Maximum serialized init health snapshot JSON size (64 KiB).
pub const MAX_INIT_STATE_BYTES: usize = 64 * 1024;

/// Copy buffer size when writing verified artifacts to the inactive slot (64 KiB).
const COPY_BUF_LEN: usize = 64 * 1024;

/// One of the two A/B root partition slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    /// Slot A (`ninelives-root-a`, `ninelives-verity-a`).
    A,
    /// Slot B (`ninelives-root-b`, `ninelives-verity-b`).
    B,
}

impl Slot {
    /// Returns the inactive/opposite slot.
    #[must_use]
    pub const fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }

    /// Lowercase identifier (`"a"` or `"b"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Slot::A => "a",
            Slot::B => "b",
        }
    }

    /// Subdirectory name under `slots_dir` (`"slot-a"` or `"slot-b"`).
    #[must_use]
    pub const fn dir_name(self) -> &'static str {
        match self {
            Slot::A => "slot-a",
            Slot::B => "slot-b",
        }
    }

    /// GPT root partition name (`docs/components/image.md`).
    #[must_use]
    pub const fn root_partlabel(self) -> &'static str {
        match self {
            Slot::A => "ninelives-root-a",
            Slot::B => "ninelives-root-b",
        }
    }

    /// GPT `dm-verity` hash-tree partition name.
    #[must_use]
    pub const fn verity_partlabel(self) -> &'static str {
        match self {
            Slot::A => "ninelives-verity-a",
            Slot::B => "ninelives-verity-b",
        }
    }

    /// ESP UKI path for this slot.
    #[must_use]
    pub const fn uki_esp_path(self) -> &'static str {
        match self {
            Slot::A => r"\EFI\NINELIVES\SLOT-A.EFI",
            Slot::B => r"\EFI\NINELIVES\SLOT-B.EFI",
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted lifecycle status of an individual A/B slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SlotStatus {
    /// Slot has never been populated.
    Empty,
    /// Slot has booted and passed health confirmation.
    Good,
    /// Slot has been staged and is undergoing trial boot verification.
    PendingTrial {
        /// Remaining unconfirmed trial boot attempts before automatic rollback.
        remaining_attempts: u8,
    },
    /// Slot failed verification, exhausted trial boots, or was rolled back.
    Bad {
        /// Diagnostic reason recorded when marking the slot bad.
        reason: String,
    },
}

/// High-level observable state of a slot relative to `booted_slot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotState {
    /// Currently booted and confirmed healthy.
    Active,
    /// Staged or booted on trial awaiting health confirmation.
    PendingTrial,
    /// Inactive slot confirmed healthy and eligible for fallback (if T51/S13 permit).
    Good,
    /// Slot marked unusable after failed trial boots or rollback.
    Bad,
    /// Slot has no image installed.
    Empty,
}

/// Per-slot persisted metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotRecord {
    /// Which physical A/B slot this record describes.
    pub slot: Slot,
    /// Persisted status of the slot.
    pub status: SlotStatus,
    /// Installed release version string, if populated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Monotonic S13 security epoch of the installed image (`0` if empty).
    pub security_epoch: u64,
    /// Manifest-asserted minimum S13 floor to apply upon confirmation.
    pub manifest_min_epoch: u64,
    /// SHA-256 of the installed rootfs image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_sha256: Option<String>,
    /// `dm-verity` root hash of the installed rootfs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_root_hash: Option<String>,
    /// SHA-256 of the installed kernel/UKI image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_sha256: Option<String>,
    /// Felix data-partition format compatibility range (T51).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub felix_data_compat: Option<DataFormatCompat>,
    /// Optional S9 patch deadline carried by this slot's manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_deadline_at: Option<u64>,
    /// Unix timestamp when this slot was staged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_at: Option<u64>,
    /// Unix timestamp when this slot was confirmed healthy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_at: Option<u64>,
}

impl SlotRecord {
    /// Constructs an empty slot record.
    #[must_use]
    pub fn empty(slot: Slot) -> Self {
        Self {
            slot,
            status: SlotStatus::Empty,
            version: None,
            security_epoch: 0,
            manifest_min_epoch: 0,
            rootfs_sha256: None,
            verity_root_hash: None,
            kernel_sha256: None,
            felix_data_compat: None,
            patch_deadline_at: None,
            staged_at: None,
            confirmed_at: None,
        }
    }

    /// Computes the observable [`SlotState`] given the currently `booted_slot`.
    #[must_use]
    pub fn effective_state(&self, booted_slot: Slot) -> SlotState {
        match self.status {
            SlotStatus::Empty => SlotState::Empty,
            SlotStatus::Bad { .. } => SlotState::Bad,
            SlotStatus::PendingTrial { .. } => SlotState::PendingTrial,
            SlotStatus::Good if self.slot == booted_slot => SlotState::Active,
            SlotStatus::Good => SlotState::Good,
        }
    }
}

/// Complete persisted A/B boot state with integrity checksum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootState {
    /// Format version; must equal [`BOOT_STATE_VERSION`].
    pub format_version: u32,
    /// Currently running slot.
    pub booted_slot: Slot,
    /// Slot selected for the next reboot.
    pub next_boot_slot: Slot,
    /// Persisted S13 minimum security epoch floor (monotonically non-decreasing).
    pub min_security_epoch: u64,
    /// Current `$DATA` partition Felix schema format version (T51).
    pub data_format_version: u32,
    /// Total boot counter incremented by [`begin_boot`].
    pub boot_count: u64,
    /// Metadata for Slot A.
    pub slot_a: SlotRecord,
    /// Metadata for Slot B.
    pub slot_b: SlotRecord,
    /// SHA-256 checksum over canonical boot-state fields to detect corruption.
    pub state_sha256: String,
}

impl BootState {
    /// Initializes a fresh A/B boot state with Slot A active & `Good`, and Slot B `Empty`.
    #[must_use]
    pub fn initial(
        version: impl Into<String>,
        security_epoch: u64,
        data_format_version: u32,
        felix_data_compat: DataFormatCompat,
        now: u64,
    ) -> Self {
        let mut slot_a = SlotRecord::empty(Slot::A);
        slot_a.status = SlotStatus::Good;
        slot_a.version = Some(version.into());
        slot_a.security_epoch = security_epoch;
        slot_a.manifest_min_epoch = security_epoch;
        slot_a.felix_data_compat = Some(felix_data_compat);
        slot_a.confirmed_at = Some(now);

        let mut state = Self {
            format_version: BOOT_STATE_VERSION,
            booted_slot: Slot::A,
            next_boot_slot: Slot::A,
            min_security_epoch: security_epoch,
            data_format_version,
            boot_count: 1,
            slot_a,
            slot_b: SlotRecord::empty(Slot::B),
            state_sha256: String::new(),
        };
        state.recompute_checksum();
        state
    }

    /// Returns an immutable reference to the requested slot record.
    #[must_use]
    pub fn slot(&self, slot: Slot) -> &SlotRecord {
        match slot {
            Slot::A => &self.slot_a,
            Slot::B => &self.slot_b,
        }
    }

    /// Returns a mutable reference to the requested slot record.
    pub fn slot_mut(&mut self, slot: Slot) -> &mut SlotRecord {
        match slot {
            Slot::A => &mut self.slot_a,
            Slot::B => &mut self.slot_b,
        }
    }

    /// Returns the currently booted slot record.
    #[must_use]
    pub fn active_record(&self) -> &SlotRecord {
        self.slot(self.booted_slot)
    }

    /// Returns the inactive slot record.
    #[must_use]
    pub fn inactive_record(&self) -> &SlotRecord {
        self.slot(self.booted_slot.other())
    }

    /// Recomputes and stores `self.state_sha256`.
    pub fn recompute_checksum(&mut self) {
        self.state_sha256 = self.compute_checksum();
    }

    /// Verifies `self.format_version`, slot identity consistency, and `self.state_sha256`.
    ///
    /// # Errors
    ///
    /// Returns [`SlotError::CorruptState`] if any invariant or checksum fails.
    pub fn verify_integrity(&self) -> Result<(), SlotError> {
        if self.format_version != BOOT_STATE_VERSION {
            return Err(SlotError::CorruptState(format!(
                "unsupported boot-state version {}",
                self.format_version
            )));
        }
        if self.slot_a.slot != Slot::A || self.slot_b.slot != Slot::B {
            return Err(SlotError::CorruptState(
                "slot_a / slot_b identifiers are mismatched".to_owned(),
            ));
        }
        if self.data_format_version == 0 {
            return Err(SlotError::CorruptState(
                "data_format_version must be >= 1".to_owned(),
            ));
        }
        let expected = self.compute_checksum();
        if self.state_sha256 != expected {
            return Err(SlotError::CorruptState(format!(
                "boot-state checksum mismatch: expected {expected}, found {}",
                self.state_sha256
            )));
        }
        Ok(())
    }

    fn compute_checksum(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"ninelives boot-state v1\0");
        h.update(self.format_version.to_le_bytes());
        h.update(self.booted_slot.as_str().as_bytes());
        h.update(b"|");
        h.update(self.next_boot_slot.as_str().as_bytes());
        h.update(b"|");
        h.update(self.min_security_epoch.to_le_bytes());
        h.update(self.data_format_version.to_le_bytes());
        h.update(self.boot_count.to_le_bytes());
        hash_slot_record(&mut h, &self.slot_a);
        hash_slot_record(&mut h, &self.slot_b);
        hex_encode(&h.finalize())
    }
}

/// Subset of `init`'s `/run/ninelives/init/state.json` checked before confirming a trial boot.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct InitHealthSnapshot {
    /// Format version (`1`).
    pub v: u64,
    /// Machine state (`"up"`, `"degraded"`, `"emergency"`, `"booting"`, `"stopping"`).
    pub machine: String,
    /// Map of service name -> latest state (`"running"`, `"done"`, `"failed"`, etc.).
    #[serde(default)]
    pub services: BTreeMap<String, String>,
}

impl InitHealthSnapshot {
    /// Parses an `init` state snapshot from bounded JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SlotError::HealthCheckFailed`] on malformed or oversized input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SlotError> {
        if bytes.len() > MAX_INIT_STATE_BYTES {
            return Err(SlotError::HealthCheckFailed(format!(
                "init state snapshot exceeds {MAX_INIT_STATE_BYTES} bytes"
            )));
        }
        serde_json::from_slice(bytes)
            .map_err(|e| SlotError::HealthCheckFailed(format!("invalid init state json: {e}")))
    }

    /// Evaluates whether the booted machine is healthy enough to confirm a trial slot.
    ///
    /// Requires `machine == "up"` (never `"degraded"`, `"emergency"`, `"booting"`, or
    /// `"stopping"`) and no service in a failure/crash-looping/stuck state.
    ///
    /// # Errors
    ///
    /// Returns [`SlotError::HealthCheckFailed`] describing why the machine is unhealthy.
    pub fn require_healthy(&self) -> Result<(), SlotError> {
        if self.machine != "up" {
            return Err(SlotError::HealthCheckFailed(format!(
                "init machine state is `{}`, expected `up`",
                self.machine
            )));
        }
        for (svc, state) in &self.services {
            if matches!(
                state.as_str(),
                "failed" | "crash-looping" | "stuck" | "launcher-lost" | "emergency"
            ) {
                return Err(SlotError::HealthCheckFailed(format!(
                    "service `{svc}` is unhealthy (`{state}`)"
                )));
            }
        }
        Ok(())
    }
}

/// Result of [`stage_update`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageOutcome {
    /// Slot that received the staged image (always `booted_slot.other()`).
    pub target_slot: Slot,
    /// Verified manifest summary.
    pub verified: VerifiedUpdate,
    /// Remaining trial attempts set for the newly staged slot.
    pub trial_attempts: u8,
    /// Destination directory where verified slot artifacts were written.
    pub slot_dir: String,
    /// Updated boot state.
    pub boot_state: BootState,
}

/// Result of [`begin_boot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum BootDecision {
    /// Booted into an already-confirmed `Good` slot.
    Normal {
        /// Running slot.
        booted_slot: Slot,
    },
    /// Booted into a `PendingTrial` slot; trial counter was decremented.
    Trial {
        /// Running trial slot.
        booted_slot: Slot,
        /// Remaining trial attempts after decrement (`0` means fallback is armed for next reboot).
        remaining_attempts: u8,
        /// Slot firmware will boot if this attempt crashes before confirmation.
        next_boot_slot: Slot,
    },
    /// Previous trial slot exhausted all boot attempts and was marked `Bad`;
    /// machine automatically fell back to the previous `Good` slot.
    AutoRolledBack {
        /// Failed trial slot now marked `Bad`.
        failed_slot: Slot,
        /// Healthy slot now active and selected for boot.
        active_slot: Slot,
        /// Diagnostic reason recorded on `failed_slot`.
        reason: String,
    },
    /// Current slot exhausted attempts while booted into it; caller must reboot
    /// immediately into `fallback_slot`.
    FallbackRequired {
        /// Failed trial slot now marked `Bad`.
        failed_slot: Slot,
        /// Healthy slot now set as `next_boot_slot`.
        fallback_slot: Slot,
        /// Diagnostic reason recorded on `failed_slot`.
        reason: String,
    },
}

/// Result of [`confirm_boot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmOutcome {
    /// Confirmed slot now marked `Good`.
    pub confirmed_slot: Slot,
    /// Previous S13 anti-rollback security epoch floor.
    pub previous_min_epoch: u64,
    /// New persisted S13 anti-rollback security epoch floor.
    pub new_min_epoch: u64,
    /// Updated boot state.
    pub boot_state: BootState,
}

/// Result of [`rollback`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackOutcome {
    /// Slot being rolled back from.
    pub from_slot: Slot,
    /// Target `Good` slot selected as `next_boot_slot`.
    pub to_slot: Slot,
    /// Updated boot state.
    pub boot_state: BootState,
}

/// Errors produced by A/B slot state transitions and atomic persistence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotError {
    /// Manifest or artifact verification failed (S22 / S13 / T49 / T51).
    Manifest(ManifestError),
    /// Boot-state file failed parsing, version, or SHA-256 integrity checks.
    CorruptState(String),
    /// No healthy fallback slot exists for rollback.
    NoGoodFallback(Slot),
    /// T51 refusal: fallback slot's Felix cannot read the current data partition.
    RollbackDataIncompatible {
        target_slot: Slot,
        local_format: u32,
        supported_min: u32,
        supported_max: u32,
    },
    /// S13 refusal: fallback slot is below the persisted minimum security epoch floor.
    RollbackBelowFloor {
        target_slot: Slot,
        target_epoch: u64,
        min_epoch: u64,
    },
    /// Attempted to confirm a slot that is not booted healthy or is `Empty`/`Bad`.
    CannotConfirm(String),
    /// Boot health check failed (e.g. `init` reported `degraded` or a failed service).
    HealthCheckFailed(String),
    /// Post-write readback SHA-256 check failed on the inactive slot.
    PostWriteVerifyFailed {
        artifact: &'static str,
        detail: String,
    },
    /// Filesystem I/O error.
    Io(String),
}

impl fmt::Display for SlotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SlotError::Manifest(e) => write!(f, "manifest verification failed: {e}"),
            SlotError::CorruptState(msg) => write!(f, "corrupt boot state: {msg}"),
            SlotError::NoGoodFallback(slot) => {
                write!(f, "cannot roll back: slot {slot} is not Good")
            }
            SlotError::RollbackDataIncompatible {
                target_slot,
                local_format,
                supported_min,
                supported_max,
            } => write!(
                f,
                "rollback refused (T51): slot {target_slot} supports data format [{supported_min}, {supported_max}], but local data is {local_format}"
            ),
            SlotError::RollbackBelowFloor {
                target_slot,
                target_epoch,
                min_epoch,
            } => write!(
                f,
                "rollback refused (S13): slot {target_slot} security_epoch {target_epoch} < floor {min_epoch}"
            ),
            SlotError::CannotConfirm(msg) => write!(f, "cannot confirm boot: {msg}"),
            SlotError::HealthCheckFailed(msg) => write!(f, "boot health check failed: {msg}"),
            SlotError::PostWriteVerifyFailed { artifact, detail } => {
                write!(
                    f,
                    "post-write verification failed for `{artifact}`: {detail}"
                )
            }
            SlotError::Io(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for SlotError {}

impl From<ManifestError> for SlotError {
    fn from(value: ManifestError) -> Self {
        SlotError::Manifest(value)
    }
}

/// Atomic filesystem persistence for [`BootState`].
#[derive(Clone, Debug)]
pub struct BootStateStore {
    dir: PathBuf,
}

impl BootStateStore {
    /// Creates a store rooted at `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Returns the primary `boot-state.json` path.
    #[must_use]
    pub fn state_path(&self) -> PathBuf {
        self.dir.join(BOOT_STATE_FILE)
    }

    /// Returns the backup `boot-state.json.bak` path.
    #[must_use]
    pub fn backup_path(&self) -> PathBuf {
        self.dir.join(BOOT_STATE_BACKUP_FILE)
    }

    /// Loads and verifies [`BootState`], falling back to the verified backup if
    /// the primary file is missing or corrupt.
    ///
    /// # Errors
    ///
    /// Returns [`SlotError::CorruptState`] or [`SlotError::Io`] if neither the
    /// primary nor backup state verifies cleanly.
    pub fn load(&self) -> Result<BootState, SlotError> {
        let primary_path = self.state_path();
        match load_state_file(&primary_path) {
            Ok(state) => Ok(state),
            Err(primary_err) => {
                let backup_path = self.backup_path();
                if backup_path.exists() {
                    load_state_file(&backup_path).map_err(|bak_err| {
                        SlotError::CorruptState(format!(
                            "primary failed ({primary_err}); backup failed ({bak_err})"
                        ))
                    })
                } else {
                    Err(primary_err)
                }
            }
        }
    }

    /// Atomically persists `state` (recomputing its integrity checksum first):
    /// writes temp file -> `fsync` -> `rename` -> directory `fsync`, then updates
    /// the backup file using the same atomic pattern.
    ///
    /// # Errors
    ///
    /// Returns [`SlotError::Io`] if directory creation, write, sync, or rename fails.
    pub fn save(&self, state: &mut BootState) -> Result<(), SlotError> {
        fs::create_dir_all(&self.dir)
            .map_err(|e| SlotError::Io(format!("{}: {e}", self.dir.display())))?;
        state.recompute_checksum();
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| SlotError::CorruptState(format!("serialize boot state: {e}")))?;
        atomic_write_file(&self.dir, BOOT_STATE_FILE, &bytes)?;
        atomic_write_file(&self.dir, BOOT_STATE_BACKUP_FILE, &bytes)?;
        Ok(())
    }
}

/// Verifies a signed update and stages all artifacts strictly into the **inactive**
/// slot (`booted_slot.other()`), verifies written bytes match SHA-256, and flips
/// `next_boot_slot = inactive` with `PendingTrial { remaining_attempts: 3 }`.
///
/// # Errors
///
/// Fails closed without modifying `boot_state` if any S22/S13/T49/T51 check,
/// artifact copy, `fsync`, or post-write SHA-256 readback verification fails.
pub fn stage_update(
    store: &BootStateStore,
    slots_dir: &Path,
    artifacts_dir: &Path,
    signed: &SignedUpdate,
    policy: &TrustPolicy,
    now: u64,
) -> Result<StageOutcome, SlotError> {
    let mut state = store.load()?;
    let mut verified = verify_update(
        signed,
        policy,
        now,
        state.min_security_epoch,
        Some(state.data_format_version),
    )?;
    verify_artifacts_dir(&signed.manifest, artifacts_dir)?;
    verified.artifacts_verified = true;

    // INVARIANT: never touch the currently booted slot.
    let target_slot = state.booted_slot.other();
    let dest_dir = slots_dir.join(target_slot.dir_name());
    fs::create_dir_all(&dest_dir)
        .map_err(|e| SlotError::Io(format!("{}: {e}", dest_dir.display())))?;

    let m = &signed.manifest;
    write_and_verify_slot_artifact(
        "rootfs",
        artifacts_dir,
        &dest_dir,
        "rootfs.img",
        &m.artifacts.rootfs,
    )?;
    write_and_verify_slot_artifact(
        "kernel",
        artifacts_dir,
        &dest_dir,
        "kernel.efi",
        &m.artifacts.kernel,
    )?;
    write_and_verify_slot_artifact(
        "verity_hash_tree",
        artifacts_dir,
        &dest_dir,
        "verity.img",
        &m.artifacts.verity_hash_tree,
    )?;
    if let Some(initrd) = &m.artifacts.initrd {
        write_and_verify_slot_artifact("initrd", artifacts_dir, &dest_dir, "initrd.img", initrd)?;
    } else {
        // Remove stale initrd if an earlier image had one.
        let stale = dest_dir.join("initrd.img");
        if stale.exists() {
            let _ = fs::remove_file(&stale);
        }
    }
    sync_dir(&dest_dir)?;

    // Only after every byte on the inactive slot has been fsynced and re-hashed
    // do we update the slot metadata and flip `next_boot_slot`.
    let rec = state.slot_mut(target_slot);
    rec.status = SlotStatus::PendingTrial {
        remaining_attempts: DEFAULT_TRIAL_ATTEMPTS,
    };
    rec.version = Some(m.release_version.clone());
    rec.security_epoch = m.security_epoch;
    rec.manifest_min_epoch = m.min_security_epoch;
    rec.rootfs_sha256 = Some(m.artifacts.rootfs.sha256_hex.clone());
    rec.verity_root_hash = Some(m.artifacts.verity_root_hash_hex.clone());
    rec.kernel_sha256 = Some(m.artifacts.kernel.sha256_hex.clone());
    rec.felix_data_compat = Some(m.felix_data_compat);
    rec.patch_deadline_at = m.patch_deadline_at;
    rec.staged_at = Some(now);
    rec.confirmed_at = None;

    state.next_boot_slot = target_slot;
    store.save(&mut state)?;

    Ok(StageOutcome {
        target_slot,
        verified,
        trial_attempts: DEFAULT_TRIAL_ATTEMPTS,
        slot_dir: dest_dir.display().to_string(),
        boot_state: state,
    })
}

/// Boot-entry hook invoked before starting services on each boot.
///
/// Advances `booted_slot = next_boot_slot`, increments `boot_count`, decrements
/// `remaining_attempts` for a `PendingTrial` slot, preemptively arms fallback
/// when the final trial attempt begins, and marks exhausted trial slots `Bad`
/// with automatic fallback to the previous `Good` slot.
///
/// # Errors
///
/// Returns [`SlotError`] if the boot state is corrupt, cannot be saved, or no
/// `Good` fallback slot exists when a trial slot exhausts its attempts.
pub fn begin_boot(store: &BootStateStore) -> Result<(BootDecision, BootState), SlotError> {
    let mut state = store.load()?;
    let selected = state.next_boot_slot;
    state.booted_slot = selected;
    state.boot_count = state.boot_count.saturating_add(1);

    let other = selected.other();
    // If firmware already automatically fell back to `selected` (Good) after the
    // other slot's final trial attempt crashed (remaining_attempts == 0), mark
    // that exhausted trial slot `Bad` cleanly now.
    if matches!(state.slot(selected).status, SlotStatus::Good)
        && matches!(
            state.slot(other).status,
            SlotStatus::PendingTrial {
                remaining_attempts: 0
            }
        )
    {
        let reason = "boot trial attempts exhausted without health confirmation".to_owned();
        state.slot_mut(other).status = SlotStatus::Bad {
            reason: reason.clone(),
        };
        state.next_boot_slot = selected;
        store.save(&mut state)?;
        return Ok((
            BootDecision::AutoRolledBack {
                failed_slot: other,
                active_slot: selected,
                reason,
            },
            state,
        ));
    }

    let decision = match state.slot(selected).status.clone() {
        SlotStatus::Good => BootDecision::Normal {
            booted_slot: selected,
        },
        SlotStatus::PendingTrial {
            remaining_attempts: remaining_attempts @ 2..=u8::MAX,
        } => {
            let next_remaining = remaining_attempts.saturating_sub(1);
            state.slot_mut(selected).status = SlotStatus::PendingTrial {
                remaining_attempts: next_remaining,
            };
            state.next_boot_slot = selected;
            BootDecision::Trial {
                booted_slot: selected,
                remaining_attempts: next_remaining,
                next_boot_slot: selected,
            }
        }
        SlotStatus::PendingTrial {
            remaining_attempts: 1,
        } => {
            // Final trial attempt: decrement to 0 and preemptively point
            // `next_boot_slot` back to the previous Good slot so a crash or
            // kernel panic during this final attempt automatically boots Good.
            state.slot_mut(selected).status = SlotStatus::PendingTrial {
                remaining_attempts: 0,
            };
            let fallback = if can_fallback_to(&state, other).is_ok() {
                other
            } else {
                selected
            };
            state.next_boot_slot = fallback;
            BootDecision::Trial {
                booted_slot: selected,
                remaining_attempts: 0,
                next_boot_slot: fallback,
            }
        }
        SlotStatus::PendingTrial {
            remaining_attempts: 0,
        } => {
            // Entered a trial slot whose attempts were already exhausted.
            can_fallback_to(&state, other)?;
            let reason = "boot trial attempts exhausted without health confirmation".to_owned();
            state.slot_mut(selected).status = SlotStatus::Bad {
                reason: reason.clone(),
            };
            state.next_boot_slot = other;
            BootDecision::FallbackRequired {
                failed_slot: selected,
                fallback_slot: other,
                reason,
            }
        }
        SlotStatus::Bad { reason } => {
            can_fallback_to(&state, other)?;
            state.next_boot_slot = other;
            BootDecision::FallbackRequired {
                failed_slot: selected,
                fallback_slot: other,
                reason,
            }
        }
        SlotStatus::Empty => {
            return Err(SlotError::CorruptState(format!(
                "cannot boot into Empty slot {selected}"
            )));
        }
    };

    store.save(&mut state)?;
    Ok((decision, state))
}

/// Confirms the currently booted slot as healthy (`Good`) and advances the
/// persisted S13 `min_security_epoch` anti-rollback floor.
///
/// If `init_health` is provided, it must report `machine == "up"` with zero
/// failed/crash-looping services.
///
/// # Errors
///
/// Returns [`SlotError::HealthCheckFailed`] if `init_health` is unhealthy, or
/// [`SlotError::CannotConfirm`] if the booted slot is `Empty` or `Bad`.
pub fn confirm_boot(
    store: &BootStateStore,
    now: u64,
    init_health: Option<&InitHealthSnapshot>,
    explicit_floor_raise: Option<u64>,
) -> Result<ConfirmOutcome, SlotError> {
    if let Some(health) = init_health {
        health.require_healthy()?;
    }
    let mut state = store.load()?;
    let booted = state.booted_slot;
    match &state.slot(booted).status {
        SlotStatus::Good | SlotStatus::PendingTrial { .. } => {}
        SlotStatus::Bad { reason } => {
            return Err(SlotError::CannotConfirm(format!(
                "booted slot {booted} is Bad ({reason})"
            )));
        }
        SlotStatus::Empty => {
            return Err(SlotError::CannotConfirm(format!(
                "booted slot {booted} is Empty"
            )));
        }
    }

    let previous_min_epoch = state.min_security_epoch;
    let slot_epoch = state.slot(booted).security_epoch;
    let manifest_min = state.slot(booted).manifest_min_epoch;
    let mut new_min_epoch = previous_min_epoch.max(slot_epoch).max(manifest_min);
    if let Some(raised) = explicit_floor_raise {
        if raised > slot_epoch {
            return Err(SlotError::CannotConfirm(format!(
                "explicit floor raise {raised} exceeds booted slot epoch {slot_epoch}"
            )));
        }
        new_min_epoch = new_min_epoch.max(raised);
    }

    {
        let rec = state.slot_mut(booted);
        rec.status = SlotStatus::Good;
        rec.confirmed_at = Some(now);
    }
    state.next_boot_slot = booted;
    state.min_security_epoch = new_min_epoch;
    store.save(&mut state)?;

    Ok(ConfirmOutcome {
        confirmed_slot: booted,
        previous_min_epoch,
        new_min_epoch,
        boot_state: state,
    })
}

/// Explicitly rolls `next_boot_slot` back to the opposite `Good` slot, enforcing
/// both T51 (Felix data-partition compatibility) and S13 (anti-rollback floor).
///
/// If the currently booted slot is in `PendingTrial`, it is marked `Bad` with
/// `reason` so it will not be retried.
///
/// # Errors
///
/// Refuses rollback if the opposite slot is not `Good`, cannot read
/// `state.data_format_version` (T51), or has `security_epoch < min_security_epoch`
/// (S13).
pub fn rollback(
    store: &BootStateStore,
    reason: impl Into<String>,
) -> Result<RollbackOutcome, SlotError> {
    let mut state = store.load()?;
    let from_slot = state.booted_slot;
    let to_slot = from_slot.other();
    can_fallback_to(&state, to_slot)?;

    if matches!(
        state.slot(from_slot).status,
        SlotStatus::PendingTrial { .. }
    ) {
        state.slot_mut(from_slot).status = SlotStatus::Bad {
            reason: reason.into(),
        };
    }
    state.next_boot_slot = to_slot;
    store.save(&mut state)?;

    Ok(RollbackOutcome {
        from_slot,
        to_slot,
        boot_state: state,
    })
}

/// Checks whether `target_slot` is a safe rollback/fallback target:
/// 1. `status == SlotStatus::Good`
/// 2. `security_epoch >= state.min_security_epoch` (S13)
/// 3. `felix_data_compat` supports `state.data_format_version` (T51)
fn can_fallback_to(state: &BootState, target_slot: Slot) -> Result<(), SlotError> {
    let rec = state.slot(target_slot);
    if !matches!(rec.status, SlotStatus::Good) {
        return Err(SlotError::NoGoodFallback(target_slot));
    }
    if rec.security_epoch < state.min_security_epoch {
        return Err(SlotError::RollbackBelowFloor {
            target_slot,
            target_epoch: rec.security_epoch,
            min_epoch: state.min_security_epoch,
        });
    }
    if let Some(compat) = rec.felix_data_compat {
        if !compat.supports(state.data_format_version) {
            return Err(SlotError::RollbackDataIncompatible {
                target_slot,
                local_format: state.data_format_version,
                supported_min: compat.min_data_format,
                supported_max: compat.max_data_format,
            });
        }
    } else {
        return Err(SlotError::CorruptState(format!(
            "slot {target_slot} is missing felix_data_compat metadata"
        )));
    }
    Ok(())
}

fn write_and_verify_slot_artifact(
    artifact: &'static str,
    artifacts_dir: &Path,
    dest_dir: &Path,
    dest_name: &str,
    expected: &ArtifactDigest,
) -> Result<(), SlotError> {
    let src_path = artifacts_dir.join(&expected.filename);
    let tmp_name = format!(".{dest_name}.staging.tmp");
    let tmp_path = dest_dir.join(&tmp_name);
    let final_path = dest_dir.join(dest_name);

    let mut src = open_regular_nofollow(&src_path)?;
    let mut dst = create_nofollow(&tmp_path)?;
    let mut buf = vec![0u8; COPY_BUF_LEN];
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|e| SlotError::Io(format!("{}: {e}", src_path.display())))?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or(&[]);
        dst.write_all(chunk)
            .map_err(|e| SlotError::Io(format!("{}: {e}", tmp_path.display())))?;
    }
    dst.sync_all()
        .map_err(|e| SlotError::Io(format!("fsync {}: {e}", tmp_path.display())))?;
    drop(dst);

    // Re-read the fsynced temporary file and verify exact SHA-256 and byte length
    // before atomically renaming it into the inactive slot.
    verify_artifact_file(artifact, &tmp_path, expected).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        SlotError::PostWriteVerifyFailed {
            artifact,
            detail: e.to_string(),
        }
    })?;

    fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        SlotError::Io(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            final_path.display()
        ))
    })?;

    // Final readback check on the renamed slot target.
    verify_artifact_file(artifact, &final_path, expected).map_err(|e| {
        SlotError::PostWriteVerifyFailed {
            artifact,
            detail: e.to_string(),
        }
    })?;
    Ok(())
}

fn load_state_file(path: &Path) -> Result<BootState, SlotError> {
    let mut file = open_regular_nofollow(path).map_err(|e| SlotError::Io(e.to_string()))?;
    let mut bytes = Vec::new();
    let cap = u64::try_from(MAX_BOOT_STATE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    Read::take(&mut file, cap)
        .read_to_end(&mut bytes)
        .map_err(|e| SlotError::Io(format!("{}: {e}", path.display())))?;
    if bytes.len() > MAX_BOOT_STATE_BYTES {
        return Err(SlotError::CorruptState(format!(
            "{}: exceeds {MAX_BOOT_STATE_BYTES} bytes",
            path.display()
        )));
    }
    let state: BootState = serde_json::from_slice(&bytes)
        .map_err(|e| SlotError::CorruptState(format!("{}: {e}", path.display())))?;
    state.verify_integrity()?;
    Ok(state)
}

fn atomic_write_file(dir: &Path, filename: &str, bytes: &[u8]) -> Result<(), SlotError> {
    let pid = std::process::id();
    let tmp_name = format!(".{filename}.tmp.{pid}");
    let tmp_path = dir.join(&tmp_name);
    let final_path = dir.join(filename);

    let mut file = create_nofollow(&tmp_path)?;
    file.write_all(bytes)
        .map_err(|e| SlotError::Io(format!("{}: {e}", tmp_path.display())))?;
    file.sync_all()
        .map_err(|e| SlotError::Io(format!("fsync {}: {e}", tmp_path.display())))?;
    drop(file);

    fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        SlotError::Io(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            final_path.display()
        ))
    })?;
    sync_dir(dir)?;
    Ok(())
}

fn create_nofollow(path: &Path) -> Result<File, SlotError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .map_err(|e| SlotError::Io(format!("{}: {e}", path.display())))
}

fn sync_dir(dir: &Path) -> Result<(), SlotError> {
    let f =
        File::open(dir).map_err(|e| SlotError::Io(format!("open dir {}: {e}", dir.display())))?;
    f.sync_all()
        .map_err(|e| SlotError::Io(format!("fsync dir {}: {e}", dir.display())))
}

fn hash_slot_record(h: &mut Sha256, rec: &SlotRecord) {
    h.update(b"|slot:");
    h.update(rec.slot.as_str().as_bytes());
    h.update(b":");
    match &rec.status {
        SlotStatus::Empty => h.update(b"empty"),
        SlotStatus::Good => h.update(b"good"),
        SlotStatus::PendingTrial { remaining_attempts } => {
            h.update(b"trial:");
            h.update([*remaining_attempts]);
        }
        SlotStatus::Bad { reason } => {
            h.update(b"bad:");
            let len = u32::try_from(reason.len()).unwrap_or(u32::MAX);
            h.update(len.to_le_bytes());
            h.update(reason.as_bytes());
        }
    }
    hash_opt_str(h, rec.version.as_deref());
    h.update(rec.security_epoch.to_le_bytes());
    h.update(rec.manifest_min_epoch.to_le_bytes());
    hash_opt_str(h, rec.rootfs_sha256.as_deref());
    hash_opt_str(h, rec.verity_root_hash.as_deref());
    hash_opt_str(h, rec.kernel_sha256.as_deref());
    match rec.felix_data_compat {
        Some(c) => {
            h.update([1]);
            h.update(c.min_data_format.to_le_bytes());
            h.update(c.max_data_format.to_le_bytes());
        }
        None => h.update([0]),
    }
    hash_opt_u64(h, rec.patch_deadline_at);
    hash_opt_u64(h, rec.staged_at);
    hash_opt_u64(h, rec.confirmed_at);
}

fn hash_opt_str(h: &mut Sha256, s: Option<&str>) {
    match s {
        Some(v) => {
            h.update([1]);
            let len = u32::try_from(v.len()).unwrap_or(u32::MAX);
            h.update(len.to_le_bytes());
            h.update(v.as_bytes());
        }
        None => h.update([0]),
    }
}

fn hash_opt_u64(h: &mut Sha256, v: Option<u64>) {
    match v {
        Some(n) => {
            h.update([1]);
            h.update(n.to_le_bytes());
        }
        None => h.update([0]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{
        Arch, DEFAULT_MAX_MANIFEST_AGE_SECS, Ed25519Signer, ImageVariant, MANIFEST_VERSION,
        RoleProfile, RootfsFormat, UpdateArtifacts, UpdateManifest, sha256_hex, sign_update,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nl-update-slots-test-{}-{}-{}",
            std::process::id(),
            label,
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_artifacts(dir: &Path, tag: &str) -> UpdateArtifacts {
        let rootfs_bytes = format!("rootfs-payload-{tag}").into_bytes();
        let kernel_bytes = format!("kernel-uki-{tag}").into_bytes();
        let verity_bytes = format!("verity-tree-{tag}").into_bytes();
        fs::write(dir.join("rootfs.erofs"), &rootfs_bytes).unwrap();
        fs::write(dir.join("ninelives.efi"), &kernel_bytes).unwrap();
        fs::write(dir.join("verity.img"), &verity_bytes).unwrap();
        UpdateArtifacts {
            rootfs_format: RootfsFormat::Erofs,
            rootfs: ArtifactDigest {
                filename: "rootfs.erofs".to_owned(),
                sha256_hex: sha256_hex(&rootfs_bytes),
                size_bytes: rootfs_bytes.len() as u64,
                min_size_bytes: 1,
                max_size_bytes: 4096,
            },
            kernel: ArtifactDigest {
                filename: "ninelives.efi".to_owned(),
                sha256_hex: sha256_hex(&kernel_bytes),
                size_bytes: kernel_bytes.len() as u64,
                min_size_bytes: 1,
                max_size_bytes: 4096,
            },
            initrd: None,
            verity_hash_tree: ArtifactDigest {
                filename: "verity.img".to_owned(),
                sha256_hex: sha256_hex(&verity_bytes),
                size_bytes: verity_bytes.len() as u64,
                min_size_bytes: 1,
                max_size_bytes: 4096,
            },
            verity_root_hash_hex: sha256_hex(format!("roothash-{tag}").as_bytes()),
            verity_salt_hex: hex_encode(&[0x55; 16]),
        }
    }

    fn make_signed_release(
        artifacts_dir: &Path,
        version: &str,
        epoch: u64,
        data_compat: DataFormatCompat,
        signers: &[&Ed25519Signer],
    ) -> SignedUpdate {
        let artifacts = write_artifacts(artifacts_dir, version);
        let manifest = UpdateManifest {
            format_version: MANIFEST_VERSION,
            release_version: version.to_owned(),
            security_epoch: epoch,
            min_security_epoch: epoch,
            issued_at: 1_800_000_000,
            expires_at: 1_800_086_400,
            patch_deadline_at: None,
            arch: Arch::X86_64,
            profile: RoleProfile::Core,
            variant: ImageVariant::Production,
            felix_data_compat: data_compat,
            artifacts,
        };
        sign_update(manifest, signers).unwrap()
    }

    #[test]
    fn full_ab_lifecycle_and_s13_downgrade_rejection() {
        let root = temp_dir("lifecycle");
        let state_dir = root.join("state");
        let slots_dir = root.join("slots");
        let art_v2 = root.join("art-v2");
        let art_v1 = root.join("art-v1");
        fs::create_dir_all(&art_v2).unwrap();
        fs::create_dir_all(&art_v1).unwrap();

        let s1 = Ed25519Signer::generate("s1").unwrap();
        let s2 = Ed25519Signer::generate("s2").unwrap();
        let policy = TrustPolicy {
            threshold: 2,
            signers: vec![s1.release_signer(), s2.release_signer()],
            max_manifest_age_secs: DEFAULT_MAX_MANIFEST_AGE_SECS,
            allow_dev_images: false,
            expected_arch: Arch::X86_64,
            expected_profile: RoleProfile::Core,
        };

        let store = BootStateStore::new(&state_dir);
        let mut initial = BootState::initial(
            "0.1.0",
            1,
            1,
            DataFormatCompat {
                min_data_format: 1,
                max_data_format: 1,
            },
            1_800_000_000,
        );
        store.save(&mut initial).unwrap();

        // Stage v2 into inactive Slot B.
        let v2 = make_signed_release(
            &art_v2,
            "0.2.0",
            2,
            DataFormatCompat {
                min_data_format: 1,
                max_data_format: 2,
            },
            &[&s1, &s2],
        );
        let staged =
            stage_update(&store, &slots_dir, &art_v2, &v2, &policy, 1_800_000_100).unwrap();
        assert_eq!(staged.target_slot, Slot::B);
        assert_eq!(staged.boot_state.booted_slot, Slot::A);
        assert_eq!(staged.boot_state.next_boot_slot, Slot::B);
        assert_eq!(
            staged.boot_state.slot_b.status,
            SlotStatus::PendingTrial {
                remaining_attempts: 3
            }
        );
        assert!(!slots_dir.join("slot-a").exists());
        assert!(slots_dir.join("slot-b/rootfs.img").is_file());

        // Trial boot #1 starts on Slot B.
        let (decision, state) = begin_boot(&store).unwrap();
        assert_eq!(
            decision,
            BootDecision::Trial {
                booted_slot: Slot::B,
                remaining_attempts: 2,
                next_boot_slot: Slot::B,
            }
        );
        assert_eq!(state.booted_slot, Slot::B);
        assert_eq!(state.min_security_epoch, 1);

        // Confirm healthy boot -> Slot B Good + S13 floor raised to 2.
        let health = InitHealthSnapshot {
            v: 1,
            machine: "up".to_owned(),
            services: BTreeMap::from([("network".to_owned(), "running".to_owned())]),
        };
        let confirmed = confirm_boot(&store, 1_800_000_200, Some(&health), None).unwrap();
        assert_eq!(confirmed.confirmed_slot, Slot::B);
        assert_eq!(confirmed.previous_min_epoch, 1);
        assert_eq!(confirmed.new_min_epoch, 2);
        assert_eq!(confirmed.boot_state.slot_b.status, SlotStatus::Good);

        // Attempt downgrade to v1 (epoch 1) -> REJECTED by S13!
        let v1 = make_signed_release(
            &art_v1,
            "0.1.0",
            1,
            DataFormatCompat {
                min_data_format: 1,
                max_data_format: 1,
            },
            &[&s1, &s2],
        );
        let err =
            stage_update(&store, &slots_dir, &art_v1, &v1, &policy, 1_800_000_300).unwrap_err();
        assert_eq!(
            err,
            SlotError::Manifest(ManifestError::RollbackRefused {
                candidate_epoch: 1,
                min_epoch: 2
            })
        );

        // Explicit rollback back to Slot A (epoch 1) also REFUSED by S13 now that floor is 2!
        let rb_err = rollback(&store, "forced downgrade").unwrap_err();
        assert_eq!(
            rb_err,
            SlotError::RollbackBelowFloor {
                target_slot: Slot::A,
                target_epoch: 1,
                min_epoch: 2
            }
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn automatic_rollback_after_exhausting_trial_attempts() {
        let root = temp_dir("auto-rollback");
        let state_dir = root.join("state");
        let slots_dir = root.join("slots");
        let art_v2 = root.join("art-v2");
        fs::create_dir_all(&art_v2).unwrap();

        let s1 = Ed25519Signer::generate("s1").unwrap();
        let policy = TrustPolicy {
            threshold: 1,
            signers: vec![s1.release_signer()],
            max_manifest_age_secs: DEFAULT_MAX_MANIFEST_AGE_SECS,
            allow_dev_images: false,
            expected_arch: Arch::X86_64,
            expected_profile: RoleProfile::Core,
        };

        let store = BootStateStore::new(&state_dir);
        let mut initial = BootState::initial(
            "0.1.0",
            1,
            1,
            DataFormatCompat {
                min_data_format: 1,
                max_data_format: 1,
            },
            1_800_000_000,
        );
        store.save(&mut initial).unwrap();

        let v2 = make_signed_release(
            &art_v2,
            "0.2.0",
            2,
            DataFormatCompat {
                min_data_format: 1,
                max_data_format: 2,
            },
            &[&s1],
        );
        stage_update(&store, &slots_dir, &art_v2, &v2, &policy, 1_800_000_100).unwrap();

        // Trial boot 1 crashes before confirm -> remaining 2, next_boot still B.
        let (d1, _) = begin_boot(&store).unwrap();
        assert_eq!(
            d1,
            BootDecision::Trial {
                booted_slot: Slot::B,
                remaining_attempts: 2,
                next_boot_slot: Slot::B,
            }
        );

        // Trial boot 2 crashes before confirm -> remaining 1, next_boot still B.
        let (d2, _) = begin_boot(&store).unwrap();
        assert_eq!(
            d2,
            BootDecision::Trial {
                booted_slot: Slot::B,
                remaining_attempts: 1,
                next_boot_slot: Slot::B,
            }
        );

        // Trial boot 3 (final) starts -> remaining 0, next_boot preemptively armed to A!
        let (d3, _) = begin_boot(&store).unwrap();
        assert_eq!(
            d3,
            BootDecision::Trial {
                booted_slot: Slot::B,
                remaining_attempts: 0,
                next_boot_slot: Slot::A,
            }
        );

        // Trial boot 3 crashes before confirm -> Boot 4 automatically boots Slot A Good,
        // and marks Slot B Bad!
        let (d4, state4) = begin_boot(&store).unwrap();
        assert!(matches!(
            d4,
            BootDecision::AutoRolledBack {
                failed_slot: Slot::B,
                active_slot: Slot::A,
                ..
            }
        ));
        assert_eq!(state4.booted_slot, Slot::A);
        assert_eq!(state4.next_boot_slot, Slot::A);
        assert_eq!(state4.slot_a.status, SlotStatus::Good);
        assert!(matches!(state4.slot_b.status, SlotStatus::Bad { .. }));
        assert_eq!(state4.min_security_epoch, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_confirm_when_init_reports_degraded_or_failed_service() {
        let root = temp_dir("health-refusal");
        let store = BootStateStore::new(&root);
        let mut initial = BootState::initial(
            "0.1.0",
            1,
            1,
            DataFormatCompat {
                min_data_format: 1,
                max_data_format: 1,
            },
            1_800_000_000,
        );
        store.save(&mut initial).unwrap();

        let degraded = InitHealthSnapshot {
            v: 1,
            machine: "degraded".to_owned(),
            services: BTreeMap::new(),
        };
        assert!(matches!(
            confirm_boot(&store, 1_800_000_100, Some(&degraded), None),
            Err(SlotError::HealthCheckFailed(_))
        ));

        let crashed_svc = InitHealthSnapshot {
            v: 1,
            machine: "up".to_owned(),
            services: BTreeMap::from([("felix-broker".to_owned(), "crash-looping".to_owned())]),
        };
        assert!(matches!(
            confirm_boot(&store, 1_800_000_100, Some(&crashed_svc), None),
            Err(SlotError::HealthCheckFailed(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_t51_incompatible_rollback() {
        let root = temp_dir("t51-rollback");
        let store = BootStateStore::new(&root);
        let mut state = BootState::initial(
            "0.1.0",
            1,
            2, // Data partition was migrated to format v2.
            DataFormatCompat {
                min_data_format: 1,
                max_data_format: 1, // Slot A only understands format v1!
            },
            1_800_000_000,
        );
        state.booted_slot = Slot::B;
        state.next_boot_slot = Slot::B;
        state.slot_b.status = SlotStatus::PendingTrial {
            remaining_attempts: 2,
        };
        state.slot_b.security_epoch = 2;
        state.slot_b.felix_data_compat = Some(DataFormatCompat {
            min_data_format: 1,
            max_data_format: 2,
        });
        store.save(&mut state).unwrap();

        let err = rollback(&store, "test rollback").unwrap_err();
        assert_eq!(
            err,
            SlotError::RollbackDataIncompatible {
                target_slot: Slot::A,
                local_format: 2,
                supported_min: 1,
                supported_max: 1
            }
        );

        let _ = fs::remove_dir_all(&root);
    }
}
