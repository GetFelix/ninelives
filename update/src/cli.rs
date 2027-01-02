//! Command-line interface for `nl-update` (#8, #66).
//!
//! Subcommands:
//! - `nl-update init       --state-dir <dir> --version <ver> --epoch <u64> [--data-format <u32>] [--min-data-format <u32>] [--max-data-format <u32>] [--now <unix>]`
//! - `nl-update keygen     --signer-id <id> --out <key>`
//! - `nl-update sign       --manifest <path> --key <key> [--key <key>...] [--out <path>]`
//! - `nl-update verify     --bundle <path> --policy <path> [--artifacts-dir <dir>] [--state-dir <dir>] [--min-epoch <u64>] [--data-format <u32>] [--now <unix>] [--secure-boot] [--dbx <path>] [--require-cmdline-hardening]`
//! - `nl-update stage      --bundle <path> --policy <path> --artifacts-dir <dir> --state-dir <dir> --slots-dir <dir> [--now <unix>]`
//! - `nl-update boot-begin --state-dir <dir>`
//! - `nl-update confirm    --state-dir <dir> [--init-state <path>] [--now <unix>] [--raise-floor <epoch>]`
//! - `nl-update rollback   --state-dir <dir> [--reason <text>]`
//! - `nl-update status     --state-dir <dir> [--now <unix>]`
//! - `nl-update plan       --cluster <path> --target-epoch <u64> [--wave-percent <pct>] [--now <unix>]`
//!
//! Structured JSON is emitted on stdout and concise diagnostics on stderr.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::manifest::{
    DataFormatCompat, Ed25519Signer, MAX_POLICY_BYTES, MAX_SIGNED_UPDATE_BYTES,
    PatchDeadlineStatus, SignedUpdate, SignerKeyFile, UpdateManifest, evaluate_patch_deadline,
    open_regular_nofollow, parse_signed_update, parse_trust_policy, sign_update,
    verify_artifacts_dir, verify_update,
};
use crate::rollout::{
    DEFAULT_COMPUTE_WAVE_PERCENT, MAX_CLUSTER_SNAPSHOT_BYTES, RolloutPolicy, RolloutStatus,
    parse_cluster_snapshot, plan_rollout,
};
use crate::secure_boot::{DbxRevocationList, SecureBootPolicy, verify_manifest_uki};
use crate::slots::{
    BootState, BootStateStore, InitHealthSnapshot, MAX_INIT_STATE_BYTES, Slot, SlotState,
    begin_boot, confirm_boot, rollback, stage_update,
};

/// Exit code for CLI usage / argument errors (`EX_USAGE`).
pub const EXIT_USAGE: u8 = 64;

/// Maximum signer key file size (16 KiB).
const MAX_KEY_FILE_BYTES: usize = 16 * 1024;

/// Parsed `nl-update` subcommand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Initialize a fresh A/B boot-state directory with Slot A active and Good.
    Init {
        /// State directory holding `boot-state.json`.
        state_dir: PathBuf,
        /// Initial release version on Slot A.
        version: String,
        /// Initial S13 security epoch.
        epoch: u64,
        /// Current `$DATA` schema format version.
        data_format: u32,
        /// Minimum `$DATA` format supported by Slot A's Felix.
        min_data_format: u32,
        /// Maximum `$DATA` format supported by Slot A's Felix.
        max_data_format: u32,
        /// Optional Unix timestamp override.
        now: Option<u64>,
    },
    /// Generate a fresh Ed25519 release signing key file (`0600`).
    Keygen {
        /// Signer identifier.
        signer_id: String,
        /// Destination key file path.
        out: PathBuf,
    },
    /// Sign an unsigned `UpdateManifest` (or re-sign a `SignedUpdate`) with one or more keys.
    Sign {
        /// Input manifest or bundle JSON path.
        manifest: PathBuf,
        /// One or more key files produced by `nl-update keygen`.
        keys: Vec<PathBuf>,
        /// Output signed bundle path (defaults to overwriting `--manifest`).
        out: Option<PathBuf>,
    },
    /// Verify a signed update bundle (and optionally its artifacts) without writing slots.
    Verify {
        /// Signed update bundle path.
        bundle: PathBuf,
        /// Machine trust policy JSON path.
        policy: PathBuf,
        /// Optional artifacts directory to hash-verify.
        artifacts_dir: Option<PathBuf>,
        /// Optional state directory to read `min_security_epoch` and `data_format_version`.
        state_dir: Option<PathBuf>,
        /// Optional explicit S13 floor override (when `--state-dir` is omitted).
        min_epoch: Option<u64>,
        /// Optional explicit local data-format version (when `--state-dir` is omitted).
        data_format: Option<u32>,
        /// Optional Unix timestamp override.
        now: Option<u64>,
        /// Enable Secure Boot PE/COFF UKI & dm-verity binding verification (#9).
        secure_boot: bool,
        /// Optional `dbx` revocation list path (JSON, UEFI `.esl`, or `.auth`).
        dbx: Option<PathBuf>,
        /// Enforce `ro`, `lockdown=confidentiality`, and `module.sig_enforce=1` on UKI `.cmdline`.
        require_cmdline_hardening: bool,
    },
    /// Verify and stage an update strictly into the inactive A/B slot.
    Stage {
        /// Signed update bundle path.
        bundle: PathBuf,
        /// Machine trust policy JSON path.
        policy: PathBuf,
        /// Directory containing verified artifact payloads.
        artifacts_dir: PathBuf,
        /// Boot-state directory holding `boot-state.json`.
        state_dir: PathBuf,
        /// Directory holding `slot-a/` and `slot-b/` targets.
        slots_dir: PathBuf,
        /// Optional Unix timestamp override.
        now: Option<u64>,
    },
    /// Boot-entry hook: decrement trial attempts and handle automatic rollback.
    BootBegin {
        /// Boot-state directory holding `boot-state.json`.
        state_dir: PathBuf,
    },
    /// Confirm the booted trial slot healthy (`Good`) and advance the S13 floor.
    Confirm {
        /// Boot-state directory holding `boot-state.json`.
        state_dir: PathBuf,
        /// Optional path to `init`'s `/run/ninelives/init/state.json`.
        init_state: Option<PathBuf>,
        /// Optional Unix timestamp override.
        now: Option<u64>,
        /// Optional explicit floor raise (must be `<= booted_slot.security_epoch`).
        raise_floor: Option<u64>,
    },
    /// Roll back `next_boot_slot` to the opposite `Good` slot (subject to T51 & S13).
    Rollback {
        /// Boot-state directory holding `boot-state.json`.
        state_dir: PathBuf,
        /// Diagnostic reason recorded if marking a trial slot `Bad`.
        reason: String,
    },
    /// Emit structured JSON status for both A/B slots, S13 floor, and S9 deadline.
    Status {
        /// Boot-state directory holding `boot-state.json`.
        state_dir: PathBuf,
        /// Optional Unix timestamp override for S9 deadline check.
        now: Option<u64>,
    },
    /// Compute a quorum-safe staged rollout plan for a cluster snapshot.
    Plan {
        /// Cluster inventory snapshot JSON path.
        cluster: PathBuf,
        /// Target S13 security epoch.
        target_epoch: u64,
        /// Compute post-canary wave size percent (`1..=50`).
        wave_percent: u32,
        /// Optional Unix timestamp override for S9 overdue reporting.
        now: Option<u64>,
    },
}

/// Parses CLI arguments (excluding `argv[0]`).
///
/// # Errors
///
/// Returns a usage message on unknown flags, missing required arguments, or invalid numbers.
pub fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let Some(sub) = args.next() else {
        return Err(usage());
    };
    match sub.as_str() {
        "init" => parse_init(args),
        "keygen" => parse_keygen(args),
        "sign" => parse_sign(args),
        "verify" => parse_verify(args),
        "stage" => parse_stage(args),
        "boot-begin" => parse_boot_begin(args),
        "confirm" => parse_confirm(args),
        "rollback" => parse_rollback(args),
        "status" => parse_status(args),
        "plan" => parse_plan(args),
        other => Err(format!("unknown subcommand `{other}`\n{}", usage())),
    }
}

/// Executes a parsed [`Command`], printing structured JSON to stdout.
#[must_use]
pub fn run(cmd: Command) -> ExitCode {
    match execute(cmd) {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(io::stderr().lock(), "nl-update: {err}");
            ExitCode::from(1)
        }
    }
}

fn execute(cmd: Command) -> Result<ExitCode, String> {
    match cmd {
        Command::Init {
            state_dir,
            version,
            epoch,
            data_format,
            min_data_format,
            max_data_format,
            now,
        } => {
            let now = resolve_now(now)?;
            let compat = DataFormatCompat {
                min_data_format,
                max_data_format,
            };
            if !compat.supports(data_format) {
                return Err(format!(
                    "data_format {data_format} is outside [{min_data_format}, {max_data_format}]"
                ));
            }
            let store = BootStateStore::new(&state_dir);
            let mut state = BootState::initial(version, epoch, data_format, compat, now);
            store.save(&mut state).map_err(|e| e.to_string())?;
            emit_json(&state)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Keygen { signer_id, out } => {
            let signer = Ed25519Signer::generate(signer_id).map_err(|e| e.to_string())?;
            let key_file = signer.to_key_file();
            let json = serde_json::to_vec_pretty(&key_file).map_err(|e| e.to_string())?;
            write_secret_file(&out, &json)?;
            #[derive(Serialize)]
            struct KeygenOut<'a> {
                signer_id: &'a str,
                public_key_hex: &'a str,
                out: String,
            }
            emit_json(&KeygenOut {
                signer_id: &key_file.signer_id,
                public_key_hex: &key_file.public_key_hex,
                out: out.display().to_string(),
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Sign {
            manifest,
            keys,
            out,
        } => {
            let raw = read_capped(&manifest, MAX_SIGNED_UPDATE_BYTES)?;
            let parsed_manifest: UpdateManifest =
                if let Ok(existing) = serde_json::from_slice::<SignedUpdate>(&raw) {
                    existing.manifest
                } else {
                    serde_json::from_slice::<UpdateManifest>(&raw)
                        .map_err(|e| format!("failed to parse manifest: {e}"))?
                };
            let mut loaded_signers = Vec::with_capacity(keys.len());
            for key_path in &keys {
                let kbytes = read_capped(key_path, MAX_KEY_FILE_BYTES)?;
                let kf: SignerKeyFile = serde_json::from_slice(&kbytes)
                    .map_err(|e| format!("invalid key file {}: {e}", key_path.display()))?;
                let signer = Ed25519Signer::from_key_file(&kf).map_err(|e| e.to_string())?;
                loaded_signers.push(signer);
            }
            let refs: Vec<&Ed25519Signer> = loaded_signers.iter().collect();
            let signed = sign_update(parsed_manifest, &refs).map_err(|e| e.to_string())?;
            let target = out.unwrap_or(manifest);
            let bytes = serde_json::to_vec_pretty(&signed).map_err(|e| e.to_string())?;
            fs::write(&target, bytes).map_err(|e| format!("write {}: {e}", target.display()))?;
            #[derive(Serialize)]
            struct SignOut {
                out: String,
                release_version: String,
                security_epoch: u64,
                signatures: usize,
            }
            emit_json(&SignOut {
                out: target.display().to_string(),
                release_version: signed.manifest.release_version,
                security_epoch: signed.manifest.security_epoch,
                signatures: signed.signatures.len(),
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify {
            bundle,
            policy,
            artifacts_dir,
            state_dir,
            min_epoch,
            data_format,
            now,
            secure_boot,
            dbx,
            require_cmdline_hardening,
        } => {
            let now = resolve_now(now)?;
            let bundle_bytes = read_capped(&bundle, MAX_SIGNED_UPDATE_BYTES)?;
            let signed = parse_signed_update(&bundle_bytes).map_err(|e| e.to_string())?;
            let policy_bytes = read_capped(&policy, MAX_POLICY_BYTES)?;
            let trust_policy = parse_trust_policy(&policy_bytes).map_err(|e| e.to_string())?;

            let (floor, local_fmt) = if let Some(sd) = state_dir {
                let st = BootStateStore::new(sd).load().map_err(|e| e.to_string())?;
                (
                    min_epoch.unwrap_or(st.min_security_epoch),
                    Some(data_format.unwrap_or(st.data_format_version)),
                )
            } else {
                (min_epoch.unwrap_or(0), data_format)
            };

            let mut verified = verify_update(&signed, &trust_policy, now, floor, local_fmt)
                .map_err(|e| e.to_string())?;
            let want_sb = secure_boot || dbx.is_some() || require_cmdline_hardening;
            if want_sb && artifacts_dir.is_none() {
                return Err(
                    "`--secure-boot`, `--dbx`, and `--require-cmdline-hardening` require `--artifacts-dir`"
                        .to_owned(),
                );
            }
            if let Some(adir) = artifacts_dir {
                verify_artifacts_dir(&signed.manifest, &adir).map_err(|e| e.to_string())?;
                verified.artifacts_verified = true;
                if want_sb {
                    let dbx_list = match dbx {
                        Some(path) => {
                            DbxRevocationList::load_file(&path).map_err(|e| e.to_string())?
                        }
                        None => DbxRevocationList::new(),
                    };
                    let mut sb_policy = SecureBootPolicy::with_dbx(dbx_list);
                    sb_policy.require_cmdline_hardening = require_cmdline_hardening;
                    let sb = verify_manifest_uki(&signed.manifest, &adir, &sb_policy)
                        .map_err(|e| e.to_string())?;
                    verified.secure_boot = Some(sb);
                }
            }
            emit_json(&verified)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Stage {
            bundle,
            policy,
            artifacts_dir,
            state_dir,
            slots_dir,
            now,
        } => {
            let now = resolve_now(now)?;
            let bundle_bytes = read_capped(&bundle, MAX_SIGNED_UPDATE_BYTES)?;
            let signed = parse_signed_update(&bundle_bytes).map_err(|e| e.to_string())?;
            let policy_bytes = read_capped(&policy, MAX_POLICY_BYTES)?;
            let trust_policy = parse_trust_policy(&policy_bytes).map_err(|e| e.to_string())?;
            let store = BootStateStore::new(state_dir);
            let outcome = stage_update(
                &store,
                &slots_dir,
                &artifacts_dir,
                &signed,
                &trust_policy,
                now,
            )
            .map_err(|e| e.to_string())?;
            emit_json(&outcome)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::BootBegin { state_dir } => {
            let store = BootStateStore::new(state_dir);
            let (decision, boot_state) = begin_boot(&store).map_err(|e| e.to_string())?;
            #[derive(Serialize)]
            struct BootBeginOut {
                decision: crate::slots::BootDecision,
                boot_state: BootState,
            }
            emit_json(&BootBeginOut {
                decision,
                boot_state,
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Confirm {
            state_dir,
            init_state,
            now,
            raise_floor,
        } => {
            let now = resolve_now(now)?;
            let health = match init_state {
                Some(path) => {
                    let bytes = read_capped(&path, MAX_INIT_STATE_BYTES)?;
                    Some(InitHealthSnapshot::from_bytes(&bytes).map_err(|e| e.to_string())?)
                }
                None => None,
            };
            let store = BootStateStore::new(state_dir);
            let outcome = confirm_boot(&store, now, health.as_ref(), raise_floor)
                .map_err(|e| e.to_string())?;
            emit_json(&outcome)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Rollback { state_dir, reason } => {
            let store = BootStateStore::new(state_dir);
            let outcome = rollback(&store, reason).map_err(|e| e.to_string())?;
            emit_json(&outcome)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Status { state_dir, now } => {
            let now = resolve_now(now)?;
            let store = BootStateStore::new(state_dir);
            let state = store.load().map_err(|e| e.to_string())?;
            let active_deadline =
                evaluate_patch_deadline(state.active_record().patch_deadline_at, now);
            #[derive(Serialize)]
            struct StatusOut {
                booted_slot: Slot,
                next_boot_slot: Slot,
                slot_a_state: SlotState,
                slot_b_state: SlotState,
                min_security_epoch: u64,
                data_format_version: u32,
                boot_count: u64,
                s9_patch_deadline: PatchDeadlineStatus,
                boot_state: BootState,
            }
            emit_json(&StatusOut {
                booted_slot: state.booted_slot,
                next_boot_slot: state.next_boot_slot,
                slot_a_state: state.slot_a.effective_state(state.booted_slot),
                slot_b_state: state.slot_b.effective_state(state.booted_slot),
                min_security_epoch: state.min_security_epoch,
                data_format_version: state.data_format_version,
                boot_count: state.boot_count,
                s9_patch_deadline: active_deadline,
                boot_state: state,
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Plan {
            cluster,
            target_epoch,
            wave_percent,
            now,
        } => {
            let now = resolve_now(now)?;
            let bytes = read_capped(&cluster, MAX_CLUSTER_SNAPSHOT_BYTES)?;
            let snapshot = parse_cluster_snapshot(&bytes).map_err(|e| e.to_string())?;
            let policy = RolloutPolicy {
                target_epoch,
                compute_wave_percent: wave_percent,
            };
            let plan = plan_rollout(&snapshot, policy, now).map_err(|e| e.to_string())?;
            let exit = if plan.status == RolloutStatus::Halted {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            };
            emit_json(&plan)?;
            Ok(exit)
        }
    }
}

fn parse_init(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut state_dir = None;
    let mut version = None;
    let mut epoch = None;
    let mut data_format = 1u32;
    let mut min_data_format = 1u32;
    let mut max_data_format = 1u32;
    let mut now = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(next_val(&mut args, "--state-dir")?)),
            "--version" => version = Some(next_val(&mut args, "--version")?),
            "--epoch" => epoch = Some(parse_u64(&next_val(&mut args, "--epoch")?, "--epoch")?),
            "--data-format" => {
                data_format = parse_u32(&next_val(&mut args, "--data-format")?, "--data-format")?;
            }
            "--min-data-format" => {
                min_data_format = parse_u32(
                    &next_val(&mut args, "--min-data-format")?,
                    "--min-data-format",
                )?;
            }
            "--max-data-format" => {
                max_data_format = parse_u32(
                    &next_val(&mut args, "--max-data-format")?,
                    "--max-data-format",
                )?;
            }
            "--now" => now = Some(parse_u64(&next_val(&mut args, "--now")?, "--now")?),
            other => return Err(format!("unknown flag `{other}` for `init`")),
        }
    }
    Ok(Command::Init {
        state_dir: state_dir.ok_or("`init` requires --state-dir")?,
        version: version.ok_or("`init` requires --version")?,
        epoch: epoch.ok_or("`init` requires --epoch")?,
        data_format,
        min_data_format,
        max_data_format,
        now,
    })
}

fn parse_keygen(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut signer_id = None;
    let mut out = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--signer-id" => signer_id = Some(next_val(&mut args, "--signer-id")?),
            "--out" => out = Some(PathBuf::from(next_val(&mut args, "--out")?)),
            other => return Err(format!("unknown flag `{other}` for `keygen`")),
        }
    }
    Ok(Command::Keygen {
        signer_id: signer_id.ok_or("`keygen` requires --signer-id")?,
        out: out.ok_or("`keygen` requires --out")?,
    })
}

fn parse_sign(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut manifest = None;
    let mut keys = Vec::new();
    let mut out = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest" => manifest = Some(PathBuf::from(next_val(&mut args, "--manifest")?)),
            "--key" => keys.push(PathBuf::from(next_val(&mut args, "--key")?)),
            "--out" => out = Some(PathBuf::from(next_val(&mut args, "--out")?)),
            other => return Err(format!("unknown flag `{other}` for `sign`")),
        }
    }
    if keys.is_empty() {
        return Err("`sign` requires at least one --key".to_owned());
    }
    Ok(Command::Sign {
        manifest: manifest.ok_or("`sign` requires --manifest")?,
        keys,
        out,
    })
}

fn parse_verify(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut bundle = None;
    let mut policy = None;
    let mut artifacts_dir = None;
    let mut state_dir = None;
    let mut min_epoch = None;
    let mut data_format = None;
    let mut now = None;
    let mut secure_boot = false;
    let mut dbx = None;
    let mut require_cmdline_hardening = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bundle" => bundle = Some(PathBuf::from(next_val(&mut args, "--bundle")?)),
            "--policy" => policy = Some(PathBuf::from(next_val(&mut args, "--policy")?)),
            "--artifacts-dir" => {
                artifacts_dir = Some(PathBuf::from(next_val(&mut args, "--artifacts-dir")?));
            }
            "--state-dir" => state_dir = Some(PathBuf::from(next_val(&mut args, "--state-dir")?)),
            "--min-epoch" => {
                min_epoch = Some(parse_u64(
                    &next_val(&mut args, "--min-epoch")?,
                    "--min-epoch",
                )?);
            }
            "--data-format" => {
                data_format = Some(parse_u32(
                    &next_val(&mut args, "--data-format")?,
                    "--data-format",
                )?);
            }
            "--now" => now = Some(parse_u64(&next_val(&mut args, "--now")?, "--now")?),
            "--secure-boot" => secure_boot = true,
            "--dbx" => dbx = Some(PathBuf::from(next_val(&mut args, "--dbx")?)),
            "--require-cmdline-hardening" => require_cmdline_hardening = true,
            other => return Err(format!("unknown flag `{other}` for `verify`")),
        }
    }
    Ok(Command::Verify {
        bundle: bundle.ok_or("`verify` requires --bundle")?,
        policy: policy.ok_or("`verify` requires --policy")?,
        artifacts_dir,
        state_dir,
        min_epoch,
        data_format,
        now,
        secure_boot,
        dbx,
        require_cmdline_hardening,
    })
}

fn parse_stage(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut bundle = None;
    let mut policy = None;
    let mut artifacts_dir = None;
    let mut state_dir = None;
    let mut slots_dir = None;
    let mut now = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bundle" => bundle = Some(PathBuf::from(next_val(&mut args, "--bundle")?)),
            "--policy" => policy = Some(PathBuf::from(next_val(&mut args, "--policy")?)),
            "--artifacts-dir" => {
                artifacts_dir = Some(PathBuf::from(next_val(&mut args, "--artifacts-dir")?));
            }
            "--state-dir" => state_dir = Some(PathBuf::from(next_val(&mut args, "--state-dir")?)),
            "--slots-dir" => slots_dir = Some(PathBuf::from(next_val(&mut args, "--slots-dir")?)),
            "--now" => now = Some(parse_u64(&next_val(&mut args, "--now")?, "--now")?),
            other => return Err(format!("unknown flag `{other}` for `stage`")),
        }
    }
    Ok(Command::Stage {
        bundle: bundle.ok_or("`stage` requires --bundle")?,
        policy: policy.ok_or("`stage` requires --policy")?,
        artifacts_dir: artifacts_dir.ok_or("`stage` requires --artifacts-dir")?,
        state_dir: state_dir.ok_or("`stage` requires --state-dir")?,
        slots_dir: slots_dir.ok_or("`stage` requires --slots-dir")?,
        now,
    })
}

fn parse_boot_begin(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut state_dir = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(next_val(&mut args, "--state-dir")?)),
            other => return Err(format!("unknown flag `{other}` for `boot-begin`")),
        }
    }
    Ok(Command::BootBegin {
        state_dir: state_dir.ok_or("`boot-begin` requires --state-dir")?,
    })
}

fn parse_confirm(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut state_dir = None;
    let mut init_state = None;
    let mut now = None;
    let mut raise_floor = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(next_val(&mut args, "--state-dir")?)),
            "--init-state" => {
                init_state = Some(PathBuf::from(next_val(&mut args, "--init-state")?));
            }
            "--now" => now = Some(parse_u64(&next_val(&mut args, "--now")?, "--now")?),
            "--raise-floor" => {
                raise_floor = Some(parse_u64(
                    &next_val(&mut args, "--raise-floor")?,
                    "--raise-floor",
                )?);
            }
            other => return Err(format!("unknown flag `{other}` for `confirm`")),
        }
    }
    Ok(Command::Confirm {
        state_dir: state_dir.ok_or("`confirm` requires --state-dir")?,
        init_state,
        now,
        raise_floor,
    })
}

fn parse_rollback(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut state_dir = None;
    let mut reason = "operator rollback".to_owned();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(next_val(&mut args, "--state-dir")?)),
            "--reason" => reason = next_val(&mut args, "--reason")?,
            other => return Err(format!("unknown flag `{other}` for `rollback`")),
        }
    }
    Ok(Command::Rollback {
        state_dir: state_dir.ok_or("`rollback` requires --state-dir")?,
        reason,
    })
}

fn parse_status(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut state_dir = None;
    let mut now = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(next_val(&mut args, "--state-dir")?)),
            "--now" => now = Some(parse_u64(&next_val(&mut args, "--now")?, "--now")?),
            other => return Err(format!("unknown flag `{other}` for `status`")),
        }
    }
    Ok(Command::Status {
        state_dir: state_dir.ok_or("`status` requires --state-dir")?,
        now,
    })
}

fn parse_plan(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut cluster = None;
    let mut target_epoch = None;
    let mut wave_percent = DEFAULT_COMPUTE_WAVE_PERCENT;
    let mut now = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--cluster" => cluster = Some(PathBuf::from(next_val(&mut args, "--cluster")?)),
            "--target-epoch" => {
                target_epoch = Some(parse_u64(
                    &next_val(&mut args, "--target-epoch")?,
                    "--target-epoch",
                )?);
            }
            "--wave-percent" => {
                wave_percent =
                    parse_u32(&next_val(&mut args, "--wave-percent")?, "--wave-percent")?;
            }
            "--now" => now = Some(parse_u64(&next_val(&mut args, "--now")?, "--now")?),
            other => return Err(format!("unknown flag `{other}` for `plan`")),
        }
    }
    Ok(Command::Plan {
        cluster: cluster.ok_or("`plan` requires --cluster")?,
        target_epoch: target_epoch.ok_or("`plan` requires --target-epoch")?,
        wave_percent,
        now,
    })
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer `{raw}` for {flag}"))
}

fn parse_u32(raw: &str, flag: &str) -> Result<u32, String> {
    raw.parse::<u32>()
        .map_err(|_| format!("invalid integer `{raw}` for {flag}"))
}

fn resolve_now(override_now: Option<u64>) -> Result<u64, String> {
    match override_now {
        Some(ts) => Ok(ts),
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|e| format!("system clock before UNIX_EPOCH: {e}")),
    }
}

fn read_capped(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut file = open_regular_nofollow(path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    Read::take(&mut file, cap)
        .read_to_end(&mut out)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if out.len() > max_bytes {
        return Err(format!(
            "{}: exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(out)
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("fsync {}: {e}", path.display()))?;
    Ok(())
}

fn emit_json<T: Serialize>(value: &T) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, value).map_err(|e| e.to_string())?;
    writeln!(stdout).map_err(|e| e.to_string())?;
    Ok(())
}

fn usage() -> String {
    "usage: nl-update <init|keygen|sign|verify|stage|boot-begin|confirm|rollback|status|plan> [options]".to_owned()
}
