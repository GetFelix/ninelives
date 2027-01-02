//! Command-line interface for `nl-trust` (#107).
//!
//! Subcommands:
//! - `nl-trust init --trust-dir <dir> --bundle <path> [--now <unix>]`
//! - `nl-trust apply --trust-dir <dir> --bundle <path> [--now <unix>] [--sandbox]`
//! - `nl-trust verify --trust-dir <dir> --bundle <path> [--now <unix>]`
//! - `nl-trust status --trust-dir <dir>`
//! - `nl-trust sign --bundle <path> --key <key> [--key <key>...] [--signer-id <id>] [--out <path>]`
//! - `nl-trust keygen --signer-id <id> --out <key>`
//! - `nl-trust watch --data <dir> [--once] [--poll-ms <ms>] [--now <unix>] [--sandbox]`
//!
//! Zero network listeners; every output is structured JSON on stdout and
//! concise diagnostics on stderr.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::bundle::{self, Ed25519Signer, MAX_BUNDLE_BYTES, SignerKeyFile, hex_encode};
use crate::inbox;
use crate::sandbox;
use crate::staging;

/// Exit code for usage / argument errors (`EX_USAGE`).
pub const EXIT_USAGE: u8 = 64;

/// Parsed CLI command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Bootstrap an initial trust generation into an empty trust directory.
    Init {
        /// Target trust directory.
        trust_dir: PathBuf,
        /// Path to the initial bundle (JSON quorum bundle or binary trust set).
        bundle: PathBuf,
        /// Optional override for current Unix timestamp in seconds.
        now: Option<u64>,
    },
    /// Verify and atomically install a trust-set update bundle.
    Apply {
        /// Target trust directory.
        trust_dir: PathBuf,
        /// Path to the signed update bundle.
        bundle: PathBuf,
        /// Optional override for current Unix timestamp in seconds.
        now: Option<u64>,
        /// Enforce Landlock + seccomp self-sandbox before applying.
        sandbox: bool,
    },
    /// Dry-run verification of a bundle without touching disk.
    Verify {
        /// Active trust directory.
        trust_dir: PathBuf,
        /// Path to the candidate bundle.
        bundle: PathBuf,
        /// Optional override for current Unix timestamp in seconds.
        now: Option<u64>,
    },
    /// Print structured status JSON for the active trust directory.
    Status {
        /// Active trust directory.
        trust_dir: PathBuf,
    },
    /// Sign a JSON bundle with one or more Ed25519 signer key files.
    Sign {
        /// Path to the input JSON bundle.
        bundle: PathBuf,
        /// One or more key files produced by `nl-trust keygen`.
        keys: Vec<PathBuf>,
        /// Optional signer ID override (valid only when one `--key` is given).
        signer_id: Option<String>,
        /// Output path; defaults to overwriting `--bundle`.
        out: Option<PathBuf>,
    },
    /// Generate a fresh Ed25519 signer key file (`0600`).
    Keygen {
        /// Signer identifier.
        signer_id: String,
        /// Destination key file path.
        out: PathBuf,
    },
    /// Watch `$DATA/trust-inbox/<service>/` and install verified binary trust sets.
    Watch {
        /// `$DATA` directory containing `trust/` and `trust-inbox/`.
        data: PathBuf,
        /// Process all waiting inbox files once and exit.
        once: bool,
        /// Poll interval in milliseconds when running continuously.
        poll_ms: u64,
        /// Optional override for current Unix timestamp in seconds.
        now: Option<u64>,
        /// Enforce Landlock + seccomp self-sandbox.
        sandbox: bool,
    },
}

/// Parses CLI arguments (excluding `argv[0]`).
///
/// # Errors
///
/// A human-readable usage error string.
pub fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let Some(sub) = args.next() else {
        return Err(usage());
    };
    match sub.as_str() {
        "init" => parse_init(args),
        "apply" => parse_apply(args),
        "verify" => parse_verify(args),
        "status" => parse_status(args),
        "sign" => parse_sign(args),
        "keygen" => parse_keygen(args),
        "watch" => parse_watch(args),
        other => Err(format!("unknown subcommand `{other}`\n{}", usage())),
    }
}

fn usage() -> String {
    [
        "usage:",
        "  nl-trust init   --trust-dir <dir> --bundle <path> [--now <unix>]",
        "  nl-trust apply  --trust-dir <dir> --bundle <path> [--now <unix>] [--sandbox]",
        "  nl-trust verify --trust-dir <dir> --bundle <path> [--now <unix>]",
        "  nl-trust status --trust-dir <dir>",
        "  nl-trust sign   --bundle <path> --key <key> [--key <key>...] [--signer-id <id>] [--out <path>]",
        "  nl-trust keygen --signer-id <id> --out <key>",
        "  nl-trust watch  --data <dir> [--once] [--poll-ms <ms>] [--now <unix>] [--sandbox]",
    ]
    .join("\n")
}

fn next_val(flag: &str, args: &mut impl Iterator<Item = String>) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for `{flag}`"))
}

fn parse_u64(flag: &str, raw: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer `{raw}` for `{flag}`"))
}

fn parse_init(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut trust_dir = None;
    let mut bundle = None;
    let mut now = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--trust-dir" => trust_dir = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            "--bundle" => bundle = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            "--now" => now = Some(parse_u64(&flag, &next_val(&flag, &mut args)?)?),
            other => return Err(format!("unknown flag `{other}` for `init`")),
        }
    }
    Ok(Command::Init {
        trust_dir: trust_dir.ok_or("`init` requires --trust-dir <dir>")?,
        bundle: bundle.ok_or("`init` requires --bundle <path>")?,
        now,
    })
}

fn parse_apply(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut trust_dir = None;
    let mut bundle = None;
    let mut now = None;
    let mut sandbox = false;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--trust-dir" => trust_dir = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            "--bundle" => bundle = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            "--now" => now = Some(parse_u64(&flag, &next_val(&flag, &mut args)?)?),
            "--sandbox" => sandbox = true,
            other => return Err(format!("unknown flag `{other}` for `apply`")),
        }
    }
    Ok(Command::Apply {
        trust_dir: trust_dir.ok_or("`apply` requires --trust-dir <dir>")?,
        bundle: bundle.ok_or("`apply` requires --bundle <path>")?,
        now,
        sandbox,
    })
}

fn parse_verify(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut trust_dir = None;
    let mut bundle = None;
    let mut now = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--trust-dir" => trust_dir = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            "--bundle" => bundle = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            "--now" => now = Some(parse_u64(&flag, &next_val(&flag, &mut args)?)?),
            other => return Err(format!("unknown flag `{other}` for `verify`")),
        }
    }
    Ok(Command::Verify {
        trust_dir: trust_dir.ok_or("`verify` requires --trust-dir <dir>")?,
        bundle: bundle.ok_or("`verify` requires --bundle <path>")?,
        now,
    })
}

fn parse_status(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut trust_dir = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--trust-dir" => trust_dir = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            other => return Err(format!("unknown flag `{other}` for `status`")),
        }
    }
    Ok(Command::Status {
        trust_dir: trust_dir.ok_or("`status` requires --trust-dir <dir>")?,
    })
}

fn parse_sign(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut bundle = None;
    let mut keys = Vec::new();
    let mut signer_id = None;
    let mut out = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--bundle" => bundle = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            "--key" => keys.push(PathBuf::from(next_val(&flag, &mut args)?)),
            "--signer-id" => signer_id = Some(next_val(&flag, &mut args)?),
            "--out" => out = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            other => return Err(format!("unknown flag `{other}` for `sign`")),
        }
    }
    if keys.is_empty() {
        return Err("`sign` requires at least one --key <path>".to_owned());
    }
    if signer_id.is_some() && keys.len() > 1 {
        return Err("`--signer-id` can only be used with a single `--key`".to_owned());
    }
    Ok(Command::Sign {
        bundle: bundle.ok_or("`sign` requires --bundle <path>")?,
        keys,
        signer_id,
        out,
    })
}

fn parse_keygen(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut signer_id = None;
    let mut out = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--signer-id" => signer_id = Some(next_val(&flag, &mut args)?),
            "--out" => out = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            other => return Err(format!("unknown flag `{other}` for `keygen`")),
        }
    }
    Ok(Command::Keygen {
        signer_id: signer_id.ok_or("`keygen` requires --signer-id <id>")?,
        out: out.ok_or("`keygen` requires --out <path>")?,
    })
}

fn parse_watch(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut data = None;
    let mut once = false;
    let mut poll_ms = 5_000u64;
    let mut now = None;
    let mut sandbox = false;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--data" => data = Some(PathBuf::from(next_val(&flag, &mut args)?)),
            "--once" => once = true,
            "--poll-ms" => poll_ms = parse_u64(&flag, &next_val(&flag, &mut args)?)?,
            "--now" => now = Some(parse_u64(&flag, &next_val(&flag, &mut args)?)?),
            "--sandbox" => sandbox = true,
            other => return Err(format!("unknown flag `{other}` for `watch`")),
        }
    }
    Ok(Command::Watch {
        data: data.ok_or("`watch` requires --data <dir>")?,
        once,
        poll_ms,
        now,
        sandbox,
    })
}

fn unix_now(override_now: Option<u64>) -> u64 {
    override_now.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    })
}

fn read_file_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    let max_read = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
    file.take(max_read)
        .read_to_end(&mut out)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if out.len() > limit {
        return Err(format!(
            "{}: exceeds maximum allowed size of {limit} bytes",
            path.display()
        ));
    }
    Ok(out)
}

fn write_json_stdout(value: &impl Serialize) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    let mut out = io::stdout().lock();
    writeln!(out, "{text}").map_err(|e| e.to_string())
}

fn say_err(msg: &str) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "nl-trust: {msg}");
}

fn looks_like_json(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'{')
}

#[derive(Serialize)]
struct VerifyOutput {
    valid: bool,
    generation: u64,
    fingerprint_sha256: String,
    verified_signers: Vec<String>,
}

#[derive(Serialize)]
struct SignOutput {
    out: String,
    generation: u64,
    signature_count: usize,
    fingerprint_sha256: String,
}

/// Executes a parsed [`Command`] and returns the process exit code.
pub fn run(cmd: Command) -> ExitCode {
    match dispatch(cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            say_err(&msg);
            ExitCode::from(1)
        }
    }
}

fn dispatch(cmd: Command) -> Result<(), String> {
    match cmd {
        Command::Init {
            trust_dir,
            bundle,
            now,
        } => {
            let raw = read_file_bounded(&bundle, MAX_BUNDLE_BYTES)?;
            if looks_like_json(&raw) {
                let parsed = bundle::parse_json(&raw).map_err(|e| e.to_string())?;
                let res = staging::init_bundle(&trust_dir, &parsed, unix_now(now))
                    .map_err(|e| e.to_string())?;
                write_json_stdout(&res)
            } else {
                let res = inbox::init_binary(&trust_dir, &raw).map_err(|e| e.to_string())?;
                write_json_stdout(&res)
            }
        }
        Command::Apply {
            trust_dir,
            bundle,
            now,
            sandbox: use_sandbox,
        } => {
            if use_sandbox {
                let policy = sandbox::Policy {
                    trust_dir: trust_dir.clone(),
                    inbox_dir: None,
                    read_paths: vec![bundle.clone()],
                    require_landlock: false,
                };
                let _ = sandbox::apply(&policy).map_err(|e| e.to_string())?;
            }
            let raw = read_file_bounded(&bundle, MAX_BUNDLE_BYTES)?;
            let ts = unix_now(now);
            if inbox::is_binary_data_dir(&trust_dir) {
                let res = inbox::apply_binary(&trust_dir, &raw, Duration::from_secs(ts))
                    .map_err(|e| e.to_string())?;
                write_json_stdout(&res)
            } else {
                let parsed = bundle::parse_json(&raw).map_err(|e| e.to_string())?;
                let res =
                    staging::apply_bundle(&trust_dir, &parsed, ts).map_err(|e| e.to_string())?;
                write_json_stdout(&res)
            }
        }
        Command::Verify {
            trust_dir,
            bundle,
            now,
        } => {
            let raw = read_file_bounded(&bundle, MAX_BUNDLE_BYTES)?;
            let ts = unix_now(now);
            if inbox::is_binary_data_dir(&trust_dir) {
                let res = inbox::verify_binary(&trust_dir, &raw, Duration::from_secs(ts))
                    .map_err(|e| e.to_string())?;
                write_json_stdout(&res)
            } else {
                let parsed = bundle::parse_json(&raw).map_err(|e| e.to_string())?;
                let verified =
                    staging::verify_bundle(&trust_dir, &parsed, ts).map_err(|e| e.to_string())?;
                write_json_stdout(&VerifyOutput {
                    valid: true,
                    generation: verified.generation,
                    fingerprint_sha256: hex_encode(&verified.fingerprint),
                    verified_signers: verified.verified_signers,
                })
            }
        }
        Command::Status { trust_dir } => {
            if inbox::is_binary_data_dir(&trust_dir) {
                let st = inbox::status_binary(&trust_dir).map_err(|e| e.to_string())?;
                write_json_stdout(&st)
            } else {
                let st = staging::read_status(&trust_dir).map_err(|e| e.to_string())?;
                write_json_stdout(&st)
            }
        }
        Command::Sign {
            bundle: bundle_path,
            keys,
            signer_id,
            out,
        } => {
            let raw = read_file_bounded(&bundle_path, MAX_BUNDLE_BYTES)?;
            let mut parsed = bundle::parse_json(&raw).map_err(|e| e.to_string())?;
            bundle::validate_payload(&parsed.payload).map_err(|e| e.to_string())?;
            for key_path in &keys {
                let key_bytes = read_file_bounded(key_path, 16 * 1024)?;
                let key_file: SignerKeyFile = serde_json::from_slice(&key_bytes)
                    .map_err(|e| format!("{}: invalid key file: {e}", key_path.display()))?;
                let signer = Ed25519Signer::from_key_file(&key_file, signer_id.as_deref())
                    .map_err(|e| e.to_string())?;
                signer.sign_bundle(&mut parsed).map_err(|e| e.to_string())?;
            }
            let dest = out.unwrap_or(bundle_path);
            let serialized = bundle::to_json_pretty(&parsed).map_err(|e| e.to_string())?;
            fs::write(&dest, &serialized).map_err(|e| format!("{}: {e}", dest.display()))?;
            let fp = bundle::payload_fingerprint(&parsed.payload).map_err(|e| e.to_string())?;
            write_json_stdout(&SignOutput {
                out: dest.display().to_string(),
                generation: parsed.payload.generation,
                signature_count: parsed.signatures.len(),
                fingerprint_sha256: hex_encode(&fp),
            })
        }
        Command::Keygen { signer_id, out } => {
            use std::os::unix::fs::OpenOptionsExt;

            let (signer, pkcs8) = Ed25519Signer::generate(signer_id).map_err(|e| e.to_string())?;
            let key_file = SignerKeyFile {
                signer_id: signer.id().to_owned(),
                public_key_hex: signer.public_key_hex(),
                pkcs8_hex: hex_encode(&pkcs8),
            };
            let bytes = zeroize::Zeroizing::new(
                serde_json::to_vec_pretty(&key_file).map_err(|e| e.to_string())?,
            );
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&out)
                .map_err(|e| format!("{}: {e}", out.display()))?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("{}: {e}", out.display()))?;
            write_json_stdout(&signer.signer_spec())
        }
        Command::Watch {
            data,
            once,
            poll_ms,
            now,
            sandbox: use_sandbox,
        } => {
            if use_sandbox {
                let policy = sandbox::Policy {
                    trust_dir: data.join(ninelives_join::state::TRUST),
                    inbox_dir: Some(data.join(ninelives_join::trustdir::INBOX)),
                    read_paths: Vec::new(),
                    require_landlock: false,
                };
                let _ = sandbox::apply(&policy).map_err(|e| e.to_string())?;
            }
            loop {
                let ts = Duration::from_secs(unix_now(now));
                let reports = inbox::process_inboxes(&data, ts).map_err(|e| e.to_string())?;
                if once {
                    return write_json_stdout(&reports);
                }
                for item in &reports {
                    match item.outcome {
                        "installed" => say_err(&format!(
                            "installed generation {} from {}",
                            item.generation.unwrap_or(0),
                            item.service
                        )),
                        "same" => say_err(&format!(
                            "same generation {} from {}",
                            item.generation.unwrap_or(0),
                            item.service
                        )),
                        _ => say_err(&format!(
                            "refused set from {}: {}",
                            item.service,
                            item.error.as_deref().unwrap_or("unknown error")
                        )),
                    }
                }
                std::thread::sleep(Duration::from_millis(poll_ms.max(50)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> impl Iterator<Item = String> {
        items
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn parses_all_subcommands_and_rejects_bad_usage() {
        assert_eq!(
            parse_args(vec_args(&[
                "apply",
                "--trust-dir",
                "/var/lib/ninelives/trust",
                "--bundle",
                "/tmp/b.json",
                "--now",
                "1750000000",
                "--sandbox",
            ]))
            .unwrap(),
            Command::Apply {
                trust_dir: PathBuf::from("/var/lib/ninelives/trust"),
                bundle: PathBuf::from("/tmp/b.json"),
                now: Some(1_750_000_000),
                sandbox: true,
            }
        );

        assert_eq!(
            parse_args(vec_args(
                &["verify", "--trust-dir", "/t", "--bundle", "/b",]
            ))
            .unwrap(),
            Command::Verify {
                trust_dir: PathBuf::from("/t"),
                bundle: PathBuf::from("/b"),
                now: None,
            }
        );

        assert_eq!(
            parse_args(vec_args(&["status", "--trust-dir", "/t"])).unwrap(),
            Command::Status {
                trust_dir: PathBuf::from("/t"),
            }
        );

        assert_eq!(
            parse_args(vec_args(&[
                "sign",
                "--bundle",
                "/b.json",
                "--key",
                "/k1.json",
                "--key",
                "/k2.json",
                "--out",
                "/out.json",
            ]))
            .unwrap(),
            Command::Sign {
                bundle: PathBuf::from("/b.json"),
                keys: vec![PathBuf::from("/k1.json"), PathBuf::from("/k2.json")],
                signer_id: None,
                out: Some(PathBuf::from("/out.json")),
            }
        );

        assert_eq!(
            parse_args(vec_args(&["watch", "--data", "/d", "--once"])).unwrap(),
            Command::Watch {
                data: PathBuf::from("/d"),
                once: true,
                poll_ms: 5_000,
                now: None,
                sandbox: false,
            }
        );

        assert!(parse_args(vec_args(&[])).is_err());
        assert!(parse_args(vec_args(&["bogus"])).is_err());
        assert!(parse_args(vec_args(&["apply", "--trust-dir", "/t"])).is_err());
        assert!(parse_args(vec_args(&["sign", "--bundle", "/b"])).is_err());
    }
}
