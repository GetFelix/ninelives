//! CLI arguments and environment configuration for the `nl-security-relay`
//! production daemon (docs/components/security-log.md).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ninelives_join::keys::SPKI_LEN;
use nl_machine_felix::Felix;

use crate::boot_report::SECURITY_NAMESPACE;

/// Default delay between relay polling rounds.
pub const DEFAULT_INTERVAL_SECS: u64 = 5;

/// Usage text printed when arguments or environment variables are invalid.
pub const USAGE: &str = "\
usage: nl-security-relay --credentials <dir> --trust <dir> [--interval-secs <n>]

Environment:
  NINELIVES_ISSUERS        comma-separated issuer host:port addresses
  NINELIVES_ISSUER_NAME    issuer DNS name verified against its server certificate
  FELIX_BROKERS, FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE,
  FELIX_CA_FILE, FELIX_CLIENT_CERT_FILE, FELIX_CLIENT_KEY_FILE,
  FELIX_NAMESPACE (defaults to `security`)";

/// Parsed runtime configuration for `nl-security-relay`.
#[derive(Clone, Debug)]
pub struct Config {
    /// Directory containing `operator.pem`, `operator.key`, and `log-key.spki`.
    pub credentials_dir: PathBuf,
    /// Directory containing `issuer-root.sha256` (or `issuer-root.pem`) and `cluster.pem`.
    pub trust_dir: PathBuf,
    /// Issuer TCP endpoints (`host:port` or `ip:port`).
    pub issuers: Vec<String>,
    /// Expected issuer DNS name (verified in TLS and signed head).
    pub issuer_name: String,
    /// Felix connection settings (namespace defaults to `security`).
    pub felix: Felix,
    /// Delay between rounds.
    pub interval: Duration,
}

impl Config {
    /// Parses CLI arguments and environment variables.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if any required argument or environment
    /// variable is missing or malformed.
    pub fn from(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let mut credentials_dir: Option<PathBuf> = None;
        let mut trust_dir: Option<PathBuf> = None;
        let mut interval_secs = DEFAULT_INTERVAL_SECS;

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--credentials" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--credentials requires a directory path".to_owned())?;
                    credentials_dir = Some(PathBuf::from(val));
                }
                "--trust" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--trust requires a directory path".to_owned())?;
                    trust_dir = Some(PathBuf::from(val));
                }
                "--interval-secs" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--interval-secs requires a positive integer".to_owned())?;
                    let parsed = val
                        .parse::<u64>()
                        .map_err(|_| format!("--interval-secs: invalid number {val:?}"))?;
                    if !(1..=300).contains(&parsed) {
                        return Err("--interval-secs must be between 1 and 300".to_owned());
                    }
                    interval_secs = parsed;
                }
                other => return Err(format!("unknown argument {other:?}")),
            }
        }

        let credentials_dir =
            credentials_dir.ok_or_else(|| "--credentials is required".to_owned())?;
        let trust_dir = trust_dir.ok_or_else(|| "--trust is required".to_owned())?;

        let issuers_raw = env("NINELIVES_ISSUERS")
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| "NINELIVES_ISSUERS is not set".to_owned())?;
        let issuers: Vec<String> = issuers_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if issuers.is_empty() {
            return Err("NINELIVES_ISSUERS contains no addresses".to_owned());
        }
        let issuer_name = env("NINELIVES_ISSUER_NAME")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| "NINELIVES_ISSUER_NAME is not set".to_owned())?;

        let mut felix = Felix::from(|key| env(key))?;
        if env("FELIX_NAMESPACE")
            .filter(|v| !v.trim().is_empty())
            .is_none()
        {
            felix.namespace = SECURITY_NAMESPACE.to_owned();
        }

        Ok(Self {
            credentials_dir,
            trust_dir,
            issuers,
            issuer_name,
            felix,
            interval: Duration::from_secs(interval_secs),
        })
    }

    /// Path to the relay's operator client certificate (`operator.pem`).
    #[must_use]
    pub fn operator_cert(&self) -> PathBuf {
        self.credentials_dir.join("operator.pem")
    }

    /// Path to the relay's operator private key (`operator.key`).
    #[must_use]
    pub fn operator_key(&self) -> PathBuf {
        self.credentials_dir.join("operator.key")
    }

    /// Path to the issuer's log public key (`log-key.spki`).
    #[must_use]
    pub fn log_key_path(&self) -> PathBuf {
        self.credentials_dir.join("log-key.spki")
    }

    /// Path to the pinned issuer root SHA-256 hex file (`issuer-root.sha256`).
    #[must_use]
    pub fn issuer_root_path(&self) -> PathBuf {
        self.trust_dir.join("issuer-root.sha256")
    }
}

/// Parses a 32-byte SHA-256 fingerprint encoded as 64 ASCII hex digits.
///
/// # Errors
///
/// Returns an error string if the input is not 64 valid hex digits.
pub fn parse_hex_32(text: &str) -> Result<[u8; 32], String> {
    let trimmed = text.trim();
    if trimmed.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", trimmed.len()));
    }
    let mut out = [0u8; 32];
    let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let s = std::str::from_utf8(pair).map_err(|_| "non-UTF-8 hex".to_owned())?;
        *slot = u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte {s:?}"))?;
    }
    Ok(out)
}

/// Reads an issuer log public key (raw 91-byte SPKI or 182 hex chars) from `path`.
///
/// # Errors
///
/// Returns an error string if the file cannot be read or does not hold a valid
/// P-256 SubjectPublicKeyInfo.
pub fn read_log_key(path: &Path) -> Result<[u8; SPKI_LEN], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() == SPKI_LEN {
        return bytes
            .try_into()
            .map_err(|_| "invalid SPKI length".to_owned());
    }
    if let Ok(text) = std::str::from_utf8(&bytes) {
        let trimmed = text.trim();
        if trimmed.len() == SPKI_LEN.saturating_mul(2) {
            let mut out = [0u8; SPKI_LEN];
            let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
            for (slot, pair) in out.iter_mut().zip(pairs) {
                let s = std::str::from_utf8(pair).map_err(|_| "non-UTF-8 hex".to_owned())?;
                *slot = u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte {s:?}"))?;
            }
            return Ok(out);
        }
    }
    Err(format!(
        "{}: expected {SPKI_LEN}-byte SPKI or hex encoding",
        path.display()
    ))
}

/// Resolves `host:port` issuer strings into socket addresses.
///
/// # Errors
///
/// Returns an error string if any entry fails to resolve or resolves to nothing.
pub fn resolve_addresses(issuers: &[String]) -> Result<Vec<SocketAddr>, String> {
    use std::net::ToSocketAddrs as _;
    let mut out = Vec::new();
    for entry in issuers {
        let resolved = entry
            .to_socket_addrs()
            .map_err(|e| format!("issuer address {entry:?}: {e}"))?;
        out.extend(resolved);
    }
    if out.is_empty() {
        return Err("issuer addresses resolved to nothing".to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
