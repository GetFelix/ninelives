//! rustls TLS certificate loading and key-local ACME certificate manager state
//! machine (docs/components/web-gateway.md, invariant W6, T132).
//!
//! Private keys are generated and stored strictly on the local edge machine
//! (`Kept` directory with `0600`/`0640` permissions), wiped on drop, and never
//! serialized into public status reports or Felix records.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use nl_web::certs::chain;
use nl_web::certs::kept::{Certificate, Kept};
use nl_web::certs::key::Key;
use nl_web::certs::plan::{self, Plan};
use nl_web_routes::CertStatus;
use rustls::ServerConfig;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

/// Dynamic SNI certificate store backed by `rustls` (`ring` provider).
#[derive(Debug, Default)]
pub struct CertStore {
    certs: RwLock<BTreeMap<String, Arc<CertifiedKey>>>,
}

impl CertStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads a combined `<host>.pem` file (certificate chain + PKCS#8 private
    /// key, as written by `nl_web::certs::kept::Kept`) into the SNI table.
    pub fn load_combined_pem(&self, host: &str, path: &Path) -> Result<(), String> {
        let bytes = Zeroizing::new(
            fs::read(path).map_err(|e| format!("read cert file {}: {e}", path.display()))?,
        );
        self.load_combined_pem_bytes(host, &bytes)
    }

    /// Loads a combined PEM bundle (one or more `CERTIFICATE` blocks plus one
    /// `PRIVATE KEY` block) directly from bytes.
    pub fn load_combined_pem_bytes(&self, host: &str, pem: &[u8]) -> Result<(), String> {
        const KEY_BEGIN: &[u8] = b"-----BEGIN PRIVATE KEY-----";
        const KEY_END: &[u8] = b"-----END PRIVATE KEY-----";

        let key_pos = pem
            .windows(KEY_BEGIN.len())
            .position(|w| w == KEY_BEGIN)
            .ok_or_else(|| "PEM bundle has no PRIVATE KEY block".to_owned())?;
        let (cert_part, key_part) = pem
            .split_at_checked(key_pos)
            .ok_or_else(|| "PEM bundle split failed".to_owned())?;
        let chain_ders = chain::read(cert_part).map_err(|e| e.to_string())?;
        let key_body = key_part
            .trim_ascii()
            .strip_prefix(KEY_BEGIN)
            .and_then(|rest| rest.strip_suffix(KEY_END))
            .and_then(|s| std::str::from_utf8(s).ok())
            .and_then(decode_pem_base64)
            .map(Zeroizing::new)
            .ok_or_else(|| "cannot decode PRIVATE KEY PEM block".to_owned())?;
        self.insert_der(host, chain_ders, &key_body)
    }

    /// Loads a host's certificate and key from separate PEM files.
    pub fn load_cert_and_key_files(
        &self,
        host: &str,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<(), String> {
        let cert_pem =
            fs::read(cert_path).map_err(|e| format!("read cert {}: {e}", cert_path.display()))?;
        let key_pem = Zeroizing::new(
            fs::read(key_path).map_err(|e| format!("read key {}: {e}", key_path.display()))?,
        );
        let mut combined = Zeroizing::new(cert_pem);
        combined.push(b'\n');
        combined.extend_from_slice(&key_pem);
        self.load_combined_pem_bytes(host, &combined)
    }

    /// Loads a validated host certificate from `nl_web::certs::kept::Kept`.
    pub fn load_from_kept(&self, kept: &Kept, host: &str, now: u64) -> Result<bool, String> {
        let Some((cert, _facts)) = kept.get(host, now).map_err(|e| e.to_string())? else {
            return Ok(false);
        };
        self.insert_der(host, cert.chain, cert.key.pkcs8())?;
        Ok(true)
    }

    /// Inserts a DER certificate chain and PKCS#8 DER private key for `host`.
    pub fn insert_der(
        &self,
        host: &str,
        chain_der: Vec<Vec<u8>>,
        pkcs8_der: &[u8],
    ) -> Result<(), String> {
        let certs: Vec<CertificateDer<'static>> =
            chain_der.into_iter().map(CertificateDer::from).collect();
        if certs.is_empty() {
            return Err("certificate chain is empty".to_owned());
        }
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.to_vec()));
        let signing_key =
            any_supported_type(&key_der).map_err(|e| format!("unsupported private key: {e}"))?;
        let certified = Arc::new(CertifiedKey::new(certs, signing_key));
        let mut guard = self
            .certs
            .write()
            .map_err(|_| "cert store lock poisoned".to_owned())?;
        guard.insert(host.to_ascii_lowercase(), certified);
        Ok(())
    }

    /// Removes a closed host's certificate from memory.
    pub fn remove(&self, host: &str) {
        if let Ok(mut guard) = self.certs.write() {
            guard.remove(&host.to_ascii_lowercase());
        }
    }

    /// Returns whether a certificate is currently loaded for `host`.
    pub fn contains(&self, host: &str) -> bool {
        self.certs
            .read()
            .map(|g| g.contains_key(&host.to_ascii_lowercase()))
            .unwrap_or(false)
    }

    /// Builds a `rustls::ServerConfig` backed by this SNI `CertStore` using
    /// the `ring` crypto provider and TLS 1.3 / 1.2 defaults.
    pub fn server_config(self: &Arc<Self>) -> Result<Arc<ServerConfig>, String> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol versions: {e}"))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        Ok(Arc::new(config))
    }
}

fn decode_pem_base64(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .ok()
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = client_hello.server_name()?.to_ascii_lowercase();
        let guard = self.certs.read().ok()?;
        guard.get(&name).cloned()
    }
}

/// Non-secret certificate status report safe to publish as an observed record
/// on Felix (invariant W6: never contains private key bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertPublicReport {
    pub host: String,
    pub status: CertStatus,
    /// True when less than a fifth of the certificate's lifetime remains.
    pub warning_late: bool,
}

/// Key-local ACME certificate manager state machine (`nl-web-certs`, W6).
///
/// Generates and stores the ACME account key and per-host private keys strictly
/// on local disk (`Kept` directory, `0600`/`0640`), tracks renewal schedules
/// via `nl_web::certs::plan::Plan`, and exposes ONLY non-secret HTTP-01
/// challenge responses and expiry metadata.
pub struct CertManager {
    dir: PathBuf,
    kept: Kept,
    authority_url: String,
    account_key: Key,
    plan: Plan,
    reports: BTreeMap<String, CertPublicReport>,
}

impl std::fmt::Debug for CertManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertManager")
            .field("dir", &self.dir)
            .field("authority_url", &self.authority_url)
            .field("hosts", &self.reports.len())
            .finish_non_exhaustive()
    }
}

impl CertManager {
    /// Initializes a key-local certificate manager in `dir` for `authority_url`.
    /// Creates or loads this edge machine's private ACME account key (`0600`)
    /// strictly inside `dir`.
    pub fn open(dir: impl Into<PathBuf>, authority_url: impl Into<String>) -> Result<Self, String> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|e| format!("create cert dir {}: {e}", dir.display()))?;
        let authority_url = authority_url.into();
        let kept = Kept::at(&dir);
        let account_key = kept.account(&authority_url).map_err(|e| e.to_string())?;
        Ok(Self {
            dir,
            kept,
            authority_url,
            account_key,
            plan: Plan::new(),
            reports: BTreeMap::new(),
        })
    }

    /// Computes the non-secret RFC 8555 HTTP-01 key authorization
    /// (`<token>.<jwk-thumbprint>`) using this machine's local ACME account key.
    pub fn http01_key_authorization(&self, token: &str) -> String {
        self.account_key.authorization(token)
    }

    /// Registers an open host name. If a valid local certificate already exists
    /// on disk, schedules renewal at 1/3 remaining life; otherwise schedules an
    /// immediate order at `now`.
    pub fn track_host(
        &mut self,
        host: &str,
        now: u64,
        jitter_pick: u64,
    ) -> Result<CertPublicReport, String> {
        match self.kept.get(host, now) {
            Ok(Some((_cert, facts))) => {
                let renew = plan::renew_at(facts.not_before, facts.not_after, jitter_pick);
                self.plan.open(host, renew);
                let report = CertPublicReport {
                    host: host.to_owned(),
                    status: CertStatus::Active {
                        issuer: self.authority_url.clone(),
                        not_before: facts.not_before,
                        not_after: facts.not_after,
                    },
                    warning_late: plan::is_late(facts.not_before, facts.not_after, now),
                };
                self.reports.insert(host.to_owned(), report.clone());
                Ok(report)
            }
            Ok(None) | Err(_) => {
                self.plan.open(host, now);
                let report = CertPublicReport {
                    host: host.to_owned(),
                    status: CertStatus::Pending,
                    warning_late: false,
                };
                self.reports.insert(host.to_owned(), report.clone());
                Ok(report)
            }
        }
    }

    /// Stops tracking a closed host and removes its local `<host>.pem` file.
    pub fn untrack_host(&mut self, host: &str) -> Result<(), String> {
        self.plan.close(host);
        self.reports.remove(host);
        self.kept.remove(host).map_err(|e| e.to_string())
    }

    /// Returns the next host due for certificate issuance or renewal at `now`,
    /// enforcing the 5 orders/hour rate limit.
    pub fn next_due(&mut self, now: u64) -> Option<String> {
        self.plan.next(now)
    }

    /// Installs a freshly issued certificate chain + locally generated private
    /// key atomically into `<dir>/<host>.pem` (`0640`), loads it into `store`,
    /// and updates the non-secret public report (W6).
    #[allow(clippy::too_many_arguments)]
    pub fn install_issued(
        &mut self,
        host: &str,
        chain_der: Vec<Vec<u8>>,
        key: Key,
        issuer: impl Into<String>,
        now: u64,
        jitter_pick: u64,
        store: &CertStore,
    ) -> Result<CertPublicReport, String> {
        let facts = chain::check(&chain_der, host, &key.spki(), now).map_err(|e| e.to_string())?;
        let cert = Certificate {
            chain: chain_der.clone(),
            key,
        };
        self.kept.put(host, &cert).map_err(|e| e.to_string())?;
        store.insert_der(host, chain_der, cert.key.pkcs8())?;
        let renew = plan::renew_at(facts.not_before, facts.not_after, jitter_pick);
        self.plan.done(host, renew);
        let report = CertPublicReport {
            host: host.to_owned(),
            status: CertStatus::Active {
                issuer: issuer.into(),
                not_before: facts.not_before,
                not_after: facts.not_after,
            },
            warning_late: plan::is_late(facts.not_before, facts.not_after, now),
        };
        self.reports.insert(host.to_owned(), report.clone());
        Ok(report)
    }

    /// Records a failed ACME order with exponential backoff.
    pub fn record_failure(
        &mut self,
        host: &str,
        detail: impl Into<String>,
        now: u64,
        retry_after: Option<u64>,
    ) {
        self.plan.failed(host, now, retry_after);
        let report = CertPublicReport {
            host: host.to_owned(),
            status: CertStatus::Failed {
                detail: detail.into(),
                at: now,
            },
            warning_late: true,
        };
        self.reports.insert(host.to_owned(), report);
    }

    /// Returns all non-secret public certificate status reports (W6).
    pub fn public_reports(&self) -> Vec<CertPublicReport> {
        self.reports.values().cloned().collect()
    }

    /// Returns the local certificates directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}
