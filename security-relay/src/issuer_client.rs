//! Admin TLS client implementing [`crate::relay::Issuer`] for the production
//! `nl-security-relay` service.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use ninelives_join::pem;
use ninelives_join::tls;
use ninelives_join::wire::Message;
use ninelives_join::wire::admin::{Answer, Command, Outcome};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::config::{Config, parse_hex_32, resolve_addresses};
use crate::relay::{Issuer, LogAnswer};

/// Connects to the issuer over mutual TLS with the relay's read-only operator
/// certificate and issues `Command::Log` queries.
pub struct TlsIssuer {
    addresses: Vec<SocketAddr>,
    issuer_name: String,
    tls_config: Arc<rustls::ClientConfig>,
}

impl TlsIssuer {
    /// Loads the operator certificate, key, and pinned issuer root fingerprint
    /// from `config` and resolves the issuer's addresses.
    ///
    /// # Errors
    ///
    /// Returns an error string if credentials cannot be read/parsed or no
    /// issuer address resolves.
    pub fn from_config(config: &Config) -> Result<Self, String> {
        let root_text = fs::read_to_string(config.issuer_root_path())
            .map_err(|e| format!("{}: {e}", config.issuer_root_path().display()))?;
        let root = parse_hex_32(&root_text)
            .map_err(|e| format!("{}: {e}", config.issuer_root_path().display()))?;
        let cert = read_pem(&config.operator_cert(), pem::CERTIFICATE)?;
        let key = read_pem(&config.operator_key(), pem::PRIVATE_KEY)?;
        let tls_config = tls::client_config_as(
            &config.issuer_name,
            root,
            CertificateDer::from(cert),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .map_err(|_| {
            "the relay operator certificate and key are not a valid P-256 pair, or issuer name is invalid"
                .to_owned()
        })?;
        let addresses = resolve_addresses(&config.issuers)?;
        Ok(Self {
            addresses,
            issuer_name: config.issuer_name.clone(),
            tls_config: Arc::new(tls_config),
        })
    }
}

fn read_pem(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    pem::decode(label, &bytes)
        .map(|der| der.to_vec())
        .ok_or_else(|| format!("{}: not a valid PEM {label}", path.display()))
}

impl Issuer for TlsIssuer {
    fn log(&mut self, command: &Command) -> Result<LogAnswer, String> {
        let mut session = tls::connect(
            &self.addresses,
            Arc::clone(&self.tls_config),
            &self.issuer_name,
        )
        .map_err(|_| "could not reach the issuer over pinned TLS".to_owned())?;
        session
            .send(&Message::Admin(command.clone()))
            .map_err(|_| "sending Admin Log command to issuer failed".to_owned())?;
        match session.receive() {
            Ok(Message::AdminAnswer(Answer {
                outcome: Outcome::Done,
                log: Some(page),
                ..
            })) => Ok(LogAnswer::Page {
                head: page.head,
                records: page.records,
            }),
            Ok(Message::AdminAnswer(Answer { outcome, .. })) => Ok(LogAnswer::Not(outcome)),
            Ok(Message::Refused(refusal)) => Err(format!("issuer refused connection: {refusal:?}")),
            Ok(_) => Err("issuer answered out of turn".to_owned()),
            Err(_) => Err("reading issuer answer failed".to_owned()),
        }
    }
}
