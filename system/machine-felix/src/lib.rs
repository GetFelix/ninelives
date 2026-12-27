//! How a machine's own services reach Felix (`nl-credentials`, `nl-figures`,
//! `nl-tunnel`, `nl-links`): the environment that felixd's service has too, the
//! token file, and the connection over mutual TLS. `credentials` gets a stored
//! password or key for one of them.

#![deny(unsafe_code)]

#[cfg(feature = "credentials")]
pub mod credentials;
pub mod log;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use felix_client::{
    Client, ClientConfig, ClientIdentity, ReconnectPolicy, Seed, TokenFuture, TokenProvider,
    quic_client_config, quic_client_config_with_identity, root_store_from_pem_file,
};

/// What [`Felix::from`] reads, for a service's usage text.
pub const ENVIRONMENT: &str = "\
FELIX_BROKERS, FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE,
FELIX_CA_FILE, FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE as felixd has
them, and FELIX_NAMESPACE, which is `system` if not given";

/// A token file holds one token, of a few KiB at most.
const MAX_TOKEN: usize = 64 << 10;

/// How to reach Felix.
#[derive(Debug, Clone)]
pub struct Felix {
    pub brokers: Vec<Seed>,
    pub server_name: String,
    pub tenant: String,
    pub namespace: String,
    pub token_file: PathBuf,
    pub ca_file: PathBuf,
    /// The certificate and its key.
    pub identity: Option<(PathBuf, PathBuf)>,
}

impl Felix {
    pub fn from(env: impl Fn(&str) -> Option<String>) -> Result<Felix, String> {
        let env = |key: &str| env(key).filter(|value| !value.is_empty());
        let must = |key: &str| env(key).ok_or(format!("{key} is not set"));
        let brokers = must("FELIX_BROKERS")?;
        let brokers = brokers.split(',').map(|b| b.trim().parse());
        let cert = env("FELIX_CLIENT_CERT_FILE").map(PathBuf::from);
        let key = env("FELIX_CLIENT_KEY_FILE").map(PathBuf::from);
        Ok(Felix {
            brokers: brokers
                .collect::<Result<_, _>>()
                .map_err(|e| format!("FELIX_BROKERS: {e}"))?,
            server_name: must("FELIX_SERVER_NAME")?,
            tenant: must("FELIX_AUTH_TENANT")?,
            namespace: env("FELIX_NAMESPACE").unwrap_or_else(|| "system".to_owned()),
            token_file: must("FELIX_AUTH_TOKEN_FILE")?.into(),
            ca_file: must("FELIX_CA_FILE")?.into(),
            identity: match (cert, key) {
                (Some(cert), Some(key)) => Some((cert, key)),
                (None, None) => None,
                _ => {
                    return Err("FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE \
                                need each other"
                        .to_owned());
                }
            },
        })
    }

    /// A new connection, which reads the certificate's files again.
    pub async fn connect(&self) -> Result<Client> {
        self.connected(false).await
    }

    /// A new connection, whose events say who published them
    /// ([`felix_client::Event::publisher`]).
    pub async fn connect_told_who(&self) -> Result<Client> {
        self.connected(true).await
    }

    async fn connected(&self, publishers: bool) -> Result<Client> {
        // The only roots: `None` would mean the platform's.
        let roots = root_store_from_pem_file(&self.ca_file)
            .with_context(|| format!("{}", self.ca_file.display()))?;
        let roots = Some(Arc::new(roots));
        let quic = match &self.identity {
            Some((cert, key)) => {
                // Without the reason, which may quote the file: it may be the key.
                let identity = ClientIdentity::from_pem_files(cert, key)
                    .map_err(|_| anyhow::anyhow!("{} and its key can't be used", cert.display()))?;
                quic_client_config_with_identity(roots, identity, true)?
            }
            None => quic_client_config(roots, true)?,
        };
        let config = ClientConfig {
            auth_tenant_id: Some(self.tenant.clone()),
            token_provider: Some(Arc::new(TokenFile(self.token_file.clone()))),
            publishers,
            ..ClientConfig::optimized_defaults(quic)
        };
        let policy = ReconnectPolicy::default();
        Client::connect_seeds(&self.brokers, &self.server_name, config, policy)
            .await
            .context("connect to Felix")
    }
}

/// The token file, read again each time Felix asks for a token.
struct TokenFile(PathBuf);

impl TokenProvider for TokenFile {
    fn token(&self) -> TokenFuture<'_> {
        let token = read_token(&self.0);
        Box::pin(async move { token })
    }
}

fn read_token(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("{}", path.display()))?;
    let token = text.trim();
    if token.is_empty() || token.len() > MAX_TOKEN {
        bail!("{} holds no token", path.display());
    }
    Ok(token.to_owned())
}

/// Where the join leaves which joining of the cluster a machine is by.
pub const INCARNATION: &str = "NINELIVES_INCARNATION";

/// Which joining of the cluster a machine is by, as its services' subjects have
/// it (0009): 32 hex digits.
pub fn incarnation(env: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let id = env(INCARNATION).unwrap_or_default();
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    match id.len() == 32 && id.bytes().all(hex) {
        true => Ok(id),
        false => Err(format!("{INCARNATION} is not 32 of 0 to 9 and a to f")),
    }
}

/// `line` for the init's log, from `service`. Text from Felix may be in it, so
/// what isn't printable is escaped.
pub fn log_line(service: &str, line: &str) -> String {
    let mut out = format!("{service}: ");
    for c in line.chars() {
        match c {
            '\n' | ' '..='~' => out.push(c),
            c => out.extend(c.escape_default()),
        }
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests;
