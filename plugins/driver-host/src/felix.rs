//! How a NineLives service on a machine reaches Felix: the environment that
//! felixd's own service has (felix-tokens.md), and one connection over
//! mutual TLS made from it. The drivers and the guest DHCP responder start
//! from this, as `nl-figures` does.
//!
//! `FELIX_BROKERS` (comma-separated), `FELIX_SERVER_NAME`,
//! `FELIX_AUTH_TENANT`, `FELIX_AUTH_TOKEN_FILE` and `FELIX_CA_FILE` are
//! needed; `FELIX_CLIENT_CERT_FILE` and `FELIX_CLIENT_KEY_FILE` go together.

pub mod tls;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
pub use felix_client::Client;
use felix_client::{
    ClientConfig, ReconnectPolicy, Seed, TokenFuture, TokenProvider, quic_client_config,
    root_store_from_pem_file,
};

/// A token file holds one token, of a few KiB at most.
const MAX_TOKEN: usize = 64 << 10;

/// How to reach Felix.
#[derive(Debug, Clone)]
pub struct Felix {
    pub brokers: Vec<Seed>,
    pub server_name: String,
    pub tenant: String,
    pub token_file: PathBuf,
    pub ca_file: PathBuf,
    /// The certificate and its key.
    pub identity: Option<(PathBuf, PathBuf)>,
}

impl Felix {
    /// From the environment `env` gives; an empty value is no value.
    pub fn from_env(env: impl Fn(&str) -> Option<String>) -> Result<Felix, String> {
        let env = |key: &str| env(key).filter(|value| !value.is_empty());
        let must = |key: &str| env(key).ok_or(format!("{key} is not set"));
        let brokers = must("FELIX_BROKERS")?;
        let brokers = brokers
            .split(',')
            .map(|b| b.trim().parse())
            .collect::<Result<Vec<Seed>, _>>()
            .map_err(|e| format!("FELIX_BROKERS: {e}"))?;
        let cert = env("FELIX_CLIENT_CERT_FILE").map(PathBuf::from);
        let key = env("FELIX_CLIENT_KEY_FILE").map(PathBuf::from);
        Ok(Felix {
            brokers,
            server_name: must("FELIX_SERVER_NAME")?,
            tenant: must("FELIX_AUTH_TENANT")?,
            token_file: must("FELIX_AUTH_TOKEN_FILE")?.into(),
            ca_file: must("FELIX_CA_FILE")?.into(),
            identity: match (cert, key) {
                (Some(cert), Some(key)) => Some((cert, key)),
                (None, None) => None,
                _ => {
                    return Err(
                        "FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE need each other"
                            .to_owned(),
                    );
                }
            },
        })
    }

    /// One connection, which keeps itself up ([`ReconnectPolicy`]). The token
    /// file is read again each time Felix asks for a token, and the
    /// certificate and key at each handshake ([`tls`]), so renewed ones are
    /// taken without a restart.
    pub async fn connect(&self) -> Result<Client> {
        // The only roots: `None` would mean the platform's.
        let roots = root_store_from_pem_file(&self.ca_file)
            .with_context(|| format!("{}", self.ca_file.display()))?;
        let quic = match &self.identity {
            Some((cert, key)) => {
                let cert = tls::ClientCert::from_files(cert, key)?;
                tls::broker_quic_config(roots, &cert)?
            }
            None => quic_client_config(Some(Arc::new(roots)), true)?,
        };
        let config = ClientConfig {
            auth_tenant_id: Some(self.tenant.clone()),
            token_provider: Some(Arc::new(TokenFile(self.token_file.clone()))),
            ..ClientConfig::optimized_defaults(quic)
        };
        Client::connect_seeds(
            &self.brokers,
            &self.server_name,
            config,
            ReconnectPolicy::default(),
        )
        .await
        .context("connect to Felix")
    }

    /// Appends one observation record to `stream` in `namespace` under this
    /// connection's tenant.
    pub async fn publish(
        &self,
        client: &Client,
        namespace: &str,
        stream: &str,
        payload: Vec<u8>,
    ) -> Result<()> {
        client
            .publish(
                &self.tenant,
                namespace,
                stream,
                payload,
                felix_client::AckMode::PerMessage,
            )
            .await
            .with_context(|| format!("publish to {namespace}/{stream}"))
            .map(|_| ())
    }

    /// The address by which this machine reaches the brokers, which is the
    /// one other machines reach it by: they are all on the machines' network.
    /// The kernel says it for a socket that is connected and sends nothing,
    /// so it's today's, also where DHCP gives another one later.
    pub async fn own_address(&self) -> Result<IpAddr> {
        for broker in &self.brokers {
            let found = match broker {
                Seed::Addr(address) => vec![*address],
                Seed::Name(name) => match tokio::net::lookup_host(name).await {
                    Ok(found) => found.collect(),
                    Err(_) => continue,
                },
            };
            if let Some(own) = found.into_iter().find_map(towards) {
                return Ok(own);
            }
        }
        bail!("no broker is reached from an address that other machines can reach")
    }
}

fn towards(broker: SocketAddr) -> Option<IpAddr> {
    let any: IpAddr = match broker {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = std::net::UdpSocket::bind((any, 0)).ok()?;
    socket.connect(broker).ok()?;
    let own = socket.local_addr().ok()?.ip();
    (!own.is_unspecified() && !own.is_loopback()).then_some(own)
}

/// Which machine a service runs on: `FELIXD_NODE_ID`, its name as the
/// placement controller uses it, and `NINELIVES_INCARNATION`, its 32 hex
/// digits, both from the environment the join writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub host: String,
    pub incarnation: String,
}

impl Node {
    pub fn from_env(env: impl Fn(&str) -> Option<String>) -> Result<Node, String> {
        let env = |key: &str| env(key).filter(|v| !v.is_empty());
        let host = env("FELIXD_NODE_ID").ok_or("FELIXD_NODE_ID is not set")?;
        let incarnation = env("NINELIVES_INCARNATION").ok_or("NINELIVES_INCARNATION is not set")?;
        let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if incarnation.len() != 32 || !incarnation.bytes().all(hex) {
            return Err("NINELIVES_INCARNATION is not 32 of 0 to 9 and a to f".to_owned());
        }
        Ok(Node { host, incarnation })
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

/// The one token in `path`, trimmed.
pub fn read_token(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("{}", path.display()))?;
    let token = text.trim();
    if token.is_empty() || token.len() > MAX_TOKEN {
        bail!("{} holds no token", path.display());
    }
    Ok(token.to_owned())
}

#[cfg(test)]
mod tests;
