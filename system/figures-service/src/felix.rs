//! The one connection off the machine: to Felix, over mutual TLS.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use felix_client::{
    AckMode, Client, ClientConfig, ClientIdentity, ReconnectPolicy, TokenFuture, TokenProvider,
    quic_client_config, quic_client_config_with_identity, root_store_from_pem_file,
};

use crate::config::Felix;

pub const STREAM: &str = "sys.figures";
/// How long one report, a new connection included, may take. The next one is
/// ready 10 seconds after it.
const WITHIN: Duration = Duration::from_secs(8);
/// A token file holds one token, of a few KiB at most.
const MAX_TOKEN: usize = 64 << 10;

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

/// Appends reports to `sys.figures`.
pub struct Sender {
    felix: Felix,
    open: Option<Client>,
}

impl Sender {
    pub fn new(felix: Felix) -> Sender {
        Sender { felix, open: None }
    }

    /// Appends one report. After a failure the next one goes over a new
    /// connection, which reads the certificate's files again.
    ///
    /// A report whose answer was lost may be on the log already, or land there
    /// later. It is sent again all the same, and `Repeats` counts the first.
    pub async fn send(&mut self, report: Vec<u8>) -> Result<()> {
        let sent = tokio::time::timeout(WITHIN, self.publish(report)).await;
        let sent = sent.context("Felix took too long").flatten();
        if sent.is_err() {
            self.open = None;
        }
        sent
    }

    async fn publish(&mut self, report: Vec<u8>) -> Result<()> {
        let client = match &mut self.open {
            Some(open) => open,
            closed => closed.insert(connect(&self.felix).await?),
        };
        let Felix {
            tenant, namespace, ..
        } = &self.felix;
        // Without a key: a felixd workload reads the stream's first shard.
        client
            .publish(tenant, namespace, STREAM, report, AckMode::PerBatch)
            .await
            .with_context(|| format!("append to {STREAM}"))?;
        Ok(())
    }
}

async fn connect(felix: &Felix) -> Result<Client> {
    // The only roots: `None` would mean the platform's.
    let roots = root_store_from_pem_file(&felix.ca_file)
        .with_context(|| format!("{}", felix.ca_file.display()))?;
    let roots = Some(Arc::new(roots));
    let quic = match &felix.identity {
        Some((cert, key)) => {
            // Without the reason, which may quote the file: it may be the key.
            let identity = ClientIdentity::from_pem_files(cert, key)
                .map_err(|_| anyhow::anyhow!("{} and its key can't be used", cert.display()))?;
            quic_client_config_with_identity(roots, identity, true)?
        }
        None => quic_client_config(roots, true)?,
    };
    let config = ClientConfig {
        auth_tenant_id: Some(felix.tenant.clone()),
        token_provider: Some(Arc::new(TokenFile(felix.token_file.clone()))),
        ..ClientConfig::optimized_defaults(quic)
    };
    let policy = ReconnectPolicy::default();
    Client::connect_seeds(&felix.brokers, &felix.server_name, config, policy)
        .await
        .context("connect to Felix")
}

#[cfg(test)]
mod tests;
