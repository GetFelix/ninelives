//! [`Bus`] over Felix: the session streams in the plugin's namespace
//! (vm-console.md, "The session streams"). The connection is the caller's,
//! made with `publishers: true` so each `in` event carries its principal.

use std::sync::Arc;
use std::time::Duration;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use felix_client::{
    AckMode, Client, ClientConfig, ClientIdentity, ReconnectPolicy, Seed, TokenFuture,
    TokenProvider, quic_client_config, quic_client_config_with_identity, root_store_from_pem_file,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::program::{History, Settings};
use crate::service::{Bus, Event};
use crate::session::{Out, Record};

pub use crate::session::{SESSIONS, in_stream, out_stream};

/// How long a watch waits before subscribing again after Felix dropped it.
const RESUBSCRIBE: Duration = Duration::from_secs(1);

/// Records read a page.
const PAGE: u32 = 1000;

/// A token file holds one token, of a few KiB at most.
const MAX_TOKEN: usize = 64 << 10;

/// One connection to Felix as the proxy's own principal, which keeps itself
/// up, with `publishers` asked for so each `in` event carries who sent it
/// (C2). The token file is read again each time Felix asks, so a renewed
/// token is taken without a restart.
pub async fn connect(settings: &Settings) -> Result<Client> {
    let brokers = settings
        .brokers
        .iter()
        .map(|b| b.parse::<Seed>())
        .collect::<Result<Vec<Seed>, _>>()
        .map_err(|e| anyhow::anyhow!("FELIX_BROKERS: {e}"))?;
    // The only roots: `None` would mean the platform's.
    let roots = root_store_from_pem_file(&settings.ca_file)
        .with_context(|| format!("{}", settings.ca_file.display()))?;
    let roots = Some(Arc::new(roots));
    let quic = match &settings.identity {
        Some((cert, key)) => {
            // Without the reason, which may quote the file: it may be the key.
            let identity = ClientIdentity::from_pem_files(cert, key)
                .map_err(|_| anyhow::anyhow!("{} and its key can't be used", cert.display()))?;
            quic_client_config_with_identity(roots, identity, true)?
        }
        None => quic_client_config(roots, true)?,
    };
    let config = ClientConfig {
        auth_tenant_id: Some(settings.tenant.clone()),
        token_provider: Some(Arc::new(TokenFile(settings.token_file.clone()))),
        publishers: true,
        ..ClientConfig::optimized_defaults(quic)
    };
    Client::connect_seeds(
        &brokers,
        &settings.server_name,
        config,
        ReconnectPolicy::default(),
    )
    .await
    .context("connect to Felix")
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
fn read_token(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("{}", path.display()))?;
    let token = text.trim();
    if token.is_empty() || token.len() > MAX_TOKEN {
        bail!("{} holds no token", path.display());
    }
    Ok(token.to_owned())
}

/// The session streams of one tenant's plugin namespace.
pub struct FelixBus {
    pub client: Arc<Client>,
    pub tenant: String,
    pub namespace: String,
}

impl FelixBus {
    /// Every record on the sessions stream, oldest first: what a starting
    /// proxy reads for the sessions its machine left open.
    pub async fn sessions(&self) -> anyhow::Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        let mut from = 0u64;
        loop {
            let page = self
                .client
                .read(&self.tenant, &self.namespace, SESSIONS, 0, from, None, PAGE)
                .await?;
            if page.records.is_empty() || page.next_offset <= from {
                return Ok(out);
            }
            out.extend(page.records.into_iter().map(|r| r.payload.to_vec()));
            from = page.next_offset;
        }
    }
}

impl History for FelixBus {
    async fn sessions(&self) -> Result<Vec<Vec<u8>>, String> {
        FelixBus::sessions(self).await.map_err(|e| format!("{e:#}"))
    }
}

impl Bus for FelixBus {
    fn watch(&self, vm: String, events: mpsc::Sender<Event>) -> JoinHandle<()> {
        let client = Arc::clone(&self.client);
        let tenant = self.tenant.clone();
        let namespace = self.namespace.clone();
        let stream = in_stream(&vm);
        tokio::spawn(async move {
            // From the tail each time: `in` is in memory, and a person's
            // client sends `alive` and opens again after a gap.
            loop {
                if let Ok(mut sub) = client.subscribe(&tenant, &namespace, &stream).await {
                    while let Ok(Some(event)) = sub.next_event().await {
                        let input = Event::Input {
                            vm: vm.clone(),
                            publisher: event.publisher.map(|p| p.as_bytes().to_vec()),
                            bytes: event.payload.to_vec(),
                        };
                        if events.send(input).await.is_err() {
                            return;
                        }
                    }
                }
                tokio::time::sleep(RESUBSCRIBE).await;
            }
        })
    }

    async fn record(&self, record: Record) -> Result<(), String> {
        self.client
            .publish(
                &self.tenant,
                &self.namespace,
                SESSIONS,
                record.encode(),
                AckMode::PerMessage,
            )
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    }

    async fn publish(&self, vm: String, message: Out) -> Result<(), String> {
        self.client
            .publish(
                &self.tenant,
                &self.namespace,
                &out_stream(&vm),
                message.encode(),
                AckMode::PerMessage,
            )
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    }
}
