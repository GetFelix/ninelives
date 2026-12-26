//! The log, as the gateway reaches it: it publishes calls with its own
//! token, reads its answers from cache `views`, and reads admission's
//! decisions. It calls `publish_batch`, `cache_get` and `read`, and nothing
//! else.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use felix_client::{
    AckMode, Client, ClientConfig, ReconnectPolicy, Seed, TokenFuture, TokenProvider,
    quic_client_config, root_store_from_pem_file,
};
use nl_web::serve::Log;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::runtime::Runtime;

use crate::config;

/// How long a publish may take before the gateway says it is unsure.
const PUBLISH: Duration = Duration::from_secs(5);

/// Admission's output stream, in the system namespace, and how many of its
/// records are read at a time.
const DECISIONS: &str = "wl.admission.out";
const PAGE: u32 = 256;

/// Records of admission's output stream, and where the next read starts.
pub(crate) struct Decisions {
    pub(crate) records: Vec<(u64, Vec<u8>)>,
    pub(crate) next: u64,
}

struct TokenFile(std::path::PathBuf);

impl TokenProvider for TokenFile {
    fn token(&self) -> TokenFuture<'_> {
        let token = std::fs::read_to_string(&self.0)
            .map(|t| t.trim().to_owned())
            .map_err(|e| anyhow::anyhow!("reading the token: {e}"));
        Box::pin(async move { token })
    }
}

pub(crate) struct Felix {
    client: Arc<Client>,
    handle: tokio::runtime::Handle,
    tenant: String,
    namespace: String,
    system: String,
    principal: String,
    random: SystemRandom,
}

impl Felix {
    pub(crate) fn connect(runtime: &Runtime, felix: &config::Felix) -> Result<Felix> {
        let roots = Arc::new(
            root_store_from_pem_file(&felix.ca_file)
                .with_context(|| format!("reading {}", felix.ca_file.display()))?,
        );
        let quinn = quic_client_config(Some(roots), true)?;
        let config = ClientConfig {
            auth_tenant_id: Some(felix.tenant.clone()),
            token_provider: Some(Arc::new(TokenFile(felix.token_file.clone()))),
            ..ClientConfig::optimized_defaults(quinn)
        };
        let seeds: Vec<Seed> = felix
            .brokers
            .iter()
            .map(|b| match b.parse() {
                Ok(addr) => Seed::Addr(addr),
                Err(_) => Seed::Name(b.clone()),
            })
            .collect();
        let client = runtime
            .block_on(Client::connect_seeds(
                &seeds,
                &felix.server_name,
                config,
                ReconnectPolicy::default(),
            ))
            .context("connecting to Felix")?;
        Ok(Felix {
            client: Arc::new(client),
            handle: runtime.handle().clone(),
            tenant: felix.tenant.clone(),
            namespace: felix.namespace.clone(),
            system: felix.system.clone(),
            principal: felix.principal.clone(),
            random: SystemRandom::new(),
        })
    }

    /// Admission's decisions from offset `from` on: a page, empty once the
    /// stream has none past it yet.
    pub(crate) fn decisions(&self, from: u64) -> Result<Decisions> {
        let read = self
            .client
            .read(&self.tenant, &self.system, DECISIONS, 0, from, None, PAGE);
        let page = self
            .handle
            .block_on(async { tokio::time::timeout(Duration::from_secs(10), read).await })
            .context("no word from Felix in time")??;
        Ok(Decisions {
            records: page
                .records
                .into_iter()
                .map(|r| (r.offset, r.payload.to_vec()))
                .collect(),
            next: page.next_offset,
        })
    }
}

impl Log for Felix {
    fn publish(&self, program: &str, record: Vec<u8>) -> Result<(), String> {
        let stream = format!("wl.{program}.in");
        let publish = self.client.publish_batch(
            &self.tenant,
            &self.namespace,
            &stream,
            vec![record],
            AckMode::PerBatch,
        );
        // The timer is made inside the runtime, where it has a clock.
        match self
            .handle
            .block_on(async { tokio::time::timeout(PUBLISH, publish).await })
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("no word from Felix in time".to_owned()),
        }
    }

    fn answer(&self, key: &str, until: Instant) -> Option<Vec<u8>> {
        let mut pause = Duration::from_millis(50);
        loop {
            let get = self
                .client
                .cache_get(&self.tenant, &self.namespace, "views", key);
            let got = self
                .handle
                .block_on(async { tokio::time::timeout(Duration::from_secs(2), get).await });
            if let Ok(Ok(Some(found))) = got {
                return Some(found.to_vec());
            }
            let left = until.checked_duration_since(Instant::now())?;
            std::thread::sleep(pause.min(left));
            pause = pause.saturating_mul(2).min(Duration::from_millis(500));
        }
    }

    fn principal(&self) -> &str {
        &self.principal
    }

    fn id(&self) -> String {
        let mut bytes = [0u8; 16];
        // Without randomness there is no id nobody else can guess: stop.
        if self.random.fill(&mut bytes).is_err() {
            std::process::abort();
        }
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn now_micros(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
    }
}
