//! [`Bus`] over Felix: the session streams in the plugin's namespace
//! (vm-console.md, "The session streams"). The connection is the caller's,
//! made with `publishers: true` so each `in` event carries its principal.

use std::sync::Arc;
use std::time::Duration;

use felix_client::{AckMode, Client};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::control::ControlPlane;
use crate::service::{Bus, Event};
use crate::session::{Out, Record};

/// The durable stream of session records.
pub const SESSIONS: &str = "plg.vm.console.sessions";

/// How long a watch waits before subscribing again after Felix dropped it.
const RESUBSCRIBE: Duration = Duration::from_secs(1);

/// Retention of in-memory console `in` and `out` streams (vm-console.md).
const EPHEMERAL_RETENTION_SECS: u64 = 300;

/// Records read a page.
const PAGE: u32 = 1000;

/// A VM's `in` stream.
pub fn in_stream(vm: &str) -> String {
    format!("plg.vm.console.{vm}.in")
}

/// A VM's `out` stream.
pub fn out_stream(vm: &str) -> String {
    format!("plg.vm.console.{vm}.out")
}

/// The session streams of one tenant's plugin namespace.
pub struct FelixBus {
    pub client: Arc<Client>,
    pub tenant: String,
    pub namespace: String,
    pub control: Option<ControlPlane>,
}

impl FelixBus {
    /// Ensures the durable `plg.vm.console.sessions` stream exists via the
    /// control plane when configured.
    pub async fn ensure_sessions(&self) -> anyhow::Result<()> {
        let Some(control) = self.control.clone() else {
            return Ok(());
        };
        let namespace = self.namespace.clone();
        tokio::task::spawn_blocking(move || control.ensure_stream(&namespace, SESSIONS, true, None))
            .await
            .map_err(|e| anyhow::anyhow!("ensure sessions join: {e}"))?
    }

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

impl Bus for FelixBus {
    fn watch(&self, vm: String, events: mpsc::Sender<Event>) -> JoinHandle<()> {
        let client = Arc::clone(&self.client);
        let tenant = self.tenant.clone();
        let namespace = self.namespace.clone();
        let control = self.control.clone();
        let stream = in_stream(&vm);
        let out_name = out_stream(&vm);
        tokio::spawn(async move {
            let mut ensured = false;
            // From the tail each time: `in` is in memory, and a person's
            // client sends `alive` and opens again after a gap.
            loop {
                if !ensured && let Some(cp) = control.clone() {
                    let ns = namespace.clone();
                    let s_in = stream.clone();
                    let s_out = out_name.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        cp.ensure_stream(&ns, &s_in, false, Some(EPHEMERAL_RETENTION_SECS))?;
                        cp.ensure_stream(&ns, &s_out, false, Some(EPHEMERAL_RETENTION_SECS))
                    })
                    .await;
                    if matches!(res, Ok(Ok(()))) {
                        ensured = true;
                    }
                }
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
