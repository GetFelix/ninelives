//! Felix publish-only stream adapter implementing [`crate::relay::Streams`].
//!
//! The relay holds publish grants on `security.registry` and `security.head`
//! and no read grant on either stream: `tail()` discovers the next offset via a
//! conditional publish at `u64::MAX` that Felix refuses with the current tail.

use std::time::Duration;

use felix_client::{AckMode, Client, ConditionalWrite};
use nl_machine_felix::Felix;
use tokio::runtime::Handle;

use crate::boot_report::{STREAM_HEAD, STREAM_REGISTRY};
use crate::relay::{Published, Streams};

/// Per-publish timeout against Felix.
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);

/// Publishes verified mirror records to `security.registry` (conditionally at
/// their exact registry index) and signed heads to `security.head`.
pub struct FelixStreams {
    felix: Felix,
    handle: Handle,
    open: Option<Client>,
}

impl FelixStreams {
    /// Creates a new stream publisher bound to `felix` and tokio `handle`.
    #[must_use]
    pub fn new(felix: Felix, handle: Handle) -> Self {
        Self {
            felix,
            handle,
            open: None,
        }
    }

    async fn client(&mut self) -> Result<&Client, String> {
        if self.open.is_none() {
            let client = tokio::time::timeout(PUBLISH_TIMEOUT, self.felix.connect())
                .await
                .map_err(|_| "connecting to Felix timed out".to_owned())?
                .map_err(|e| format!("connect to Felix: {e:#}"))?;
            self.open = Some(client);
        }
        self.open
            .as_ref()
            .ok_or_else(|| "Felix client unavailable".to_owned())
    }

    async fn publish_if_async(
        &mut self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<ConditionalWrite, String> {
        let tenant = self.felix.tenant.clone();
        let namespace = self.felix.namespace.clone();
        let client = self.client().await?;
        let res = tokio::time::timeout(
            PUBLISH_TIMEOUT,
            client.publish_if(
                &tenant,
                &namespace,
                STREAM_REGISTRY,
                None,
                vec![payload],
                expected,
            ),
        )
        .await;
        match res {
            Ok(Ok(written)) => Ok(written),
            Ok(Err(e)) => {
                self.open = None;
                Err(format!("conditional publish on {STREAM_REGISTRY}: {e:#}"))
            }
            Err(_) => {
                self.open = None;
                Err(format!(
                    "conditional publish on {STREAM_REGISTRY} timed out"
                ))
            }
        }
    }

    async fn publish_head_async(&mut self, head: Vec<u8>) -> Result<(), String> {
        let tenant = self.felix.tenant.clone();
        let namespace = self.felix.namespace.clone();
        let client = self.client().await?;
        let res = tokio::time::timeout(
            PUBLISH_TIMEOUT,
            client.publish(&tenant, &namespace, STREAM_HEAD, head, AckMode::PerBatch),
        )
        .await;
        match res {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => {
                self.open = None;
                Err(format!("publish on {STREAM_HEAD}: {e:#}"))
            }
            Err(_) => {
                self.open = None;
                Err(format!("publish on {STREAM_HEAD} timed out"))
            }
        }
    }
}

impl Streams for FelixStreams {
    fn tail(&mut self) -> Result<u64, String> {
        let handle = self.handle.clone();
        match handle.block_on(self.publish_if_async(Vec::new(), u64::MAX))? {
            ConditionalWrite::Refused { tail } => Ok(tail),
            ConditionalWrite::Written { offset } => Err(format!(
                "tail probe unexpectedly landed at {STREAM_REGISTRY}@{offset}"
            )),
        }
    }

    fn publish_record(&mut self, record: &[u8], expected: u64) -> Result<Published, String> {
        let handle = self.handle.clone();
        match handle.block_on(self.publish_if_async(record.to_vec(), expected))? {
            ConditionalWrite::Written { .. } => Ok(Published::Written),
            ConditionalWrite::Refused { tail } => Ok(Published::Refused { tail }),
        }
    }

    fn publish_head(&mut self, head: &[u8]) -> Result<(), String> {
        let handle = self.handle.clone();
        handle.block_on(self.publish_head_async(head.to_vec()))
    }
}
