//! What goes off the machine: reports to Felix, over mutual TLS.

use std::time::Duration;

use anyhow::{Context as _, Result};
use felix_client::{AckMode, Client};

use nl_figures::report::STREAM;
use nl_machine_felix::Felix;

/// How long one report, a new connection included, may take. The next one is
/// ready 10 seconds after it.
const WITHIN: Duration = Duration::from_secs(8);

/// Appends reports to `inputs.figures`.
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
            closed => closed.insert(self.felix.connect().await?),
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

#[cfg(test)]
mod tests;
