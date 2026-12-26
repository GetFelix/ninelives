//! The streams and the records, over Felix.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use felix_client::{AckMode, Client, ClusterSubscription, StartPosition};
use felixd_core::output;
use nl_machine_felix::Felix;
use nl_views::View;
use nl_vm_images::library::controller::DECISIONS;
use nl_vm_images::library::{IMAGES, OUT};
use nl_vm_images::links::{READ, REPLY};

use crate::records::Records;

/// A request older than this is nobody's any more.
pub const OLDEST: Duration = Duration::from_secs(120);

/// One connection.
pub struct Bus {
    pub client: Arc<Client>,
    pub felix: Felix,
}

impl Bus {
    /// Follows admission's decisions from `next`, or from those of two minutes
    /// ago where that is later.
    pub async fn decisions(&self, next: Option<u64>) -> Result<ClusterSubscription> {
        let Felix {
            tenant, namespace, ..
        } = &self.felix;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let from = u64::try_from(now.saturating_sub(OLDEST).as_micros())?;
        let recent = self
            .client
            .offset_for_time(tenant, namespace, DECISIONS, 0, from)
            .await
            .with_context(|| format!("look for a time in {DECISIONS}"))?;
        let start = match recent {
            Some(recent) => StartPosition::Offset(recent.max(next.unwrap_or(0))),
            None => StartPosition::Latest,
        };
        self.client
            .subscribe_from(tenant, namespace, DECISIONS, Some(start))
            .await
            .with_context(|| format!("follow {DECISIONS}"))
    }

    /// Follows the machines' requests, from now. A machine that isn't answered
    /// asks again.
    pub async fn machines(&self) -> Result<ClusterSubscription> {
        self.client
            .subscribe(&self.felix.tenant, &self.felix.namespace, READ)
            .await
            .with_context(|| format!("follow {READ}"))
    }

    pub async fn reply(&self, record: Vec<u8>) -> Result<()> {
        let Felix {
            tenant, namespace, ..
        } = &self.felix;
        self.client
            .publish(tenant, namespace, REPLY, record, AckMode::PerMessage)
            .await
            .with_context(|| format!("append to {REPLY}"))?;
        Ok(())
    }
}

/// A decision in a record of admission's output, as it wrote it.
pub fn decision_in(record: &[u8]) -> Option<Vec<u8>> {
    let (_, out) = output::decode(record).ok()?.output()?;
    Some(out.payload.to_vec())
}

impl Records for Bus {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let view = View {
            client: self.client.clone(),
            tenant: self.felix.tenant.clone(),
            namespace: self.felix.namespace.clone(),
            workload: IMAGES.to_owned(),
            output: OUT.to_owned(),
        };
        view.get(key).await
    }
}

#[cfg(test)]
mod tests {
    use felixd_core::names::{ADMISSION, output_stream};
    use nl_vm_images::library::controller::LIBRARY;

    use super::*;

    /// The library and admission name the streams as felixd does.
    #[test]
    fn the_streams_are_felixds() {
        assert_eq!(LIBRARY, output_stream(IMAGES));
        assert_eq!(DECISIONS, output_stream(ADMISSION));
    }
}
