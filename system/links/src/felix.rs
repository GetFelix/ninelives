//! The streams and the records, over Felix.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use felix_client::{AckMode, Client, ClusterSubscription, StartPosition};
use felixd_core::names::VIEWS;
use felixd_core::output;
use felixd_core::views::{self, Value};
use nl_machine_felix::Felix;
use nl_vm_images::library::controller::{DECISIONS, LIBRARY};

use crate::records::Records;
use crate::streams::{READ, REPLY};

/// A request older than this is nobody's any more.
pub const OLDEST: Duration = Duration::from_secs(120);

/// The workload that keeps the images' records, and the view of them.
const IMAGES: &str = "images";
const OUT: &str = "out";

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
        let Felix {
            tenant, namespace, ..
        } = &self.felix;
        let at = views::entry_key(IMAGES, OUT, key);
        let raw = self.client.cache_get(tenant, namespace, VIEWS, &at).await;
        let Some(raw) = raw.with_context(|| format!("read {at}"))? else {
            return Ok(None);
        };
        let entry = views::Entry::decode(&raw).with_context(|| format!("read {at}"))?;
        match entry.value {
            Value::Payload(payload) => Ok(Some(payload)),
            Value::Deleted => Ok(None),
            // Too large for the view.
            Value::Elsewhere => {
                let end = entry.at.checked_add(1);
                let page = self
                    .client
                    .read(tenant, namespace, LIBRARY, 0, entry.at, end, 1)
                    .await
                    .with_context(|| format!("read {LIBRARY}"))?;
                let record = page.records.first().filter(|r| r.offset == entry.at);
                let written = record.and_then(|r| {
                    let (_, out) = output::decode(&r.payload).ok()?.output()?;
                    let is = out.name == OUT && out.key == Some(key.as_bytes());
                    is.then(|| out.payload.to_vec())
                });
                match written {
                    Some(payload) => Ok(Some(payload)),
                    None => bail!("{at} is not where the view says"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use felixd_core::names::{ADMISSION, output_stream};

    use super::*;

    /// The library and admission name the streams as felixd does.
    #[test]
    fn the_streams_are_felixds() {
        assert_eq!(LIBRARY, output_stream(IMAGES));
        assert_eq!(DECISIONS, output_stream(ADMISSION));
    }
}
