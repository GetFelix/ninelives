//! One entry of a workload's view, by its key: what the workload last wrote
//! on one of its outputs for that key. `nl-links` reads an image's record this
//! way, and so does the storage driver on a machine.

#![deny(unsafe_code)]

use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use felix_client::Client;
use felixd_core::names::{VIEWS, output_stream};
use felixd_core::output;
use felixd_core::views::{self, Value};

/// The view of one output of a workload.
#[derive(Clone)]
pub struct View {
    pub client: Arc<Client>,
    pub tenant: String,
    pub namespace: String,
    pub workload: String,
    pub output: String,
}

impl View {
    /// What the workload last wrote for `key`, or `None` if it never did or
    /// deleted it since.
    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let (tenant, namespace) = (&self.tenant, &self.namespace);
        let at = views::entry_key(&self.workload, &self.output, key);
        let raw = self.client.cache_get(tenant, namespace, VIEWS, &at).await;
        let Some(raw) = raw.with_context(|| format!("read {at}"))? else {
            return Ok(None);
        };
        let entry = views::Entry::decode(&raw).with_context(|| format!("read {at}"))?;
        match entry.value {
            Value::Payload(payload) => Ok(Some(payload)),
            Value::Deleted => Ok(None),
            // Too large for the view, which says where in the output it is.
            Value::Elsewhere => {
                let stream = output_stream(&self.workload);
                let end = entry.at.checked_add(1);
                let page = self
                    .client
                    .read(tenant, namespace, &stream, 0, entry.at, end, 1)
                    .await
                    .with_context(|| format!("read {stream}"))?;
                let record = page.records.first().filter(|r| r.offset == entry.at);
                match record.and_then(|r| written(&r.payload, &self.output, key)) {
                    Some(payload) => Ok(Some(payload)),
                    None => bail!("{at} is not where the view says"),
                }
            }
        }
    }
}

/// What a record of a workload's output holds, if it is for `key` on `output`.
fn written(record: &[u8], output: &str, key: &str) -> Option<Vec<u8>> {
    let (_, out) = output::decode(record).ok()?.output()?;
    let is = out.name == output && out.key == Some(key.as_bytes());
    is.then(|| out.payload.to_vec())
}
