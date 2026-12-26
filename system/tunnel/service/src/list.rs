//! The newest list that the workload wrote.
//!
//! It is read from the workload's output, a stream that only the workload's
//! holder writes. The view of it is in a cache that every node of the cluster
//! writes, so what is there only says where to start reading. An older list
//! that a machine put back into the view would otherwise let one that was cut
//! off back in (K7).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use felix_client::{CacheWatchFilter, Client, ClusterCacheWatch, SubscribeCursorError};
use felixd_core::names::{VIEWS, output_stream};
use felixd_core::{output, views};
use nl_machine_felix::Felix;
use nl_tunnel_list::machines::{KEY, OUTPUT, WORKLOAD};

/// How often the output is read on without a change in the view, which another
/// node may have broken.
const LOOK: Duration = Duration::from_secs(60);
/// Records of one read.
const PAGE: u32 = 64;

/// Follows the list.
pub struct Lists {
    client: Arc<Client>,
    felix: Felix,
    /// Changes of the view, each a reason to look.
    watch: ClusterCacheWatch,
    /// The output is read up to here.
    next: u64,
    /// It wasn't read since the watch was opened.
    new: bool,
}

impl Lists {
    /// Follows the list from the offset `next` of the output, or from the one
    /// that the view names.
    pub async fn open(client: Arc<Client>, felix: &Felix, next: Option<u64>) -> Result<Lists> {
        let Felix {
            tenant, namespace, ..
        } = felix;
        let entry = views::entry_key(WORKLOAD, OUTPUT, KEY);
        let only = CacheWatchFilter::Key(entry.clone());
        let watch = client
            .watch_cache(tenant, namespace, VIEWS, only, None)
            .await
            .context("watch the view")?;
        let next = match next {
            Some(next) => next,
            None => {
                let raw = client.cache_get(tenant, namespace, VIEWS, &entry).await;
                let raw = raw.context("read the view")?;
                let entry = raw.and_then(|raw| views::Entry::decode(&raw).ok());
                entry.map_or(0, |entry| entry.at)
            }
        };
        Ok(Lists {
            client,
            felix: felix.clone(),
            watch,
            next,
            new: true,
        })
    }

    /// The offset of the output to go on from, for [`Lists::open`].
    pub fn next_offset(&self) -> u64 {
        self.next
    }

    /// Waits for a newer list and returns its bytes. After an error, open it
    /// again.
    pub async fn next(&mut self) -> Result<Vec<u8>> {
        loop {
            if !std::mem::take(&mut self.new) {
                let changed = tokio::time::timeout(LOOK, self.watch.recv()).await;
                if matches!(changed, Ok(None)) {
                    bail!("the watch on the view ended");
                }
            }
            if let Some(list) = self.read_on().await? {
                return Ok(list);
            }
        }
    }

    /// Reads the output to its end, and returns the last list on the way.
    async fn read_on(&mut self) -> Result<Option<Vec<u8>>> {
        let stream = output_stream(WORKLOAD);
        let Felix {
            tenant, namespace, ..
        } = &self.felix;
        let mut newest = None;
        loop {
            let page = self
                .client
                .read(tenant, namespace, &stream, 0, self.next, None, PAGE)
                .await;
            let page = match page {
                Ok(page) => page,
                Err(why) => match why.downcast_ref::<SubscribeCursorError>() {
                    // Trimmed up to a later one, or not written yet: the view
                    // named one that isn't there.
                    Some(gone) if gone.available != self.next => {
                        self.next = gone.available;
                        continue;
                    }
                    Some(_) => return Ok(newest),
                    None => return Err(why).with_context(|| format!("read {stream}")),
                },
            };
            let lists = page.records.iter();
            newest = lists.filter_map(|r| list_in(&r.payload)).last().or(newest);
            if page.records.is_empty() && page.next_offset <= self.next {
                return Ok(newest);
            }
            self.next = page.next_offset.max(self.next);
        }
    }
}

/// The list in a record of the workload's output, if there is one in it.
fn list_in(payload: &[u8]) -> Option<Vec<u8>> {
    let (_, out) = output::decode(payload).ok()?.output()?;
    let is = out.name == OUTPUT && out.key == Some(KEY.as_bytes());
    is.then(|| out.payload.to_vec())
}

#[cfg(test)]
mod tests;
