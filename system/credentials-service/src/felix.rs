//! The streams and the cache that the core machines share. Storage machines
//! hold them, so nothing in them is believed for being there.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use bytes::Bytes;
use felix_client::{AckMode, Client, GroupPollOptions, StartPosition, SubscribeCursorError};
use felixd_core::names::{ADMISSION, output_stream};
use nl_machine_felix::Felix;
use tokio::sync::mpsc;

use crate::desk::Do;

/// What the core machines say to each other, signed.
pub const SAYS: &str = "plg.credentials.says";
/// What people see.
pub const OUT: &str = "plg.credentials.out";
pub const ASK: &str = "plg.credentials.ask";
pub const ANSWER: &str = "plg.credentials.answer";
/// The sealed values, the core machines' keys, and the newest state of each
/// version.
pub const CACHE: &str = "credentials";
/// The core machines as takers of asks.
const GROUP: &str = "credentials";

/// Records of one read.
const PAGE: u32 = 64;
/// How often a stream is read on without a sign of a new record.
const LOOK: Duration = Duration::from_secs(5);
/// How long this machine has for one batch of asks before another gets them.
const CLAIM: Duration = Duration::from_secs(5);
const ASKS: u32 = 8;
/// How long the broker keeps a poll. If this machine dies it still hands asks
/// to the last one, for nobody.
const WAIT: Duration = Duration::from_secs(2);

pub fn decisions() -> String {
    output_stream(ADMISSION)
}

/// One stream's record, and its offset.
pub type Record = (u64, Bytes);

/// An ask that this machine took.
pub type Taken = felix_client::GroupRecord;

/// A connection, and whose streams it is for.
pub struct Shared<'a> {
    pub client: Arc<Client>,
    pub felix: &'a Felix,
}

impl Shared<'_> {
    /// Hands over each record of `stream` from the offset `next` on, for good.
    pub async fn follow(
        &self,
        stream: &str,
        mut next: u64,
        to: mpsc::Sender<Record>,
    ) -> Result<()> {
        let Felix {
            tenant, namespace, ..
        } = self.felix;
        // Only a sign that there is something to read: a subscription leaves
        // out records when its reader is slow. It is there before the first
        // read, so nothing falls between.
        let new = Some(StartPosition::Latest);
        let sign = self.client.subscribe_from(tenant, namespace, stream, new);
        let mut sign = sign.await.with_context(|| format!("follow {stream}"))?;
        loop {
            let read = self
                .client
                .read(tenant, namespace, stream, 0, next, None, PAGE);
            let page = match read.await {
                Ok(page) => page,
                Err(why) => match why.downcast_ref::<SubscribeCursorError>() {
                    // What is older was trimmed, or the stream is a new one.
                    Some(gone) if gone.available != next => {
                        next = gone.available;
                        continue;
                    }
                    _ => return Err(why).with_context(|| format!("read {stream}")),
                },
            };
            for record in page.records {
                to.send((record.offset, record.payload)).await?;
            }
            if page.next_offset > next {
                next = page.next_offset;
                continue;
            }
            let mut within = LOOK;
            // Then all that wait there already.
            while let Ok(event) = tokio::time::timeout(within, sign.next_event()).await {
                if event.with_context(|| format!("follow {stream}"))?.is_none() {
                    bail!("{stream} is followed no more");
                }
                within = Duration::ZERO;
            }
        }
    }

    /// Takes asks, as one of all the core machines.
    pub async fn asks(&self, to: mpsc::Sender<Taken>) -> Result<()> {
        let Felix {
            tenant, namespace, ..
        } = self.felix;
        let options = GroupPollOptions {
            member: None,
            wait: WAIT,
            visibility: Some(CLAIM),
        };
        loop {
            // Those it took before are done, or this one would hold more than
            // it can do in time.
            let _ = to.reserve_many(to.max_capacity()).await?;
            let polled = self
                .client
                .group_poll_with(tenant, namespace, ASK, 0, GROUP, ASKS, &options);
            for ask in polled.await.with_context(|| format!("read {ASK}"))? {
                to.send(ask).await?;
            }
        }
    }

    /// If it fails, the claim runs out, and the ask is taken once more.
    pub async fn done(&self, ask: &Taken) {
        let Felix {
            tenant, namespace, ..
        } = self.felix;
        let client = &self.client;
        let _ = client
            .group_ack(tenant, namespace, ASK, 0, GROUP, ask.offset)
            .await;
    }

    /// For another core machine, or this one a little later.
    pub async fn hand_back(&self, ask: &Taken, after: Duration) {
        let Felix {
            tenant, namespace, ..
        } = self.felix;
        let client = &self.client;
        let _ = client
            .group_nack_after(tenant, namespace, ASK, 0, GROUP, ask, after)
            .await;
    }

    pub async fn publish(&self, stream: &str, record: Vec<u8>) -> Result<()> {
        let Felix {
            tenant, namespace, ..
        } = self.felix;
        let sent = self
            .client
            .publish(tenant, namespace, stream, record, AckMode::PerBatch);
        sent.await.with_context(|| format!("append to {stream}"))?;
        Ok(())
    }

    pub async fn get(&self, key: &str) -> Result<Option<Bytes>> {
        let Felix {
            tenant, namespace, ..
        } = self.felix;
        let got = self.client.cache_get(tenant, namespace, CACHE, key);
        got.await.with_context(|| format!("read {CACHE}"))
    }

    pub async fn perform(&self, what: &Do) -> Result<()> {
        let Felix {
            tenant, namespace, ..
        } = self.felix;
        match what {
            Do::Say(raw) => self.publish(SAYS, raw.clone()).await,
            Do::Tell(record) => self.publish(OUT, record.to_string().into_bytes()).await,
            Do::Keep { key, value } => {
                let value = Bytes::copy_from_slice(value);
                let put = self
                    .client
                    .cache_put(tenant, namespace, CACHE, key, value, None);
                put.await.with_context(|| format!("write {CACHE}"))
            }
            Do::Forget(key) => {
                let gone = self.client.cache_delete(tenant, namespace, CACHE, key);
                gone.await.with_context(|| format!("write {CACHE}"))?;
                Ok(())
            }
        }
    }
}
