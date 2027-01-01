//! A connection for one question: connect, read for so long at most, let go.

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use tokio::time::{Instant, timeout_at};

use crate::cluster::Caches;
use crate::conn::{self, Conn};
use crate::copies::Machines;
use crate::felix::Felix;
use crate::path::StreamRef;
use crate::walk::{Log, Page, ReadError};

/// Reads from `log` until a time, and fails after it.
pub(crate) struct Until<L> {
    pub(crate) log: L,
    pub(crate) end: Instant,
    pub(crate) within: Duration,
}

impl<L> Until<L> {
    async fn read<T>(
        &self,
        read: impl Future<Output = Result<T, ReadError>>,
    ) -> Result<T, ReadError> {
        let late = || ReadError::Failed(format!("{} seconds are over", self.within.as_secs()));
        if Instant::now() >= self.end {
            return Err(late());
        }
        timeout_at(self.end, read)
            .await
            .unwrap_or_else(|_| Err(late()))
    }
}

impl Until<Felix> {
    /// A reader of another namespace in the same tenant, sharing the same
    /// connection and overall timeout deadline.
    pub(crate) fn beside(&self, namespace: &str) -> Until<Felix> {
        Until {
            log: self.log.beside(namespace),
            end: self.end,
            within: self.within,
        }
    }
}

impl<L: Log> Log for Until<L> {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        self.read(self.log.page(stream, from, end)).await
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        self.read(self.log.cache_get(cache, key)).await
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        self.read(self.log.tail(stream)).await
    }

    async fn offset_for_time(
        &self,
        stream: &StreamRef,
        micros: u64,
    ) -> Result<Option<u64>, ReadError> {
        self.read(self.log.offset_for_time(stream, micros)).await
    }
}

impl<L: Caches> Caches for Until<L> {
    async fn entries(&self, cache: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
        self.read(self.log.entries(cache)).await
    }

    async fn version(&self, cache: &str, key: &str) -> Result<Option<u64>, ReadError> {
        self.read(self.log.version(cache, key)).await
    }

    async fn storage_machines(&self) -> Result<Option<Machines>, ReadError> {
        self.read(self.log.storage_machines()).await
    }
}

/// Connects with `conn`, for `within` in all: a read after that fails.
pub(crate) async fn connect(conn: &Conn, within: Duration) -> Result<Until<Felix>, String> {
    conn::check_files(conn)?;
    let now = Instant::now();
    let end = now.checked_add(within).unwrap_or(now);
    let log = timeout_at(end, Felix::connect(conn))
        .await
        .map_err(|_| format!("no answer within {} seconds", within.as_secs()))?
        .map_err(|e| format!("{e:#}"))?;
    Ok(Until { log, end, within })
}
