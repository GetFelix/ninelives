//! One walk back for an app: connect, read for so long at most, let go.

use std::future::Future;
use std::time::Duration;

use tokio::time::{Instant, timeout_at};

use crate::conn::{self, Conn};
use crate::felix::Felix;
use crate::path::{At, StreamRef};
use crate::walk::{Limits, Log, Page, ReadError, Walk, why};

/// Reads from `log` until a time, and fails after it.
struct Until<'a, L> {
    log: &'a L,
    end: Instant,
    within: Duration,
}

impl<L> Until<'_, L> {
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

impl<L: Log> Log for Until<'_, L> {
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

/// Connects and walks back from `start` once. After `within` the walk stops
/// and keeps what it read.
pub async fn walk_back(
    conn: &Conn,
    start: At,
    limits: Limits,
    within: Duration,
) -> Result<Walk, String> {
    conn::check_files(conn)?;
    let now = Instant::now();
    let end = now.checked_add(within).unwrap_or(now);
    let felix = timeout_at(end, Felix::connect(conn))
        .await
        .map_err(|_| format!("no answer within {} seconds", within.as_secs()))?
        .map_err(|e| format!("{e:#}"))?;
    let log = Until {
        log: &felix,
        end,
        within,
    };
    Ok(why(&log, start, limits).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::parse_at;
    use crate::testing::{pipeline, run};
    use crate::walk::{End, Stop};

    const LIMITS: Limits = Limits {
        hops: 32,
        claim_search: 64,
        page: 16,
    };

    fn walk(left: Duration) -> Walk {
        let log = &pipeline();
        run(async {
            let log = Until {
                log,
                end: Instant::now().checked_add(left).unwrap(),
                within: Duration::from_secs(60),
            };
            why(&log, parse_at("/proc/stats@1").unwrap(), LIMITS).await
        })
    }

    #[test]
    fn a_walk_out_of_time_stops_and_says_so() {
        let ended = walk(Duration::ZERO).end;
        let End::Stopped { why, .. } = ended else {
            panic!("{ended:?}");
        };
        assert_eq!(why, Stop::ReadFailed("60 seconds are over".into()));
        assert!(!walk(Duration::from_secs(60)).hops.is_empty());
    }
}
