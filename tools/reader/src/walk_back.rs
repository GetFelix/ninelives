//! One walk back for an app: connect, read for so long at most, let go.

use std::time::Duration;

use crate::conn::Conn;
use crate::once;
use crate::path::At;
use crate::walk::{Limits, Walk, why};

/// Connects and walks back from `start` once. After `within` the walk stops
/// and keeps what it read.
pub async fn walk_back(
    conn: &Conn,
    start: At,
    limits: Limits,
    within: Duration,
) -> Result<Walk, String> {
    let log = once::connect(conn, within).await?;
    Ok(why(&log, start, limits).await)
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;
    use crate::once::Until;
    use crate::path::parse_at;
    use crate::testing::{pipeline, run};
    use crate::walk::{End, Stop};

    const LIMITS: Limits = Limits {
        hops: 32,
        claim_search: 64,
        page: 16,
    };

    fn walk(left: Duration) -> Walk {
        run(async {
            let log = Until {
                log: pipeline(),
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
