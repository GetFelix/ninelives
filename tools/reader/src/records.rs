//! The last records of one workload's output stream, each as it says of itself.

use std::time::Duration;

use crate::conn::Conn;
use crate::once;
use crate::path::{At, StreamRef, output_stream};
use crate::walk::{Bytes, CLAIM, Log, Meta, ReadError, Said, Stop, What, read, read_stop, written};

/// How often a stream may be trimmed past the start of a read before it fails.
const TRIMS: u32 = 3;

/// One record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub at: At,
    pub meta: Meta,
    /// Or why it could not be read, which does not hide the ones around it.
    pub what: Result<What, Stop>,
}

impl Listed {
    /// The epoch this record starts and the node that says it holds it, if it
    /// is a claim: the workload started there, or moved there.
    pub fn claim(&self) -> Option<(u64, &Bytes)> {
        let Ok(What::Marker {
            epoch, kind, says, ..
        }) = &self.what
        else {
            return None;
        };
        if kind != CLAIM {
            return None;
        }
        says.iter().find_map(|(name, said)| match said {
            Said::Text(node) if *name == "node" => Some((*epoch, node)),
            _ => None,
        })
    }
}

/// The end of a workload's output stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recent {
    /// Oldest first.
    pub records: Vec<Listed>,
    /// Every record from this offset to `tail` was looked at.
    pub from: u64,
    /// The offset the next record gets.
    pub tail: u64,
    /// Felix no longer holds the records before `from`.
    pub trimmed: bool,
}

/// What `workload` wrote at the last `count` offsets of its output stream.
pub async fn recent<L: Log>(log: &L, workload: &str, count: u64) -> Result<Recent, ReadError> {
    let stream = StreamRef::named(&output_stream(workload));
    let tail = log.tail(&stream).await?;
    let mut from = tail.saturating_sub(count);
    let mut trims = 0_u32;
    let found = loop {
        match read(log, &stream, from, tail).await {
            Err(ReadError::Trimmed { oldest }) if oldest > from && trims < TRIMS => {
                from = oldest.min(tail);
                trims = trims.saturating_add(1);
            }
            found => break found?,
        }
    };
    let records = found
        .iter()
        .map(|rec| Listed {
            at: At {
                stream: stream.clone(),
                offset: rec.offset,
            },
            meta: Meta::of(rec),
            what: written(workload, &rec.payload),
        })
        .collect();
    Ok(Recent {
        records,
        from,
        tail,
        trimmed: trims > 0,
    })
}

/// Connects and reads them once, for `within` at most.
pub async fn read_recent(
    conn: &Conn,
    workload: &str,
    count: u64,
    within: Duration,
) -> Result<Recent, String> {
    let log = once::connect(conn, within).await?;
    recent(&log, workload, count)
        .await
        .map_err(|e| read_stop(e).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{pipeline, run};
    use crate::walk::StepResult;

    fn offsets(recent: &Recent) -> Vec<u64> {
        recent.records.iter().map(|r| r.at.offset).collect()
    }

    #[test]
    fn the_last_records_say_what_they_are() {
        let all = run(recent(&pipeline(), "stats", 100)).unwrap();
        assert_eq!((all.from, all.trimmed), (0, false));
        assert_eq!(Some(all.tail), offsets(&all).last().map(|o| o + 1));
        let claims: Vec<_> = all.records.iter().filter_map(Listed::claim).collect();
        assert!(!claims.is_empty() && claims.len() < all.records.len());
        assert!(claims[0].1.kept.starts_with(b"node-"), "{claims:?}");
        assert!(all.records.iter().any(|r| matches!(
            &r.what,
            Ok(What::Step(s)) if matches!(s.result, StepResult::Output { .. }) && s.claim.is_none()
        )));
        let last = run(recent(&pipeline(), "stats", 1)).unwrap();
        assert_eq!(offsets(&last), [all.tail - 1]);
    }

    #[test]
    fn a_record_that_does_not_decode_hides_no_other() {
        let mut log = pipeline();
        log.streams.get_mut("wl.stats.out").unwrap()[1].payload = b"\xff".to_vec();
        let all = run(recent(&log, "stats", 100)).unwrap();
        assert!(all.records[0].what.is_ok() && all.records[1].what.is_err());
    }

    #[test]
    fn a_trimmed_stream_is_read_from_where_it_starts() {
        let mut log = pipeline();
        log.floors.insert("wl.stats.out".to_string(), 1);
        let all = run(recent(&log, "stats", 100)).unwrap();
        assert_eq!((all.from, all.trimmed), (1, true));
        assert_eq!(offsets(&all).first(), Some(&1));
    }

    #[test]
    fn a_workload_with_no_stream_is_an_error() {
        assert!(run(recent(&pipeline(), "nobody", 10)).is_err());
    }
}
