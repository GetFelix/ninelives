//! The last records of one workload's output stream, each as it says of itself.

use std::time::Duration;

use felixd_core::names::{EPOCHS, WORKLOADS};

use crate::cluster::Caches;
use crate::conn::Conn;
use crate::copies;
use crate::once;
use crate::path::{At, StreamRef, output_stream};
use crate::walk::{
    Bytes, CLAIM, Log, Meta, PAGE, ReadError, Said, Stop, What, advancing, known_tail, read_stop,
    written,
};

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
    /// Oldest first. An offset can hold no record.
    pub records: Vec<Listed>,
    /// Every offset from this one to `end` was read.
    pub from: u64,
    /// Felix serves nothing from here on: it is the tail, or the records
    /// between the two are not committed yet.
    pub end: u64,
    /// The offset the next record gets.
    pub tail: u64,
    /// Felix no longer holds the records before `from`.
    pub trimmed: bool,
}

/// What `workload` wrote at the last `count` offsets of its output stream.
pub async fn recent<L: Log + Caches>(
    log: &L,
    workload: &str,
    count: u64,
) -> Result<Recent, ReadError> {
    let stream = StreamRef::named(&output_stream(workload));
    let tail = match known_tail(log, &stream).await {
        Err(ReadError::NotReady(why)) => {
            return Err(ReadError::NotReady(unserved(log, workload, why).await));
        }
        tail => tail?,
    };
    let tail = match tail {
        Some(tail) => tail,
        None if log.cache_get(WORKLOADS, workload).await?.is_none() => {
            return Err(ReadError::Unassigned);
        }
        // felixd keeps the last epoch it gave a workload, also of one that is
        // stopped. With one, a machine has had it and may have written, and a
        // broker that just came up may know no such stream.
        None if log.cache_get(EPOCHS, workload).await?.is_some() => {
            return Err(ReadError::NotReady(
                "a machine has run it, and no broker serves its output stream; read again in a \
                 moment"
                    .to_owned(),
            ));
        }
        // One that was just started has no stream yet.
        None => 0,
    };
    let mut from = tail.saturating_sub(count);
    let mut trims = 0_u32;
    let mut found = Vec::new();
    let mut next = from;
    while next < tail {
        let end = tail.min(next.saturating_add(PAGE));
        // Only the first page waits for the stream to be served.
        let page = if next == from {
            advancing(log, &stream, next, end).await
        } else {
            log.page(&stream, next, end).await
        };
        match page {
            Ok(page) if page.next > next => {
                found.extend(page.records);
                next = page.next;
            }
            Ok(_) => break,
            Err(ReadError::Trimmed { oldest }) if oldest > next && trims < TRIMS => {
                found.clear();
                from = oldest.min(tail);
                next = from;
                trims = trims.saturating_add(1);
            }
            Err(e) => return Err(e),
        }
    }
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
        end: next,
        tail,
        trimmed: trims > 0,
    })
}

/// Why no broker serves `workload`'s streams, for people. `felix` is what
/// Felix said of it.
pub async fn unserved<L: Log + Caches>(log: &L, workload: &str, felix: String) -> String {
    match copies::short_of(log, workload).await {
        Some(short) => format!("{workload} never started: {short}"),
        None => format!("no storage machine serves its records right now ({felix})"),
    }
}

/// Connects and reads them once, for `within` at most.
pub async fn read_recent(
    conn: &Conn,
    workload: &str,
    count: u64,
    within: Duration,
) -> Result<Recent, String> {
    let log = once::connect(conn, within).await?;
    recent(&log, workload, count).await.map_err(|e| match e {
        ReadError::NotReady(why) => why,
        e => read_stop(e).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use felixd_core::lease::encode_epoch;

    use super::*;
    use crate::testing::{MemLog, held_closed, pipeline, run};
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
        assert_eq!(all.end, all.tail);
        let last = run(recent(&pipeline(), "stats", 1)).unwrap();
        assert_eq!(offsets(&last), [all.tail - 1]);
    }

    #[test]
    fn a_workload_with_too_many_copies_is_said_not_to_have_started() {
        let Err(ReadError::NotReady(why)) = run(recent(&held_closed("load", 3, 1), "load", 9))
        else {
            panic!("it was read");
        };
        assert!(
            why.starts_with("load never started: it asks for 3 copies"),
            "{why}"
        );
        assert!(!why.contains("opening the shard"), "{why}");
        // Felix's own words stay where they are all there is.
        let Err(ReadError::NotReady(why)) = run(recent(&held_closed("load", 3, 3), "load", 9))
        else {
            panic!("it was read");
        };
        assert!(why.contains("opening the shard"), "{why}");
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
    fn a_stream_with_everything_trimmed_is_not_an_empty_one() {
        let mut log = pipeline();
        let tail = run(recent(&log, "stats", 1)).unwrap().tail;
        log.floors.insert("wl.stats.out".to_string(), tail);
        let all = run(recent(&log, "stats", 100)).unwrap();
        assert_eq!((all.records.len(), all.from, all.trimmed), (0, tail, true));
    }

    #[test]
    fn a_record_not_committed_yet_hides_none_before_it() {
        let mut log = pipeline();
        log.commits.insert("wl.stats.out".to_string(), 1);
        let started = std::time::Instant::now();
        let all = run(recent(&log, "stats", 100)).unwrap();
        assert_eq!((offsets(&all), all.end), (vec![0], 1));
        assert!(all.tail > all.end);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_workload_just_started_has_written_nothing_and_an_unknown_one_is_an_error() {
        let mut log = pipeline();
        let nobody = |log: &MemLog| run(recent(log, "nobody", 10));
        assert_eq!(nobody(&log), Err(ReadError::Unassigned));
        log.cache.insert("nobody".into(), b"its spec".to_vec());
        let found = nobody(&log).unwrap();
        assert!(found.records.is_empty() && !found.trimmed);
        assert_eq!((found.from, found.end, found.tail), (0, 0, 0));
    }

    /// A broker that just came up says of a stream it was not given yet what
    /// it says of one that does not exist.
    #[test]
    fn a_workload_a_machine_has_run_is_not_said_to_have_written_nothing() {
        let mut log = pipeline();
        let unserved = |log: &MemLog, times| {
            log.unserved
                .borrow_mut()
                .insert("wl.stats.out".into(), times);
        };
        log.cache.insert("stats".into(), b"its spec".to_vec());
        let epoch = (EPOCHS.to_owned(), "stats".to_owned());
        log.caches.insert(epoch.clone(), encode_epoch(3));
        unserved(&log, 2);
        let found = run(recent(&log, "stats", 100));
        assert!(matches!(found, Err(ReadError::NotReady(_))), "{found:?}");
        // Served by the second time it is asked, it is read as ever.
        unserved(&log, 1);
        assert!(!run(recent(&log, "stats", 100)).unwrap().records.is_empty());

        // Nor when it cannot be told whether a machine has run it.
        log.caches.remove(&epoch);
        log.refused.push(EPOCHS.to_owned());
        unserved(&log, 2);
        let found = run(recent(&log, "stats", 100));
        assert!(matches!(found, Err(ReadError::Refused(_))), "{found:?}");
    }
}
