//! How many storage machines keep each of a program's streams, and whether the
//! cluster has that many.
//!
//! Felix opens a stream only once as many brokers hold it as it was made to
//! have copies. One made with more than there are stays closed, and all that
//! Felix says of it is that it is still being opened. A program with such
//! streams never starts.

use std::fmt;

use felixd_core::admission::{Decision, Outcome};
use felixd_core::spec::{SpecRecord, WorkloadSpec};
use felixd_core::{names, output};

use crate::cluster::Caches;
use crate::path::StreamRef;
use crate::walk::{Log, ReadError, read};

/// How many machines keep each stream, where there are enough: one can fail,
/// and nothing is lost and nothing waits.
pub const USUAL: u32 = 3;

/// The storage machines a cluster can keep its streams on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Machines {
    /// Those that are up and can take a copy now.
    pub up: u32,
    /// Those the connection's settings name, which is more than are up when
    /// one of them is down.
    pub named: u32,
}

impl Machines {
    /// How many copies to ask for when nobody says: [`USUAL`], or as many as
    /// there are machines. One that is down counts, as a stream keeps the
    /// number it was made with: a machine that is away for an hour must not
    /// leave it with fewer for good.
    pub fn usual(self) -> u32 {
        self.up.max(self.named).clamp(1, USUAL)
    }
}

/// More copies than there are machines for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Short {
    pub copies: u32,
    pub up: u32,
}

impl Short {
    /// Whether `copies` are too many for `machines`.
    pub fn of(copies: u32, machines: Machines) -> Option<Short> {
        let up = machines.up;
        (copies > up).then_some(Short { copies, up })
    }
}

impl fmt::Display for Short {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (copies, up) = (self.copies, self.up);
        let s = if up == 1 { "" } else { "s" };
        write!(
            f,
            "it asks for {copies} copies of its records, each on a storage machine of its own, and \
             {up} storage machine{s} can take one now"
        )
    }
}

/// How many copies workload `id` was accepted with, by the decision its spec
/// record names. `None` when there is none to go by: an operator wrote the
/// spec, or another namespace's admission decided it.
pub async fn asked<L: Log>(
    log: &L,
    id: &str,
    spec: &WorkloadSpec,
) -> Result<Option<u32>, ReadError> {
    let Some(at) = spec.record else {
        return Ok(None);
    };
    let record = one(log, &StreamRef::named(names::SPECS), at).await?;
    let record = record.and_then(|r| SpecRecord::decode(&r).ok());
    let Some(at) = record.filter(|r| r.id == id).and_then(|r| r.admitted) else {
        return Ok(None);
    };
    let decisions = StreamRef::named(&names::output_stream(names::ADMISSION));
    let Some(decided) = one(log, &decisions, at).await? else {
        return Ok(None);
    };
    let Ok(output::Record::Output(_, addressed)) = output::decode(&decided) else {
        return Ok(None);
    };
    let decision = Decision::decode(addressed.payload).ok();
    Ok(decision
        .filter(|d| d.id == id)
        .and_then(|d| match d.outcome {
            Outcome::Accepted {
                replication_factor, ..
            } => Some(replication_factor),
            _ => None,
        }))
}

/// Why no machine can start workload `id`, whose streams Felix does not serve,
/// when it is that they have too many copies. `None` when it is something
/// else, or what would tell could not be read.
pub async fn short<L: Log + Caches>(log: &L, id: &str, spec: &WorkloadSpec) -> Option<Short> {
    let copies = asked(log, id, spec).await.ok()??;
    Short::of(copies, log.storage_machines().await.ok()??)
}

/// [`short`] by the workload's id alone.
pub async fn short_of<L: Log + Caches>(log: &L, id: &str) -> Option<Short> {
    let spec = log.cache_get(names::WORKLOADS, id).await.ok()??;
    short(log, id, &WorkloadSpec::decode(&spec).ok()?).await
}

async fn one<L: Log>(
    log: &L,
    stream: &StreamRef,
    offset: u64,
) -> Result<Option<Vec<u8>>, ReadError> {
    let found = read(log, stream, offset, offset.saturating_add(1)).await?;
    let found = found.into_iter().find(|r| r.offset == offset);
    Ok(found.map(|r| r.payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{MemLog, held_closed, run};

    #[test]
    fn a_machine_that_is_down_counts_for_the_usual_number_and_not_for_a_start() {
        let usual = |up, named| Machines { up, named }.usual();
        assert_eq!([usual(1, 1), usual(2, 1), usual(5, 1)], [1, 2, 3]);
        assert_eq!([usual(2, 3), usual(0, 0)], [3, 1]);
        let of = |copies, up| Short::of(copies, Machines { up, named: 3 });
        assert_eq!(of(3, 3), None);
        assert_eq!(of(3, 2), Some(Short { copies: 3, up: 2 }));
    }

    #[test]
    fn a_program_with_more_copies_than_machines_says_so() {
        let log = held_closed("load", 3, 1);
        let short = run(short_of(&log, "load")).unwrap();
        assert_eq!(short, Short { copies: 3, up: 1 });
        let said = short.to_string();
        assert!(said.contains("3 copies"), "{said}");
        assert!(
            said.ends_with("1 storage machine can take one now"),
            "{said}"
        );
    }

    #[test]
    fn anything_else_is_not_said_to_be_the_copies() {
        // There are enough.
        assert_eq!(run(short_of(&held_closed("load", 3, 3), "load")), None);
        // The brokers do not say how many they are.
        let mut quiet = held_closed("load", 3, 1);
        quiet.machines = None;
        assert_eq!(run(short_of(&quiet, "load")), None);
        // Its decision is gone, or is another workload's.
        let mut gone = held_closed("load", 3, 1);
        gone.streams.remove("wl.admission.out");
        assert_eq!(run(short_of(&gone, "load")), None);
        let mut other = held_closed("other", 3, 1);
        let spec = other.cache.remove("other").unwrap();
        other.cache.insert("load".to_owned(), spec);
        assert_eq!(run(short_of(&other, "load")), None);
        assert_eq!(run(short_of(&MemLog::default(), "load")), None);
    }
}
