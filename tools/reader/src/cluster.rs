//! What a cluster runs, and where: the rows of `felixd ps`, read with the
//! read grants a viewer has. The states are felixd's own
//! ([`felixd_core::status`]).
//!
//! Every read is bounded, so a look costs the same however long the streams
//! are. What a bound leaves out is said to be unknown, never guessed.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use felixd_core::lease::Lease;
use felixd_core::node::NodeInfo;
use felixd_core::output::{self, OutputHeader};
use felixd_core::snapshot::{self, SnapshotHeader};
use felixd_core::spec::WorkloadSpec;
use felixd_core::status::{self, Found, State};
use felixd_core::{merge, names};
use futures_util::{StreamExt, stream};
use tokio::time::timeout;

use crate::formats::workloads_value;
use crate::path::{StreamRef, valid_id};
use crate::walk::{Log, ReadError, Rec, read};

/// Workloads read at the same time.
const AT_ONCE: usize = 8;
/// How long one workload's streams may take, so that one whose brokers are
/// away does not hold up the others.
const ROW_WITHIN: Duration = Duration::from_secs(5);
/// How many records back from a stream's tail a look goes for the last output
/// or snapshot. Claims, trims and notes come after those.
const LOOK_BACK: u64 = 16;

/// The caches a look lists. As [`Log`], it has no method that writes.
#[allow(async_fn_in_trait)] // As `Log`.
pub trait Caches {
    /// Every live entry, by key. None when felixd made no such cache.
    async fn entries(&self, cache: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError>;

    /// The version of a key's value, which a failure record names.
    async fn version(&self, cache: &str, key: &str) -> Result<Option<u64>, ReadError>;
}

/// A borrowed reader reads as the one it borrows, so one reader can stand in
/// for two namespaces' where they are the same.
impl<T: Caches> Caches for &T {
    async fn entries(&self, cache: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
        (**self).entries(cache).await
    }

    async fn version(&self, cache: &str, key: &str) -> Result<Option<u64>, ReadError> {
        (**self).version(cache, key).await
    }
}

/// A cluster as one look found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Look {
    /// By id.
    pub workloads: Vec<Workload>,
    /// The nodes that keep their entry in `nodes`, by id. The entry goes away
    /// when a node stops renewing it. A token may read the workloads and not
    /// these.
    pub nodes: Result<BTreeMap<String, Node>, ReadError>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// What it says of itself, or why this build cannot read that.
    pub info: Result<NodeInfo, String>,
    /// It is marked in `drains`.
    pub draining: bool,
    /// How many live leases name it.
    pub leases: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workload {
    pub id: String,
    /// One of felixd's own, as admission.
    pub system: bool,
    /// Who holds the lease, if anyone does, or why this build cannot read it.
    pub holder: Result<Option<Lease>, String>,
    /// What its streams say, or why they could not be read.
    pub found: Result<Standing, Unread>,
}

/// Why a workload's row has no state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unread {
    /// The records are there, and this build cannot read them.
    Records(String),
    /// Felix did not serve them.
    Read(ReadError),
}

impl From<ReadError> for Unread {
    fn from(error: ReadError) -> Self {
        Unread::Read(error)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    pub state: State,
    /// What it runs, as the `workloads` cache holds it.
    pub spec: WorkloadSpec,
    /// The output stream's next offset.
    pub outputs: u64,
    /// Its last output, rejection or request there, if a look finds it. The
    /// very last record can be a claim or a mark of felixd's.
    pub last_written: Option<u64>,
    /// When the last record there was written, in microseconds since 1970.
    pub last_micros: Option<u64>,
    /// Input records it has not taken yet, over all its inputs. `None` when
    /// nothing within the bounds of a look shows how far it is.
    pub behind: Option<Behind>,
}

/// How many input records a workload has not taken. One that writes nothing
/// for an input leaves no mark of having read it until its next snapshot, so
/// this is a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Behind {
    pub at_least: u64,
    pub at_most: u64,
}

/// What one look leaves for the next. A snapshot can hold a workload's whole
/// state, so it is read again only when its stream has moved.
#[derive(Debug, Default)]
pub struct Memory {
    snapshots: RefCell<HashMap<String, (u64, Option<SnapshotHeader>)>>,
}

/// Reads the cluster once. Pass the same `memory` each time.
pub async fn look<L: Log + Caches>(log: &L, memory: &Memory) -> Result<Look, ReadError> {
    let specs = log.entries(names::WORKLOADS).await?;
    let leases = log.entries(names::LEASES).await?;
    let leases = decoded(&leases);
    let rows = specs.iter().map(|(id, spec)| {
        let lease = leases.get(id.as_str());
        async move {
            let holder = lease.cloned().transpose();
            let found = match &holder {
                Err(why) => Err(Unread::Records(format!("its lease: {why}"))),
                Ok(held) => {
                    let read = standing(log, memory, id, spec, held.as_ref());
                    timeout(ROW_WITHIN, read).await.unwrap_or_else(|_| {
                        let within = ROW_WITHIN.as_secs();
                        let why = format!("no answer within {within} seconds");
                        Err(Unread::Read(ReadError::NotReady(why)))
                    })
                }
            };
            Workload {
                id: id.clone(),
                system: names::is_system(id),
                holder,
                found,
            }
        }
    });
    // Listed after the leases, so a node that starts meanwhile and claims one
    // is not a holder without an entry.
    let nodes = nodes(log, &leases).await;
    Ok(Look {
        workloads: stream::iter(rows).buffered(AT_ONCE).collect().await,
        nodes,
    })
}

/// The machines alone, as [`look`] lists them: the `nodes` cache, each with
/// its mark in `drains` and the live leases that name it. fx's `/node` paths
/// read them here, so `fx ls /node` and mission control's machines are the
/// same records (#505).
pub async fn machines<L: Caches>(log: &L) -> Result<BTreeMap<String, Node>, ReadError> {
    let leases = log.entries(names::LEASES).await?;
    nodes(log, &decoded(&leases)).await
}

/// The `leases` cache's values, decoded, by workload id.
fn decoded(leases: &BTreeMap<String, Vec<u8>>) -> BTreeMap<&str, Result<Lease, String>> {
    leases
        .iter()
        .map(|(id, v)| (id.as_str(), Lease::decode(v).map_err(|e| e.to_string())))
        .collect()
}

async fn nodes<L: Caches>(
    log: &L,
    leases: &BTreeMap<&str, Result<Lease, String>>,
) -> Result<BTreeMap<String, Node>, ReadError> {
    let entries = log.entries(names::NODES).await?;
    let drains = log.entries(names::DRAINS).await?;
    let node = |(id, value): (String, Vec<u8>)| {
        let owned = |l: &&Result<Lease, String>| l.as_ref().is_ok_and(|l| l.owner == id);
        let node = Node {
            info: NodeInfo::decode(&value).map_err(|e| e.to_string()),
            draining: drains.contains_key(&id),
            leases: leases.values().filter(owned).count(),
        };
        (id, node)
    };
    Ok(entries.into_iter().map(node).collect())
}

async fn standing<L: Log + Caches>(
    log: &L,
    memory: &Memory,
    id: &str,
    spec: &[u8],
    lease: Option<&Lease>,
) -> Result<Standing, Unread> {
    if !valid_id(id) {
        return Err(Unread::Records("its id is not a workload id".to_owned()));
    }
    let spec = workloads_value(spec).map_err(|e| Unread::Records(format!("its spec: {e}")))?;
    let (outputs, recent) = end_of(log, &spec.output, 1).await?;
    let last = recent.last();
    let spec_version = match last {
        // Only a failure record names a version.
        Some(r) if status::failure_version(&r.payload).is_some() => {
            log.version(names::WORKLOADS, id).await?
        }
        _ => None,
    };
    let written = last_of(log, &spec.output, outputs, |r| {
        written(&r.payload).map(|header| (r.offset, header))
    })
    .await?;
    let (last_written, written) = written.unzip();
    Ok(Standing {
        state: status::state(Found {
            spec: &spec,
            lease,
            last_record: last.map(|r| r.payload.as_slice()),
            spec_version,
        }),
        outputs,
        last_written,
        last_micros: last.map(|r| r.timestamp_micros),
        behind: behind(log, memory, id, &spec, outputs, written).await?,
        spec,
    })
}

async fn behind<L: Log>(
    log: &L,
    memory: &Memory,
    id: &str,
    spec: &WorkloadSpec,
    outputs: u64,
    written: Option<OutputHeader>,
) -> Result<Option<Behind>, Unread> {
    let (snaps, taken) = snapshot(log, memory, id).await?;
    // With none on a stream it starts at the first input, unless the bound
    // hid one.
    if (written.is_none() && outputs > LOOK_BACK) || (taken.is_none() && snaps > LOOK_BACK) {
        return Ok(None);
    }
    let next = status::next_step(written, taken);
    // It may have read on since, to the very end: a snapshot that is due is
    // not always written. Not when nothing ran it yet.
    let ran = outputs > 0 || snaps > 0;
    let range = |left: u64| Behind {
        at_least: if ran { 0 } else { left },
        at_most: left,
    };
    let sources = spec.sources();
    if let ([only], false) = (sources.as_slice(), spec.merged()) {
        let (tail, _) = end_of(log, only, 0).await?;
        return Ok(Some(range(tail.saturating_sub(next))));
    }
    // Its steps are entries of its merge log, which says what was taken from
    // each input. The entries it has not stepped through are left to do too.
    let (steps, recent) = end_of(log, &names::merge_stream(id), 1).await?;
    let unread = |e: String| Unread::Records(format!("its merge log: {e}"));
    let last = recent.last().map(|r| merge::decode(&r.payload));
    let last = last.transpose().map_err(|e| unread(e.to_string()))?;
    let cursor = merge::cursor(last.as_ref(), sources.len()).map_err(|e| unread(e.to_string()))?;
    let mut left = range(steps.saturating_sub(next));
    for (input, next) in sources.iter().zip(cursor) {
        let (tail, _) = end_of(log, input, 0).await?;
        let unmerged = tail.saturating_sub(next);
        left.at_least = left.at_least.saturating_add(unmerged);
        left.at_most = left.at_most.saturating_add(unmerged);
    }
    Ok(Some(left))
}

/// The snapshot stream's next offset and its latest snapshot.
async fn snapshot<L: Log>(
    log: &L,
    memory: &Memory,
    id: &str,
) -> Result<(u64, Option<SnapshotHeader>), ReadError> {
    let stream = names::snapshot_stream(id);
    let (tail, _) = end_of(log, &stream, 0).await?;
    let known = memory.snapshots.borrow().get(id).copied();
    if let Some((_, taken)) = known.filter(|(at, _)| *at == tail) {
        return Ok((tail, taken));
    }
    let found = last_of(log, &stream, tail, |r| taken(&r.payload)).await?;
    let mut snapshots = memory.snapshots.borrow_mut();
    snapshots.insert(id.to_owned(), (tail, found));
    Ok((tail, found))
}

/// What `pick` finds in the last record it knows below `tail`, within
/// [`LOOK_BACK`]. It is nearly always in the very last, so that is read alone
/// first.
async fn last_of<L: Log, T>(
    log: &L,
    name: &str,
    tail: u64,
    pick: impl Fn(&Rec) -> Option<T>,
) -> Result<Option<T>, ReadError> {
    let last = tail.saturating_sub(1);
    for (from, end) in [(last, tail), (tail.saturating_sub(LOOK_BACK), last)] {
        let records = held(log, name, from, end).await?;
        if let Some(found) = records.iter().rev().find_map(&pick) {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

fn written(record: &[u8]) -> Option<OutputHeader> {
    match output::decode(record).ok()? {
        output::Record::Output(w, _)
        | output::Record::Rejection(w, _)
        | output::Record::Request(w, _) => Some(w.header),
        _ => None,
    }
}

fn taken(record: &[u8]) -> Option<SnapshotHeader> {
    match snapshot::decode(record).ok()? {
        snapshot::Record::Whole(taken, _) => Some(taken.header),
        snapshot::Record::Manifest(manifest) => Some(manifest.taken.header),
        _ => None,
    }
}

/// A stream's next offset and its last records, up to `back` of them. A stream
/// nobody wrote yet has none.
pub(crate) async fn end_of<L: Log>(
    log: &L,
    name: &str,
    back: u64,
) -> Result<(u64, Vec<Rec>), ReadError> {
    let stream = StreamRef::named(name);
    let tail = match log.tail(&stream).await {
        Ok(tail) => tail,
        Err(ReadError::NoStream) => return Ok((0, Vec::new())),
        Err(e) => return Err(e),
    };
    let records = held(log, name, tail.saturating_sub(back), tail).await?;
    Ok((tail, records))
}

/// The records at `from..end` that Felix still holds.
async fn held<L: Log>(log: &L, name: &str, from: u64, end: u64) -> Result<Vec<Rec>, ReadError> {
    if from >= end {
        return Ok(Vec::new());
    }
    let stream = StreamRef::named(name);
    match read(log, &stream, from, end).await {
        // A trim took part of it. What is left is what there is.
        Err(ReadError::Trimmed { oldest }) if oldest >= end => Ok(Vec::new()),
        Err(ReadError::Trimmed { oldest }) if oldest > from => {
            read(log, &stream, oldest, end).await
        }
        found => found,
    }
}

#[cfg(test)]
mod tests;
