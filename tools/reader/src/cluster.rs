//! What a cluster runs, and where: the rows of `felixd ps`, read with the
//! read grants a viewer has. The states are felixd's own
//! ([`felixd_core::status`]).
//!
//! Every read is bounded, so a look costs the same however long the streams
//! are. What a bound leaves out is said to be unknown, never guessed.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use felixd_core::lease::Lease;
use felixd_core::node::NodeInfo;
use felixd_core::output::{self, OutputHeader};
use felixd_core::snapshot::{self, SnapshotHeader};
use felixd_core::spec::WorkloadSpec;
use felixd_core::status::{self, Found, State};
use felixd_core::{merge, names};
use futures_util::future::{join_all, try_join, try_join_all};
use futures_util::{StreamExt, stream};
use tokio::time::{Instant, timeout};

use crate::copies::{self, Machines, Short};
use crate::expect::{self, Expected, Last};
use crate::formats::{outputs_read, workloads_value};
use crate::path::{StreamRef, valid_id};
use crate::walk::{Log, ReadError, Rec, known_tail, read};

/// Workloads read at the same time. A look at 5,000 of them asks some 15,000
/// questions, and has to end well before the next is due on a slow link too.
const AT_ONCE: usize = 64;
/// The largest record kept from one look to the next.
const KEPT_BYTES: usize = 4096;
/// How long one workload's streams may take, so that one whose brokers are
/// away does not hold up the others.
const ROW_WITHIN: Duration = Duration::from_secs(5);
/// How long the last data on an input may take. Less than a row's time, so the
/// row is there without it.
const EXPECTED_WITHIN: Duration = Duration::from_secs(2);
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

    /// The storage machines there are, or `None` when the brokers do not say.
    async fn storage_machines(&self) -> Result<Option<Machines>, ReadError> {
        Ok(None)
    }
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

    async fn storage_machines(&self) -> Result<Option<Machines>, ReadError> {
        (**self).storage_machines().await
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
    /// Felix keeps its streams closed, as there are too few storage machines
    /// for the copies it asks for. It never started.
    Short(Box<TooFew>),
}

/// A workload that is [`Unread::Short`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TooFew {
    pub short: Short,
    /// What it would run, as the `workloads` cache holds it.
    pub spec: WorkloadSpec,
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
    /// The output it reads of each input that it does not read `out` of.
    pub reads_output: BTreeMap<String, String>,
    /// The output stream's next offset.
    pub outputs: u64,
    /// Its last output, rejection or request there, if a look finds it. The
    /// very last record can be a claim or a mark of felixd's.
    pub last_written: Option<u64>,
    /// When the last record there was written, in microseconds since 1970.
    pub last_micros: Option<u64>,
    /// Input records it has not taken yet, over all its inputs. `None` when
    /// nothing within the bounds of a look shows how far it is, or a stream it
    /// takes them from is gone.
    pub behind: Option<Behind>,
    /// The inputs that data is expected on, and the last of it. None are read
    /// for a stopped workload.
    pub expected: Vec<Expected>,
}

/// How many input records a workload has not taken. One that writes nothing
/// for an input leaves no mark of having read it until its next snapshot, so
/// this is a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Behind {
    pub at_least: u64,
    pub at_most: u64,
}

/// What one look leaves for the next. Records are never rewritten, so the last
/// output is read again only when its stream has moved. So is a snapshot, which
/// can hold a workload's whole state.
#[derive(Debug, Default)]
pub struct Memory {
    /// By output stream, the offset it ended at then.
    ends: RefCell<HashMap<String, (u64, End)>>,
    snapshots: RefCell<HashMap<String, (u64, Option<SnapshotHeader>)>>,
    /// The streams a look found records on.
    written: RefCell<HashSet<String>>,
    /// By stream that data is expected on, the offset it ended at then.
    arrived: RefCell<HashMap<String, (u64, Arrived)>>,
    /// When the spec at an offset of `sys.specs` was recorded.
    recorded: RefCell<HashMap<u64, u64>>,
}

/// The last data a look found on an input.
#[derive(Clone, Debug)]
struct Arrived {
    last: Last,
    /// When a look found that it had moved on.
    moved: Option<Instant>,
}

/// What the end of an output stream says.
#[derive(Clone, Debug, Default)]
struct End {
    /// The last record, and when it was written.
    last: Option<(Vec<u8>, u64)>,
    /// The last output, rejection or request, and when it was written.
    written: Option<(u64, OutputHeader, u64)>,
}

/// Reads the cluster once. Pass the same `memory` each time.
pub async fn look<L: Log + Caches>(log: &L, memory: &Memory) -> Result<Look, ReadError> {
    let specs = log.entries(names::WORKLOADS).await?;
    let raw_leases = log.entries(names::LEASES).await?;
    let leases = decoded(&raw_leases);
    let rows = specs.iter().map(|(id, spec)| {
        let lease = leases.get(id.as_str()).cloned();
        let step = raw_leases.get(id.as_str()).and_then(|b| lease_step(b));
        row(log, memory, id, spec, lease, step)
    });
    // Listed after the leases, so a node that starts meanwhile and claims one
    // is not a holder without an entry.
    let nodes = nodes(log, &leases).await;
    Ok(Look {
        workloads: stream::iter(rows).buffered(AT_ONCE).collect().await,
        nodes,
    })
}

/// One workload, as [`look`] reads each. `None` when there is none of that id.
pub async fn one<L: Log + Caches>(
    log: &L,
    memory: &Memory,
    id: &str,
) -> Result<Option<Workload>, ReadError> {
    let Some(spec) = log.cache_get(names::WORKLOADS, id).await? else {
        return Ok(None);
    };
    let raw = log.cache_get(names::LEASES, id).await?;
    let step = raw.as_deref().and_then(lease_step);
    let lease = raw.map(|v| Lease::decode(&v).map_err(|e| e.to_string()));
    Ok(Some(row(log, memory, id, &spec, lease, step).await))
}

async fn row<L: Log + Caches>(
    log: &L,
    memory: &Memory,
    id: &str,
    spec: &[u8],
    lease: Option<Result<Lease, String>>,
    lease_step: Option<u64>,
) -> Workload {
    let holder = lease.transpose();
    let found = match &holder {
        Err(why) => Err(Unread::Records(format!("its lease: {why}"))),
        Ok(held) => {
            let read = standing(log, memory, id, spec, held.as_ref(), lease_step);
            let found = timeout(ROW_WITHIN, read).await.unwrap_or_else(|_| {
                let within = ROW_WITHIN.as_secs();
                let why = format!("no answer within {within} seconds");
                Err(Unread::Read(ReadError::NotReady(why)))
            });
            match found {
                Err(Unread::Read(ReadError::NotReady(why))) => {
                    Err(unserved(log, id, spec, why).await)
                }
                found => found,
            }
        }
    };
    Workload {
        id: id.to_owned(),
        system: names::is_system(id),
        holder,
        found,
    }
}

/// Why workload `id`'s streams are not served: too few storage machines for
/// its copies when it is that, and else `why`, as Felix said it.
async fn unserved<L: Log + Caches>(log: &L, id: &str, spec: &[u8], why: String) -> Unread {
    let not_ready = Unread::Read(ReadError::NotReady(why));
    let Ok(spec) = workloads_value(spec) else {
        return not_ready;
    };
    let short = timeout(ROW_WITHIN, copies::short(log, id, &spec)).await;
    match short {
        Ok(Some(short)) => Unread::Short(Box::new(TooFew { short, spec })),
        _ => not_ready,
    }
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
    let mut held: HashMap<&str, usize> = HashMap::new();
    for lease in leases.values().flatten() {
        let count = held.entry(lease.owner.as_str()).or_default();
        *count = count.saturating_add(1);
    }
    let node = |(id, value): (String, Vec<u8>)| {
        let node = Node {
            info: NodeInfo::decode(&value).map_err(|e| e.to_string()),
            draining: drains.contains_key(&id),
            leases: held.get(id.as_str()).copied().unwrap_or(0),
        };
        (id, node)
    };
    Ok(entries.into_iter().map(node).collect())
}

/// Optional next processed input step carried on felixd lease renewal
/// heartbeats (`{"format":1,"value":{"owner":...,"epoch":...,"step":N}}`).
fn lease_step(bytes: &[u8]) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    v.pointer("/value/step")
        .or_else(|| v.get("step"))
        .and_then(serde_json::Value::as_u64)
}

async fn standing<L: Log + Caches>(
    log: &L,
    memory: &Memory,
    id: &str,
    spec: &[u8],
    lease: Option<&Lease>,
    lease_step: Option<u64>,
) -> Result<Standing, Unread> {
    if !valid_id(id) {
        return Err(Unread::Records("its id is not a workload id".to_owned()));
    }
    let reads_output = outputs_read(spec);
    let spec = workloads_value(spec).map_err(|e| Unread::Records(format!("its spec: {e}")))?;
    let made = seen(log, memory, &spec.output).await?;
    let outputs = made.unwrap_or(0);
    let End { last, written } = end(log, memory, &spec.output, outputs).await?;
    let (last, last_micros) = last.unzip();
    let spec_version = match &last {
        // Only a failure record names a version.
        Some(record) if status::failure_version(record).is_some() => {
            log.version(names::WORKLOADS, id).await?
        }
        _ => None,
    };
    let (last_written, written) = written.map(|(at, header, _)| (at, header)).unzip();
    let behind = match behind(log, memory, id, &spec, lease, lease_step, made, written).await {
        // A stream it was seen to use, and Felix says there is none. An input
        // can be deleted, and the rest of the row still holds.
        Err(Unread::Read(ReadError::Unassigned)) => None,
        behind => behind?,
    };
    let state = status::state(Found {
        spec: &spec,
        lease,
        last_record: last.as_deref(),
        spec_version,
    });
    let expected = match state {
        State::Stopped | State::Removed => Vec::new(),
        _ => expected(log, memory, &spec).await,
    };
    Ok(Standing {
        state,
        outputs,
        last_written,
        last_micros,
        behind,
        expected,
        spec,
        reads_output,
    })
}

/// The inputs that data is expected on. One that can't be read says so, and
/// the rest of the row still holds.
async fn expected<L: Log>(log: &L, memory: &Memory, spec: &WorkloadSpec) -> Vec<Expected> {
    let paces = expect::paces(spec).into_iter();
    let inputs = paces.filter_map(|(input, pace)| {
        let stream = spec.inputs.get(input.checked_sub(1)?)?;
        Some((input, pace, stream))
    });
    let read = inputs.map(async |(input, pace, stream)| {
        let within = EXPECTED_WITHIN;
        let last = async {
            let found = arrived(log, memory, stream).await?;
            Ok(match found.last {
                Last::Never { .. } => {
                    let since = recorded(log, memory, spec).await;
                    (Last::Never { since }, None)
                }
                last => (last, found.moved),
            })
        };
        let late = |_| {
            let why = format!("no answer within {} seconds", within.as_secs());
            Err(ReadError::NotReady(why))
        };
        let (last, moved) = timeout(within, last)
            .await
            .unwrap_or_else(late)
            .unwrap_or_else(|error| (Last::Unread(error), None));
        Expected {
            input,
            stream: stream.clone(),
            pace,
            last,
            seen_ago: moved.map(|at| u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX)),
        }
    });
    join_all(read).await
}

/// The last data on `stream`.
async fn arrived<L: Log>(log: &L, memory: &Memory, stream: &str) -> Result<Arrived, ReadError> {
    let tail = seen(log, memory, stream).await?.unwrap_or(0);
    let known = memory.arrived.borrow().get(stream).cloned();
    if let Some((_, known)) = known.as_ref().filter(|(at, _)| *at == tail) {
        return Ok(known.clone());
    }
    let last = match tail {
        0 => Last::Never { since: None },
        _ if names::output_of(stream).is_some() => {
            match end(log, memory, stream, tail).await?.written {
                Some((offset, _, micros)) => Last::At { offset, micros },
                // All there ever was is felixd's own.
                None if tail <= LOOK_BACK => Last::Never { since: None },
                None => Last::Hidden,
            }
        }
        _ => {
            let from = tail.saturating_sub(1);
            let (from, records) = held_from(log, stream, from, tail).await?;
            match records.last() {
                Some(record) => Last::At {
                    offset: record.offset,
                    micros: record.timestamp_micros,
                },
                None if from >= tail => Last::LetGo,
                None => {
                    let why = "its last record is not served yet".to_owned();
                    return Err(ReadError::NotReady(why));
                }
            }
        }
    };
    // A claim on another workload's output moves the stream on, and not its data.
    let moved = known.and_then(|(_, before)| match before.last == last {
        true => before.moved,
        false => Some(Instant::now()),
    });
    let arrived = Arrived { last, moved };
    let mut all = memory.arrived.borrow_mut();
    all.insert(stream.to_owned(), (tail, arrived.clone()));
    Ok(arrived)
}

/// When the workload's spec was recorded, if that can be read.
async fn recorded<L: Log>(log: &L, memory: &Memory, spec: &WorkloadSpec) -> Option<u64> {
    let at = spec.record?;
    let known = memory.recorded.borrow().get(&at).copied();
    if known.is_some() {
        return known;
    }
    let records = held(log, names::SPECS, at, at.saturating_add(1))
        .await
        .ok()?;
    let micros = records.first()?.timestamp_micros;
    memory.recorded.borrow_mut().insert(at, micros);
    Some(micros)
}

#[allow(clippy::too_many_arguments)]
async fn behind<L: Log>(
    log: &L,
    memory: &Memory,
    id: &str,
    spec: &WorkloadSpec,
    lease: Option<&Lease>,
    lease_step: Option<u64>,
    made: Option<u64>,
    written: Option<OutputHeader>,
) -> Result<Option<Behind>, Unread> {
    // A machine has it, so it may have written there, and a broker that just
    // came up may know no such stream.
    if lease.is_some() && made.is_none() {
        return Ok(None);
    }
    let outputs = made.unwrap_or(0);
    // A node claims a workload on its output stream before it takes a
    // snapshot, so with no such stream there is none. Asking for a stream that
    // does not exist takes a second or more, and a row has ROW_WITHIN.
    let (snaps, taken) = match made {
        Some(_) => snapshot(log, memory, id).await?,
        None => (0, None),
    };
    // With none on a stream it starts at the first input, unless the bound
    // hid one (and no lease heartbeat step is present).
    if lease_step.is_none()
        && ((written.is_none() && outputs > LOOK_BACK) || (taken.is_none() && snaps > LOOK_BACK))
    {
        return Ok(None);
    }
    let next = status::next_step(written, taken).max(lease_step.unwrap_or(0));
    // It may have read on since, to the very end: a snapshot that is due is
    // not always written. Not when nothing ran it yet.
    let ran = outputs > 0 || snaps > 0 || lease_step.is_some();
    let range = |left: u64| Behind {
        at_least: if ran { 0 } else { left },
        at_most: left,
    };
    let sources = spec.sources();
    if let ([only], false) = (sources.as_slice(), spec.merged()) {
        let tail = used(seen(log, memory, only).await?, next)?;
        return Ok(Some(range(tail.saturating_sub(next))));
    }
    // Its steps are entries of its merge log, which says what was taken from
    // each input. The entries it has not stepped through are left to do too.
    let merged = names::merge_stream(id);
    let tails = try_join_all(sources.iter().map(|input| seen(log, memory, input)));
    let (steps, tails) = try_join(seen(log, memory, &merged), tails).await?;
    let steps = used(steps, next)?;
    let recent = held(log, &merged, steps.saturating_sub(1), steps).await?;
    let unread = |e: String| Unread::Records(format!("its merge log: {e}"));
    let last = recent.last().map(|r| merge::decode(&r.payload));
    let last = last.transpose().map_err(|e| unread(e.to_string()))?;
    let cursor = merge::cursor(last.as_ref(), sources.len()).map_err(|e| unread(e.to_string()))?;
    let mut left = range(steps.saturating_sub(next));
    for (tail, next) in tails.into_iter().zip(cursor) {
        let unmerged = used(tail, next)?.saturating_sub(next);
        left.at_least = left.at_least.saturating_add(unmerged);
        left.at_most = left.at_most.saturating_add(unmerged);
    }
    Ok(Some(left))
}

/// Where a stream ends of which a workload has taken every offset below
/// `next`. If it took any, the stream is or was there, and an answer that it is
/// not says nothing about how far behind the workload is.
fn used(tail: Option<u64>, next: u64) -> Result<u64, ReadError> {
    match tail {
        Some(tail) => Ok(tail),
        None if next > 0 => Err(ReadError::Unassigned),
        None => Ok(0),
    }
}

/// The end of output stream `name`, whose next offset is `tail`.
async fn end<L: Log>(log: &L, memory: &Memory, name: &str, tail: u64) -> Result<End, ReadError> {
    let known = memory.ends.borrow().get(name).cloned();
    if let Some((_, end)) = known.filter(|(at, _)| *at == tail) {
        return Ok(end);
    }
    let recent = held(log, name, tail.saturating_sub(1), tail).await?;
    let written = |r: &Rec| written(&r.payload).map(|h| (r.offset, h, r.timestamp_micros));
    // The last record is nearly always it.
    let found = match recent.last().and_then(written) {
        Some(found) => Some(found),
        None => {
            let from = tail.saturating_sub(LOOK_BACK);
            let before = held(log, name, from, tail.saturating_sub(1)).await?;
            before.iter().rev().find_map(written)
        }
    };
    let end = End {
        last: recent
            .last()
            .map(|r| (r.payload.clone(), r.timestamp_micros)),
        written: found,
    };
    // A record that was counted and not served may still come.
    let small = |(payload, _): &(Vec<u8>, u64)| payload.len() <= KEPT_BYTES;
    if end.last.as_ref().is_some_and(small) {
        let mut ends = memory.ends.borrow_mut();
        ends.insert(name.to_owned(), (tail, end.clone()));
    }
    Ok(end)
}

/// The snapshot stream's next offset and its latest snapshot.
async fn snapshot<L: Log>(
    log: &L,
    memory: &Memory,
    id: &str,
) -> Result<(u64, Option<SnapshotHeader>), ReadError> {
    let stream = names::snapshot_stream(id);
    let tail = seen(log, memory, &stream).await?.unwrap_or(0);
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

pub(crate) fn written(record: &[u8]) -> Option<OutputHeader> {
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

/// Where stream `name` ends, or `None` when nobody made it yet, as for a
/// workload that was just started. Asked once, as the next look asks again. A
/// stream an earlier look found records on is not one that does not exist,
/// whatever a broker that just came up says of it.
async fn seen<L: Log>(log: &L, memory: &Memory, name: &str) -> Result<Option<u64>, ReadError> {
    match log.tail(&StreamRef::named(name)).await {
        Ok(tail) => {
            if tail > 0 {
                memory.written.borrow_mut().insert(name.to_owned());
            }
            Ok(Some(tail))
        }
        Err(ReadError::NoStream) => Ok(None),
        Err(ReadError::Unassigned) if !memory.written.borrow().contains(name) => Ok(None),
        Err(e) => Err(e),
    }
}

/// A stream's next offset and its last records, up to `back` of them. A stream
/// nobody wrote yet has none.
pub(crate) async fn end_of<L: Log>(
    log: &L,
    name: &str,
    back: u64,
) -> Result<(u64, Vec<Rec>), ReadError> {
    let (tail, _, records) = end_from(log, name, back).await?;
    Ok((tail, records))
}

/// As [`end_of`], with the offset the read began at between the two: later
/// than asked for when Felix no longer holds that far back.
pub(crate) async fn end_from<L: Log>(
    log: &L,
    name: &str,
    back: u64,
) -> Result<(u64, u64, Vec<Rec>), ReadError> {
    let stream = StreamRef::named(name);
    let tail = known_tail(log, &stream).await?.unwrap_or(0);
    let (from, records) = held_from(log, name, tail.saturating_sub(back), tail).await?;
    Ok((tail, from, records))
}

/// The records at `from..end` that Felix still holds.
async fn held<L: Log>(log: &L, name: &str, from: u64, end: u64) -> Result<Vec<Rec>, ReadError> {
    Ok(held_from(log, name, from, end).await?.1)
}

/// [`held`], and the first offset it read, which is `end` when a trim took all.
async fn held_from<L: Log>(
    log: &L,
    name: &str,
    from: u64,
    end: u64,
) -> Result<(u64, Vec<Rec>), ReadError> {
    if from >= end {
        return Ok((from, Vec::new()));
    }
    let stream = StreamRef::named(name);
    match read(log, &stream, from, end).await {
        // A trim took part of it. What is left is what there is.
        Err(ReadError::Trimmed { oldest }) if oldest >= end => Ok((end, Vec::new())),
        Err(ReadError::Trimmed { oldest }) if oldest > from => {
            Ok((oldest, read(log, &stream, oldest, end).await?))
        }
        found => Ok((from, found?)),
    }
}

#[cfg(test)]
mod tests;
