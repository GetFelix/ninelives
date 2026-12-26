//! `fx at`: a workload's state after an input, rebuilt as
//! `felixd replay --to` rebuilds it, by reading only (I1, I10, I11).
//!
//! The steps are felixd-agent's replay, ported to read through [`Log`]: the
//! spec lineage, where to stop, the nearest restorable snapshot, the modules
//! and their upgrades, and the inputs in feed order. Every format, every rule
//! that picks a snapshot or a stopping point, and the Wasm host are felixd's
//! own code from felixd-core and felixd-runtime, so a replay here cannot
//! drift from felixd's in how it reads or runs anything.

use std::collections::BTreeMap;
use std::ops::Range;

use anyhow::{Context, Result, anyhow, bail};
use felixd_core::guest_names::Given as Told;
use felixd_core::module::{self, Head};
use felixd_core::output::{self, DEFAULT_NAME};
use felixd_core::replay::{self, Initial, Start};
use felixd_core::response::{self, Response};
use felixd_core::snapshot::{self, Manifest, Record as SnapRecord, Taken};
use felixd_core::spec::{Limits, SpecRecord, WorkloadSpec};
use felixd_core::{merge, names, node};
use felixd_runtime::{Input, Runtime, Workload};

use ninelives_reader::by_call::Given;
use ninelives_reader::error::{Trimmed, failed, said};
use ninelives_reader::path::{BadPath, StreamRef, rfc3339_micros, valid_id};
use ninelives_reader::walk::{self, Log, ReadError, Rec};

/// The felixd release whose felixd-core and felixd-runtime fx links, by its
/// tag (Cargo.toml). A test checks it against Cargo.lock and against the
/// releases fx decodes records of.
pub(crate) const LINKED: &str = "0.2.0-preview.5";

/// Where a replay stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// The state after the input at this offset of the feed.
    Offset(u64),
    /// The state after every input appended before this time, in
    /// microseconds since the Unix epoch.
    Time(u64),
}

/// Parses the workload path `fx at` takes, `/proc/<id>`, to the id.
pub(crate) fn parse_workload(path: &str) -> Result<String, BadPath> {
    let Some(id) = path.strip_prefix("/proc/") else {
        return Err(BadPath(
            "fx at rebuilds a workload's state, so give /proc/<id>",
        ));
    };
    if !valid_id(id) {
        return Err(BadPath(
            "a workload id is 1 to 64 characters of a-z, 0-9 and '-'",
        ));
    }
    Ok(id.to_owned())
}

/// Parses where `fx at` stops: a decimal input offset, or an RFC 3339 time
/// such as `2026-10-24T14:02:00Z` or `2026-10-24T07:02:00.5-07:00`.
pub(crate) fn parse_position(text: &str) -> Result<Target, BadPath> {
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text
            .parse::<u64>()
            .map(Target::Offset)
            .map_err(|_| BadPath("the offset is too large"));
    }
    rfc3339_micros(text).map(Target::Time).ok_or(BadPath(
        "give an input offset, such as 41, or a time in RFC 3339, such as 2026-10-24T14:02:00Z",
    ))
}

/// How a replay runs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Options {
    pub(crate) target: Target,
    /// Start from the initial state, trusting no snapshot.
    pub(crate) from_start: bool,
    /// Inputs a replay may run, at most (I11).
    pub(crate) max_inputs: u64,
}

/// Records asked for in one read, as the walk asks.
pub(crate) const PAGE: u64 = 256;

/// Records read at a time looking for one record, as felixd does.
const LOOK_RECORDS: u64 = 16;

/// The state a replay rebuilt and how it got there.
#[derive(Debug)]
pub(crate) struct Replayed {
    pub(crate) id: String,
    /// The stream whose offsets number the steps: the one input, or the
    /// merge log.
    pub(crate) feed: String,
    /// Inputs below this offset are in the state.
    pub(crate) end: u64,
    /// The append time of the last record the replay read on the feed.
    pub(crate) last_time: Option<u64>,
    /// Where the state began.
    pub(crate) start: Start,
    /// Inputs run after the start.
    pub(crate) steps: u64,
    /// Each module that ran, from the step it took over at.
    pub(crate) modules: Vec<(u64, String)>,
    /// The settings and names the inputs ran under, from the first of them on,
    /// and from each input that changed them. One empty entry for a workload
    /// with neither.
    pub(crate) given: Vec<(u64, Told)>,
    /// The input of a provisional upgrade the replay went past. No node steps
    /// that input until the upgrade is settled, so none has held this state.
    pub(crate) provisional: Option<u64>,
    /// The inputs that ran under another determinism ABI than this build's,
    /// each with that ABI: the replay is not the exact one their owner ran.
    pub(crate) other_abis: Vec<(Range<u64>, String)>,
    /// What the workload's `inspect` returned.
    pub(crate) state: String,
}

/// Rebuilds workload `id` as `options` say.
pub(crate) async fn at<L: Log>(log: &L, id: &str, options: Options) -> Result<Replayed> {
    replayed(log, id, options)
        .await
        .map(|(replayed, _)| replayed)
}

/// [`at`], and the state the workload holds there, whole: the bytes of the
/// snapshot it would write, as its module lays them out.
pub(crate) async fn held<L: Log>(
    log: &L,
    id: &str,
    options: Options,
) -> Result<(Replayed, Vec<u8>)> {
    let (replayed, mut workload) = replayed(log, id, options).await?;
    let chunks = workload
        .snapshot()
        .map_err(|e| anyhow!("take {id}'s state: {e}"))?;
    Ok((replayed, chunks.concat()))
}

async fn replayed<L: Log>(log: &L, id: &str, options: Options) -> Result<(Replayed, Workload)> {
    let spec = open(log, id).await?;
    let mut feed = Feed::new(id, &spec);
    let input_tail = tail(log, &feed.stream).await?;
    let end = end_of(log, &feed.stream, options.target, input_tail).await?;
    let runtime = Runtime::new().map_err(|e| anyhow!("start the Wasm host: {e}"))?;
    let begun = start(log, &runtime, id, &spec, end, options.from_start).await?;
    let first = replay::first_input(begun.start.snapshot());
    let needed = end.saturating_sub(first);
    check_cap(needed, &begun.start, options.max_inputs)?;
    let Begun {
        mut workload,
        module,
        start,
        kept,
        mut upgrades,
    } = begun;
    // An upgrade from the start runs every step before it again.
    let needed = needed.saturating_add(upgrades.rebuilt_below(end));
    check_cap(needed, &start, options.max_inputs)?;
    let other_abis = spec.other_abis(first, end, &felixd_runtime::abi());
    let before = match options.target {
        Target::Offset(_) => None,
        Target::Time(micros) => Some(micros),
    };
    let taken = start.snapshot().map_or(0, |h| h.input_offset);
    let mut under = vec![Under {
        from: first,
        module,
        given: spec.given_at(taken),
    }];
    let ran = run_inputs(
        log,
        &mut feed,
        &mut workload,
        &mut upgrades,
        &mut under,
        first..end,
        before,
    )
    .await
    .map_err(|e| older_than_snapshots(e, &start, &kept, end.saturating_sub(1)))?;
    let state = workload.inspect().map_err(|e| anyhow!("inspect: {e}"))?;
    let replayed = Replayed {
        id: id.to_owned(),
        feed: feed.stream.name.clone(),
        end,
        last_time: ran.last_time,
        start,
        steps: ran.steps,
        given: given_of(&under),
        modules: under.into_iter().map(|u| (u.from, u.module)).collect(),
        provisional: upgrades.provisional,
        other_abis,
        state,
    };
    Ok((replayed, workload))
}

/// A module, and what it was given, that inputs ran under.
#[derive(Clone, Debug)]
struct Under {
    /// The step they took over at.
    from: u64,
    module: String,
    given: Told,
}

/// What `ran` was given, each from the first of the stretches that had it.
fn given_of(ran: &[Under]) -> Vec<(u64, Told)> {
    let mut found: Vec<(u64, Told)> = Vec::new();
    for under in ran {
        if found.last().is_none_or(|(_, last)| *last != under.given) {
            found.push((under.from, under.given.clone()));
        }
    }
    found
}

/// Refuses a replay that would run more inputs than asked for (I11).
pub(crate) fn check_cap(needed: u64, start: &Start, max: u64) -> Result<()> {
    if needed > max {
        bail!("this replay would run {needed} inputs from {start}, more than --max-inputs {max}");
    }
    Ok(())
}

/// As [`walk::served`]. A stream still refused after that is an error and never
/// taken to be empty, since a stream fx is not shown would give a state that
/// lacks its records.
pub(crate) async fn served<T, F, Fut>(stream: &StreamRef, call: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, ReadError>>,
{
    walk::served(call).await.map_err(|e| failed(stream, e))
}

/// The offset the next record of `stream` will have.
pub(crate) async fn tail<L: Log>(log: &L, stream: &StreamRef) -> Result<u64> {
    served(stream, || log.tail(stream)).await
}

/// The records at `from..end`, all of them.
pub(crate) async fn read_range<L: Log>(
    log: &L,
    stream: &StreamRef,
    from: u64,
    end: u64,
) -> Result<Vec<Rec>> {
    walk::read(log, stream, from, end)
        .await
        .map_err(|e| failed(stream, e))
}

/// The records at `from..end`; when Felix has trimmed below `end`, those from
/// the oldest it holds, and `true` to say nothing older is left. As felixd's
/// `read_back`.
async fn read_held<L: Log>(
    log: &L,
    stream: &StreamRef,
    from: u64,
    end: u64,
) -> Result<(Vec<Rec>, bool)> {
    match read_range(log, stream, from, end).await {
        Ok(records) => Ok((records, from == 0)),
        Err(error) => match error.downcast_ref::<Trimmed>().map(|t| t.oldest) {
            Some(oldest) if oldest > from => {
                if oldest >= end {
                    return Ok((Vec::new(), true));
                }
                Ok((read_range(log, stream, oldest, end).await?, true))
            }
            _ => Err(error),
        },
    }
}

/// The workload's spec as felixd's replay takes it: the module and inputs of
/// the spec its output stream was written under, the upgrades and skipped
/// inputs of the cached spec. Either is refused above the level fx reads.
pub(crate) async fn open<L: Log>(log: &L, id: &str) -> Result<WorkloadSpec> {
    let value = log
        .cache_get(names::WORKLOADS, id)
        .await
        .map_err(|e| anyhow!("read workloads/{id}: {e:?}"))?
        .with_context(|| format!("no workload {id} in the workloads cache"))?;
    let cached = WorkloadSpec::decode(&value)
        .map_err(|e| anyhow!("the workloads entry of {id} does not decode: {e}"))?;
    known(&cached, &format!("the workloads entry of {id}"))?;
    let upgrades = cached.upgrades.clone();
    let skips = cached.skips.clone();
    let mut spec = match written_record(log, id).await? {
        Some(offset) => read_spec(log, id, offset).await?,
        None => cached,
    };
    spec.upgrades = upgrades;
    spec.skips = skips;
    Ok(spec)
}

/// The spec record the workload's output stream was written under: the one
/// its first claim names, or a trim record carries for it.
async fn written_record<L: Log>(log: &L, id: &str) -> Result<Option<u64>> {
    let stream = StreamRef::named(&names::output_stream(id));
    let tail = tail(log, &stream).await?;
    let (first, cut) = first_held(log, &stream, 0, tail, ran_something).await?;
    let Some((offset, record)) = first else {
        return Ok(None);
    };
    let mut named = spec_named(&record).map_err(|e| anyhow!("{}:{offset}: {e}", stream.name))?;
    if named.is_none() && cut {
        let carrier = |record: &[u8]| spec_named(record).is_ok_and(|spec| spec.is_some());
        if let (Some((at, record)), _) = first_held(log, &stream, offset, tail, carrier).await? {
            named = spec_named(&record).map_err(|e| anyhow!("{}:{at}: {e}", stream.name))?;
        }
    }
    Ok(named)
}

fn spec_named(record: &[u8]) -> Result<Option<u64>, felixd_core::DecodeError> {
    Ok(output::decode(record)?.names_spec())
}

/// Anything but a needs-operator, degraded, host trap or divergence record,
/// judged by its header: those ran nothing.
fn ran_something(record: &[u8]) -> bool {
    output::needs_operator_spec_of(record).is_none()
        && output::degraded_spec_of(record).is_none()
        && output::host_trap_spec_of(record).is_none()
        && output::divergence_spec_of(record).is_none()
}

/// The first record at or after `from` that Felix holds and `wanted`
/// accepts, and whether history below it was trimmed.
async fn first_held<L: Log>(
    log: &L,
    stream: &StreamRef,
    from: u64,
    tail: u64,
    wanted: impl Fn(&[u8]) -> bool,
) -> Result<(Option<(u64, Vec<u8>)>, bool)> {
    let mut next = from;
    let mut cut = false;
    while next < tail {
        let end = tail.min(next.saturating_add(LOOK_RECORDS));
        let page = match walk::read(log, stream, next, end).await {
            Ok(page) => page,
            Err(ReadError::Trimmed { oldest }) if oldest > next => {
                next = oldest;
                cut = true;
                continue;
            }
            Err(error) => return Err(failed(stream, error)),
        };
        if let Some(found) = page.into_iter().find(|r| wanted(&r.payload)) {
            return Ok((Some((found.offset, found.payload)), cut));
        }
        next = end;
    }
    Ok((None, cut))
}

/// The spec in the `sys.specs` record at `offset`, which must be `id`'s and
/// of a level fx reads.
pub(crate) async fn read_spec<L: Log>(log: &L, id: &str, offset: u64) -> Result<WorkloadSpec> {
    let stream = StreamRef::named(names::SPECS);
    let at = format!("{}:{offset}", names::SPECS);
    let found = read_range(log, &stream, offset, offset.saturating_add(1))
        .await?
        .into_iter()
        .find(|r| r.offset == offset)
        .with_context(|| format!("no spec record at {at}"))?;
    let record =
        SpecRecord::decode(&found.payload).map_err(|e| anyhow!("the spec record at {at}: {e}"))?;
    if record.id != id {
        bail!("the spec record at {at} is workload {}'s", record.id);
    }
    if record.skipped {
        bail!("the record at {at} is a skip record, not a spec");
    }
    known(&record.spec, &format!("the spec record at {at}"))?;
    Ok(record.spec)
}

/// Refuses a spec above the record level the linked felixd-core reads. It
/// decodes, less the fields felixd added since, and one of those may change
/// how an input runs: the state would be wrong and look right.
fn known(spec: &WorkloadSpec, at: &str) -> Result<()> {
    if !spec.read_by(node::READS) {
        bail!(
            "{at} is at felixd's record level {}, and this fx reads up to level {}, so it can't \
             tell how that spec runs an input; use a newer fx",
            spec.reads,
            node::READS
        );
    }
    Ok(())
}

/// The step a replay to `to` stops below on `stream`, whose tail is
/// `input_tail`.
pub(crate) async fn end_of<L: Log>(
    log: &L,
    stream: &StreamRef,
    to: Target,
    input_tail: u64,
) -> Result<u64> {
    match to {
        Target::Offset(offset) => {
            if offset >= input_tail {
                bail!(
                    "input {offset} is not on {}: its next offset is {input_tail}",
                    stream.name
                );
            }
            Ok(offset.saturating_add(1))
        }
        Target::Time(micros) => {
            let first = served(stream, || log.offset_for_time(stream, micros)).await?;
            let end = replay::end_for_time(first, input_tail);
            check_time(log, stream, micros, end).await?;
            Ok(end)
        }
    }
}

/// Refuses `end` as the place of the time `micros` unless the last record
/// below it is held and older. Felix answers a time before the oldest record
/// it holds with that record, and one after its last committed record with
/// nothing, while the tail counts records not committed.
async fn check_time<L: Log>(log: &L, stream: &StreamRef, micros: u64, end: u64) -> Result<()> {
    let last = match last_below(log, stream, end).await {
        Ok(last) => last,
        Err(ReadError::Trimmed { oldest }) => bail!(
            "{} no longer holds records below offset {oldest}, so fx at cannot tell which of \
             them were appended before that time; give an input offset instead",
            stream.name
        ),
        Err(error) => return Err(failed(stream, error)),
    };
    match last {
        Some(last) => check_older(stream, &last, micros),
        None => Ok(()),
    }
}

/// Refuses a time when `record`, below the place Felix gave it, was not
/// appended before it. Append times fall where a leader's clock stepped back.
fn check_older(stream: &StreamRef, record: &Rec, micros: u64) -> Result<()> {
    if record.timestamp_micros >= micros {
        bail!(
            "record {} on {} was appended at {}, not before the time asked for, though Felix \
             places it before; give an input offset instead",
            record.offset,
            stream.name,
            crate::render::time(record.timestamp_micros)
        );
    }
    Ok(())
}

/// The last record of `stream` below `end`: some offsets hold none. `None`
/// when there is none from offset 0 on, and [`ReadError::Trimmed`] when
/// history was trimmed before one was found.
async fn last_below<L: Log>(
    log: &L,
    stream: &StreamRef,
    end: u64,
) -> Result<Option<Rec>, ReadError> {
    let mut end = end;
    while end > 0 {
        let from = end.saturating_sub(LOOK_RECORDS);
        let mut records = match walk::read(log, stream, from, end).await {
            Err(ReadError::Trimmed { oldest }) if oldest < end => {
                let held = walk::read(log, stream, oldest, end).await?;
                if held.is_empty() {
                    return Err(ReadError::Trimmed { oldest });
                }
                held
            }
            read => read?,
        };
        if let Some(last) = records.pop() {
            return Ok(Some(last));
        }
        end = from;
    }
    Ok(None)
}

/// A snapshot found on the snapshot stream or the archive.
#[derive(Clone, Debug)]
pub(crate) enum Snapshot {
    Whole(Taken, Vec<u8>),
    Chunked(Manifest),
}

impl Snapshot {
    pub(crate) fn taken(&self) -> Taken {
        match self {
            Snapshot::Whole(taken, _) => *taken,
            Snapshot::Chunked(manifest) => manifest.taken,
        }
    }
}

/// The snapshots in `records` that can be restored: every chunk a manifest
/// names is at or after the first record Felix still holds.
pub(crate) fn restorable(stream: &StreamRef, records: &[Rec]) -> Result<Vec<Snapshot>> {
    let first_held = records.first().map_or(0, |r| r.offset);
    let mut found = Vec::new();
    for record in records {
        let decoded = snapshot::decode(&record.payload)
            .map_err(|e| anyhow!("snapshot at {}:{}: {e}", stream.name, record.offset))?;
        match decoded {
            SnapRecord::Whole(taken, state) => found.push(Snapshot::Whole(taken, state.to_vec())),
            SnapRecord::Manifest(manifest) => {
                if manifest.chunks.iter().all(|c| c.offset >= first_held) {
                    found.push(Snapshot::Chunked(manifest));
                }
            }
            SnapRecord::Chunk { .. }
            | SnapRecord::Upgrade(_)
            | SnapRecord::Rendering { .. }
            | SnapRecord::Stamp { .. } => {}
        }
    }
    Ok(found)
}

/// Every snapshot of workload `id` that can be restored, by input, each with
/// the stream it is on: the snapshot stream, or the archive (felixd #76),
/// which keeps some after the snapshot stream dropped them.
pub(crate) async fn snapshots<L: Log>(
    log: &L,
    id: &str,
    spec: &WorkloadSpec,
) -> Result<Vec<(StreamRef, Snapshot)>> {
    let snaps = StreamRef::named(&names::snapshot_stream(id));
    let archive = StreamRef::named(&names::archive_stream(id));
    let snaps_tail = tail(log, &snaps).await?;
    // A workload that never archived has no such stream. One whose spec
    // archives has it, so it is waited for.
    let archive_tail = match walk::known_tail(log, &archive).await {
        Ok(Some(tail)) => tail,
        Ok(None) if spec.archive_every.is_none() => 0,
        _ => tail(log, &archive).await?,
    };
    let mut found = Vec::new();
    // The archive first: the sort keeps equals in order and the nearest
    // snapshot is the last of them, so the one a node would resume from wins.
    for (stream, tail) in [(archive, archive_tail), (snaps, snaps_tail)] {
        let (records, _) = read_held(log, &stream, 0, tail).await?;
        let held = restorable(&stream, &records)?;
        found.extend(held.into_iter().map(|s| (stream.clone(), s)));
    }
    found.sort_by_key(|(_, s)| s.taken().header.input_offset);
    Ok(found)
}

/// The state's chunks, read and checked against the manifest.
pub(crate) async fn chunks<L: Log>(
    log: &L,
    stream: &StreamRef,
    snapshot: &Snapshot,
) -> Result<Vec<Vec<u8>>> {
    let manifest = match snapshot {
        Snapshot::Whole(_, state) => return Ok(vec![state.clone()]),
        Snapshot::Chunked(manifest) => manifest,
    };
    let mut records: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for chunk in &manifest.chunks {
        if records.contains_key(&chunk.offset) {
            continue;
        }
        let read = read_range(log, stream, chunk.offset, chunk.offset.saturating_add(1)).await?;
        records.extend(read.into_iter().map(|r| (r.offset, r.payload)));
    }
    let mut found = Vec::with_capacity(manifest.chunks.len());
    for chunk in &manifest.chunks {
        let record = records.get(&chunk.offset).ok_or_else(|| {
            anyhow!(
                "the snapshot names a chunk at {}:{}, which holds no record",
                stream.name,
                chunk.offset
            )
        })?;
        let bytes = snapshot::read_chunk(chunk, record)
            .map_err(|e| anyhow!("snapshot on {}: {e}", stream.name))?;
        found.push(bytes.to_vec());
    }
    Ok(found)
}

/// Module `hash` from the `modules` cache, whole and checked against its
/// hash (I11). The chunks of a large one are where its manifest says: in
/// `modules` too, or in `chunks` under keyed addresses, which a reader follows
/// without the namespace's secret (felixd #77).
pub(crate) async fn module_bytes<L: Log>(log: &L, hash: &str) -> Result<Vec<u8>> {
    let value = cached(log, names::MODULES, hash)
        .await
        .with_context(|| format!("read module {hash}"))?
        .with_context(|| format!("module {hash} is not in the modules cache"))?;
    let manifest = match module::read_head(hash, &value).map_err(|e| anyhow!("{e}"))? {
        Head::Whole => return Ok(value),
        Head::Chunked(manifest) => manifest,
    };
    let mut joined = Vec::new();
    for n in 0..manifest.len() {
        let (cache, key) = manifest.chunk_at(hash, n);
        let chunk = cached(log, cache, &key)
            .await
            .with_context(|| format!("read chunk {n} of module {hash}"))?
            .with_context(|| format!("chunk {n} of module {hash} is not in the {cache} cache"))?;
        manifest
            .check_chunk(hash, n, &chunk)
            .map_err(|e| anyhow!("{e}"))?;
        joined.extend_from_slice(&chunk);
    }
    module::verify(hash, &joined).map_err(|e| anyhow!("{e}"))?;
    Ok(joined)
}

/// The value of `key` in `cache`. A refusal names the grant, so a cache the
/// person may not read is not taken for one that lacks the key.
async fn cached<L: Log>(log: &L, cache: &str, key: &str) -> Result<Option<Vec<u8>>> {
    log.cache_get(cache, key)
        .await
        .map_err(|error| match error {
            ReadError::Refused(why) => anyhow!(
                "you may not read the {cache} cache, which takes the grant cache.read on it: {why}"
            ),
            error => said(error).context(format!("{cache}/{key}")),
        })
}

/// A fresh instance of module `hash` under `limits`, given its settings and
/// names. They decide what a module makes of an input as its code does, so
/// every instance here is made with those of the input it runs from.
pub(crate) fn instance(
    runtime: &Runtime,
    hash: &str,
    bytes: &[u8],
    limits: Limits,
    given: &Told,
) -> Result<Workload> {
    let workload = runtime
        .load_with(bytes, limits, given)
        .map_err(|e| anyhow!("load module {hash}: {e}"))?;
    if let Some(failure) = workload.failure() {
        bail!(
            "module {hash} fails on what it is given: {}",
            failure.message
        );
    }
    Ok(workload)
}

/// Hands the state of `from` to `next`, which takes over at input `at`, with
/// the effect requests outstanding: a request asked at the bound is held.
pub(crate) fn hand_over(from: &mut Workload, next: &mut Workload, at: u64) -> Result<()> {
    let state = from
        .snapshot()
        .map_err(|e| anyhow!("snapshot the state to hand to the module of input {at}: {e}"))?;
    let state: Vec<&[u8]> = state.iter().map(Vec::as_slice).collect();
    next.restore(&state)
        .map_err(|e| anyhow!("the module of input {at} could not restore the state: {e}"))?;
    next.set_outstanding(from.outstanding());
    Ok(())
}

/// Loads the module of input `at` into a fresh instance under `spec`'s limits
/// and what it is given there.
async fn load<L: Log>(
    log: &L,
    runtime: &Runtime,
    spec: &WorkloadSpec,
    at: u64,
) -> Result<Workload> {
    let hash = spec.module_at(at);
    let bytes = module_bytes(log, hash).await?;
    let mut workload = instance(runtime, hash, &bytes, spec.limits, &spec.given_at(at))?;
    workload.set_effects(spec.effects.clone());
    Ok(workload)
}

/// What a replay starts from.
struct Begun {
    workload: Workload,
    /// The hash of the module `workload` runs.
    module: String,
    start: Start,
    /// The input offsets of the snapshots Felix holds.
    kept: Vec<u64>,
    upgrades: Upgrades,
}

/// A fresh instance with the nearest snapshot of an input below `before`
/// restored, or the initial state, as felixd's replay starts.
async fn start<L: Log>(
    log: &L,
    runtime: &Runtime,
    id: &str,
    spec: &WorkloadSpec,
    before: u64,
    from_start: bool,
) -> Result<Begun> {
    let initial = |why: Initial, kept: Vec<u64>| async move {
        Ok::<_, anyhow::Error>(Begun {
            workload: load(log, runtime, spec, 0).await?,
            module: spec.module_at(0).to_owned(),
            start: Start::Initial(why),
            kept,
            upgrades: Upgrades::after(log, runtime, id, spec, None).await?,
        })
    };
    if from_start {
        return initial(Initial::Requested, Vec::new()).await;
    }
    let found = snapshots(log, id, spec).await?;
    let headers = found.iter().map(|(_, s)| s.taken().header);
    let kept: Vec<u64> = headers.clone().map(|h| h.input_offset).collect();
    let Some((stream, chosen)) =
        replay::nearest_snapshot(headers, before).and_then(|index| found.get(index))
    else {
        return initial(Initial::NoSnapshot, kept).await;
    };
    let header = chosen.taken().header;
    let taken = header.input_offset;
    let module = spec.module_at(taken).to_owned();
    let mut workload = load(log, runtime, spec, taken).await?;
    let state = chunks(log, stream, chosen).await?;
    let state: Vec<&[u8]> = state.iter().map(Vec::as_slice).collect();
    workload
        .restore(&state)
        .map_err(|e| anyhow!("restore the snapshot of input {taken}: {e}"))?;
    // The effect requests outstanding when it was taken, as felixd's restore
    // sets them: a request asked at the bound is held.
    workload.set_outstanding(header.outstanding);
    Ok(Begun {
        workload,
        module,
        start: Start::Snapshot(header),
        kept,
        upgrades: Upgrades::after(log, runtime, id, spec, Some(taken)).await?,
    })
}

/// The upgrades a replay has yet to reach: a new module, new
/// settings, new names or several of them.
struct Upgrades {
    runtime: Runtime,
    id: String,
    spec: WorkloadSpec,
    /// The next one last.
    pending: Vec<Pending>,
    /// The input of a provisional upgrade that was reached.
    provisional: Option<u64>,
}

struct Pending {
    at: u64,
    hash: String,
    module: Vec<u8>,
    /// All the settings and names in force from `at` on.
    given: Told,
    from_start: bool,
    provisional: bool,
}

impl Upgrades {
    async fn after<L: Log>(
        log: &L,
        runtime: &Runtime,
        id: &str,
        spec: &WorkloadSpec,
        taken: Option<u64>,
    ) -> Result<Upgrades> {
        let mut pending = Vec::new();
        for upgrade in spec.upgrades_after(taken) {
            pending.push(Pending {
                at: upgrade.at,
                hash: upgrade.module.clone(),
                module: module_bytes(log, &upgrade.module).await?,
                given: spec.given_at(upgrade.at),
                from_start: upgrade.from_start,
                provisional: upgrade.provisional,
            });
        }
        pending.reverse();
        Ok(Upgrades {
            runtime: runtime.clone(),
            id: id.to_owned(),
            spec: spec.clone(),
            pending,
            provisional: None,
        })
    }

    /// The inputs that upgrades from the start below `end` run again.
    fn rebuilt_below(&self, end: u64) -> u64 {
        self.pending
            .iter()
            .filter(|p| p.from_start && p.at < end)
            .fold(0, |sum, p| sum.saturating_add(p.at))
    }

    /// Moves `workload` to the module, settings and names of each upgrade at or
    /// below input `at` it has not reached yet, in order, as felixd does, also where
    /// the module is the one already running: each restores the
    /// state of the one before it, or, from the start, builds its own.
    async fn reach<L: Log>(
        &mut self,
        log: &L,
        workload: &mut Workload,
        at: u64,
        ran: &mut Vec<Under>,
    ) -> Result<()> {
        let mut switched = false;
        while self.pending.last().is_some_and(|p| p.at <= at) {
            let Some(upgrade) = self.pending.pop() else {
                break;
            };
            let from = upgrade.at;
            let limits = if upgrade.from_start {
                self.spec.limits
            } else {
                workload.limits()
            };
            let mut next = instance(
                &self.runtime,
                &upgrade.hash,
                &upgrade.module,
                limits,
                &upgrade.given,
            )?;
            next.set_effects(workload.effects().clone());
            if upgrade.from_start {
                rebuild(log, &self.id, &self.spec, &mut next, from)
                    .await
                    .with_context(|| {
                        format!(
                            "the module of input {from} could not build its state from the start"
                        )
                    })?;
            } else {
                hand_over(workload, &mut next, from)?;
            }
            *workload = next;
            if upgrade.provisional {
                self.provisional = Some(from);
            }
            // A module replaced before it ran a step is not one that ran.
            if switched || ran.last().is_some_and(|u| u.from == from) {
                ran.pop();
            }
            switched = true;
            ran.push(Under {
                from,
                module: upgrade.hash,
                given: upgrade.given,
            });
        }
        Ok(())
    }
}

/// Runs `workload`, a fresh instance, over every step before `at`, dropping
/// its outputs: the state an upgrade from the start hands its module.
async fn rebuild<L: Log>(
    log: &L,
    id: &str,
    spec: &WorkloadSpec,
    workload: &mut Workload,
    at: u64,
) -> Result<()> {
    let mut feed = Feed::new(id, spec);
    let mut next = 0;
    while next < at {
        let page_end = at.min(next.saturating_add(PAGE));
        let records = read_range(log, &feed.stream, next, page_end).await?;
        for record in &records {
            let step = record.offset;
            if spec.skips(step) {
                continue;
            }
            let Fed::Input(input) = feed.input(log, record).await? else {
                continue;
            };
            workload
                .step(input.as_input())
                .map_err(|e| anyhow!("input {step} fails the workload: {e}"))?;
        }
        next = page_end;
    }
    Ok(())
}

/// A workload's steps in order: the records of its one input, or of its
/// inputs in merge log order.
pub(crate) struct Feed {
    pub(crate) stream: StreamRef,
    sources: Option<Vec<Source>>,
}

/// One input of a merged workload, read forward.
struct Source {
    stream: StreamRef,
    next: u64,
    end: u64,
    page: std::collections::VecDeque<Rec>,
}

/// What one step is given.
pub(crate) struct StepInput {
    stream: String,
    offset: u64,
    timestamp_micros: u64,
    key: Option<Vec<u8>>,
    payload: Vec<u8>,
    publisher: Option<String>,
    /// The answer to an effect request, for a record of the response stream.
    pub(crate) response: Option<Response>,
}

impl StepInput {
    /// As felixd's: another workload's output gives only outputs addressed
    /// to its default name, with their key and no publisher; any other
    /// record is given whole with its publisher. A record of the response
    /// stream gives its answer. `None` passes it over.
    fn read(
        stream: &str,
        offset: u64,
        timestamp_micros: u64,
        publisher: Option<&str>,
        record: &[u8],
    ) -> Result<Option<StepInput>> {
        if names::is_response_stream(stream) {
            let response = match response::decode(record) {
                Ok(response::Record::Response { response, .. }) => response,
                // An executor's claim or start answers nothing.
                Ok(response::Record::Claim { .. } | response::Record::Started { .. }) => {
                    return Ok(None);
                }
                Err(error) => bail!(
                    "input {offset} on {stream} is not a response record felixd reads: {error}"
                ),
            };
            return Ok(Some(StepInput {
                stream: stream.to_owned(),
                offset,
                timestamp_micros,
                key: None,
                payload: Vec::new(),
                publisher: None,
                response: Some(response),
            }));
        }
        let (key, payload, publisher) = if names::is_output_stream(stream) {
            match output::addressed_to(record, DEFAULT_NAME) {
                Ok(Some(addressed)) => (
                    addressed.key.map(<[u8]>::to_vec),
                    addressed.payload.to_vec(),
                    None,
                ),
                Ok(None) => return Ok(None),
                Err(error) => bail!(
                    "input {offset} on {stream} is not an output record felixd reads: {error}"
                ),
            }
        } else {
            (None, record.to_vec(), publisher.map(str::to_owned))
        };
        Ok(Some(StepInput {
            stream: stream.to_owned(),
            offset,
            timestamp_micros,
            key,
            payload,
            publisher,
            response: None,
        }))
    }

    /// Which call it may belong to, as the step at `at`.
    pub(crate) fn given(&self, at: u64) -> Given {
        match &self.response {
            Some(response) => Given::answer(at, response.request.header),
            None => Given::record(
                at,
                self.publisher.as_deref(),
                self.key.as_deref(),
                &self.payload,
            ),
        }
    }

    pub(crate) fn as_input(&self) -> Input<'_> {
        Input {
            stream: &self.stream,
            // Specs do not record incarnations yet, so felixd gives 0.
            incarnation: 0,
            offset: self.offset,
            timestamp_micros: self.timestamp_micros,
            key: self.key.as_deref(),
            payload: &self.payload,
            publisher: self.publisher.as_deref(),
            response: self.response.as_ref(),
        }
    }
}

/// What a feed record is to the workload.
pub(crate) enum Fed {
    Input(StepInput),
    /// A step that is given nothing, such as an output under another name.
    Passed,
    /// No step at all: a merge log claim.
    NoStep,
}

impl From<Option<StepInput>> for Fed {
    fn from(read: Option<StepInput>) -> Fed {
        read.map_or(Fed::Passed, Fed::Input)
    }
}

impl Feed {
    pub(crate) fn new(id: &str, spec: &WorkloadSpec) -> Feed {
        if !spec.merged() {
            let input = spec.inputs.first().map_or("", String::as_str);
            return Feed {
                stream: StreamRef::named(input),
                sources: None,
            };
        }
        Feed {
            stream: StreamRef::named(&names::merge_stream(id)),
            sources: Some(
                spec.sources()
                    .iter()
                    .map(|s| Source {
                        stream: StreamRef::named(s),
                        next: 0,
                        end: 0,
                        page: std::collections::VecDeque::new(),
                    })
                    .collect(),
            ),
        }
    }

    /// What the feed record `record` gives the workload.
    pub(crate) async fn input<L: Log>(&mut self, log: &L, record: &Rec) -> Result<Fed> {
        let Some(sources) = &mut self.sources else {
            return StepInput::read(
                &self.stream.name,
                record.offset,
                record.timestamp_micros,
                record.publisher.as_deref(),
                &record.payload,
            )
            .map(Fed::from);
        };
        let at = record.offset;
        let stream = &self.stream.name;
        let entry = match merge::decode(&record.payload) {
            Ok(merge::Record::Claim { .. }) => return Ok(Fed::NoStep),
            Ok(merge::Record::Entry { entry, .. }) => entry,
            Err(error) => bail!("{stream}:{at} is not a merge record felixd reads: {error}"),
        };
        let count = sources.len();
        let source = sources.get_mut(usize::from(entry.input)).with_context(|| {
            format!(
                "merge entry {stream}:{at} names input {}, and the spec has {count}",
                entry.input
            )
        })?;
        let found = source.record(log, entry.offset).await?.with_context(|| {
            format!(
                "merge entry {stream}:{at} names {}:{}, which holds no such record",
                source.stream.name, entry.offset
            )
        })?;
        StepInput::read(
            &source.stream.name,
            entry.offset,
            entry.timestamp_micros,
            found.publisher.as_deref(),
            &found.payload,
        )
        .map(Fed::from)
    }
}

impl Source {
    /// The record at `offset`, or `None` when the input holds none there.
    /// Merge entries name each input's records in offset order, so this only
    /// reads forward.
    async fn record<L: Log>(&mut self, log: &L, offset: u64) -> Result<Option<Rec>> {
        loop {
            while self.page.front().is_some_and(|r| r.offset < offset) {
                self.page.pop_front();
            }
            if let Some(front) = self.page.front() {
                if front.offset == offset {
                    return Ok(self.page.pop_front());
                }
                return Ok(None);
            }
            if self.next > offset {
                return Ok(None);
            }
            self.next = offset;
            if self.next >= self.end {
                self.end = tail(log, &self.stream).await?;
                if self.next >= self.end {
                    return Ok(None);
                }
            }
            let page_end = self.end.min(self.next.saturating_add(PAGE));
            self.page
                .extend(read_range(log, &self.stream, self.next, page_end).await?);
            self.next = page_end;
        }
    }
}

/// What running the inputs did.
struct Ran {
    steps: u64,
    last_time: Option<u64>,
}

/// Runs the feed's steps at `from..end` through `workload`, as felixd's
/// replay does: a skipped input is left unread, and an upgrade due at any
/// other step applies before it, even one passed over. With `before`, every
/// record must have been appended before that time.
async fn run_inputs<L: Log>(
    log: &L,
    feed: &mut Feed,
    workload: &mut Workload,
    upgrades: &mut Upgrades,
    under: &mut Vec<Under>,
    steps: Range<u64>,
    before: Option<u64>,
) -> Result<Ran> {
    let mut ran = Ran {
        steps: 0,
        last_time: None,
    };
    let Range { start, end } = steps;
    let mut next = start;
    while next < end {
        let page_end = end.min(next.saturating_add(PAGE));
        let records = read_range(log, &feed.stream, next, page_end).await?;
        for record in &records {
            let at = record.offset;
            if let Some(micros) = before {
                check_older(&feed.stream, record, micros)?;
            }
            ran.last_time = Some(record.timestamp_micros);
            if upgrades.spec.skips(at) {
                continue;
            }
            let fed = feed.input(log, record).await?;
            if matches!(fed, Fed::NoStep) {
                continue;
            }
            upgrades.reach(log, workload, at, under).await?;
            let Fed::Input(input) = fed else {
                continue;
            };
            workload
                .step(input.as_input())
                .map_err(|e| anyhow!("input {at} fails the workload: {e}"))?;
            ran.steps = ran.steps.saturating_add(1);
        }
        next = page_end;
    }
    Ok(ran)
}

/// `error` from replaying inputs, explained when history was trimmed: where
/// a replay can start instead, as felixd says it.
fn older_than_snapshots(
    error: anyhow::Error,
    start: &Start,
    kept: &[u64],
    target: u64,
) -> anyhow::Error {
    let Some(trimmed) = error.downcast_ref::<Trimmed>() else {
        return error;
    };
    let usable = kept
        .iter()
        .filter(|&&s| s.saturating_add(1) >= trimmed.oldest)
        .min();
    match (start, usable) {
        (Start::Initial(Initial::NoSnapshot), Some(oldest)) => anyhow!(
            "input {target} is older than the oldest snapshot fx at can restore, which is of \
             input {oldest}, and {} no longer holds the inputs before offset {}; the oldest \
             offset fx at can reach is {oldest}",
            trimmed.stream,
            trimmed.oldest,
        ),
        (Start::Initial(Initial::Requested), _) => anyhow!(
            "{trimmed}, so a replay from the initial state cannot run; without --from-start \
             it starts from a snapshot"
        ),
        _ => error,
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
pub(crate) mod tests;
