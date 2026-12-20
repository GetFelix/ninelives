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

use anyhow::{Context, Result, anyhow, bail};
use felixd_core::module::{self, Head};
use felixd_core::output::{self, DEFAULT_NAME};
use felixd_core::replay::{self, Initial, Start};
use felixd_core::snapshot::{self, Manifest, Record as SnapRecord, Taken};
use felixd_core::spec::{SpecRecord, WorkloadSpec};
use felixd_core::{merge, names};
use felixd_runtime::{Input, Runtime, Workload};

use crate::path::StreamRef;
use crate::walk::{Log, ReadError, Rec};

/// The felixd release whose felixd-core and felixd-runtime fx links, by its
/// tag (Cargo.toml). A test checks it against Cargo.lock and against the
/// releases fx decodes records of.
pub(crate) const LINKED: &str = "0.1.1";

/// Where a replay stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// The state after the input at this offset of the feed.
    Offset(u64),
    /// The state after every input appended before this time, in
    /// microseconds since the Unix epoch.
    Time(u64),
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
const PAGE: u64 = 256;

/// Records read at a time looking for the first claim, as felixd does.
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
    /// What the workload's `inspect` returned.
    pub(crate) state: String,
}

/// Rebuilds workload `id` as `options` say.
pub(crate) async fn at<L: Log>(log: &L, id: &str, options: Options) -> Result<Replayed> {
    let spec = open(log, id).await?;
    let mut feed = Feed::new(id, &spec);
    let input_tail = tail_or_empty(log, &feed.stream).await?;
    let end = end_of(log, &feed.stream, options.target, input_tail).await?;
    let runtime = Runtime::new().map_err(|e| anyhow!("start the Wasm host: {e}"))?;
    let begun = start(log, &runtime, id, &spec, end, options.from_start).await?;
    let first = replay::first_input(begun.start.snapshot());
    let needed = end.saturating_sub(first);
    if needed > options.max_inputs {
        bail!(
            "this replay would run {needed} inputs from {}, more than --max-inputs {}",
            begun.start,
            options.max_inputs
        );
    }
    let Begun {
        mut workload,
        module,
        start,
        kept,
        mut upgrades,
    } = begun;
    let mut modules = vec![(first, module)];
    let ran = run_inputs(
        log,
        &mut feed,
        &mut workload,
        &mut upgrades,
        &mut modules,
        first,
        end,
    )
    .await
    .map_err(|e| older_than_snapshots(e, &start, &kept, end.saturating_sub(1)))?;
    let state = workload.inspect().map_err(|e| anyhow!("inspect: {e}"))?;
    Ok(Replayed {
        id: id.to_owned(),
        feed: feed.stream.name.clone(),
        end,
        last_time: ran.last_time,
        start,
        steps: ran.steps,
        modules,
        state,
    })
}

/// A read error as an error, naming the stream.
fn failed(stream: &StreamRef, error: ReadError) -> anyhow::Error {
    match error {
        ReadError::Trimmed { oldest } => Trimmed {
            stream: stream.name.clone(),
            oldest,
        }
        .into(),
        ReadError::NotWritten => anyhow!("{} has no record there yet", stream.name),
        ReadError::NoStream => anyhow!("Felix knows no stream {}", stream.name),
        ReadError::Failed(why) => anyhow!("reading {}: {why}", stream.name),
    }
}

/// Felix holds `stream` only from `oldest` on.
#[derive(Debug)]
struct Trimmed {
    stream: String,
    oldest: u64,
}

impl std::fmt::Display for Trimmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} no longer holds records below offset {}",
            self.stream, self.oldest
        )
    }
}

impl std::error::Error for Trimmed {}

/// The tail of `stream`, 0 for a stream Felix does not know yet.
async fn tail_or_empty<L: Log>(log: &L, stream: &StreamRef) -> Result<u64> {
    match log.tail(stream).await {
        Ok(tail) => Ok(tail),
        Err(ReadError::NoStream) => Ok(0),
        Err(error) => Err(failed(stream, error)),
    }
}

/// The records at `from..end`, read a page at a time.
async fn read_range<L: Log>(log: &L, stream: &StreamRef, from: u64, end: u64) -> Result<Vec<Rec>> {
    let mut records = Vec::new();
    let mut next = from;
    while next < end {
        let page_end = end.min(next.saturating_add(PAGE));
        records.extend(
            log.read(stream, next, page_end)
                .await
                .map_err(|e| failed(stream, e))?,
        );
        next = page_end;
    }
    Ok(records)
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
/// the spec its output stream was written under, the upgrades of the cached
/// spec.
async fn open<L: Log>(log: &L, id: &str) -> Result<WorkloadSpec> {
    let value = log
        .cache_get(names::WORKLOADS, id)
        .await
        .map_err(|e| anyhow!("read workloads/{id}: {e:?}"))?
        .with_context(|| format!("no workload {id} in the workloads cache"))?;
    let cached = WorkloadSpec::decode(&value)
        .map_err(|e| anyhow!("the workloads entry of {id} does not decode: {e}"))?;
    let upgrades = cached.upgrades.clone();
    let mut spec = match written_record(log, id).await? {
        Some(offset) => read_spec(log, id, offset).await?,
        None => cached,
    };
    spec.upgrades = upgrades;
    Ok(spec)
}

/// The spec record the workload's output stream was written under: the one
/// its first claim names, or a trim record carries for it.
async fn written_record<L: Log>(log: &L, id: &str) -> Result<Option<u64>> {
    let stream = StreamRef::named(&names::output_stream(id));
    let tail = tail_or_empty(log, &stream).await?;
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

/// Anything but a needs-operator, degraded or divergence record, judged by
/// its header: those ran nothing.
fn ran_something(record: &[u8]) -> bool {
    output::needs_operator_spec_of(record).is_none()
        && output::degraded_spec_of(record).is_none()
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
        let page = match log.read(stream, next, end).await {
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

/// The spec in the `sys.specs` record at `offset`, which must be `id`'s.
async fn read_spec<L: Log>(log: &L, id: &str, offset: u64) -> Result<WorkloadSpec> {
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
    Ok(record.spec)
}

/// The step a replay to `to` stops below on `stream`, whose tail is
/// `input_tail`.
async fn end_of<L: Log>(log: &L, stream: &StreamRef, to: Target, input_tail: u64) -> Result<u64> {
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
            let first = match log.offset_for_time(stream, micros).await {
                Ok(first) => first,
                Err(ReadError::NoStream) => None,
                Err(error) => return Err(failed(stream, error)),
            };
            Ok(replay::end_for_time(first, input_tail))
        }
    }
}

/// A snapshot found on the snapshot stream.
#[derive(Clone, Debug)]
enum Snapshot {
    Whole(Taken, Vec<u8>),
    Chunked(Manifest),
}

impl Snapshot {
    fn taken(&self) -> Taken {
        match self {
            Snapshot::Whole(taken, _) => *taken,
            Snapshot::Chunked(manifest) => manifest.taken,
        }
    }
}

/// The snapshots in `records` that can be restored: every chunk a manifest
/// names is at or after the first record Felix still holds.
fn restorable(stream: &StreamRef, records: &[Rec]) -> Result<Vec<Snapshot>> {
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
            SnapRecord::Chunk { .. } | SnapRecord::Upgrade(_) => {}
        }
    }
    Ok(found)
}

/// The state's chunks, read and checked against the manifest.
async fn chunks<L: Log>(log: &L, stream: &StreamRef, snapshot: &Snapshot) -> Result<Vec<Vec<u8>>> {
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
/// hash (I11).
async fn module_bytes<L: Log>(log: &L, hash: &str) -> Result<Vec<u8>> {
    let get = |key: String| async move {
        log.cache_get(names::MODULES, &key)
            .await
            .map_err(|e| anyhow!("read modules/{key}: {e:?}"))
    };
    let value = get(hash.to_owned())
        .await?
        .with_context(|| format!("module {hash} is not in the modules cache"))?;
    let manifest = match module::read_head(hash, &value).map_err(|e| anyhow!("{e}"))? {
        Head::Whole => return Ok(value),
        Head::Chunked(manifest) => manifest,
    };
    let mut joined = Vec::new();
    for n in 0..manifest.len() {
        let chunk = get(module::chunk_key(hash, n))
            .await?
            .with_context(|| format!("chunk {n} of module {hash} is not in the modules cache"))?;
        manifest
            .check_chunk(hash, n, &chunk)
            .map_err(|e| anyhow!("{e}"))?;
        joined.extend_from_slice(&chunk);
    }
    module::verify(hash, &joined).map_err(|e| anyhow!("{e}"))?;
    Ok(joined)
}

/// Loads module `hash` into a fresh instance under `spec`'s limits.
async fn load<L: Log>(
    log: &L,
    runtime: &Runtime,
    hash: &str,
    spec: &WorkloadSpec,
) -> Result<Workload> {
    let bytes = module_bytes(log, hash).await?;
    runtime
        .load(&bytes, spec.limits)
        .map_err(|e| anyhow!("load module {hash}: {e}"))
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
            workload: load(log, runtime, spec.module_at(0), spec).await?,
            module: spec.module_at(0).to_owned(),
            start: Start::Initial(why),
            kept,
            upgrades: Upgrades::after(log, runtime, spec, None).await?,
        })
    };
    if from_start {
        return initial(Initial::Requested, Vec::new()).await;
    }
    let stream = StreamRef::named(&names::snapshot_stream(id));
    let tail = tail_or_empty(log, &stream).await?;
    let (records, _) = read_held(log, &stream, 0, tail).await?;
    let found = restorable(&stream, &records)?;
    let kept: Vec<u64> = found
        .iter()
        .map(|s| s.taken().header.input_offset)
        .collect();
    let Some(chosen) = replay::nearest_snapshot(found.iter().map(|s| s.taken().header), before)
        .and_then(|index| found.get(index))
    else {
        return initial(Initial::NoSnapshot, kept).await;
    };
    let header = chosen.taken().header;
    let taken = header.input_offset;
    let module = spec.module_at(taken).to_owned();
    let mut workload = load(log, runtime, &module, spec).await?;
    let state = chunks(log, &stream, chosen).await?;
    let state: Vec<&[u8]> = state.iter().map(Vec::as_slice).collect();
    workload
        .restore(&state)
        .map_err(|e| anyhow!("restore the snapshot of input {taken}: {e}"))?;
    Ok(Begun {
        workload,
        module,
        start: Start::Snapshot(header),
        kept,
        upgrades: Upgrades::after(log, runtime, spec, Some(taken)).await?,
    })
}

/// The module upgrades a replay has yet to reach.
struct Upgrades {
    runtime: Runtime,
    /// `(first input, module hash, module)`, the next one last.
    pending: Vec<(u64, String, Vec<u8>)>,
}

impl Upgrades {
    async fn after<L: Log>(
        log: &L,
        runtime: &Runtime,
        spec: &WorkloadSpec,
        taken: Option<u64>,
    ) -> Result<Upgrades> {
        let mut pending = Vec::new();
        for upgrade in spec.upgrades_after(taken) {
            pending.push((
                upgrade.at,
                upgrade.module.clone(),
                module_bytes(log, &upgrade.module).await?,
            ));
        }
        pending.reverse();
        Ok(Upgrades {
            runtime: runtime.clone(),
            pending,
        })
    }

    /// Moves `workload` to the module of the latest upgrade at or below input
    /// `at`, carrying its state over with a snapshot and a restore.
    fn reach(
        &mut self,
        workload: &mut Workload,
        at: u64,
        modules: &mut Vec<(u64, String)>,
    ) -> Result<()> {
        let mut due = None;
        while self.pending.last().is_some_and(|(from, ..)| *from <= at) {
            due = self.pending.pop();
        }
        let Some((from, hash, bytes)) = due else {
            return Ok(());
        };
        let state = workload.snapshot().map_err(|e| {
            anyhow!("snapshot the state to hand to the module of input {from}: {e}")
        })?;
        let mut next = self
            .runtime
            .load(&bytes, workload.limits())
            .map_err(|e| anyhow!("load module {hash}: {e}"))?;
        let state: Vec<&[u8]> = state.iter().map(Vec::as_slice).collect();
        next.restore(&state)
            .map_err(|e| anyhow!("the module of input {from} could not restore the state: {e}"))?;
        *workload = next;
        // A module replaced before it ran a step is not one that ran.
        if modules.last().is_some_and(|(at, _)| *at == from) {
            modules.pop();
        }
        modules.push((from, hash));
        Ok(())
    }
}

/// A workload's steps in order: the records of its one input, or of its
/// inputs in merge log order.
struct Feed {
    stream: StreamRef,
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
struct StepInput {
    stream: String,
    offset: u64,
    timestamp_micros: u64,
    key: Option<Vec<u8>>,
    payload: Vec<u8>,
    publisher: Option<String>,
}

impl StepInput {
    /// As felixd's: another workload's output gives only outputs addressed
    /// to its default name, with their key and no publisher; any other
    /// record is given whole with its publisher. `None` passes it over.
    fn read(
        stream: &str,
        offset: u64,
        timestamp_micros: u64,
        publisher: Option<&str>,
        record: &[u8],
    ) -> Result<Option<StepInput>> {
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
        }))
    }

    fn as_input(&self) -> Input<'_> {
        Input {
            stream: &self.stream,
            // Specs do not record incarnations yet, so felixd gives 0.
            incarnation: 0,
            offset: self.offset,
            timestamp_micros: self.timestamp_micros,
            key: self.key.as_deref(),
            payload: &self.payload,
            publisher: self.publisher.as_deref(),
        }
    }
}

impl Feed {
    fn new(id: &str, spec: &WorkloadSpec) -> Feed {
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
                spec.inputs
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

    /// The input of the feed record `record`, or `None` for one that is no
    /// step or is passed over.
    async fn input<L: Log>(&mut self, log: &L, record: &Rec) -> Result<Option<StepInput>> {
        let Some(sources) = &mut self.sources else {
            return StepInput::read(
                &self.stream.name,
                record.offset,
                record.timestamp_micros,
                record.publisher.as_deref(),
                &record.payload,
            );
        };
        let at = record.offset;
        let stream = &self.stream.name;
        let entry = match merge::decode(&record.payload) {
            Ok(merge::Record::Claim { .. }) => return Ok(None),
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
                self.end = tail_or_empty(log, &self.stream).await?;
                if self.next >= self.end {
                    return Ok(None);
                }
            }
            let page_end = self.end.min(self.next.saturating_add(PAGE));
            let read = log
                .read(&self.stream, self.next, page_end)
                .await
                .map_err(|e| failed(&self.stream, e))?;
            self.page.extend(read);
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
/// replay does: an upgrade due at a step applies before it, even one passed
/// over.
async fn run_inputs<L: Log>(
    log: &L,
    feed: &mut Feed,
    workload: &mut Workload,
    upgrades: &mut Upgrades,
    modules: &mut Vec<(u64, String)>,
    from: u64,
    end: u64,
) -> Result<Ran> {
    let mut ran = Ran {
        steps: 0,
        last_time: None,
    };
    let mut next = from;
    while next < end {
        let page_end = end.min(next.saturating_add(PAGE));
        let records = log
            .read(&feed.stream, next, page_end)
            .await
            .map_err(|e| failed(&feed.stream, e))?;
        for record in &records {
            let at = record.offset;
            upgrades.reach(workload, at, modules)?;
            ran.last_time = Some(record.timestamp_micros);
            let Some(input) = feed.input(log, record).await? else {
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
mod tests;
