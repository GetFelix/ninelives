//! `fx why`: the walk from a record back to its source.
//!
//! For a record on workload `W`'s output stream: the step that wrote it, the
//! claim of the writer's epoch, the spec that claim names, and the input
//! record the step consumed; then the same for that input, upstream, until a
//! record no workload wrote. See docs/components/fx.md#the-why-walk.
//!
//! The walk reads through [`Log`], which has no way to write (I1).

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use tokio::time::Instant;

use crate::path::{At, StreamRef, merge_stream};
use crate::records::{self, MergeRecord, OutRecord, ResponseRecord, Spec};

/// The most bytes of a payload the walk keeps. Text output shows fewer.
pub(crate) const KEEP_BYTES: usize = 4096;

/// How far a walk goes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Records the walk explains, at most.
    pub(crate) hops: usize,
    /// Records read back from an output to find its epoch's claim.
    pub(crate) claim_search: u64,
    /// Records asked for in one read.
    pub(crate) page: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            hops: 64,
            claim_search: 65_536,
            page: 256,
        }
    }
}

/// A record as Felix returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rec {
    pub(crate) offset: u64,
    pub(crate) payload: Vec<u8>,
    /// The principal Felix says published it, when it recorded one.
    pub(crate) publisher: Option<String>,
    pub(crate) timestamp_micros: u64,
}

/// Why a read gave no records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReadError {
    /// Felix holds this stream only from `oldest` on.
    Trimmed { oldest: u64 },
    /// The offset is past the stream's end.
    NotWritten,
    /// Felix knows no such stream, or does not serve it yet.
    NoStream,
    /// No broker serves the stream right now, as while its leader moves.
    NotReady(String),
    /// Anything else, as Felix or the network said it.
    Failed(String),
}

/// What one read of a range gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Page {
    /// In order; offsets with no record are absent.
    pub(crate) records: Vec<Rec>,
    /// Where the next read starts: every offset below it was looked at.
    pub(crate) next: u64,
}

/// Records asked for in one read, at most.
const PAGE: u64 = 256;

/// How long a stream may take to be served, or to commit a record its tail
/// counts, before fx gives up. As felixd's.
pub(crate) const READY_WITHIN: Duration = Duration::from_secs(20);

/// The pause before a read that made no progress is sent again. As felixd's.
const PROGRESS_PAUSE: Duration = Duration::from_millis(50);

/// The records at offsets `from..end`, in order; offsets with no record are
/// absent. It is the whole range or an error: a caller takes a record that is
/// missing here to be missing on the stream.
pub(crate) async fn read<L: Log>(
    log: &L,
    stream: &StreamRef,
    from: u64,
    end: u64,
) -> Result<Vec<Rec>, ReadError> {
    let mut records = Vec::new();
    let mut next = from;
    while next < end {
        let page = advancing(log, stream, next, end.min(next.saturating_add(PAGE))).await?;
        records.extend(page.records);
        next = page.next;
    }
    Ok(records)
}

/// Reads at `from` until the page gets past it, as felixd's `advancing`. A
/// stream's tail counts records Felix has not committed, and a page stops
/// short of those, so an empty page below the tail says nothing yet.
async fn advancing<L: Log>(
    log: &L,
    stream: &StreamRef,
    from: u64,
    end: u64,
) -> Result<Page, ReadError> {
    let deadline = Instant::now()
        .checked_add(READY_WITHIN)
        .ok_or_else(|| ReadError::Failed("the clock is at its end".to_owned()))?;
    let mut waited = false;
    loop {
        let page = log.page(stream, from, end).await?;
        if page.next > from {
            return Ok(page);
        }
        // Felix answers a read at the tail itself with an empty page too.
        if !waited && from >= log.tail(stream).await? {
            return Err(ReadError::NotWritten);
        }
        waited = true;
        if Instant::now() >= deadline {
            return Err(ReadError::Failed(format!(
                "reading {stream} made no progress past offset {from}"
            )));
        }
        tokio::time::sleep(PROGRESS_PAUSE).await;
    }
}

/// The log, read only. There is no method to write (I1).
#[allow(async_fn_in_trait)] // Used in this crate only, on one thread.
pub(crate) trait Log {
    /// One read of offsets `from..end`, which may stop short of `end`, even
    /// at `from`. Callers use [`read`], which reads on. `end - from` is at
    /// most 256.
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError>;

    /// A value from a cache in the workload namespace.
    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError>;

    /// The offset the stream's next record will have, asked with a read past
    /// its end, never with a write.
    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError>;

    /// The first offset on the stream appended at or after `micros`, in
    /// microseconds since the Unix epoch, or `None` when none is that recent.
    async fn offset_for_time(
        &self,
        stream: &StreamRef,
        micros: u64,
    ) -> Result<Option<u64>, ReadError>;
}

/// Bytes from the log, cut to [`KEEP_BYTES`], with their full length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bytes {
    pub(crate) kept: Vec<u8>,
    pub(crate) len: usize,
}

impl Bytes {
    fn of(bytes: &[u8]) -> Self {
        Self {
            kept: bytes.iter().take(KEEP_BYTES).copied().collect(),
            len: bytes.len(),
        }
    }
}

/// When a record was appended and who published it, as Felix recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Meta {
    pub(crate) timestamp_micros: u64,
    pub(crate) publisher: Option<Bytes>,
}

impl Meta {
    fn of(rec: &Rec) -> Self {
        Self {
            timestamp_micros: rec.timestamp_micros,
            publisher: rec.publisher.as_deref().map(|p| Bytes::of(p.as_bytes())),
        }
    }
}

/// One record the walk read, and what it found about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hop {
    pub(crate) at: At,
    pub(crate) meta: Meta,
    pub(crate) what: What,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum What {
    /// A step's output or rejection.
    Step(Box<Step>),
    /// A record felixd wrote itself: a claim, failure, trim and so on.
    Marker {
        workload: String,
        epoch: u64,
        kind: String,
        body: Bytes,
    },
    /// A record no workload wrote.
    Source { payload: Bytes },
    /// felixd's executor's answer to one of the workload's effect requests:
    /// what came back from outside, which the workload then stepped.
    Response {
        workload: String,
        epoch: u64,
        /// The request's step, its index among that step's outputs, and the
        /// epoch that wrote it, on the workload's output stream.
        request: (u64, u32, u64),
        outcome: String,
        /// The result for `ok`, the code and detail for `error`.
        code: Option<u32>,
        body: Bytes,
    },
}

/// What a step wrote, and how it came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Step {
    pub(crate) workload: String,
    pub(crate) epoch: u64,
    /// The step's offset: on the input for one input, on the merge log for
    /// several or for a workload that binds effects.
    pub(crate) step: u64,
    pub(crate) result: StepResult,
    pub(crate) claim: Option<Claim>,
    pub(crate) spec: Option<SpecFound>,
    pub(crate) via: Option<Via>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StepResult {
    Output {
        index: u32,
        name: String,
        key: Option<Bytes>,
        payload: Bytes,
    },
    Rejection {
        code: u32,
        detail: Bytes,
    },
    /// An effect request, which is one of the step's outputs.
    Request {
        index: u32,
        kind: String,
        credential: Option<String>,
        held: bool,
        body: Bytes,
    },
}

/// The claim of the epoch that wrote a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Claim {
    pub(crate) offset: u64,
    /// The node id the claim states for itself.
    pub(crate) node: Bytes,
    pub(crate) spec: Option<u64>,
    pub(crate) meta: Meta,
}

/// Where a step's spec came from (I4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SpecFrom {
    /// The `sys.specs` record the claim names: the spec that ran.
    Record(u64),
    /// The `workloads` cache: the current spec, which may not be the one that ran.
    Cache,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpecFound {
    pub(crate) from: SpecFrom,
    /// The module that ran this step.
    pub(crate) module: String,
    pub(crate) inputs: Vec<String>,
    pub(crate) admitted: Option<u64>,
}

/// Which input record the step consumed (I5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    /// One input: the input at the step's offset.
    Single { input: At },
    /// Several, or effects: the merge log entry at the step's offset names
    /// one of the workload's sources, its response stream last.
    Merge {
        entry: At,
        index: u16,
        input: At,
        meta: Meta,
    },
}

/// How a walk ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// At a record no workload wrote.
    Source,
    /// At a record felixd wrote itself.
    Marker,
    /// At the answer to an effect request, from outside the log.
    Response,
    /// Before either, for a reason.
    Stopped { at: Option<At>, why: Stop },
}

impl End {
    /// Whether the walk answered the question all the way.
    pub(crate) fn complete(&self) -> bool {
        matches!(self, Self::Source | Self::Marker | Self::Response)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    Hops(usize),
    Loop,
    Trimmed { oldest: u64 },
    NotWritten,
    Absent,
    NoStream,
    ReadFailed(String),
    Unknown(String),
    Malformed(String),
    NoSpec(String),
    BadSpec(String),
    BadMerge(String),
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hops(n) => write!(f, "the walk took {n} steps, its limit"),
            Self::Loop => f.write_str("the walk came back to a record it had already read"),
            Self::Trimmed { oldest } => write!(f, "history was trimmed below offset {oldest}"),
            Self::NotWritten => f.write_str("the offset is past the end of the stream"),
            Self::Absent => f.write_str("no record at that offset"),
            Self::NoStream => f.write_str("Felix does not know the stream, or you may not read it"),
            Self::ReadFailed(e) => write!(f, "a read failed: {e}"),
            Self::Unknown(e) | Self::Malformed(e) => f.write_str(e),
            Self::NoSpec(w) => write!(
                f,
                "no spec found for workload {w}: the claim was not found and the workloads cache has none"
            ),
            Self::BadSpec(e) => write!(f, "the spec could not be read: {e}"),
            Self::BadMerge(e) => write!(f, "the merge log entry could not be used: {e}"),
        }
    }
}

/// The hops a walk read, and how it ended. Partial walks keep their hops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Walk {
    pub(crate) start: At,
    pub(crate) hops: Vec<Hop>,
    pub(crate) end: End,
}

/// Walks back from `start`.
pub(crate) async fn why<L: Log>(log: &L, start: At, limits: Limits) -> Walk {
    let mut hops = Vec::new();
    let mut seen = HashSet::new();
    let mut at = start.clone();
    let end = loop {
        if hops.len() >= limits.hops {
            break stopped(&at, Stop::Hops(limits.hops));
        }
        if !seen.insert(at.clone()) {
            break stopped(&at, Stop::Loop);
        }
        match hop(log, &at, limits).await {
            Ok((hop, Next::Upstream(next))) => {
                hops.push(hop);
                at = next;
            }
            Ok((hop, Next::Done(end))) => {
                hops.push(hop);
                break end;
            }
            Err(partial) => {
                let (hop, why) = *partial;
                hops.extend(hop);
                break stopped(&at, why);
            }
        }
    };
    Walk { start, hops, end }
}

fn stopped(at: &At, why: Stop) -> End {
    End::Stopped {
        at: Some(at.clone()),
        why,
    }
}

enum Next {
    Upstream(At),
    Done(End),
}

/// One hop. On a failure after the record was read, the partial hop comes
/// back with the reason.
/// A hop that could not finish: the part read, if any, and why.
type Partial = Box<(Option<Hop>, Stop)>;

async fn hop<L: Log>(log: &L, at: &At, limits: Limits) -> Result<(Hop, Next), Partial> {
    let rec = read_one(log, at)
        .await
        .map_err(|why| Box::new((None, why)))?;
    let meta = Meta::of(&rec);
    if let Some(workload) = at.stream.response_of() {
        return response_hop(at, meta, workload, &rec.payload).map_err(|why| Box::new((None, why)));
    }
    let Some(workload) = at.stream.output_of() else {
        let hop = Hop {
            at: at.clone(),
            meta,
            what: What::Source {
                payload: Bytes::of(&rec.payload),
            },
        };
        return Ok((hop, Next::Done(End::Source)));
    };
    let workload = workload.to_owned();
    let record = records::output(&rec.payload).map_err(|e| {
        let why = if e.is_unknown() {
            Stop::Unknown(e.to_string())
        } else {
            Stop::Malformed(format!("the record could not be read: {e}"))
        };
        Box::new((None, why))
    })?;
    let (epoch, step, result) = match record {
        OutRecord::Output {
            epoch,
            input_offset,
            index,
            name,
            key,
            payload,
        } => (
            epoch,
            input_offset,
            StepResult::Output {
                index,
                name: name.to_owned(),
                key: key.map(Bytes::of),
                payload: Bytes::of(payload),
            },
        ),
        OutRecord::Rejection {
            epoch,
            input_offset,
            code,
            detail,
        } => (
            epoch,
            input_offset,
            StepResult::Rejection {
                code,
                detail: Bytes::of(detail),
            },
        ),
        OutRecord::Request {
            epoch,
            input_offset,
            index,
            kind,
            credential,
            body,
            held,
        } => (
            epoch,
            input_offset,
            StepResult::Request {
                index,
                kind: kind.to_owned(),
                credential: credential.map(str::to_owned),
                held,
                body: Bytes::of(body),
            },
        ),
        OutRecord::Claim { epoch, node, .. } => {
            let what = What::Marker {
                workload,
                epoch,
                kind: "a claim".to_owned(),
                body: Bytes::of(node),
            };
            let hop = Hop {
                at: at.clone(),
                meta,
                what,
            };
            return Ok((hop, Next::Done(End::Marker)));
        }
        OutRecord::Marker { epoch, kind, body } => {
            let what = What::Marker {
                workload,
                epoch,
                kind: kind.describe().to_owned(),
                body: Bytes::of(body),
            };
            let hop = Hop {
                at: at.clone(),
                meta,
                what,
            };
            return Ok((hop, Next::Done(End::Marker)));
        }
    };
    let mut found = Step {
        workload,
        epoch,
        step,
        result,
        claim: None,
        spec: None,
        via: None,
    };
    let partial = |found: &Step| {
        Some(Hop {
            at: at.clone(),
            meta: meta.clone(),
            what: What::Step(Box::new(found.clone())),
        })
    };

    found.claim = match find_claim(log, &at.stream, at.offset, epoch, limits).await {
        Ok(claim) => claim,
        Err(why) => return Err(Box::new((partial(&found), why))),
    };
    let spec = match spec_for(log, &found).await {
        Ok(spec) => spec,
        Err(why) => return Err(Box::new((partial(&found), why))),
    };
    found.spec = Some(SpecFound {
        from: spec.0,
        module: spec.1.module_at(step).to_owned(),
        inputs: spec.1.inputs.clone(),
        admitted: spec.1.admitted,
    });

    let sources = spec.1.sources(&found.workload);
    let via = match sources.as_slice() {
        [one] if !spec.1.merged() => Via::Single {
            input: At {
                stream: StreamRef::named(one),
                offset: step,
            },
        },
        inputs => {
            let entry = At {
                stream: StreamRef::named(&merge_stream(&found.workload)),
                offset: step,
            };
            let rec = match read_one(log, &entry).await {
                Ok(rec) => rec,
                Err(why) => return Err(Box::new((partial(&found), why))),
            };
            let (index, offset) = match records::merge(&rec.payload) {
                Ok(MergeRecord::Entry { input, offset, .. }) => (input, offset),
                Ok(MergeRecord::Claim { .. }) => {
                    let why = Stop::BadMerge(format!("{entry} is a claim, not a step"));
                    return Err(Box::new((partial(&found), why)));
                }
                Err(e) => {
                    let why = Stop::BadMerge(format!("{entry}: {e}"));
                    return Err(Box::new((partial(&found), why)));
                }
            };
            let Some(input) = inputs.get(usize::from(index)) else {
                let why = Stop::BadMerge(format!(
                    "{entry} names input {index}, the spec steps {}",
                    inputs.len()
                ));
                return Err(Box::new((partial(&found), why)));
            };
            Via::Merge {
                entry,
                index,
                input: At {
                    stream: StreamRef::named(input),
                    offset,
                },
                meta: Meta::of(&rec),
            }
        }
    };
    let next = match &via {
        Via::Single { input } | Via::Merge { input, .. } => input.clone(),
    };
    found.via = Some(via);
    let hop = Hop {
        at: at.clone(),
        meta,
        what: What::Step(Box::new(found)),
    };
    Ok((hop, Next::Upstream(next)))
}

/// A hop at a record on a workload's response stream: an answer ends the
/// walk, since it came from outside the log; a claim or a start is felixd's
/// own record.
fn response_hop(at: &At, meta: Meta, workload: &str, payload: &[u8]) -> Result<(Hop, Next), Stop> {
    let record = records::response(payload).map_err(|e| {
        if e.is_unknown() {
            Stop::Unknown(e.to_string())
        } else {
            Stop::Malformed(format!("the record could not be read: {e}"))
        }
    })?;
    let workload = workload.to_owned();
    let (what, end) = match record {
        ResponseRecord::Response {
            epoch,
            request,
            outcome,
        } => {
            let (code, body) = match &outcome {
                records::Outcome::Ok(result) => (None, Bytes::of(result)),
                records::Outcome::Error { code, detail } => {
                    (Some(*code), Bytes::of(detail.as_bytes()))
                }
                _ => (None, Bytes::of(b"")),
            };
            let what = What::Response {
                workload,
                epoch,
                request: (request.input_offset, request.index, request.epoch),
                outcome: outcome.describe().to_owned(),
                code,
                body,
            };
            (what, End::Response)
        }
        ResponseRecord::Claim { epoch, node } => (
            What::Marker {
                workload,
                epoch,
                kind: "an executor's claim".to_owned(),
                body: Bytes::of(node),
            },
            End::Marker,
        ),
        ResponseRecord::Start { epoch, request } => (
            What::Marker {
                workload,
                epoch,
                kind: format!(
                    "an executor's start of the request of step {}, output {}, epoch {}",
                    request.input_offset, request.index, request.epoch
                ),
                body: Bytes::of(b""),
            },
            End::Marker,
        ),
    };
    let hop = Hop {
        at: at.clone(),
        meta,
        what,
    };
    Ok((hop, Next::Done(end)))
}

/// The record at `at`.
async fn read_one<L: Log>(log: &L, at: &At) -> Result<Rec, Stop> {
    let end = at.offset.checked_add(1).ok_or(Stop::NotWritten)?;
    let records = read(log, &at.stream, at.offset, end)
        .await
        .map_err(read_stop)?;
    records
        .into_iter()
        .find(|r| r.offset == at.offset)
        .ok_or(Stop::Absent)
}

fn read_stop(error: ReadError) -> Stop {
    match error {
        ReadError::Trimmed { oldest } => Stop::Trimmed { oldest },
        ReadError::NotWritten => Stop::NotWritten,
        ReadError::NoStream => Stop::NoStream,
        ReadError::NotReady(e) | ReadError::Failed(e) => Stop::ReadFailed(e),
    }
}

/// The claim of `epoch`, read back from `offset` (I3: at most
/// `limits.claim_search` records). `None` when it is not there: trimmed,
/// past the bound, or older than claims.
async fn find_claim<L: Log>(
    log: &L,
    stream: &StreamRef,
    offset: u64,
    epoch: u64,
    limits: Limits,
) -> Result<Option<Claim>, Stop> {
    let mut end = offset;
    let mut searched: u64 = 0;
    while end > 0 && searched < limits.claim_search {
        let want = u64::from(limits.page)
            .min(limits.claim_search.saturating_sub(searched))
            .min(end);
        let from = end.saturating_sub(want);
        let records = match read(log, stream, from, end).await {
            Ok(records) => records,
            // The claim was trimmed away with older history.
            Err(ReadError::Trimmed { oldest }) if oldest >= end => return Ok(None),
            Err(ReadError::Trimmed { oldest }) => {
                let held = read(log, stream, oldest, end).await.map_err(read_stop)?;
                return Ok(claim_in(&held, epoch).flatten());
            }
            Err(error) => return Err(read_stop(error)),
        };
        if let Some(found) = claim_in(&records, epoch) {
            return Ok(found);
        }
        searched = searched.saturating_add(want);
        end = from;
    }
    Ok(None)
}

/// Looks through `records` newest first. `Some(Some)` is the claim,
/// `Some(None)` an older epoch's record, past which it cannot be, `None`
/// neither.
fn claim_in(records: &[Rec], epoch: u64) -> Option<Option<Claim>> {
    for rec in records.iter().rev() {
        let Ok(record) = records::output(&rec.payload) else {
            continue;
        };
        if record.epoch() < epoch {
            return Some(None);
        }
        if let OutRecord::Claim {
            epoch: e,
            node,
            spec,
        } = record
            && e == epoch
        {
            return Some(Some(Claim {
                offset: rec.offset,
                node: Bytes::of(node),
                spec,
                meta: Meta::of(rec),
            }));
        }
    }
    None
}

/// The spec a step ran under: the record its claim names, or else the cache.
async fn spec_for<L: Log>(log: &L, step: &Step) -> Result<(SpecFrom, Spec), Stop> {
    if let Some(offset) = step.claim.as_ref().and_then(|c| c.spec) {
        let at = At {
            stream: StreamRef::named("sys.specs"),
            offset,
        };
        let rec = read_one(log, &at).await?;
        let spec =
            records::spec_record(&rec.payload).map_err(|e| Stop::BadSpec(format!("{at}: {e}")))?;
        if spec.id.as_deref() != Some(step.workload.as_str()) {
            return Err(Stop::BadSpec(format!(
                "{at} is not a spec of workload {}",
                step.workload
            )));
        }
        return Ok((SpecFrom::Record(offset), spec));
    }
    let value = log
        .cache_get("workloads", &step.workload)
        .await
        .map_err(read_stop)?
        .ok_or_else(|| Stop::NoSpec(step.workload.clone()))?;
    let spec = records::workloads_value(&value)
        .map_err(|e| Stop::BadSpec(format!("workloads cache: {e}")))?;
    Ok((SpecFrom::Cache, spec))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};

    use super::*;
    use crate::path::parse_at;
    use crate::records::tests::{fixture, fixture_new};

    /// A log in memory: streams by name, a trim floor each, and the cache.
    #[derive(Default)]
    pub(crate) struct MemLog {
        pub(crate) streams: HashMap<String, Vec<Rec>>,
        pub(crate) floors: HashMap<String, u64>,
        pub(crate) cache: HashMap<String, Vec<u8>>,
        /// Other caches than `workloads`, by cache and key.
        pub(crate) caches: HashMap<(String, String), Vec<u8>>,
        pub(crate) reads: std::cell::Cell<u64>,
        /// The most offsets each next page of a stream covers: 0 for a page
        /// with no progress. Whole pages once used up.
        pub(crate) cuts: RefCell<HashMap<String, VecDeque<u64>>>,
        /// Offsets at or past this are in the stream's tail and never served.
        pub(crate) commits: HashMap<String, u64>,
        /// How many more times Felix says it knows no such stream.
        pub(crate) unserved: RefCell<HashMap<String, u32>>,
        /// What `offset_for_time` answers, in place of the first such offset.
        pub(crate) time_answer: Option<Option<u64>>,
    }

    impl MemLog {
        pub(crate) fn put(&mut self, stream: &str, offset: u64, payload: Vec<u8>) {
            self.streams
                .entry(stream.to_owned())
                .or_default()
                .push(Rec {
                    offset,
                    payload,
                    publisher: Some(format!("{stream}-writer")),
                    timestamp_micros: 1_700_000_000_000_000 + offset,
                });
        }

        /// The stream's records, or why Felix does not serve them.
        fn served(&self, stream: &StreamRef) -> Result<&Vec<Rec>, ReadError> {
            if let Some(left) = self.unserved.borrow_mut().get_mut(&stream.name)
                && *left > 0
            {
                *left -= 1;
                return Err(ReadError::NoStream);
            }
            self.streams.get(&stream.name).ok_or(ReadError::NoStream)
        }
    }

    impl Log for MemLog {
        /// As Felix answers: a page to the committed mark, empty at the tail,
        /// refused past it or below the oldest offset held.
        async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
            assert!(end - from <= 256);
            let records = self.served(stream)?;
            if let Some(&oldest) = self.floors.get(&stream.name)
                && from < oldest
            {
                return Err(ReadError::Trimmed { oldest });
            }
            let tail = records.iter().map(|r| r.offset + 1).max().unwrap_or(0);
            if from > tail {
                return Err(ReadError::NotWritten);
            }
            let mut stop = end.min(tail);
            if let Some(&commit) = self.commits.get(&stream.name) {
                stop = stop.min(commit.max(from));
            }
            if let Some(cut) = self
                .cuts
                .borrow_mut()
                .get_mut(&stream.name)
                .and_then(VecDeque::pop_front)
            {
                stop = stop.min(from + cut);
            }
            self.reads.set(self.reads.get() + stop - from);
            Ok(Page {
                records: records
                    .iter()
                    .filter(|r| (from..stop).contains(&r.offset))
                    .cloned()
                    .collect(),
                next: stop,
            })
        }

        async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
            if cache == "workloads" {
                return Ok(self.cache.get(key).cloned());
            }
            Ok(self
                .caches
                .get(&(cache.to_owned(), key.to_owned()))
                .cloned())
        }

        async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
            let records = self.served(stream)?;
            Ok(records.iter().map(|r| r.offset + 1).max().unwrap_or(0))
        }

        async fn offset_for_time(
            &self,
            stream: &StreamRef,
            micros: u64,
        ) -> Result<Option<u64>, ReadError> {
            let records = self.served(stream)?;
            if let Some(answer) = self.time_answer {
                return Ok(answer);
            }
            Ok(records
                .iter()
                .filter(|r| r.timestamp_micros >= micros)
                .map(|r| r.offset)
                .min())
        }
    }

    /// Runs `f` on a clock that jumps over every wait.
    pub(crate) fn run<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(f)
    }

    fn module(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn claim(epoch: u64, spec: Option<u64>, node: &str) -> Vec<u8> {
        let mut r = vec![4];
        match spec {
            Some(s) => {
                r.push(4);
                r.extend(epoch.to_be_bytes());
                r.extend(s.to_be_bytes());
                r.extend(s.to_be_bytes());
            }
            None => {
                r.push(1);
                r.extend(epoch.to_be_bytes());
            }
        }
        r.extend(node.as_bytes());
        r
    }

    fn output(epoch: u64, input_offset: u64, payload: &[u8]) -> Vec<u8> {
        let mut r = vec![4, 0];
        r.extend(epoch.to_be_bytes());
        r.extend(input_offset.to_be_bytes());
        r.extend(0u32.to_be_bytes());
        r.push(3);
        r.extend(b"out");
        r.push(0);
        r.extend(payload);
        r
    }

    fn entry(epoch: u64, input: u16, offset: u64) -> Vec<u8> {
        let mut r = vec![1, 0];
        r.extend(epoch.to_be_bytes());
        r.extend(input.to_be_bytes());
        r.extend(offset.to_be_bytes());
        r.extend(1_700_000_000_000_000u64.to_be_bytes());
        r.extend(0u16.to_be_bytes());
        r
    }

    fn spec(id: &str, inputs: &[&str]) -> Vec<u8> {
        let input = match inputs {
            [one] => format!(r#""input":"{one}""#),
            many => format!(r#""inputs":{}"#, serde_json::json!(many)),
        };
        format!(
            r#"{{"format":1,"id":"{id}","spec":{{"module":"{}",{input},"upgrades":[{{"at":5,"module":"{}"}}]}},"admitted":3}}"#,
            module('a'),
            module('b')
        )
        .into_bytes()
    }

    /// sensors.temp and sensors.humidity are sources; `stats` reads temp;
    /// `alerts` reads stats and humidity through a merge log.
    pub(crate) fn pipeline() -> MemLog {
        let mut log = MemLog::default();
        log.put("sensors.temp", 7, b"21.5".to_vec());
        log.put("sensors.humidity", 4, b"40".to_vec());
        log.put("sys.specs", 10, spec("stats", &["sensors.temp"]));
        log.put(
            "sys.specs",
            11,
            spec("alerts", &["wl.stats.out", "sensors.humidity"]),
        );
        log.put("wl.stats.out", 0, claim(1, Some(10), "node-a"));
        log.put("wl.stats.out", 1, output(1, 7, b"warm"));
        log.put("wl.alerts.out", 0, claim(2, Some(11), "node-b"));
        log.put("wl.alerts.out", 1, output(2, 6, b"\x1b[31mhot\x07"));
        log.put("wl.alerts.merge", 6, entry(2, 0, 1));
        log
    }

    fn walk(log: &MemLog, at: &str) -> Walk {
        run(why(log, parse_at(at).unwrap(), Limits::default()))
    }

    fn step(hop: &Hop) -> &Step {
        match &hop.what {
            What::Step(step) => step,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn i5_walks_through_a_merge_log_and_one_input_to_the_source() {
        let log = pipeline();
        let w = walk(&log, "/proc/alerts@1");
        assert_eq!(w.end, End::Source);
        let at: Vec<String> = w.hops.iter().map(|h| h.at.to_string()).collect();
        assert_eq!(at, ["wl.alerts.out@1", "wl.stats.out@1", "sensors.temp@7"]);

        let alerts = step(&w.hops[0]);
        assert_eq!(alerts.epoch, 2);
        assert_eq!(alerts.claim.as_ref().unwrap().offset, 0);
        let spec = alerts.spec.as_ref().unwrap();
        assert_eq!(spec.from, SpecFrom::Record(11));
        // Step 6 is after the upgrade at 5.
        assert_eq!(spec.module, module('b'));
        assert_eq!(spec.admitted, Some(3));
        match alerts.via.as_ref().unwrap() {
            Via::Merge {
                entry,
                index,
                input,
                ..
            } => {
                assert_eq!(entry.to_string(), "wl.alerts.merge@6");
                assert_eq!(*index, 0);
                assert_eq!(input.to_string(), "wl.stats.out@1");
            }
            other => panic!("{other:?}"),
        }
        let stats = step(&w.hops[1]);
        assert_eq!(
            stats.via,
            Some(Via::Single {
                input: parse_source("sensors.temp", 7)
            })
        );
        assert_eq!(stats.spec.as_ref().unwrap().module, module('b'));
        match &w.hops[2].what {
            What::Source { payload } => assert_eq!(payload.kept, b"21.5"),
            other => panic!("{other:?}"),
        }
    }

    fn parse_source(stream: &str, offset: u64) -> At {
        At {
            stream: StreamRef::named(stream),
            offset,
        }
    }

    #[test]
    fn i5_a_merge_entry_naming_an_input_the_spec_lacks_stops_the_walk() {
        let mut log = pipeline();
        log.streams.remove("wl.alerts.merge");
        log.put("wl.alerts.merge", 6, entry(2, 2, 1));
        let w = walk(&log, "/proc/alerts@1");
        assert!(
            matches!(
                w.end,
                End::Stopped {
                    why: Stop::BadMerge(_),
                    ..
                }
            ),
            "{:?}",
            w.end
        );
        // The hop found so far is kept.
        assert_eq!(w.hops.len(), 1);
        assert!(step(&w.hops[0]).via.is_none());
    }

    #[test]
    fn i4_without_the_claim_the_spec_comes_from_the_cache_and_says_so() {
        let mut log = pipeline();
        log.streams.get_mut("wl.stats.out").unwrap().remove(0);
        log.cache.insert(
            "stats".into(),
            format!(
                r#"{{"format":1,"value":{{"module":"{}","input":"sensors.temp"}}}}"#,
                module('c')
            )
            .into_bytes(),
        );
        let w = walk(&log, "/proc/stats@1");
        assert_eq!(w.end, End::Source);
        let stats = step(&w.hops[0]);
        assert!(stats.claim.is_none());
        let spec = stats.spec.as_ref().unwrap();
        assert_eq!(spec.from, SpecFrom::Cache);
        assert_eq!(spec.module, module('c'));
    }

    #[test]
    fn i4_with_neither_claim_nor_cache_the_walk_stops_and_says_why() {
        let mut log = pipeline();
        log.streams.get_mut("wl.stats.out").unwrap().remove(0);
        let w = walk(&log, "/proc/stats@1");
        assert_eq!(
            w.end,
            End::Stopped {
                at: Some(parse_at("/proc/stats@1").unwrap()),
                why: Stop::NoSpec("stats".into())
            }
        );
    }

    #[test]
    fn i4_a_spec_record_of_another_workload_is_refused() {
        let mut log = pipeline();
        log.streams.get_mut("wl.stats.out").unwrap()[0].payload = claim(1, Some(11), "node-a");
        let w = walk(&log, "/proc/stats@1");
        assert!(
            matches!(
                w.end,
                End::Stopped {
                    why: Stop::BadSpec(_),
                    ..
                }
            ),
            "{:?}",
            w.end
        );
    }

    #[test]
    fn i3_a_loop_is_stopped() {
        let mut log = MemLog::default();
        log.put("sys.specs", 0, spec("a", &["wl.b.out"]));
        log.put("sys.specs", 1, spec("b", &["wl.a.out"]));
        log.put("wl.a.out", 0, claim(1, Some(0), "n"));
        log.put("wl.a.out", 1, output(1, 1, b""));
        log.put("wl.b.out", 0, claim(1, Some(1), "n"));
        log.put("wl.b.out", 1, output(1, 1, b""));
        let w = walk(&log, "/proc/a@1");
        assert!(
            matches!(
                w.end,
                End::Stopped {
                    why: Stop::Loop,
                    ..
                }
            ),
            "{:?}",
            w.end
        );
        assert_eq!(w.hops.len(), 2);
    }

    #[test]
    fn i3_a_deep_pipeline_stops_at_the_hop_limit() {
        let mut log = MemLog::default();
        for n in 0..70u64 {
            let up = format!("wl.p{}.out", n + 1);
            log.put("sys.specs", n, spec(&format!("p{n}"), &[&up]));
            log.put(&format!("wl.p{n}.out"), 0, claim(1, Some(n), "n"));
            log.put(&format!("wl.p{n}.out"), 1, output(1, 1, b""));
        }
        let w = walk(&log, "/proc/p0@1");
        assert_eq!(w.hops.len(), 64);
        assert!(
            matches!(
                w.end,
                End::Stopped {
                    why: Stop::Hops(64),
                    ..
                }
            ),
            "{:?}",
            w.end
        );
    }

    #[test]
    fn i3_the_claim_search_is_bounded() {
        let mut log = MemLog::default();
        log.put("wl.s.out", 0, claim(1, Some(0), "n"));
        for o in 1..=1000u64 {
            log.put("wl.s.out", o, output(1, 0, b""));
        }
        log.put("sensors.x", 0, b"x".to_vec());
        log.put("sys.specs", 0, spec("s", &["sensors.x"]));
        let limits = Limits {
            hops: 64,
            claim_search: 300,
            page: 256,
        };
        let w = run(why(&log, parse_at("/proc/s@1000").unwrap(), limits));
        // Not found within 300 records, so the cache is tried, and is empty.
        assert!(
            matches!(
                w.end,
                End::Stopped {
                    why: Stop::NoSpec(_),
                    ..
                }
            ),
            "{:?}",
            w.end
        );
        // 300 records searched, plus the record itself.
        assert_eq!(log.reads.get(), 301);
    }

    #[test]
    fn a_trimmed_or_missing_record_ends_the_walk_with_the_reason() {
        let mut log = pipeline();
        log.floors.insert("sensors.temp".into(), 8);
        let w = walk(&log, "/proc/stats@1");
        assert_eq!(
            w.end,
            End::Stopped {
                at: Some(parse_source("sensors.temp", 7)),
                why: Stop::Trimmed { oldest: 8 }
            }
        );
        assert_eq!(w.hops.len(), 1);
        assert!(matches!(
            walk(&log, "/proc/stats@9").end,
            End::Stopped {
                why: Stop::NotWritten,
                ..
            }
        ));
        assert!(matches!(
            walk(&log, "/proc/nobody@0").end,
            End::Stopped {
                why: Stop::NoStream,
                ..
            }
        ));
    }

    #[test]
    fn short_and_empty_pages_are_read_on_from() {
        // The claim and the record it is searched back from are on one page
        // of wl.stats.out; a page that stops short must not hide it.
        let mut log = pipeline();
        for o in 2..200 {
            log.put("wl.stats.out", o, output(1, 7, b"warm"));
        }
        let whole = walk(&log, "/proc/stats@150");
        assert_eq!(whole.end, End::Source);
        assert_eq!(step(&whole.hops[0]).claim.as_ref().unwrap().offset, 0);
        log.cuts.borrow_mut().insert(
            "wl.stats.out".into(),
            VecDeque::from([0, 0, 1, 0, 0, 40, 0]),
        );
        log.cuts
            .borrow_mut()
            .insert("sensors.temp".into(), VecDeque::from([0]));
        assert_eq!(walk(&log, "/proc/stats@150"), whole);
        assert!(log.cuts.borrow().values().all(VecDeque::is_empty));
    }

    #[test]
    fn a_record_not_committed_stops_the_walk_and_is_not_called_absent() {
        let mut log = pipeline();
        log.commits.insert("wl.stats.out".into(), 1);
        match walk(&log, "/proc/stats@1").end {
            End::Stopped {
                why: Stop::ReadFailed(why),
                ..
            } => assert_eq!(why, "reading wl.stats.out made no progress past offset 1"),
            other => panic!("{other:?}"),
        }
        // The offset the next record will have is past the end, and says so
        // without waiting.
        assert!(matches!(
            walk(&pipeline(), "/proc/stats@2").end,
            End::Stopped {
                why: Stop::NotWritten,
                ..
            }
        ));
    }

    #[test]
    fn a_claim_trimmed_away_falls_back_to_the_cache() {
        let mut log = pipeline();
        log.floors.insert("wl.stats.out".into(), 1);
        let w = walk(&log, "/proc/stats@1");
        assert!(
            matches!(
                w.end,
                End::Stopped {
                    why: Stop::NoSpec(_),
                    ..
                }
            ),
            "{:?}",
            w.end
        );
    }

    #[test]
    fn i6_a_record_from_a_newer_felixd_ends_the_walk() {
        let mut log = pipeline();
        log.streams.get_mut("wl.stats.out").unwrap()[1].payload[0] = 5;
        let w = walk(&log, "/proc/stats@1");
        match w.end {
            End::Stopped {
                why: Stop::Unknown(e),
                ..
            } => assert!(e.contains("version 5"), "{e}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn records_felixd_wrote_itself_are_the_answer() {
        let mut log = pipeline();
        log.put("wl.stats.out", 2, fixture("failure"));
        let w = walk(&log, "/proc/stats@2");
        assert_eq!(w.end, End::Marker);
        let w = walk(&log, "/proc/stats@0");
        assert_eq!(w.end, End::Marker);
    }

    #[test]
    fn a_rejection_is_walked_to_the_input_it_refused() {
        let mut log = pipeline();
        let mut rejection = fixture("rejection");
        // Epoch 1 and input 7, so it is stats' and reads sensors.temp@7.
        rejection[2..10].copy_from_slice(&1u64.to_be_bytes());
        rejection[10..18].copy_from_slice(&7u64.to_be_bytes());
        log.put("wl.stats.out", 2, rejection);
        let w = walk(&log, "/proc/stats@2");
        assert_eq!(w.end, End::Source);
        assert!(matches!(
            step(&w.hops[0]).result,
            StepResult::Rejection { code: 7, .. }
        ));
    }

    #[test]
    fn a_stream_walk_starts_at_a_source() {
        let log = pipeline();
        let w = walk(&log, "/stream/sensors.temp@7");
        assert_eq!(w.end, End::Source);
        assert_eq!(w.hops.len(), 1);
    }

    /// `weather` reads sensors.temp and binds an effect, so its steps are
    /// numbered on its merge log: input 0 is sensors.temp, input 1 its
    /// response stream. Step 3 was the response to its request at step 30.
    fn effects_pipeline() -> MemLog {
        let mut log = pipeline();
        let bound = format!(
            r#"{{"format":1,"id":"weather","spec":{{"module":"{}","input":"sensors.temp","output":"wl.weather.out","effects":{{"kinds":["felixd:http/fetch@0.1.0"]}}}}}}"#,
            module('a')
        );
        log.put("sys.specs", 12, bound.into_bytes());
        log.put("wl.weather.out", 0, claim(6, Some(12), "node-c"));
        // The fixture's request: epoch 6, step 30, output 1.
        log.put("wl.weather.out", 1, fixture_new("effect-request"));
        log.put("wl.weather.out", 2, output(6, 3, b"21.5 at the station"));
        log.put("wl.weather.merge", 30, entry(6, 0, 7));
        log.put("wl.weather.merge", 3, entry(6, 1, 2));
        log.put("wl.weather.resp", 0, fixture_new("response-claim"));
        log.put("wl.weather.resp", 1, fixture_new("response-start"));
        log.put("wl.weather.resp", 2, fixture_new("response-ok"));
        log
    }

    #[test]
    fn a_step_at_a_response_ends_at_the_effects_answer() {
        let log = effects_pipeline();
        let w = walk(&log, "/proc/weather@2");
        assert_eq!(w.end, End::Response);
        assert!(w.end.complete());
        assert_eq!(w.hops.len(), 2);
        match &step(&w.hops[0]).via {
            Some(Via::Merge { index, input, .. }) => {
                assert_eq!(*index, 1);
                assert_eq!(input.to_string(), "wl.weather.resp@2");
            }
            other => panic!("{other:?}"),
        }
        match &w.hops[1].what {
            What::Response {
                workload,
                request,
                outcome,
                body,
                ..
            } => {
                assert_eq!(workload, "weather");
                assert_eq!(*request, (30, 1, 6));
                assert_eq!(outcome, "ok");
                assert_eq!(body.kept, b"{\"temp\":21.5}");
            }
            other => panic!("{other:?}"),
        }
        let text = crate::render::text(&w);
        assert!(text.contains("response ok"), "{text}");
        assert!(
            text.contains("effect request of step 30, output 1, epoch 6, on wl.weather.out"),
            "{text}"
        );
        let json: serde_json::Value = serde_json::from_str(&crate::render::json(&w)).unwrap();
        assert_eq!(json["end"]["reached"], "effect-response");
        assert_eq!(json["hops"][1]["is"]["response"]["request"]["step"], 30);
    }

    #[test]
    fn an_effect_request_is_walked_to_the_input_that_asked_for_it() {
        let log = effects_pipeline();
        let w = walk(&log, "/proc/weather@1");
        assert_eq!(w.end, End::Source);
        let first = step(&w.hops[0]);
        assert!(matches!(
            &first.result,
            StepResult::Request { index: 1, held: false, kind, credential: Some(c), .. }
                if kind == "felixd:http/fetch@0.1.0" && c == "weather-api"
        ));
        assert_eq!(w.hops[1].at.to_string(), "sensors.temp@7");
        let text = crate::render::text(&w);
        assert!(
            text.contains("effect request 1 felixd:http/fetch@0.1.0 with credential weather-api"),
            "{text}"
        );
    }

    #[test]
    fn an_executors_own_records_and_host_traps_are_felixds() {
        let mut log = effects_pipeline();
        log.put("wl.weather.out", 3, fixture_new("host-trap"));
        assert_eq!(walk(&log, "/proc/weather@3").end, End::Marker);
        assert_eq!(walk(&log, "/stream/wl.weather.resp@0").end, End::Marker);
        assert_eq!(walk(&log, "/stream/wl.weather.resp@1").end, End::Marker);
        assert_eq!(walk(&log, "/stream/wl.weather.resp@2").end, End::Response);
    }

    #[test]
    fn a_merge_entry_past_the_response_stream_is_refused() {
        let mut log = effects_pipeline();
        log.streams.remove("wl.weather.merge");
        log.put("wl.weather.merge", 3, entry(6, 2, 2));
        let w = walk(&log, "/proc/weather@2");
        match &w.end {
            End::Stopped {
                why: Stop::BadMerge(why),
                ..
            } => assert!(why.contains("names input 2, the spec steps 2"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_unknown_response_outcome_stops_as_too_new() {
        let mut log = effects_pipeline();
        let mut answer = fixture_new("response-held");
        let last = answer.len() - 1;
        answer[last] = 9;
        log.streams.remove("wl.weather.resp");
        log.put("wl.weather.resp", 2, answer);
        let w = walk(&log, "/proc/weather@2");
        match &w.end {
            End::Stopped {
                why: Stop::Unknown(why),
                ..
            } => assert!(
                why.contains("felixd formats up to 0.2.0-preview.2"),
                "{why}"
            ),
            other => panic!("{other:?}"),
        }
    }
}
