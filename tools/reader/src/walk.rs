//! `fx why`: the walk from a record back to its source.
//!
//! For a record on workload `W`'s output stream: the step that wrote it, the
//! claim of the writer's epoch, the spec that claim names, and the input
//! record the step consumed; then the same for that input, upstream, until a
//! record no workload wrote. See docs/components/fx.md#the-why-walk.
//!
//! The walk reads through [`Log`], which has no way to write (I1).

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use felixd_core::output::{self, Record as OutRecord};
use felixd_core::response::{self, Outcome, Record as ResponseRecord};
use felixd_core::spec::WorkloadSpec;
use felixd_core::{DecodeError, merge};
use futures_util::future::join_all;
use tokio::time::Instant;

use crate::formats;
use crate::path::{At, StreamRef, merge_stream};

/// The most bytes of a payload the walk keeps. Text output shows fewer.
pub const KEEP_BYTES: usize = 4096;

/// How far a walk goes.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Records the walk explains, at most.
    pub hops: usize,
    /// Records read back from an output to find its epoch's claim.
    pub claim_search: u64,
    /// Records asked for in one read.
    pub page: u32,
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
pub struct Rec {
    pub offset: u64,
    pub payload: Vec<u8>,
    /// The principal Felix says published it, when it recorded one.
    pub publisher: Option<String>,
    pub timestamp_micros: u64,
}

/// Why a read gave no records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Felix holds this stream only from `oldest` on.
    Trimmed { oldest: u64 },
    /// The offset is past the stream's end.
    NotWritten,
    /// Felix knows no such stream, or does not serve it yet.
    NoStream,
    /// No broker was ever given the stream: there is none, or it was made a
    /// moment ago. A broker that just came up can also say it of a stream
    /// that has records, so [`known_tail`] asks twice.
    Unassigned,
    /// No broker serves the stream right now, as while its leader moves.
    NotReady(String),
    /// The token does not allow the read, as Felix said it.
    Refused(String),
    /// Anything else, as Felix or the network said it.
    Failed(String),
}

/// What one read of a range gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// In order; offsets with no record are absent.
    pub records: Vec<Rec>,
    /// Where the next read starts: every offset below it was looked at.
    pub next: u64,
}

/// Records asked for in one read, at most.
pub(crate) const PAGE: u64 = 256;

/// How long a stream may take to be served, or to commit a record its tail
/// counts, before a read gives up. As felixd's.
pub const READY_WITHIN: Duration = Duration::from_secs(20);

/// The pause before a read that made no progress is sent again. As felixd's.
const PROGRESS_PAUSE: Duration = Duration::from_millis(50);
/// The pause before asking again for a stream that is not served yet.
const SERVED_PAUSE: Duration = Duration::from_millis(200);

/// The records at offsets `from..end`, in order; offsets with no record are
/// absent. It is the whole range or an error: a caller takes a record that is
/// missing here to be missing on the stream.
pub async fn read<L: Log>(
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

/// Calls `call` until Felix serves what it asks for, as felixd does: a stream
/// just created, or whose leader is moving, is refused for a moment.
pub async fn served<T, F, Fut>(mut call: F) -> Result<T, ReadError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, ReadError>>,
{
    let started = Instant::now();
    loop {
        match call().await {
            Err(ReadError::NoStream | ReadError::Unassigned | ReadError::NotReady(_))
                if started.elapsed() < READY_WITHIN =>
            {
                tokio::time::sleep(SERVED_PAUSE).await;
            }
            answer => return answer,
        }
    }
}

/// Where `stream` ends, or `None` when there is no such stream. Felix also
/// says that for a moment of one just made, or whose leader moves, so it is
/// asked once more. Two are enough: felix-client tries for about two seconds
/// each time before it says so. A caller that has seen the stream used knows
/// better than either answer, and must not take `None` for empty.
pub async fn known_tail<L: Log>(log: &L, stream: &StreamRef) -> Result<Option<u64>, ReadError> {
    let mut tail = log.tail(stream).await;
    if matches!(tail, Err(ReadError::NoStream | ReadError::Unassigned)) {
        tokio::time::sleep(SERVED_PAUSE).await;
        tail = log.tail(stream).await;
    }
    match tail {
        Ok(tail) => Ok(Some(tail)),
        Err(ReadError::NoStream | ReadError::Unassigned) => Ok(None),
        Err(error) => Err(error),
    }
}

/// [`known_tail`] of each, asked together: felix-client tries for a second or
/// more before it says there is no such stream.
pub async fn known_tails<L: Log>(
    log: &L,
    streams: &[StreamRef],
) -> Vec<Result<Option<u64>, ReadError>> {
    join_all(streams.iter().map(|stream| known_tail(log, stream))).await
}

/// Reads at `from` until the page gets past it, as felixd's `advancing`. A
/// stream's tail counts records Felix has not committed, and a page stops
/// short of those, so an empty page below the tail says nothing yet.
pub(crate) async fn advancing<L: Log>(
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
#[allow(async_fn_in_trait)] // Used by our own programs, each on one thread.
pub trait Log {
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

/// A borrowed reader reads as the one it borrows, as [`crate::cluster::Caches`]
/// does, so one reader can stand in for two namespaces' where they are the
/// same.
impl<T: Log> Log for &T {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        (**self).page(stream, from, end).await
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        (**self).cache_get(cache, key).await
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        (**self).tail(stream).await
    }

    async fn offset_for_time(
        &self,
        stream: &StreamRef,
        micros: u64,
    ) -> Result<Option<u64>, ReadError> {
        (**self).offset_for_time(stream, micros).await
    }
}

/// Bytes from the log, cut to [`KEEP_BYTES`], with their full length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bytes {
    pub kept: Vec<u8>,
    pub len: usize,
}

impl Bytes {
    /// `bytes`, cut to what a walk keeps.
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            kept: bytes.iter().take(KEEP_BYTES).copied().collect(),
            len: bytes.len(),
        }
    }
}

/// When a record was appended and who published it, as Felix recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub timestamp_micros: u64,
    pub publisher: Option<Bytes>,
}

impl Meta {
    pub(crate) fn of(rec: &Rec) -> Self {
        Self {
            timestamp_micros: rec.timestamp_micros,
            publisher: rec.publisher.as_deref().map(|p| Bytes::of(p.as_bytes())),
        }
    }
}

/// One record the walk read, and what it found about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hop {
    pub at: At,
    pub meta: Meta,
    pub what: What,
}

/// The value of a field of a record felixd wrote itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    /// A number, a digest or one of felixd's own names for something.
    Word(String),
    /// Bytes from the record, which may be anything.
    Text(Bytes),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// A step's output or rejection.
    Step(Box<Step>),
    /// A record felixd wrote itself: a claim, failure, trim and so on.
    Marker {
        workload: String,
        epoch: u64,
        kind: String,
        /// Its fields, named, such as the node or the class of an error.
        says: Vec<(&'static str, Said)>,
        /// Its text for people, which may be empty.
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
pub struct Step {
    pub workload: String,
    pub epoch: u64,
    /// The step's offset: on the input for one input, on the merge log for
    /// several or for a workload that binds effects.
    pub step: u64,
    pub result: StepResult,
    pub claim: Option<Claim>,
    pub spec: Option<SpecFound>,
    pub via: Option<Via>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepResult {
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
        /// What the call acts on, and what its target deduplicates on in
        /// place of the request's own id (workload contract 0.4).
        target: Option<String>,
        key: Option<String>,
        held: bool,
        body: Bytes,
    },
}

/// The claim of the epoch that wrote a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub offset: u64,
    /// The node id the claim states for itself.
    pub node: Bytes,
    pub spec: Option<u64>,
    pub meta: Meta,
}

/// Where a step's spec came from (I4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpecFrom {
    /// The `sys.specs` record the claim names: the spec that ran.
    Record(u64),
    /// The `workloads` cache: the current spec, which may not be the one that ran.
    Cache,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecFound {
    pub from: SpecFrom,
    /// The module that ran this step.
    pub module: String,
    pub inputs: Vec<String>,
    pub admitted: Option<Admitted>,
}

/// The decision a spec record names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    /// Its offset on `wl.admission.out`.
    pub at: u64,
    /// The namespace that stream is in, when it isn't the record's: one
    /// admission can decide for several (decision 0036).
    pub namespace: Option<String>,
}

/// Which input record the step consumed (I5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Via {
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
pub enum End {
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
    pub fn complete(&self) -> bool {
        matches!(self, Self::Source | Self::Marker | Self::Response)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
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
pub struct Walk {
    pub start: At,
    pub hops: Vec<Hop>,
    pub end: End,
}

/// Walks back from `start`.
pub async fn why<L: Log>(log: &L, start: At, limits: Limits) -> Walk {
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
    let mut found = match written(workload, &rec.payload) {
        Ok(What::Step(step)) => *step,
        Ok(what) => {
            let hop = Hop {
                at: at.clone(),
                meta,
                what,
            };
            return Ok((hop, Next::Done(End::Marker)));
        }
        Err(why) => return Err(Box::new((None, why))),
    };
    let partial = |found: &Step| {
        Some(Hop {
            at: at.clone(),
            meta: meta.clone(),
            what: What::Step(Box::new(found.clone())),
        })
    };

    found.claim = match find_claim(log, &at.stream, at.offset, found.epoch, limits).await {
        Ok(claim) => claim,
        Err(why) => return Err(Box::new((partial(&found), why))),
    };
    let (from, spec, admitted) = match spec_for(log, &found).await {
        Ok(spec) => spec,
        Err(why) => return Err(Box::new((partial(&found), why))),
    };
    found.spec = Some(SpecFound {
        from,
        module: spec.module_at(found.step).to_owned(),
        inputs: spec.inputs.clone(),
        admitted,
    });

    let sources = spec.sources();
    let via = match sources.as_slice() {
        [one] if !spec.merged() => Via::Single {
            input: At {
                stream: StreamRef::named(one),
                offset: found.step,
            },
        },
        inputs => {
            let entry = At {
                stream: StreamRef::named(&merge_stream(&found.workload)),
                offset: found.step,
            };
            let rec = match read_one(log, &entry).await {
                Ok(rec) => rec,
                Err(why) => return Err(Box::new((partial(&found), why))),
            };
            let (index, offset) = match merge::decode(&rec.payload) {
                Ok(merge::Record::Entry { entry, .. }) => (entry.input, entry.offset),
                Ok(merge::Record::Claim { .. }) => {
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

/// What a record on a workload's output stream says of itself. A step comes
/// without its claim, spec and input, which are in other records.
pub(crate) fn written(workload: &str, payload: &[u8]) -> Result<What, Stop> {
    let workload = workload.to_owned();
    let record = output::decode(payload).map_err(|e| undecoded(&e))?;
    let (written, result) = match record {
        OutRecord::Output(written, output) => (
            written,
            StepResult::Output {
                index: written.header.index,
                name: output.name.to_owned(),
                key: output.key.map(Bytes::of),
                payload: Bytes::of(output.payload),
            },
        ),
        OutRecord::Rejection(written, rejected) => (
            written,
            StepResult::Rejection {
                code: rejected.code,
                detail: Bytes::of(rejected.detail),
            },
        ),
        OutRecord::Request(written, request) => (
            written,
            StepResult::Request {
                index: written.header.index,
                kind: request.kind.to_owned(),
                credential: request.credential.map(str::to_owned),
                target: request.target.map(str::to_owned),
                key: request.key.map(str::to_owned),
                held: request.held,
                body: Bytes::of(request.body),
            },
        ),
        marker => return Ok(marker_of(workload, &marker)),
    };
    Ok(What::Step(Box::new(Step {
        workload,
        epoch: written.epoch,
        step: written.header.input_offset,
        result,
        claim: None,
        spec: None,
        via: None,
    })))
}

/// A hop at a record on a workload's response stream: an answer ends the
/// walk, since it came from outside the log; a claim or a start is felixd's
/// own record.
fn response_hop(at: &At, meta: Meta, workload: &str, payload: &[u8]) -> Result<(Hop, Next), Stop> {
    let record = response::decode(payload).map_err(|e| undecoded(&e))?;
    let workload = workload.to_owned();
    let (what, end) = match record {
        ResponseRecord::Response { epoch, response } => {
            let fired;
            let (outcome, code, body) = match &response.outcome {
                Outcome::Ok(result) => ("ok", None, Bytes::of(result)),
                Outcome::Error { code, detail } => {
                    ("error", Some(*code), Bytes::of(detail.as_bytes()))
                }
                Outcome::Timeout => ("timeout", None, Bytes::of(b"")),
                Outcome::Unknown => ("unknown", None, Bytes::of(b"")),
                Outcome::Backpressure => ("backpressure", None, Bytes::of(b"")),
                Outcome::Held => ("held", None, Bytes::of(b"")),
                // An alarm's firing: the workload reads it as this too, with
                // the time as `now` answers it.
                Outcome::Fired { at } => {
                    fired = at.to_be_bytes();
                    ("ok", None, Bytes::of(&fired))
                }
            };
            let request = response.request;
            let what = What::Response {
                workload,
                epoch,
                request: (
                    request.header.input_offset,
                    request.header.index,
                    request.epoch,
                ),
                outcome: outcome.to_owned(),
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
                says: vec![("node", Said::Text(Bytes::of(node.as_bytes())))],
                body: Bytes::of(b""),
            },
            End::Marker,
        ),
        ResponseRecord::Started {
            epoch,
            request,
            service,
        } => {
            let at_service =
                service.map_or_else(String::new, |s| format!(" at the {} service", s.kind));
            let what = What::Marker {
                workload,
                epoch,
                kind: format!(
                    "an executor's start{at_service} of the request of step {}, output {}, epoch {}",
                    request.header.input_offset, request.header.index, request.epoch
                ),
                says: Vec::new(),
                body: Bytes::of(b""),
            };
            (what, End::Marker)
        }
    };
    let hop = Hop {
        at: at.clone(),
        meta,
        what,
    };
    Ok((hop, Next::Done(end)))
}

/// Why a record that did not decode ends the walk.
fn undecoded(error: &DecodeError) -> Stop {
    match formats::refused(error) {
        (true, why) => Stop::Unknown(why),
        (false, why) => Stop::Malformed(why),
    }
}

/// What [`What::Marker`] calls the claim of a workload's epoch.
pub(crate) const CLAIM: &str = "a claim";

/// A record felixd wrote itself: what it is, its fields and its text.
fn marker_of(workload: String, record: &OutRecord<'_>) -> What {
    let text = |bytes: &[u8]| Said::Text(Bytes::of(bytes));
    let word = |value: &dyn std::fmt::Display| Said::Word(value.to_string());
    let (kind, says, body): (&str, Vec<(&'static str, Said)>, &[u8]) = match record {
        OutRecord::Claim {
            node, spec, floor, ..
        } => {
            let mut says = vec![("node", text(node))];
            says.extend(spec.map(|s| ("spec", word(&s))));
            says.extend(floor.map(|f| ("floor", word(&f))));
            (CLAIM, says, b"")
        }
        OutRecord::Failure {
            spec_version,
            class,
            reason,
            ..
        } => (
            "a failure record",
            vec![("class", word(class)), ("spec version", word(spec_version))],
            reason,
        ),
        OutRecord::NeedsOperator {
            spec,
            reason,
            detail,
            ..
        } => (
            "a needs-operator record",
            vec![("reason", word(reason)), ("spec", word(spec))],
            detail,
        ),
        OutRecord::Trim { body, .. } => ("a trim record", Vec::new(), body),
        OutRecord::Degraded {
            spec,
            class,
            node,
            detail,
            ..
        } => (
            "a degraded record",
            vec![
                ("class", word(class)),
                ("spec", word(spec)),
                ("node", text(node)),
            ],
            detail,
        ),
        OutRecord::Divergence { found, .. } => {
            let digest = |d: Option<&[u8; 32]>| {
                Said::Word(d.map_or_else(
                    || "nothing".to_owned(),
                    |d| d.iter().map(|b| format!("{b:02x}")).collect(),
                ))
            };
            let mut says = vec![
                ("spec", word(&found.spec)),
                ("input", word(&found.header.input_offset)),
                ("output", word(&found.header.index)),
                ("node", text(found.node)),
                ("recorded", digest(found.expected)),
                ("replayed", digest(found.actual)),
                ("contract", text(found.abi.contract)),
                ("wasmtime", text(found.abi.wasmtime)),
                ("felixd", text(found.abi.felixd)),
            ];
            says.extend(found.snapshot.map(|s| ("snapshot", word(&s))));
            ("a divergence record", says, found.detail)
        }
        OutRecord::HostTrap {
            spec,
            step,
            node,
            detail,
            ..
        } => (
            "a host trap record",
            vec![
                ("spec", word(spec)),
                ("step", word(step)),
                ("node", text(node)),
            ],
            detail,
        ),
        OutRecord::Output(..) | OutRecord::Rejection(..) | OutRecord::Request(..) => {
            ("a step's record", Vec::new(), b"")
        }
    };
    What::Marker {
        workload,
        epoch: record.epoch(),
        kind: kind.to_owned(),
        says,
        body: Bytes::of(body),
    }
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

pub(crate) fn read_stop(error: ReadError) -> Stop {
    match error {
        ReadError::Trimmed { oldest } => Stop::Trimmed { oldest },
        ReadError::NotWritten => Stop::NotWritten,
        ReadError::NoStream | ReadError::Unassigned => Stop::NoStream,
        ReadError::NotReady(e) | ReadError::Refused(e) | ReadError::Failed(e) => {
            Stop::ReadFailed(e)
        }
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
        let Ok(record) = output::decode(&rec.payload) else {
            continue;
        };
        if record.epoch() < epoch {
            return Some(None);
        }
        if let OutRecord::Claim {
            epoch: e,
            node,
            spec,
            ..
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

/// The spec a step ran under, where it was found, and admission's decision
/// when a record names one: the record its claim names, or else the cache.
async fn spec_for<L: Log>(
    log: &L,
    step: &Step,
) -> Result<(SpecFrom, WorkloadSpec, Option<Admitted>), Stop> {
    if let Some(offset) = step.claim.as_ref().and_then(|c| c.spec) {
        let at = At {
            stream: StreamRef::named("sys.specs"),
            offset,
        };
        let rec = read_one(log, &at).await?;
        let record =
            formats::spec_record(&rec.payload).map_err(|e| Stop::BadSpec(format!("{at}: {e}")))?;
        if record.id != step.workload {
            return Err(Stop::BadSpec(format!(
                "{at} is not a spec of workload {}",
                step.workload
            )));
        }
        // felixd-core at this pin reads past the field.
        let named = |payload: &[u8]| {
            let record: serde_json::Value = serde_json::from_slice(payload).ok()?;
            Some(record.get("admitted_in")?.as_str()?.to_owned())
        };
        let admitted = record.admitted.map(|at| Admitted {
            at,
            namespace: named(&rec.payload),
        });
        return Ok((SpecFrom::Record(offset), record.spec, admitted));
    }
    let value = log
        .cache_get("workloads", &step.workload)
        .await
        .map_err(read_stop)?
        .ok_or_else(|| Stop::NoSpec(step.workload.clone()))?;
    let spec = formats::workloads_value(&value)
        .map_err(|e| Stop::BadSpec(format!("workloads cache: {e}")))?;
    Ok((SpecFrom::Cache, spec, None))
}

#[cfg(test)]
mod tests;
