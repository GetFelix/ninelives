//! felixd's records, read as felixd 0.1.0 through 0.2.0-preview.2 write them.
//!
//! The formats are felixd's `docs/records.md` at each release in [`FELIXD`];
//! `images/components.toml` pins one of them. A later release only adds
//! kinds and fields, so a cluster upgraded in place holds records of both and
//! fx reads both. fx keeps its own decoders (decision 0011) and tests them
//! against bytes felixd-core wrote (`tests/fixtures/felixd-*.txt`). A version
//! or kind not listed here is refused, never guessed.
//!
//! Records come from workloads and nodes that may be hostile, so every length
//! is checked against the record before it is used.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::fmt;

use serde_json::{Map, Value};

use crate::path::{valid_id, valid_stream};

/// The felixd releases whose formats these are, oldest first. CI checks that
/// `images/components.toml` pins one of them. 0.1.1 writes what 0.1.0 does.
pub(crate) const FELIXD: [&str; 4] = ["0.1.0", "0.1.1", "0.2.0-preview.1", "0.2.0-preview.2"];

/// The newest of [`FELIXD`], named where a record is too new to read.
pub(crate) const NEWEST: &str = "0.2.0-preview.2";

/// [`FELIXD`] as people read a list: "0.1.0, 0.1.1 and 1.0.0".
pub(crate) fn releases() -> String {
    match FELIXD.split_last() {
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

// Output stream versions and kinds.
const VERSION: u8 = 4;
const UNNAMED: u8 = 3;
const OUTPUTS_ONLY: u8 = 2;
const OUTPUT: u8 = 0;
const CLAIM: u8 = 1;
const FAILURE: u8 = 2;
const REJECTION: u8 = 3;
const CLAIM_UNDER: u8 = 4;
const CLASSED_FAILURE: u8 = 5;
const NEEDS_OPERATOR: u8 = 6;
const TRIM: u8 = 7;
const DEGRADED: u8 = 8;
const DIVERGENCE: u8 = 9;
const EFFECT_REQUEST: u8 = 10;
const HOST_TRAP: u8 = 11;
const HELD_REQUEST: u8 = 12;

// Merge log.
const MERGE_VERSION: u8 = 1;
const MERGE_ENTRY: u8 = 0;
const MERGE_CLAIM: u8 = 1;

// Response stream.
const RESPONSE_VERSION: u8 = 1;
const RESPONSE: u8 = 0;
const RESPONSE_CLAIM: u8 = 1;
const RESPONSE_START: u8 = 2;

/// The name felixd gives an output that names none.
pub(crate) const DEFAULT_NAME: &str = "out";

/// Why a record could not be read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DecodeError {
    /// A version this fx does not know, so likely a newer felixd.
    UnknownVersion(u8),
    /// A kind this fx does not know for the record's version.
    UnknownKind { version: u8, kind: u8 },
    /// Shorter than its fields say.
    Truncated,
    /// Bytes after a record that has no room for them.
    TrailingBytes(usize),
    /// An output's name breaks felixd's rule.
    InvalidName,
    /// An output's key flag is neither 0 nor 1.
    InvalidKeyFlag(u8),
    /// A rejection's index is not 0.
    RejectionIndex(u32),
    /// An effect request's kind or credential breaks felixd's rule.
    InvalidRequest,
    /// A response's outcome this fx does not know.
    UnknownOutcome(u8),
    /// A response's error detail is not UTF-8.
    InvalidDetail,
}

impl DecodeError {
    /// Whether the record is likely from a newer felixd, rather than broken.
    pub(crate) fn is_unknown(&self) -> bool {
        matches!(
            self,
            Self::UnknownVersion(_) | Self::UnknownKind { .. } | Self::UnknownOutcome(_)
        )
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownVersion(v) => write!(
                f,
                "record version {v}, which this fx (felixd formats up to {NEWEST}) does not know"
            ),
            Self::UnknownKind { version, kind } => write!(
                f,
                "record version {version} kind {kind}, which this fx (felixd formats up to {NEWEST}) does not know"
            ),
            Self::UnknownOutcome(o) => write!(
                f,
                "response outcome {o}, which this fx (felixd formats up to {NEWEST}) does not know"
            ),
            Self::Truncated => f.write_str("the record is shorter than its fields say"),
            Self::TrailingBytes(n) => write!(f, "{n} bytes after the end of the record"),
            Self::InvalidName => f.write_str("the output's name breaks felixd's rule"),
            Self::InvalidKeyFlag(b) => write!(f, "key flag {b}, not 0 or 1"),
            Self::RejectionIndex(i) => write!(f, "a rejection with index {i}, not 0"),
            Self::InvalidRequest => {
                f.write_str("the effect request's kind or credential breaks felixd's rule")
            }
            Self::InvalidDetail => f.write_str("the response's error detail is not UTF-8"),
        }
    }
}

/// Reads fields front to back, never past the end.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.rest.len() {
            return Err(DecodeError::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        self.bytes(N)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.rest)
    }
}

/// A record felixd writes itself, not a step's result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MarkerKind {
    Failure,
    NeedsOperator,
    Trim,
    Degraded,
    Divergence,
    HostTrap,
}

impl MarkerKind {
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Failure => "a failure record",
            Self::NeedsOperator => "a needs-operator record",
            Self::Trim => "a trim record",
            Self::Degraded => "a degraded record",
            Self::Divergence => "a divergence record",
            Self::HostTrap => "a host trap record",
        }
    }
}

/// A record on a workload's output stream, `wl.<id>.out`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OutRecord<'a> {
    /// What a step returned.
    Output {
        epoch: u64,
        input_offset: u64,
        index: u32,
        name: &'a str,
        key: Option<&'a [u8]>,
        payload: &'a [u8],
    },
    /// What a step asked an executor to do: an effect request, which is one
    /// of the step's outputs. `held` when it was asked for at the spec's
    /// bound on outstanding requests, so no executor performs it.
    Request {
        epoch: u64,
        input_offset: u64,
        index: u32,
        kind: &'a str,
        credential: Option<&'a str>,
        body: &'a [u8],
        held: bool,
    },
    /// A step that admission's projector refused.
    Rejection {
        epoch: u64,
        input_offset: u64,
        code: u32,
        detail: &'a [u8],
    },
    /// A node starting an epoch. `spec` is the `sys.specs` offset of the spec
    /// it ran, when the claim names one.
    Claim {
        epoch: u64,
        node: &'a [u8],
        spec: Option<u64>,
    },
    /// Anything else felixd writes; its body is not read further.
    Marker {
        epoch: u64,
        kind: MarkerKind,
        body: &'a [u8],
    },
}

impl OutRecord<'_> {
    pub(crate) fn epoch(&self) -> u64 {
        match self {
            Self::Output { epoch, .. }
            | Self::Request { epoch, .. }
            | Self::Rejection { epoch, .. }
            | Self::Claim { epoch, .. }
            | Self::Marker { epoch, .. } => *epoch,
        }
    }
}

/// Decodes a record from a workload's output stream.
pub(crate) fn output(record: &[u8]) -> Result<OutRecord<'_>, DecodeError> {
    let mut r = Reader::new(record);
    let version = r.u8()?;
    if version == OUTPUTS_ONLY {
        let input_offset = r.u64()?;
        let index = r.u32()?;
        let epoch = r.u64()?;
        return Ok(OutRecord::Output {
            epoch,
            input_offset,
            index,
            name: DEFAULT_NAME,
            key: None,
            payload: r.rest(),
        });
    }
    if version != VERSION && version != UNNAMED {
        return Err(DecodeError::UnknownVersion(version));
    }
    let kind = r.u8()?;
    let known = matches!(kind, OUTPUT | CLAIM | FAILURE)
        || (version == VERSION
            && matches!(
                kind,
                REJECTION
                    | CLAIM_UNDER
                    | CLASSED_FAILURE
                    | NEEDS_OPERATOR
                    | TRIM
                    | DEGRADED
                    | DIVERGENCE
                    | EFFECT_REQUEST
                    | HOST_TRAP
                    | HELD_REQUEST
            ));
    if !known {
        return Err(DecodeError::UnknownKind { version, kind });
    }
    let epoch = r.u64()?;
    let marker = |kind| OutRecord::Marker {
        epoch,
        kind,
        body: r.rest,
    };
    match kind {
        OUTPUT => {
            let input_offset = r.u64()?;
            let index = r.u32()?;
            if version == UNNAMED {
                return Ok(OutRecord::Output {
                    epoch,
                    input_offset,
                    index,
                    name: DEFAULT_NAME,
                    key: None,
                    payload: r.rest(),
                });
            }
            let name_len = r.u8()?;
            let name = std::str::from_utf8(r.bytes(name_len.into())?)
                .map_err(|_| DecodeError::InvalidName)?;
            if !valid_id(name) {
                return Err(DecodeError::InvalidName);
            }
            let key = match r.u8()? {
                0 => None,
                1 => {
                    let len = usize::try_from(r.u32()?).map_err(|_| DecodeError::Truncated)?;
                    Some(r.bytes(len)?)
                }
                other => return Err(DecodeError::InvalidKeyFlag(other)),
            };
            Ok(OutRecord::Output {
                epoch,
                input_offset,
                index,
                name,
                key,
                payload: r.rest(),
            })
        }
        CLAIM => Ok(OutRecord::Claim {
            epoch,
            node: r.rest(),
            spec: None,
        }),
        CLAIM_UNDER => {
            let spec = r.u64()?;
            let _floor = r.u64()?;
            Ok(OutRecord::Claim {
                epoch,
                spec: Some(spec),
                node: r.rest(),
            })
        }
        REJECTION => {
            let input_offset = r.u64()?;
            let index = r.u32()?;
            if index != 0 {
                return Err(DecodeError::RejectionIndex(index));
            }
            let code = r.u32()?;
            Ok(OutRecord::Rejection {
                epoch,
                input_offset,
                code,
                detail: r.rest(),
            })
        }
        EFFECT_REQUEST | HELD_REQUEST => {
            let input_offset = r.u64()?;
            let index = r.u32()?;
            let kind_len = r.u8()?;
            let effect = std::str::from_utf8(r.bytes(kind_len.into())?)
                .ok()
                .filter(|k| valid_effect_kind(k))
                .ok_or(DecodeError::InvalidRequest)?;
            let credential = match r.u8()? {
                0 => None,
                len => Some(
                    std::str::from_utf8(r.bytes(len.into())?)
                        .ok()
                        .filter(|c| valid_id(c))
                        .ok_or(DecodeError::InvalidRequest)?,
                ),
            };
            Ok(OutRecord::Request {
                epoch,
                input_offset,
                index,
                kind: effect,
                credential,
                body: r.rest(),
                held: kind == HELD_REQUEST,
            })
        }
        HOST_TRAP => Ok(marker(MarkerKind::HostTrap)),
        FAILURE | CLASSED_FAILURE => Ok(marker(MarkerKind::Failure)),
        NEEDS_OPERATOR => Ok(marker(MarkerKind::NeedsOperator)),
        TRIM => Ok(marker(MarkerKind::Trim)),
        DEGRADED => Ok(marker(MarkerKind::Degraded)),
        _ => Ok(marker(MarkerKind::Divergence)),
    }
}

/// A record on a merge log, `wl.<id>.merge`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MergeRecord<'a> {
    /// A step: which input, and which of its offsets, the step at this
    /// record's offset consumed.
    Entry {
        epoch: u64,
        input: u16,
        offset: u64,
        timestamp_micros: u64,
    },
    /// A node starting an epoch of the merge.
    Claim { epoch: u64, node: &'a [u8] },
}

/// Decodes a merge log record.
pub(crate) fn merge(record: &[u8]) -> Result<MergeRecord<'_>, DecodeError> {
    let mut r = Reader::new(record);
    let version = r.u8()?;
    if version != MERGE_VERSION {
        return Err(DecodeError::UnknownVersion(version));
    }
    let kind = r.u8()?;
    let epoch = r.u64()?;
    match kind {
        MERGE_ENTRY => {
            let input = r.u16()?;
            let offset = r.u64()?;
            let timestamp_micros = r.u64()?;
            skip_next(&mut r)?;
            let left = r.rest().len();
            if left > 0 {
                return Err(DecodeError::TrailingBytes(left));
            }
            Ok(MergeRecord::Entry {
                epoch,
                input,
                offset,
                timestamp_micros,
            })
        }
        MERGE_CLAIM => {
            skip_next(&mut r)?;
            Ok(MergeRecord::Claim {
                epoch,
                node: r.rest(),
            })
        }
        kind => Err(DecodeError::UnknownKind { version, kind }),
    }
}

/// Reads past the next-offsets list: a count, then that many offsets.
fn skip_next(r: &mut Reader<'_>) -> Result<(), DecodeError> {
    let count = usize::from(r.u16()?);
    let len = count.checked_mul(8).ok_or(DecodeError::Truncated)?;
    r.bytes(len).map(|_| ())
}

/// felixd's rule for an effect kind (`output::validate_effect_kind`): a
/// versioned interface such as `felixd:http/fetch@0.1.0`, at most 255 bytes;
/// namespace, package and interface start with `a-z` and hold `a-z`, `0-9`
/// and `-`; the version is `A-Z`, `a-z`, `0-9`, `.`, `-` and `+`.
fn valid_effect_kind(kind: &str) -> bool {
    fn wit_name(name: &str) -> bool {
        name.starts_with(|c: char| c.is_ascii_lowercase())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }
    let Some((path, version)) = kind.split_once('@') else {
        return false;
    };
    let Some((namespace, rest)) = path.split_once(':') else {
        return false;
    };
    let Some((package, interface)) = rest.split_once('/') else {
        return false;
    };
    kind.len() <= usize::from(u8::MAX)
        && [namespace, package, interface].iter().all(|n| wit_name(n))
        && !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// An effect request's id: its input offset and index on the output stream,
/// and the epoch that wrote it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RequestId {
    pub(crate) input_offset: u64,
    pub(crate) index: u32,
    pub(crate) epoch: u64,
}

/// How an effect ended, as felixd's executor recorded it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome<'a> {
    Ok(&'a [u8]),
    Error {
        code: u32,
        detail: &'a str,
    },
    Timeout,
    Unknown,
    Backpressure,
    /// The answer to a held request, which no executor performed.
    Held,
}

impl Outcome<'_> {
    pub(crate) fn describe(&self) -> &'static str {
        match self {
            Self::Ok(_) => "ok",
            Self::Error { .. } => "error",
            Self::Timeout => "timeout",
            Self::Unknown => "unknown",
            Self::Backpressure => "backpressure",
            Self::Held => "held",
        }
    }
}

/// A record on a workload's response stream, `wl.<id>.resp`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ResponseRecord<'a> {
    /// An executor's answer to one of the workload's effect requests.
    Response {
        epoch: u64,
        request: RequestId,
        outcome: Outcome<'a>,
    },
    /// The holder's executor starting its epoch on the stream.
    Claim { epoch: u64, node: &'a [u8] },
    /// An executor about to perform a request.
    Start { epoch: u64, request: RequestId },
}

/// Decodes a response stream record.
pub(crate) fn response(record: &[u8]) -> Result<ResponseRecord<'_>, DecodeError> {
    let mut r = Reader::new(record);
    let version = r.u8()?;
    if version != RESPONSE_VERSION {
        return Err(DecodeError::UnknownVersion(version));
    }
    let kind = r.u8()?;
    let epoch = r.u64()?;
    let request = |r: &mut Reader<'_>| -> Result<RequestId, DecodeError> {
        Ok(RequestId {
            input_offset: r.u64()?,
            index: r.u32()?,
            epoch: r.u64()?,
        })
    };
    match kind {
        RESPONSE => {
            let request = request(&mut r)?;
            let outcome = match r.u8()? {
                0 => Outcome::Ok(r.rest()),
                1 => {
                    let code = r.u32()?;
                    let detail =
                        std::str::from_utf8(r.rest()).map_err(|_| DecodeError::InvalidDetail)?;
                    Outcome::Error { code, detail }
                }
                bare @ 2..=5 => {
                    let left = r.rest().len();
                    if left > 0 {
                        return Err(DecodeError::TrailingBytes(left));
                    }
                    match bare {
                        2 => Outcome::Timeout,
                        3 => Outcome::Unknown,
                        4 => Outcome::Backpressure,
                        _ => Outcome::Held,
                    }
                }
                other => return Err(DecodeError::UnknownOutcome(other)),
            };
            Ok(ResponseRecord::Response {
                epoch,
                request,
                outcome,
            })
        }
        RESPONSE_CLAIM => Ok(ResponseRecord::Claim {
            epoch,
            node: r.rest(),
        }),
        RESPONSE_START => {
            let request = request(&mut r)?;
            let left = r.rest().len();
            if left > 0 {
                return Err(DecodeError::TrailingBytes(left));
            }
            Ok(ResponseRecord::Start { epoch, request })
        }
        kind => Err(DecodeError::UnknownKind { version, kind }),
    }
}

/// The parts of a workload's spec the walk uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Spec {
    /// The workload, from a spec record. A `workloads` cache value has none;
    /// its key is the id.
    pub(crate) id: Option<String>,
    pub(crate) module: String,
    /// One input, or several in merge order.
    pub(crate) inputs: Vec<String>,
    /// Module changes, `(at, module)`: from step offset `at` on, `module` ran.
    /// An upgrade from the start also runs the steps before `at`, but only to
    /// build state: it writes none of their outputs.
    pub(crate) upgrades: Vec<(u64, String)>,
    /// The `wl.admission.out` offset of the decision that admitted it.
    pub(crate) admitted: Option<u64>,
    /// The stream its outputs go to, when the spec names one.
    pub(crate) output: Option<String>,
    /// Whether it binds effects (felixd 0.2.0-preview.1 on): its response
    /// stream is then merged in after its inputs.
    pub(crate) effects: bool,
}

impl Spec {
    /// The module that ran the step at `offset`.
    pub(crate) fn module_at(&self, offset: u64) -> &str {
        self.upgrades
            .iter()
            .filter(|(at, _)| *at <= offset)
            .max_by_key(|(at, _)| *at)
            .map_or(self.module.as_str(), |(_, module)| module.as_str())
    }

    /// The streams the workload steps, in the order merge entries number
    /// them, as felixd's `sources`: its inputs, then, when it binds effects,
    /// its response stream. `workload` names it when the spec names no
    /// output stream of the usual form.
    pub(crate) fn sources(&self, workload: &str) -> Vec<String> {
        let mut sources = self.inputs.clone();
        if self.effects {
            let id = self
                .output
                .as_deref()
                .and_then(crate::path::output_of)
                .unwrap_or(workload);
            sources.push(crate::path::response_stream(id));
        }
        sources
    }

    /// Whether it steps more than one stream, and so has a merge log.
    pub(crate) fn merged(&self) -> bool {
        self.inputs.len() > 1 || self.effects
    }
}

/// Why a spec could not be read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SpecError(pub(crate) String);

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn bad(why: &str) -> SpecError {
    SpecError(why.to_owned())
}

/// Decodes a spec record from `sys.specs`.
pub(crate) fn spec_record(bytes: &[u8]) -> Result<Spec, SpecError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| bad("the spec record is not JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| bad("the spec record is not an object"))?;
    format_one(object)?;
    let id = object
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| valid_id(id))
        .ok_or_else(|| bad("the spec record has no valid id"))?;
    let spec = object
        .get("spec")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("the spec record has no spec"))?;
    let admitted = match object.get("admitted") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| bad("the spec record's admitted offset is not a number"))?,
        ),
    };
    let mut spec = workload_spec(spec)?;
    spec.id = Some(id.to_owned());
    spec.admitted = admitted;
    Ok(spec)
}

/// Decodes a value from the `workloads` cache.
pub(crate) fn workloads_value(bytes: &[u8]) -> Result<Spec, SpecError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| bad("the workloads value is not JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| bad("the workloads value is not an object"))?;
    if object.contains_key("format") {
        format_one(object)?;
        let inner = object
            .get("value")
            .and_then(Value::as_object)
            .ok_or_else(|| bad("the workloads value has no value"))?;
        workload_spec(inner)
    } else {
        workload_spec(object)
    }
}

fn format_one(object: &Map<String, Value>) -> Result<(), SpecError> {
    match object.get("format").and_then(Value::as_u64) {
        Some(1) => Ok(()),
        _ => Err(bad("a spec format this fx does not know")),
    }
}

fn workload_spec(spec: &Map<String, Value>) -> Result<Spec, SpecError> {
    let module_hash = module(spec.get("module"))?;
    let inputs = match (spec.get("input"), spec.get("inputs")) {
        (Some(one), None) => vec![input(one)?],
        (None, Some(Value::Array(many))) if many.len() >= 2 => {
            many.iter().map(input).collect::<Result<_, _>>()?
        }
        _ => return Err(bad("the spec has neither one input nor several")),
    };
    let upgrades = match spec.get("upgrades") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list
            .iter()
            .map(|u| {
                let at = u
                    .get("at")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| bad("an upgrade has no offset"))?;
                Ok((at, module(u.get("module"))?))
            })
            .collect::<Result<_, SpecError>>()?,
        Some(_) => return Err(bad("the spec's upgrades are not a list")),
    };
    let output = match spec.get("output") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .filter(|s| valid_stream(s))
                .map(str::to_owned)
                .ok_or_else(|| bad("an output that is not a stream name"))?,
        ),
    };
    Ok(Spec {
        id: None,
        module: module_hash,
        inputs,
        upgrades,
        admitted: None,
        output,
        effects: binds_effects(spec.get("effects"))?,
    })
}

/// Whether a spec's `effects` binds any kind or credential, as felixd's
/// `Effects::is_empty`. A spec from before effects has none.
fn binds_effects(value: Option<&Value>) -> Result<bool, SpecError> {
    let effects = match value {
        None | Some(Value::Null) => return Ok(false),
        Some(Value::Object(effects)) => effects,
        Some(_) => return Err(bad("the spec's effects are not an object")),
    };
    let mut binds = false;
    for field in ["kinds", "credentials"] {
        match effects.get(field) {
            None | Some(Value::Null) => {}
            Some(Value::Array(list)) => binds |= !list.is_empty(),
            Some(_) => return Err(bad("the spec's effects list is not a list")),
        }
    }
    Ok(binds)
}

/// A module is named by its sha256, 64 lowercase hex digits.
fn module(value: Option<&Value>) -> Result<String, SpecError> {
    value
        .and_then(Value::as_str)
        .filter(|m| m.len() == 64 && m.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .map(str::to_owned)
        .ok_or_else(|| bad("a module that is not a sha256"))
}

fn input(value: &Value) -> Result<String, SpecError> {
    value
        .as_str()
        .filter(|s| valid_stream(s))
        .map(str::to_owned)
        .ok_or_else(|| bad("an input that is not a stream name"))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
pub(crate) mod tests {
    use super::*;

    /// What felixd-core wrote at each release fx has fixtures for.
    const V0_1_0: &str = include_str!("../tests/fixtures/felixd-0.1.0.txt");
    const V0_2_0_PREVIEW_1: &str = include_str!("../tests/fixtures/felixd-0.2.0-preview.1.txt");
    const V0_2_0_PREVIEW_2: &str = include_str!("../tests/fixtures/felixd-0.2.0-preview.2.txt");

    fn fixture_in(text: &str, name: &str) -> Vec<u8> {
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let (n, hex) = line.split_once(' ').unwrap();
            if n == name {
                return unhex(hex);
            }
        }
        panic!("no fixture {name}");
    }

    /// The records felixd-core v0.1.0 wrote, by name.
    pub(crate) fn fixture(name: &str) -> Vec<u8> {
        fixture_in(V0_1_0, name)
    }

    /// The records felixd-core v0.2.0-preview.1 wrote, by name.
    pub(crate) fn fixture_new(name: &str) -> Vec<u8> {
        fixture_in(V0_2_0_PREVIEW_1, name)
    }

    /// The records felixd-core v0.2.0-preview.2 wrote, by name.
    fn fixture_p2(name: &str) -> Vec<u8> {
        fixture_in(V0_2_0_PREVIEW_2, name)
    }

    pub(crate) fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn names_in(text: &str) -> Vec<String> {
        text.lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|l| l.split_once(' ').unwrap().0.to_owned())
            .collect()
    }

    #[test]
    fn i9_decodes_outputs_felixd_wrote() {
        assert_eq!(
            output(&fixture("output-unnamed")).unwrap(),
            OutRecord::Output {
                epoch: 3,
                input_offset: 41,
                index: 0,
                name: "out",
                key: None,
                payload: b"21.5",
            }
        );
        assert_eq!(
            output(&fixture("output-named-keyed")).unwrap(),
            OutRecord::Output {
                epoch: 5,
                input_offset: 9,
                index: 2,
                name: "alerts",
                key: Some(b"k1"),
                payload: b"\x1b[31mhot\x07",
            }
        );
        assert_eq!(
            output(&fixture("rejection")).unwrap(),
            OutRecord::Rejection {
                epoch: 4,
                input_offset: 12,
                code: 7,
                detail: b"too big",
            }
        );
    }

    #[test]
    fn i9_decodes_claims_and_markers_felixd_wrote() {
        assert_eq!(
            output(&fixture("claim")).unwrap(),
            OutRecord::Claim {
                epoch: 2,
                node: b"node-a",
                spec: None
            }
        );
        assert_eq!(
            output(&fixture("claim-under")).unwrap(),
            OutRecord::Claim {
                epoch: 3,
                node: b"node-b",
                spec: Some(17)
            }
        );
        for (name, kind) in [
            ("failure", MarkerKind::Failure),
            ("needs-operator", MarkerKind::NeedsOperator),
            ("degraded", MarkerKind::Degraded),
        ] {
            match output(&fixture(name)).unwrap() {
                OutRecord::Marker { epoch, kind: k, .. } => {
                    assert_eq!((epoch, k), (3, kind), "{name}");
                }
                other => panic!("{name}: {other:?}"),
            }
        }
    }

    #[test]
    fn i9_decodes_merge_records_felixd_wrote() {
        assert_eq!(
            merge(&fixture("merge-entry")).unwrap(),
            MergeRecord::Entry {
                epoch: 6,
                input: 1,
                offset: 9,
                timestamp_micros: 1_700_000_000_000_000,
            }
        );
        assert_eq!(
            merge(&fixture("merge-claim")).unwrap(),
            MergeRecord::Claim {
                epoch: 6,
                node: b"node-c"
            }
        );
    }

    #[test]
    fn i9_decodes_specs_felixd_wrote() {
        let one = spec_record(&fixture("spec-record-one-input")).unwrap();
        assert_eq!(one.id.as_deref(), Some("stats"));
        assert_eq!(one.inputs, ["sensors.temp"]);
        assert_eq!(one.module, "a".repeat(64));
        assert_eq!(one.admitted, None);

        let several = spec_record(&fixture("spec-record-several-inputs")).unwrap();
        assert_eq!(several.inputs, ["wl.stats.out", "sensors.humidity"]);
        assert_eq!(several.admitted, Some(55));
        assert_eq!(several.module_at(99), "a".repeat(64));
        assert_eq!(several.module_at(100), "b".repeat(64));

        let cached = workloads_value(&fixture("workloads-value")).unwrap();
        assert_eq!(cached.id, None);
        assert_eq!(cached.inputs, ["sensors.temp"]);
    }

    #[test]
    fn i6_unknown_versions_and_kinds_are_refused() {
        let mut record = fixture("output-unnamed");
        record[0] = 5;
        assert_eq!(output(&record), Err(DecodeError::UnknownVersion(5)));
        record[0] = 4;
        record[1] = 13;
        assert_eq!(
            output(&record),
            Err(DecodeError::UnknownKind {
                version: 4,
                kind: 13
            })
        );
        // Kinds added in version 4 are not version 3 kinds.
        let mut rejection = fixture("rejection");
        rejection[0] = 3;
        assert!(output(&rejection).unwrap_err().is_unknown());
        let mut request = fixture_new("effect-request");
        request[0] = 3;
        assert!(output(&request).unwrap_err().is_unknown());
        let mut answer = fixture_new("response-ok");
        answer[0] = 2;
        assert_eq!(response(&answer), Err(DecodeError::UnknownVersion(2)));
        answer[0] = 1;
        answer[1] = 3;
        assert!(response(&answer).unwrap_err().is_unknown());
        let mut held = fixture_new("response-held");
        let last = held.len() - 1;
        held[last] = 6;
        assert_eq!(response(&held), Err(DecodeError::UnknownOutcome(6)));
        assert!(response(&held).unwrap_err().is_unknown());
        let mut entry = fixture("merge-entry");
        entry[0] = 2;
        assert_eq!(merge(&entry), Err(DecodeError::UnknownVersion(2)));
        entry[0] = 1;
        entry[1] = 2;
        assert!(merge(&entry).unwrap_err().is_unknown());
        assert!(spec_record(br#"{"format":2,"id":"a","spec":{}}"#).is_err());
        assert!(workloads_value(br#"{"format":2,"value":{}}"#).is_err());
    }

    #[test]
    fn i6_cut_records_are_refused_or_read_within_their_bytes() {
        for text in [V0_1_0, V0_2_0_PREVIEW_1, V0_2_0_PREVIEW_2] {
            for name in names_in(text) {
                let full = fixture_in(text, &name);
                for len in 0..full.len() {
                    let cut = &full[..len];
                    // Never panics; a cut record either fails or, for kinds
                    // whose last field is "the rest", decodes from the bytes
                    // it has.
                    let _ = output(cut);
                    let _ = merge(cut);
                    let _ = response(cut);
                    let _ = spec_record(cut);
                    let _ = workloads_value(cut);
                }
            }
        }
        let start = fixture_new("response-start");
        let mut long = start.clone();
        long.push(0);
        assert_eq!(response(&long), Err(DecodeError::TrailingBytes(1)));
        let mut timeout = fixture_new("response-held");
        let last = timeout.len() - 1;
        timeout[last] = 2;
        timeout.push(b'x');
        assert_eq!(response(&timeout), Err(DecodeError::TrailingBytes(1)));
        assert_eq!(output(&[]), Err(DecodeError::Truncated));
        let entry = fixture("merge-entry");
        assert_eq!(
            merge(&entry[..entry.len() - 1]),
            Err(DecodeError::Truncated)
        );
        let mut long = entry.clone();
        long.push(0);
        assert_eq!(merge(&long), Err(DecodeError::TrailingBytes(1)));
    }

    #[test]
    fn i6_hostile_fields_are_refused() {
        // A key length far past the record.
        let mut keyed = fixture("output-named-keyed");
        let flag = 2 + 8 + 8 + 4 + 1 + "alerts".len();
        assert_eq!(keyed[flag], 1);
        keyed[flag + 1..flag + 5].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(output(&keyed), Err(DecodeError::Truncated));
        keyed[flag] = 2;
        assert_eq!(output(&keyed), Err(DecodeError::InvalidKeyFlag(2)));
        // A name with an escape in it.
        let mut named = fixture("output-named-keyed");
        named[flag - 1] = 0x1b;
        assert_eq!(output(&named), Err(DecodeError::InvalidName));
        // Inputs and modules that are not what they claim.
        for spec in [
            r#"{"format":1,"id":"a","spec":{"module":"x","input":"s"}}"#,
            r#"{"format":1,"id":"a","spec":{"module":"MOD","input":"s\u001b"}}"#,
            r#"{"format":1,"id":"a","spec":{"input":"s","inputs":["a","b"]}}"#,
            r#"{"format":1,"id":"a","spec":{"inputs":["a"]}}"#,
            r#"{"format":1,"id":"A","spec":{"input":"s"}}"#,
        ] {
            let spec = spec.replace("MOD", &"a".repeat(64));
            assert!(spec_record(spec.as_bytes()).is_err(), "{spec}");
        }
        for effects in [r#""effects":[]"#, r#""effects":{"kinds":"x"}"#] {
            let spec = format!(
                r#"{{"format":1,"id":"a","spec":{{"module":"{}","input":"s",{effects}}}}}"#,
                "a".repeat(64)
            );
            assert!(spec_record(spec.as_bytes()).is_err(), "{spec}");
        }
        // An effect request whose kind or credential breaks felixd's rule.
        let request = fixture_new("effect-request");
        let kind_at = 2 + 8 + 8 + 4;
        let kind_len = usize::from(request[kind_at]);
        let mut bad_kind = request.clone();
        bad_kind[kind_at + 1] = 0x1b;
        assert_eq!(output(&bad_kind), Err(DecodeError::InvalidRequest));
        let mut bad_credential = request.clone();
        bad_credential[kind_at + 1 + kind_len + 1] = b'A';
        assert_eq!(output(&bad_credential), Err(DecodeError::InvalidRequest));
        let mut long_credential = request;
        long_credential[kind_at + 1 + kind_len] = u8::MAX;
        assert_eq!(output(&long_credential), Err(DecodeError::Truncated));
        // An error detail that is not UTF-8.
        let mut detail = fixture_new("response-error");
        let last = detail.len() - 1;
        detail[last] = 0xff;
        assert_eq!(response(&detail), Err(DecodeError::InvalidDetail));
    }

    #[test]
    fn effect_kinds_follow_felixds_rule() {
        for good in [
            "felixd:http/fetch@0.1.0",
            "felixd:time/now@0.1.0",
            "acme-co:db2/query@1.0.0-rc.1+b7",
        ] {
            assert!(valid_effect_kind(good), "{good}");
        }
        for bad in [
            "",
            "felixd:http/fetch",
            "felixd:http@0.1.0",
            "http/fetch@0.1.0",
            "Felixd:http/fetch@0.1.0",
            "felixd:1http/fetch@0.1.0",
            "felixd:http/fetch@",
            "felixd:http/fetch@0.1 0",
        ] {
            assert!(!valid_effect_kind(bad), "{bad}");
        }
        assert!(!valid_effect_kind(&format!("a:b/c@{}", "1".repeat(250))));
    }

    #[test]
    fn i9_releases_write_the_records_they_share_alike() {
        // Later releases add kinds and fields and change none, so a cluster
        // upgraded in place holds records fx reads the same way.
        for name in names_in(V0_1_0) {
            assert_eq!(fixture(&name), fixture_new(&name), "{name}");
        }
        for name in names_in(V0_2_0_PREVIEW_1) {
            assert_eq!(fixture_new(&name), fixture_p2(&name), "{name}");
        }
    }

    #[test]
    fn i9_decodes_specs_with_an_owner_and_an_upgrade_from_the_start() {
        let bytes = fixture_p2("spec-record-owned");
        let text = std::str::from_utf8(&bytes).unwrap();
        for field in [r#""owner":"alice""#, r#""from_start":true"#, r#""reads":7"#] {
            assert!(text.contains(field), "{field}: {text}");
        }
        let owned = spec_record(&bytes).unwrap();
        assert_eq!(owned.id.as_deref(), Some("owned"));
        assert_eq!(owned.admitted, Some(57));
        // The new module ran the earlier steps too, but wrote nothing there.
        assert_eq!(owned.module_at(99), "a".repeat(64));
        assert_eq!(owned.module_at(100), "d".repeat(64));
    }

    #[test]
    fn i9_decodes_effect_requests_and_host_traps_felixd_wrote() {
        assert_eq!(
            output(&fixture_new("effect-request")).unwrap(),
            OutRecord::Request {
                epoch: 6,
                input_offset: 30,
                index: 1,
                kind: "felixd:http/fetch@0.1.0",
                credential: Some("weather-api"),
                body: b"GET /now",
                held: false,
            }
        );
        assert_eq!(
            output(&fixture_new("effect-request-held")).unwrap(),
            OutRecord::Request {
                epoch: 6,
                input_offset: 31,
                index: 0,
                kind: "felixd:time/now@0.1.0",
                credential: None,
                body: b"",
                held: true,
            }
        );
        match output(&fixture_new("host-trap")).unwrap() {
            OutRecord::Marker { epoch, kind, .. } => {
                assert_eq!((epoch, kind), (6, MarkerKind::HostTrap));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn i9_decodes_responses_felixd_wrote() {
        let request = RequestId {
            input_offset: 30,
            index: 1,
            epoch: 6,
        };
        assert_eq!(
            response(&fixture_new("response-ok")).unwrap(),
            ResponseRecord::Response {
                epoch: 7,
                request,
                outcome: Outcome::Ok(b"{\"temp\":21.5}"),
            }
        );
        assert_eq!(
            response(&fixture_new("response-error")).unwrap(),
            ResponseRecord::Response {
                epoch: 7,
                request,
                outcome: Outcome::Error {
                    code: 503,
                    detail: "busy"
                },
            }
        );
        assert_eq!(
            response(&fixture_new("response-held")).unwrap(),
            ResponseRecord::Response {
                epoch: 7,
                request,
                outcome: Outcome::Held,
            }
        );
        assert_eq!(
            response(&fixture_new("response-claim")).unwrap(),
            ResponseRecord::Claim {
                epoch: 7,
                node: b"node-c"
            }
        );
        assert_eq!(
            response(&fixture_new("response-start")).unwrap(),
            ResponseRecord::Start { epoch: 7, request }
        );
    }

    #[test]
    fn i9_decodes_specs_that_bind_effects() {
        let bound = spec_record(&fixture_new("spec-record-effects")).unwrap();
        assert_eq!(bound.id.as_deref(), Some("weather"));
        assert_eq!(bound.inputs, ["sensors.temp"]);
        assert!(bound.effects);
        assert!(bound.merged());
        assert_eq!(bound.sources("other"), ["sensors.temp", "wl.weather.resp"]);
        // A provisional upgrade runs from its offset like any other.
        assert_eq!(bound.module_at(199), "a".repeat(64));
        assert_eq!(bound.module_at(200), "c".repeat(64));

        let one = spec_record(&fixture_new("spec-record-one-input")).unwrap();
        assert!(!one.effects);
        assert!(!one.merged());
        assert_eq!(one.sources("stats"), ["sensors.temp"]);
        let several = spec_record(&fixture_new("spec-record-several-inputs")).unwrap();
        assert!(several.merged());
        assert_eq!(
            several.sources("alerts"),
            ["wl.stats.out", "sensors.humidity"]
        );

        // Effects that bind nothing are none.
        let empty = format!(
            r#"{{"format":1,"id":"a","spec":{{"module":"{}","input":"s","effects":{{"kinds":[]}}}}}}"#,
            "a".repeat(64)
        );
        assert!(!spec_record(empty.as_bytes()).unwrap().effects);
        // With no output stream of the usual form, the walk names the stream.
        let unnamed = format!(
            r#"{{"format":1,"id":"a","spec":{{"module":"{}","input":"s","effects":{{"credentials":["k"]}}}}}}"#,
            "a".repeat(64)
        );
        assert_eq!(
            spec_record(unnamed.as_bytes()).unwrap().sources("a"),
            ["s", "wl.a.resp"]
        );
    }

    /// The felixd version a components manifest pins.
    fn pinned_felixd(components: &str) -> Option<String> {
        let mut lines = components.lines().map(str::trim);
        while let Some(line) = lines.next() {
            if line == r#"name = "felixd""# {
                return lines
                    .find_map(|l| l.strip_prefix("version = "))
                    .map(|v| v.trim_matches('"').to_owned());
            }
        }
        None
    }

    /// Whether fx reads the records of the felixd a manifest pins.
    fn reads_pinned(components: &str) -> bool {
        pinned_felixd(components).is_some_and(|v| FELIXD.contains(&v.as_str()))
    }

    #[test]
    fn i9_formats_are_those_of_the_pinned_felixd() {
        let components = include_str!("../../../images/components.toml");
        assert!(
            reads_pinned(components),
            "images/components.toml pins felixd {:?}, whose formats fx does not list ({}); \
             check docs/records.md at the new release and add its fixtures",
            pinned_felixd(components),
            releases()
        );
    }

    #[test]
    fn i9_a_felixd_fx_does_not_list_fails_the_check() {
        let manifest = |v: &str| format!("[[component]]\nname = \"felixd\"\nversion = \"{v}\"\n");
        for known in FELIXD {
            assert!(reads_pinned(&manifest(known)), "{known}");
        }
        for unknown in ["0.2.0", "0.3.0-preview.1", "0.0.9", ""] {
            assert!(!reads_pinned(&manifest(unknown)), "{unknown}");
        }
        assert!(!reads_pinned(
            "[[component]]\nname = \"felix\"\nversion = \"0.1.0\"\n"
        ));
        assert!(reads_pinned(&manifest("0.2.0-preview.2")));
        assert_eq!(
            releases(),
            "0.1.0, 0.1.1, 0.2.0-preview.1 and 0.2.0-preview.2"
        );
        assert_eq!(FELIXD.last(), Some(&NEWEST));
    }
}
