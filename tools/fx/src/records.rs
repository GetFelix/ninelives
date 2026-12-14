//! felixd's records, read as felixd 0.1.0 writes them.
//!
//! The formats are felixd's `docs/records.md` at the release
//! `images/components.toml` pins. fx keeps its own decoders (decision 0011)
//! and tests them against bytes felixd-core wrote
//! (`tests/fixtures/felixd-0.1.0.txt`). A version or kind not listed here is
//! refused, never guessed.
//!
//! Records come from workloads and nodes that may be hostile, so every length
//! is checked against the record before it is used.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::fmt;

use serde_json::{Map, Value};

use crate::path::{valid_id, valid_stream};

/// The felixd release whose formats these are. CI checks it against
/// `images/components.toml`.
pub(crate) const FELIXD: &str = "0.1.0";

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

// Merge log.
const MERGE_VERSION: u8 = 1;
const MERGE_ENTRY: u8 = 0;
const MERGE_CLAIM: u8 = 1;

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
}

impl DecodeError {
    /// Whether the record is likely from a newer felixd, rather than broken.
    pub(crate) fn is_unknown(&self) -> bool {
        matches!(self, Self::UnknownVersion(_) | Self::UnknownKind { .. })
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownVersion(v) => write!(
                f,
                "record version {v}, which this fx (felixd {FELIXD} formats) does not know"
            ),
            Self::UnknownKind { version, kind } => write!(
                f,
                "record version {version} kind {kind}, which this fx (felixd {FELIXD} formats) does not know"
            ),
            Self::Truncated => f.write_str("the record is shorter than its fields say"),
            Self::TrailingBytes(n) => write!(f, "{n} bytes after the end of the record"),
            Self::InvalidName => f.write_str("the output's name breaks felixd's rule"),
            Self::InvalidKeyFlag(b) => write!(f, "key flag {b}, not 0 or 1"),
            Self::RejectionIndex(i) => write!(f, "a rejection with index {i}, not 0"),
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
}

impl MarkerKind {
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Failure => "a failure record",
            Self::NeedsOperator => "a needs-operator record",
            Self::Trim => "a trim record",
            Self::Degraded => "a degraded record",
            Self::Divergence => "a divergence record",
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
    pub(crate) upgrades: Vec<(u64, String)>,
    /// The `wl.admission.out` offset of the decision that admitted it.
    pub(crate) admitted: Option<u64>,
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
    Ok(Spec {
        id: None,
        module: module_hash,
        inputs,
        upgrades,
        admitted: None,
    })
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

    /// The records felixd-core v0.1.0 wrote, by name.
    pub(crate) fn fixture(name: &str) -> Vec<u8> {
        let text = include_str!("../tests/fixtures/felixd-0.1.0.txt");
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

    pub(crate) fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn names() -> Vec<String> {
        include_str!("../tests/fixtures/felixd-0.1.0.txt")
            .lines()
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
        record[1] = 10;
        assert_eq!(
            output(&record),
            Err(DecodeError::UnknownKind {
                version: 4,
                kind: 10
            })
        );
        // Kinds added in version 4 are not version 3 kinds.
        let mut rejection = fixture("rejection");
        rejection[0] = 3;
        assert!(output(&rejection).unwrap_err().is_unknown());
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
        for name in names() {
            let full = fixture(&name);
            for len in 0..full.len() {
                let cut = &full[..len];
                // Never panics; a cut record either fails or, for kinds whose
                // last field is "the rest", decodes from the bytes it has.
                let _ = output(cut);
                let _ = merge(cut);
                let _ = spec_record(cut);
                let _ = workloads_value(cut);
            }
        }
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
    }

    #[test]
    fn i9_formats_are_those_of_the_pinned_felixd() {
        let components = include_str!("../../../images/components.toml");
        let mut lines = components.lines().map(str::trim);
        let mut pinned = None;
        while let Some(line) = lines.next() {
            if line == r#"name = "felixd""# {
                pinned = lines
                    .find_map(|l| l.strip_prefix("version = "))
                    .map(|v| v.trim_matches('"').to_owned());
                break;
            }
        }
        assert_eq!(
            pinned.as_deref(),
            Some(FELIXD),
            "images/components.toml pins another felixd than fx decodes; \
             check docs/records.md at the new release and regenerate the fixtures"
        );
    }
}
