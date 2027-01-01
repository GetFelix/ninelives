//! felixd's records, read with felixd's own decoders.
//!
//! felixd-core reads what every release in [`FELIXD`] writes, so a cluster
//! upgraded in place, which holds records of several, is read whole (decision
//! 0011). `tests/fixtures/felixd-*.txt` holds bytes each release wrote, and
//! the tests read all of them. A version or kind this release does not know
//! is refused, never guessed.

use std::collections::BTreeMap;

use felixd_core::DecodeError;
use felixd_core::spec::{SpecRecord, WorkloadSpec};
use serde_json::Value;

use crate::path::{valid_id, valid_stream};

/// The felixd releases whose records this reads, oldest first. CI checks that
/// `images/components.toml` pins one of them. 0.1.1 writes what 0.1.0 does.
pub const FELIXD: [&str; 10] = [
    "0.1.0",
    "0.1.1",
    "0.2.0-preview.1",
    "0.2.0-preview.2",
    "0.2.0-preview.3",
    "0.2.0-preview.4",
    "0.2.0-preview.5",
    "0.2.0-preview.6",
    "0.2.0-preview.7",
    "0.2.0-preview.8",
];

/// The newest of [`FELIXD`], and the felixd-core this links.
pub const NEWEST: &str = "0.2.0-preview.8";

/// [`FELIXD`] as people read a list: "a, b and c".
pub fn releases() -> String {
    match FELIXD.split_last() {
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// What to say of a record that did not decode, and whether it is likely from
/// a newer felixd rather than broken.
pub fn refused(error: &DecodeError) -> (bool, String) {
    let newer = matches!(
        error,
        DecodeError::UnknownVersion(_)
            | DecodeError::UnknownKind(_)
            | DecodeError::UnknownClass(_)
            | DecodeError::UnknownReason(_)
            | DecodeError::InvalidResponse
    );
    let text = if newer {
        format!("{error}; this reads felixd's formats up to {NEWEST}")
    } else {
        format!("the record could not be read: {error}")
    };
    (newer, text)
}

/// A spec record from `sys.specs`, with its names checked.
pub fn spec_record(bytes: &[u8]) -> Result<SpecRecord, String> {
    let record = SpecRecord::decode(bytes).map_err(|e| e.to_string())?;
    if !valid_id(&record.id) {
        return Err("the spec record has no valid id".to_owned());
    }
    checked(&record.spec)?;
    Ok(record)
}

/// A spec from the `workloads` cache, with its names checked.
pub fn workloads_value(bytes: &[u8]) -> Result<WorkloadSpec, String> {
    let spec = WorkloadSpec::decode(bytes).map_err(|e| e.to_string())?;
    checked(&spec)?;
    Ok(spec)
}

/// The output each input is read for, by the input's stream, where the spec
/// names one (docs/components/connecting.md). An input that is not here is read
/// for `out`. The felixd-core this is built on is older than the field.
pub fn outputs_read(bytes: &[u8]) -> BTreeMap<String, String> {
    let kept: Value = serde_json::from_slice(bytes).unwrap_or_default();
    let spec = kept.get("value").unwrap_or(&kept);
    let named = spec.get("reads_output").and_then(Value::as_object);
    let one = |(stream, name): (&String, &Value)| Some((stream.clone(), name.as_str()?.to_owned()));
    let all = named.into_iter().flatten().filter_map(one);
    all.filter(|(stream, _)| valid_stream(stream)).collect()
}

/// felixd checks the names in a spec before it records one. The log may hold
/// one it did not write, and the walk asks Felix for the streams it names.
fn checked(spec: &WorkloadSpec) -> Result<(), String> {
    if spec.modules().any(|m| !is_sha256(m)) {
        return Err("the spec names a module that is not a sha256".to_owned());
    }
    if spec
        .inputs
        .iter()
        .chain([&spec.output])
        .any(|s| !valid_stream(s))
    {
        return Err("the spec names a stream that is not a stream name".to_owned());
    }
    Ok(())
}

/// A module is named by its sha256, 64 lowercase hex digits.
fn is_sha256(module: &str) -> bool {
    module.len() == 64
        && module
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests;
