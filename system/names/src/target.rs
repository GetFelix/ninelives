//! What a name points at (names.md, "Targets"). A target is checked for its
//! form only, never for existing (N7).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The longest stream or cache name, Felix's own limit, as fx takes it.
const MAX_STREAM: usize = 255;
/// The longest workload id, felixd's.
const MAX_ID: usize = 64;
/// The longest cache key a target names.
const MAX_KEY: usize = 255;

/// A name's target, written in an `entry` as the request gave it:
/// `{"stream": ...}`, `{"workload": ...}` or `{"cache": ..., "key": ...}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Target {
    /// A stream in the workload namespace, by its Felix name.
    Stream { stream: String },
    /// A workload by id; where a stream is meant, its output stream.
    Workload { workload: String },
    /// One key of one cache in the workload namespace.
    Cache { cache: String, key: String },
}

impl Target {
    /// Reads and checks a request's target. Anything but exactly one of the
    /// three forms, each value a string that follows its rule, is refused
    /// with a reason for people.
    pub(crate) fn from_request(value: &Value) -> Result<Target, String> {
        let Value::Object(fields) = value else {
            return Err(
                "a target is {\"stream\": ...}, {\"workload\": ...} or {\"cache\": ..., \"key\": ...}"
                    .to_owned(),
            );
        };
        let text = |name: &str| match fields.get(name) {
            Some(Value::String(s)) => Ok(s.clone()),
            _ => Err(format!("a target's {name} is a string")),
        };
        let mut names: Vec<&str> = fields.keys().map(String::as_str).collect();
        names.sort_unstable();
        let target = match names.as_slice() {
            ["stream"] => Target::Stream {
                stream: text("stream")?,
            },
            ["workload"] => Target::Workload {
                workload: text("workload")?,
            },
            ["cache", "key"] => Target::Cache {
                cache: text("cache")?,
                key: text("key")?,
            },
            _ => {
                return Err(
                    "a target is {\"stream\": ...}, {\"workload\": ...} or {\"cache\": ..., \"key\": ...}, with no other field"
                        .to_owned(),
                );
            }
        };
        target.check()?;
        Ok(target)
    }

    pub(crate) fn check(&self) -> Result<(), String> {
        match self {
            Target::Stream { stream } => {
                if stream.starts_with("sys.") {
                    return Err(format!(
                        "{stream} is a system stream; a name points at a stream in the workload namespace"
                    ));
                }
                if !valid_stream(stream) {
                    return Err(format!(
                        "stream {stream:?} is not 1 to {MAX_STREAM} bytes of A-Z, a-z, 0-9, '.', '_' and '-'"
                    ));
                }
            }
            Target::Workload { workload } => {
                if !valid_id(workload) {
                    return Err(format!(
                        "workload {workload:?} is not 1 to {MAX_ID} bytes of a-z, 0-9 and '-'"
                    ));
                }
            }
            Target::Cache { cache, key } => {
                if !valid_stream(cache) {
                    return Err(format!(
                        "cache {cache:?} is not 1 to {MAX_STREAM} bytes of A-Z, a-z, 0-9, '.', '_' and '-'"
                    ));
                }
                if key.is_empty() || key.len() > MAX_KEY {
                    return Err(format!(
                        "a cache key is 1 to {MAX_KEY} bytes, not {}",
                        key.len()
                    ));
                }
            }
        }
        Ok(())
    }
}

/// felixd's id rule: 1 to 64 bytes of `a-z`, `0-9` and `-`
/// (`felixd_core::names::validate_id`).
pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A stream name fx asks Felix for: 1 to 255 bytes of `A-Z`, `a-z`, `0-9`,
/// `.`, `_` and `-` (ninelives-reader's `valid_stream`).
pub(crate) fn valid_stream(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_STREAM
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests;
