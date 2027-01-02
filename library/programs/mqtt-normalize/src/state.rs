//! Stateful normalization logic and deterministic snapshot/restore for `mqtt-normalize`.
//!
//! Supports both Felix's native MQTT listener records (`record.key = Some(topic)`
//! with raw scalar or JSON payloads) and JSON-envelope records (`{"topic": ..., "payload": ...}`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::rules::Segment;
use crate::text::{epoch_to_micros, time};
use crate::{OUT, Rules};

/// Rejection codes matching felixd's library stream convention.
pub mod code {
    /// The record is not valid JSON (when no native MQTT topic key is present) or unreadable UTF-8.
    pub const NOT_JSON: u32 = 1;
    /// A required field or metric payload is missing or empty.
    pub const NO_FIELD: u32 = 2;
}

/// Cap on tracked device names for `inspect()`.
const MOST_DEVICES: usize = 10_000;
/// Maximum nesting depth when flattening JSON payloads.
const MAX_DEPTH: usize = 6;
/// Maximum metrics unpacked from a single message.
const MAX_METRICS_PER_MSG: usize = 128;

/// Why a record was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: u32,
    pub why: String,
}

/// One output record written by this workload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub name: &'static str,
    pub key: String,
    pub payload: Vec<u8>,
}

/// The snapshot bytes do not match this layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    processed: u64,
    emitted: u64,
    devices: BTreeSet<String>,
}

impl State {
    /// Normalizes one incoming MQTT record at broker time `at` (microseconds).
    ///
    /// When `record_key` is present (Felix's native MQTT listener sets record `key`
    /// to the MQTT topic and `payload` to the raw MQTT bytes), the topic is read
    /// from `record_key` first and `record` may be either raw scalar text (`21.5`,
    /// `true`, `ON`, `OFF`, plain text) or JSON. When `record_key` is `None`,
    /// `record` is parsed as a JSON envelope (`{"topic": ..., "payload": ...}`)
    /// or flat JSON sensor object.
    ///
    /// # Errors
    ///
    /// Returns [`Refused`] if the input cannot be parsed or contains no usable
    /// payload or device identifier.
    pub fn take(
        &mut self,
        rules: &Rules,
        at: u64,
        record_key: Option<&[u8]>,
        record: &[u8],
    ) -> Result<Vec<Written>, Refused> {
        let key_topic = record_key
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // Parse payload bytes: try JSON first; if native MQTT key is present,
        // also accept raw unquoted scalar payloads (ON, OFF, plain text, numbers).
        let parsed: Value = match serde_json::from_slice::<Value>(record) {
            Ok(v) => v,
            Err(_) if key_topic.is_some() => decode_raw_bytes(record)?,
            Err(_) => {
                return Err(Refused {
                    code: code::NOT_JSON,
                    why: "record is not valid JSON".to_owned(),
                });
            }
        };

        // Without a native MQTT topic key, top-level record must be a JSON object.
        if key_topic.is_none() && !parsed.is_object() {
            return Err(Refused {
                code: code::NOT_JSON,
                why: "record must be a JSON object when no MQTT topic key is set".to_owned(),
            });
        }

        // Resolve topic: native record.key FIRST, falling back to JSON topic-field.
        let json_topic = parsed
            .pointer(&rules.topic_field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let topic = key_topic.or(json_topic);

        let mut context = Map::new();
        let mut pattern_matched = false;
        if let Some(t) = topic {
            if let Some(captures) = match_topic(&rules.pattern, t) {
                pattern_matched = true;
                for (k, v) in captures {
                    context.insert(k, Value::String(v));
                }
            }
            context.insert("topic".to_owned(), Value::String(t.to_owned()));
        }

        // Resolve effective payload:
        // - If the root is an object with `payload-field` (and either no native key or
        //   it is an explicit envelope), unwrap and decode `payload-field`.
        // - Otherwise, treat `parsed` itself as the payload (handles both native raw
        //   scalars and direct JSON sensor objects).
        let payload_val = if let Some(root_obj) = parsed.as_object() {
            match parsed.pointer(&rules.payload_field) {
                Some(raw) => decode_value(raw),
                None => {
                    if key_topic.is_none()
                        && json_topic.is_some()
                        && root_obj.len() == 1
                        && parsed.pointer(&rules.value_field).is_none()
                    {
                        return Err(Refused {
                            code: code::NO_FIELD,
                            why: format!("missing payload at {}", rules.payload_field),
                        });
                    }
                    parsed.clone()
                }
            }
        } else {
            decode_value(&parsed)
        };

        let root_ts = parsed.as_object().and_then(extract_ts);
        let payload_ts = payload_val.as_object().and_then(extract_ts);
        let default_ts = payload_ts.or(root_ts).unwrap_or_else(|| time(at));

        let is_multi_metric_obj = payload_val.as_object().is_some_and(|obj| {
            obj.get("metrics").and_then(Value::as_array).is_some()
                || payload_val.pointer(&rules.value_field).is_none()
        });

        // If the topic did not match the exact segment count of `pattern`, derive a
        // sensible fallback device (and metric for scalar/single-value payloads) from
        // the topic path so arbitrary native MQTT hierarchies work zero-config.
        if !pattern_matched && let Some(t) = topic {
            let trimmed = t.trim_matches('/');
            if !is_multi_metric_obj
                && let Some((prefix, last)) = trimmed.rsplit_once('/')
                && !prefix.is_empty()
                && !last.is_empty()
            {
                context
                    .entry("device".to_owned())
                    .or_insert_with(|| Value::String(prefix.to_owned()));
                context
                    .entry("metric".to_owned())
                    .or_insert_with(|| Value::String(last.to_owned()));
            }
        }

        // Resolve device name: topic capture > payload device-field > root device-field > topic.
        let device = context
            .get("device")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| scalar_string(payload_val.pointer(&rules.device_field)))
            .or_else(|| scalar_string(parsed.pointer(&rules.device_field)))
            .or_else(|| topic.map(str::to_owned))
            .ok_or_else(|| Refused {
                code: code::NO_FIELD,
                why: format!(
                    "could not determine device from MQTT key, {}, or {}",
                    rules.topic_field, rules.device_field
                ),
            })?;

        context.insert("device".to_owned(), Value::String(device.clone()));

        let mut records = Vec::new();
        match &payload_val {
            Value::Object(obj) => {
                if let Some(metrics) = obj.get("metrics").and_then(Value::as_array) {
                    unpack_sparkplug(metrics, &context, &device, &default_ts, &mut records)?;
                } else if let Some(val) = payload_val.pointer(&rules.value_field) {
                    let metric = context
                        .get("metric")
                        .and_then(Value::as_str)
                        .or_else(|| obj.get("metric").and_then(Value::as_str))
                        .unwrap_or("value")
                        .to_owned();
                    let mut out = context.clone();
                    copy_metadata(obj, &mut out);
                    out.insert("metric".to_owned(), Value::String(metric));
                    out.insert("value".to_owned(), decode_scalar_if_str(val));
                    out.insert("ts".to_owned(), Value::String(default_ts));
                    out.entry("quality".to_owned())
                        .or_insert_with(|| Value::String("ok".to_owned()));
                    records.push(make_written(&device, Value::Object(out)));
                } else {
                    let mut flat = BTreeMap::new();
                    flatten_metrics(obj, "", 0, &mut flat);
                    if flat.is_empty() {
                        return Err(Refused {
                            code: code::NO_FIELD,
                            why: format!(
                                "no metric values found in payload (expected {}, metrics array, or scalar fields)",
                                rules.value_field
                            ),
                        });
                    }
                    for (metric, val) in flat.into_iter().take(MAX_METRICS_PER_MSG) {
                        let mut out = context.clone();
                        copy_metadata(obj, &mut out);
                        out.insert("metric".to_owned(), Value::String(metric));
                        out.insert("value".to_owned(), decode_scalar_if_str(&val));
                        out.insert("ts".to_owned(), Value::String(default_ts.clone()));
                        out.entry("quality".to_owned())
                            .or_insert_with(|| Value::String("ok".to_owned()));
                        records.push(make_written(&device, Value::Object(out)));
                    }
                }
            }
            Value::Number(_) | Value::Bool(_) | Value::String(_) => {
                let metric = context
                    .get("metric")
                    .and_then(Value::as_str)
                    .unwrap_or("value")
                    .to_owned();
                let mut out = context;
                out.insert("metric".to_owned(), Value::String(metric));
                out.insert("value".to_owned(), decode_scalar_if_str(&payload_val));
                out.insert("ts".to_owned(), Value::String(default_ts));
                out.insert("quality".to_owned(), Value::String("ok".to_owned()));
                records.push(make_written(&device, Value::Object(out)));
            }
            Value::Null | Value::Array(_) => {
                return Err(Refused {
                    code: code::NO_FIELD,
                    why: "payload must be a JSON object or scalar sensor reading".to_owned(),
                });
            }
        }

        self.processed = self.processed.saturating_add(1);
        self.emitted = self
            .emitted
            .saturating_add(u64::try_from(records.len()).unwrap_or(u64::MAX));
        if self.devices.len() < MOST_DEVICES {
            self.devices.insert(device);
        }
        Ok(records)
    }

    /// Inspection summary for debugging and replay verification.
    #[must_use]
    pub fn inspect(&self) -> Value {
        json!({
            "processed": self.processed,
            "emitted": self.emitted,
            "devices": self.devices.len(),
        })
    }

    /// Encodes the state into deterministic snapshot chunks.
    #[must_use]
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        vec![serde_json::to_vec(self).unwrap_or_default()]
    }

    /// Restores state from chunks produced by [`State::chunks`].
    ///
    /// # Errors
    ///
    /// Returns [`Unreadable`] if the chunks do not match this snapshot layout.
    pub fn restored(chunks: &[Vec<u8>]) -> Result<State, Unreadable> {
        let [only] = chunks else {
            return Err(Unreadable);
        };
        serde_json::from_slice(only).map_err(|_| Unreadable)
    }
}

fn match_topic(pattern: &[Segment], topic: &str) -> Option<BTreeMap<String, String>> {
    let parts: Vec<&str> = topic.trim_matches('/').split('/').collect();
    let has_multi = matches!(pattern.last(), Some(Segment::MultiWildcard));
    if !has_multi && parts.len() != pattern.len() {
        return None;
    }
    if has_multi && parts.len() < pattern.len().saturating_sub(1) {
        return None;
    }
    let mut captures = BTreeMap::new();
    for (seg, part) in pattern.iter().zip(parts.iter()) {
        match seg {
            Segment::Capture(name) => {
                if part.is_empty() {
                    return None;
                }
                captures.insert(name.clone(), (*part).to_owned());
            }
            Segment::Literal(expected) => {
                if *part != expected.as_str() {
                    return None;
                }
            }
            Segment::Wildcard | Segment::MultiWildcard => {}
        }
    }
    Some(captures)
}

fn decode_raw_bytes(bytes: &[u8]) -> Result<Value, Refused> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refused {
        code: code::NOT_JSON,
        why: "MQTT payload is not valid UTF-8".to_owned(),
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(Refused {
            code: code::NO_FIELD,
            why: "MQTT payload is empty".to_owned(),
        });
    }
    Ok(parse_scalar_text(trimmed))
}

fn decode_value(raw: &Value) -> Value {
    let Value::String(text) = raw else {
        return raw.clone();
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return raw.clone();
    }
    if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']')))
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        return parsed;
    }
    parse_scalar_text(trimmed)
}

fn decode_scalar_if_str(val: &Value) -> Value {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                val.clone()
            } else {
                parse_scalar_text(trimmed)
            }
        }
        _ => val.clone(),
    }
}

fn parse_scalar_text(trimmed: &str) -> Value {
    if trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("on") {
        return Value::Bool(true);
    }
    if trimmed.eq_ignore_ascii_case("false") || trimmed.eq_ignore_ascii_case("off") {
        return Value::Bool(false);
    }
    if let Ok(num) = trimmed.parse::<f64>()
        && num.is_finite()
        && let Some(n) = serde_json::Number::from_f64(num)
    {
        return Value::Number(n);
    }
    Value::String(trimmed.to_owned())
}

fn unpack_sparkplug(
    metrics: &[Value],
    context: &Map<String, Value>,
    device: &str,
    default_ts: &str,
    records: &mut Vec<Written>,
) -> Result<(), Refused> {
    for item in metrics.iter().take(MAX_METRICS_PER_MSG) {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(name) = obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(val) = obj.get("value") else {
            continue;
        };
        if val.is_null() {
            continue;
        }
        let ts = extract_ts(obj).unwrap_or_else(|| default_ts.to_owned());
        let mut out = context.clone();
        if let Some(unit) = obj.get("unit").and_then(Value::as_str) {
            out.insert("unit".to_owned(), Value::String(unit.to_owned()));
        }
        if let Some(dtype) = obj.get("dataType").and_then(Value::as_str) {
            out.insert("data_type".to_owned(), Value::String(dtype.to_owned()));
        }
        out.insert("metric".to_owned(), Value::String(name.to_owned()));
        out.insert("value".to_owned(), decode_scalar_if_str(val));
        out.insert("ts".to_owned(), Value::String(ts));
        out.insert("quality".to_owned(), Value::String("ok".to_owned()));
        records.push(make_written(device, Value::Object(out)));
    }
    if records.is_empty() {
        return Err(Refused {
            code: code::NO_FIELD,
            why: "metrics array contained no valid {name, value} entries".to_owned(),
        });
    }
    Ok(())
}

fn copy_metadata(src: &Map<String, Value>, dst: &mut Map<String, Value>) {
    for key in ["unit", "site", "zone", "location", "status", "quality"] {
        if !dst.contains_key(key)
            && let Some(val) = src.get(key)
            && (val.is_string() || val.is_number() || val.is_boolean())
        {
            dst.insert(key.to_owned(), val.clone());
        }
    }
}

fn flatten_metrics(
    obj: &Map<String, Value>,
    prefix: &str,
    depth: usize,
    out: &mut BTreeMap<String, Value>,
) {
    if depth >= MAX_DEPTH {
        return;
    }
    for (k, v) in obj {
        if depth == 0 && is_meta_key(k) {
            continue;
        }
        let full = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        match v {
            Value::Object(nested) => flatten_metrics(nested, &full, depth.saturating_add(1), out),
            Value::Number(_) | Value::Bool(_) | Value::String(_) => {
                out.insert(full, v.clone());
            }
            Value::Null | Value::Array(_) => {}
        }
    }
}

fn is_meta_key(key: &str) -> bool {
    matches!(
        key,
        "ts" | "timestamp"
            | "time"
            | "device"
            | "topic"
            | "unit"
            | "site"
            | "zone"
            | "location"
            | "metric"
            | "status"
            | "quality"
            | "state"
            | "seq"
    )
}

fn extract_ts(obj: &Map<String, Value>) -> Option<String> {
    for key in ["ts", "timestamp", "time"] {
        if let Some(val) = obj.get(key) {
            match val {
                Value::String(s) if !s.trim().is_empty() => return Some(s.trim().to_owned()),
                Value::Number(n) => {
                    if let Some(raw) = n.as_f64()
                        && let Some(us) = epoch_to_micros(raw)
                    {
                        return Some(time(us));
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn scalar_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn make_written(device: &str, payload: Value) -> Written {
    Written {
        name: OUT,
        key: device.to_owned(),
        payload: payload.to_string().into_bytes(),
    }
}
