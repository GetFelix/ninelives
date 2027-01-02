//! Calibration transform and lightweight durable counters.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::text::{key_text, round_to, set_pointer, time};
use crate::{OUT, Rules};

/// Rejection codes matching felixd's stream library conventions.
pub mod code {
    /// The record is not a JSON object.
    pub const NOT_JSON: u32 = 1;
    /// A required field is missing, non-numeric, or overflows to non-finite.
    pub const NO_FIELD: u32 = 2;
}

/// Why a record was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: u32,
    pub why: String,
}

/// An output record emitted by a step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub name: &'static str,
    pub key: String,
    pub payload: Vec<u8>,
}

/// Snapshot chunks did not match this module's layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

/// Durable counters across steps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    processed: u64,
    clamped: u64,
}

impl State {
    /// Calibrates one sensor record appended at `at` microseconds.
    ///
    /// # Errors
    ///
    /// Returns [`Refused`] if the payload is not a JSON object or lacks a valid numeric reading.
    pub fn take(&mut self, rules: &Rules, at: u64, record: &[u8]) -> Result<Vec<Written>, Refused> {
        let mut obj: Value = serde_json::from_slice(record).map_err(|_| Refused {
            code: code::NOT_JSON,
            why: "record is not valid JSON".to_owned(),
        })?;
        if !obj.is_object() {
            return Err(Refused {
                code: code::NOT_JSON,
                why: "record must be a JSON object".to_owned(),
            });
        }

        let raw = obj
            .pointer(&rules.value)
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .ok_or_else(|| Refused {
                code: code::NO_FIELD,
                why: format!("missing or non-numeric field {}", rules.value),
            })?;

        let key = match &rules.key {
            Some(ptr) => obj.pointer(ptr).and_then(key_text).ok_or_else(|| Refused {
                code: code::NO_FIELD,
                why: format!("missing or empty key field {ptr}"),
            })?,
            None => obj
                .pointer("/device")
                .and_then(key_text)
                .unwrap_or_else(|| "all".to_owned()),
        };

        let converted = rules.preset.apply(raw);
        let scaled = rules.scale * converted + rules.offset;
        if !scaled.is_finite() {
            return Err(Refused {
                code: code::NO_FIELD,
                why: "calibrated value is not finite".to_owned(),
            });
        }

        let mut value = scaled;
        let mut was_clamped = false;
        if let Some(lo) = rules.clamp_min
            && value < lo
        {
            value = lo;
            was_clamped = true;
        }
        if let Some(hi) = rules.clamp_max
            && value > hi
        {
            value = hi;
            was_clamped = true;
        }
        let rounded = round_to(value, rules.decimals);

        let existing_unit = obj.get("unit").and_then(Value::as_str).map(str::to_owned);
        let unit = rules
            .unit
            .clone()
            .or_else(|| rules.preset.default_unit().map(str::to_owned))
            .or(existing_unit)
            .unwrap_or_default();

        if !set_pointer(&mut obj, &rules.value, json!(rounded)) {
            return Err(Refused {
                code: code::NO_FIELD,
                why: format!("could not update field {}", rules.value),
            });
        }

        if let Some(map) = obj.as_object_mut() {
            map.insert("raw_value".to_owned(), json!(raw));
            map.insert("unit".to_owned(), json!(unit));
            if !map.contains_key("ts") {
                map.insert("ts".to_owned(), json!(time(at)));
            }
        }

        self.processed = self.processed.saturating_add(1);
        if was_clamped {
            self.clamped = self.clamped.saturating_add(1);
        }

        Ok(vec![Written {
            name: OUT,
            key,
            payload: obj.to_string().into_bytes(),
        }])
    }

    /// Inspectable summary of durable state.
    #[must_use]
    pub fn inspect(&self) -> Value {
        json!({
            "processed": self.processed,
            "clamped": self.clamped,
        })
    }

    /// Serializes state into snapshot chunks.
    #[must_use]
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        vec![serde_json::to_vec(self).unwrap_or_default()]
    }

    /// Restores state from snapshot chunks.
    ///
    /// # Errors
    ///
    /// Returns [`Unreadable`] if the chunks do not match the layout.
    pub fn restored(chunks: &[Vec<u8>]) -> Result<State, Unreadable> {
        let [only] = chunks else {
            return Err(Unreadable);
        };
        serde_json::from_slice(only).map_err(|_| Unreadable)
    }
}
