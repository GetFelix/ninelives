//! Per-device durable totalizer state and FNV-1a sharded snapshots.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::text::{key_text, round6, time};
use crate::{Mode, OUT, Rules};

/// Rejection codes matching felixd's stream library conventions.
pub mod code {
    /// The record is not a JSON object.
    pub const NOT_JSON: u32 = 1;
    /// A required field is missing, non-numeric, or negative in counter mode.
    pub const NO_FIELD: u32 = 2;
    /// The configured `max-keys` limit has been reached.
    pub const TOO_MANY_KEYS: u32 = 3;
}

/// Number of snapshot shard chunks for per-device state.
const BUCKETS: usize = 32;

/// Why a record was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: u32,
    pub why: String,
}

/// One record emitted by a step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub name: &'static str,
    pub key: String,
    pub payload: Vec<u8>,
}

/// Snapshot chunks did not match this module's layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Totals {
    processed: u64,
    resets: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Tracked {
    last_value: f64,
    last_at: u64,
    total: f64,
    bucket_id: u64,
    bucket_total: f64,
    samples: u64,
    resets: u64,
}

/// Durable totalizer state across all tracked devices.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    totals: Totals,
    devices: BTreeMap<String, Tracked>,
}

impl State {
    /// Integrates or accumulates one reading appended at `at` microseconds.
    ///
    /// # Errors
    ///
    /// Returns [`Refused`] for malformed JSON, missing/invalid fields, or key overflow.
    pub fn take(&mut self, rules: &Rules, at: u64, record: &[u8]) -> Result<Vec<Written>, Refused> {
        let obj: Value = serde_json::from_slice(record).map_err(|_| Refused {
            code: code::NOT_JSON,
            why: "record is not valid JSON".to_owned(),
        })?;
        if !obj.is_object() {
            return Err(Refused {
                code: code::NOT_JSON,
                why: "record must be a JSON object".to_owned(),
            });
        }

        let reading = obj
            .pointer(&rules.value)
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .ok_or_else(|| Refused {
                code: code::NO_FIELD,
                why: format!("missing or non-numeric field {}", rules.value),
            })?;

        if rules.mode == Mode::Counter && reading < 0.0 {
            return Err(Refused {
                code: code::NO_FIELD,
                why: format!("counter reading at {} cannot be negative", rules.value),
            });
        }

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

        if !self.devices.contains_key(&key) && self.devices.len() >= rules.max_keys {
            return Err(Refused {
                code: code::TOO_MANY_KEYS,
                why: format!("already tracking {} devices (max-keys)", rules.max_keys),
            });
        }

        let bucket_id = at.checked_div(rules.bucket_micros).unwrap_or_default();
        let (delta, rollover, entry) = match self.devices.get_mut(&key) {
            None => {
                let fresh = Tracked {
                    last_value: reading,
                    last_at: at,
                    total: 0.0,
                    bucket_id,
                    bucket_total: 0.0,
                    samples: 1,
                    resets: 0,
                };
                let entry = self.devices.entry(key.clone()).or_insert(fresh);
                (0.0, false, entry)
            }
            Some(entry) => {
                if bucket_id != entry.bucket_id {
                    entry.bucket_id = bucket_id;
                    entry.bucket_total = 0.0;
                }
                let (delta, rollover) = match rules.mode {
                    Mode::Integrate => {
                        let dt_micros = at.saturating_sub(entry.last_at);
                        #[allow(clippy::cast_precision_loss)]
                        let dt_units = (dt_micros as f64) / rules.rate_unit.micros_per_unit();
                        let area = 0.5 * (entry.last_value + reading) * dt_units;
                        (area, false)
                    }
                    Mode::Counter => {
                        if reading >= entry.last_value {
                            (reading - entry.last_value, false)
                        } else {
                            entry.resets = entry.resets.saturating_add(1);
                            self.totals.resets = self.totals.resets.saturating_add(1);
                            (reading, true)
                        }
                    }
                };
                let next_total = entry.total + delta;
                let next_bucket = entry.bucket_total + delta;
                if !next_total.is_finite() || !next_bucket.is_finite() {
                    return Err(Refused {
                        code: code::NO_FIELD,
                        why: "accumulated total is not finite".to_owned(),
                    });
                }
                entry.total = next_total;
                entry.bucket_total = next_bucket;
                entry.last_value = reading;
                entry.last_at = at.max(entry.last_at);
                entry.samples = entry.samples.saturating_add(1);
                (delta, rollover, entry)
            }
        };

        self.totals.processed = self.totals.processed.saturating_add(1);

        let unit = rules
            .unit
            .clone()
            .or_else(|| obj.get("unit").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default();

        let payload = json!({
            "device": key,
            "mode": rules.mode.as_str(),
            "value": round6(reading),
            "delta": round6(delta),
            "total": round6(entry.total),
            "bucket_total": round6(entry.bucket_total),
            "samples": entry.samples,
            "resets": entry.resets,
            "rollover": rollover,
            "unit": unit,
            "ts": time(at),
        })
        .to_string()
        .into_bytes();

        Ok(vec![Written {
            name: OUT,
            key,
            payload,
        }])
    }

    /// Inspectable summary of durable state.
    #[must_use]
    pub fn inspect(&self) -> Value {
        json!({
            "processed": self.totals.processed,
            "devices": self.devices.len(),
            "resets": self.totals.resets,
        })
    }

    /// Serializes state into 1 totals chunk + 32 FNV-1a sharded device chunks.
    #[must_use]
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        let mut chunks = vec![bytes(&self.totals)];
        chunks.extend(buckets(&self.devices));
        chunks
    }

    /// Restores state from snapshot chunks.
    ///
    /// # Errors
    ///
    /// Returns [`Unreadable`] if the chunks do not match the layout.
    pub fn restored(chunks: &[Vec<u8>]) -> Result<State, Unreadable> {
        let (totals, rest) = chunks.split_first().ok_or(Unreadable)?;
        if rest.len() != BUCKETS {
            return Err(Unreadable);
        }
        Ok(State {
            totals: serde_json::from_slice(totals).map_err(|_| Unreadable)?,
            devices: gathered(rest)?,
        })
    }
}

fn buckets<V: Serialize>(all: &BTreeMap<String, V>) -> impl Iterator<Item = Vec<u8>> {
    let mut shards: Vec<Vec<(&String, &V)>> = (0..BUCKETS).map(|_| Vec::new()).collect();
    for (name, value) in all {
        if let Some(shard) = shards.get_mut(bucket_of(name)) {
            shard.push((name, value));
        }
    }
    let written: Vec<Vec<u8>> = shards.iter().map(bytes).collect();
    written.into_iter()
}

fn gathered<V: for<'a> Deserialize<'a>>(
    chunks: &[Vec<u8>],
) -> Result<BTreeMap<String, V>, Unreadable> {
    let mut all = BTreeMap::new();
    for chunk in chunks {
        let shard: Vec<(String, V)> = serde_json::from_slice(chunk).map_err(|_| Unreadable)?;
        all.extend(shard);
    }
    Ok(all)
}

fn bucket_of(name: &str) -> usize {
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    let of = u64::try_from(BUCKETS).unwrap_or(1);
    usize::try_from(hash.checked_rem(of).unwrap_or_default()).unwrap_or_default()
}

fn bytes(value: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}
