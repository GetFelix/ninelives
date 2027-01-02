//! Sensor quality gate logic (bounds, EMI spike, stuck probe) and chunked snapshots.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::rules::PassBad;
use crate::text::{span, time};
use crate::{OUT, QUARANTINE, Rules};

/// Rejection codes matching felixd's library stream convention.
pub mod code {
    /// The record is not valid JSON or not a JSON object.
    pub const NOT_JSON: u32 = 1;
    /// A required field is missing or non-numeric.
    pub const NO_FIELD: u32 = 2;
    /// Tracking another sensor would exceed `max-keys`.
    pub const TOO_MANY_KEYS: u32 = 3;
}

const BUCKETS: usize = 32;
const FLAT_EPSILON: f64 = 1e-12;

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

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Sensor {
    last_good: Option<f64>,
    last_value: f64,
    same_count: u32,
    same_since: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Totals {
    ok: u64,
    out_of_range: u64,
    spike: u64,
    stuck: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    totals: Totals,
    sensors: BTreeMap<String, Sensor>,
}

impl State {
    /// Validates one sensor record at broker time `at` (microseconds).
    ///
    /// # Errors
    ///
    /// Returns [`Refused`] if the record is not JSON, lacks key/value, or exceeds `max-keys`.
    pub fn take(&mut self, rules: &Rules, at: u64, record: &[u8]) -> Result<Vec<Written>, Refused> {
        let mut root: Value = serde_json::from_slice(record).map_err(|_| Refused {
            code: code::NOT_JSON,
            why: "record is not valid JSON".to_owned(),
        })?;
        if !root.is_object() {
            return Err(Refused {
                code: code::NOT_JSON,
                why: "record must be a JSON object".to_owned(),
            });
        }

        let base_key = scalar_string(root.pointer(&rules.key)).ok_or_else(|| Refused {
            code: code::NO_FIELD,
            why: format!("missing key at {}", rules.key),
        })?;
        let metric_suffix = root
            .as_object()
            .and_then(|o| o.get("metric"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let series_key = match metric_suffix {
            Some(m) => format!("{base_key}/{m}"),
            None => base_key,
        };

        let val = root
            .pointer(&rules.value)
            .and_then(Value::as_f64)
            .filter(|n| n.is_finite())
            .ok_or_else(|| Refused {
                code: code::NO_FIELD,
                why: format!("missing finite numeric value at {}", rules.value),
            })?;

        if !self.sensors.contains_key(&series_key) && self.sensors.len() >= rules.max_keys {
            return Err(Refused {
                code: code::TOO_MANY_KEYS,
                why: format!("already tracking {} sensors (max-keys)", rules.max_keys),
            });
        }

        let prev = self.sensors.get(&series_key).cloned();

        // Determine quality verdict in deterministic priority order:
        // 1. Physical bounds (out_of_range)
        // 2. Single-step EMI spike (spike)
        // 3. Frozen/stuck probe (stuck)
        let verdict: Result<(), (&'static str, String)> = if let Some(lo) = rules.min
            && val < lo
        {
            self.totals.out_of_range = self.totals.out_of_range.saturating_add(1);
            Err((
                "out_of_range",
                format!("Value {val} is below minimum {lo}."),
            ))
        } else if let Some(hi) = rules.max
            && val > hi
        {
            self.totals.out_of_range = self.totals.out_of_range.saturating_add(1);
            Err((
                "out_of_range",
                format!("Value {val} is above maximum {hi}."),
            ))
        } else if let Some(limit) = rules.max_step
            && let Some(prev_good) = prev.as_ref().and_then(|s| s.last_good)
            && (val - prev_good).abs() > limit
        {
            self.totals.spike = self.totals.spike.saturating_add(1);
            let step = round4((val - prev_good).abs());
            Err((
                "spike",
                format!("Step of {step} from {prev_good} to {val} exceeds max-step {limit}."),
            ))
        } else {
            let (same_count, same_since) = match &prev {
                Some(p) if (val - p.last_value).abs() <= FLAT_EPSILON => {
                    (p.same_count.saturating_add(1), p.same_since)
                }
                _ => (1, at),
            };
            let elapsed = at.saturating_sub(same_since);
            if let Some(limit) = rules.stuck_count
                && same_count >= limit
            {
                self.totals.stuck = self.totals.stuck.saturating_add(1);
                self.sensors.insert(
                    series_key.clone(),
                    Sensor {
                        last_good: prev.as_ref().and_then(|s| s.last_good),
                        last_value: val,
                        same_count,
                        same_since,
                    },
                );
                Err((
                    "stuck",
                    format!("Reading stayed at {val} for {same_count} consecutive samples."),
                ))
            } else if let Some(limit) = rules.stuck_for
                && same_count >= 2
                && elapsed >= limit
            {
                self.totals.stuck = self.totals.stuck.saturating_add(1);
                self.sensors.insert(
                    series_key.clone(),
                    Sensor {
                        last_good: prev.as_ref().and_then(|s| s.last_good),
                        last_value: val,
                        same_count,
                        same_since,
                    },
                );
                Err((
                    "stuck",
                    format!(
                        "Reading stayed flat at {val} for {} (limit {}).",
                        span(elapsed),
                        span(limit)
                    ),
                ))
            } else {
                self.totals.ok = self.totals.ok.saturating_add(1);
                self.sensors.insert(
                    series_key.clone(),
                    Sensor {
                        last_good: Some(val),
                        last_value: val,
                        same_count,
                        same_since,
                    },
                );
                Ok(())
            }
        };

        // Ensure sensor map stays bounded and keeps last_good intact on out_of_range/spike.
        if let Some(obj) = root.as_object_mut()
            && !obj.contains_key("ts")
        {
            obj.insert("ts".to_owned(), Value::String(time(at)));
        }

        let mut written = Vec::new();
        match verdict {
            Ok(()) => {
                if let Some(obj) = root.as_object_mut() {
                    obj.insert("quality".to_owned(), Value::String("ok".to_owned()));
                }
                written.push(Written {
                    name: OUT,
                    key: series_key,
                    payload: root.to_string().into_bytes(),
                });
            }
            Err((quality, reason)) => {
                if let Some(obj) = root.as_object_mut() {
                    obj.insert("quality".to_owned(), Value::String(quality.to_owned()));
                    obj.insert("reason".to_owned(), Value::String(reason));
                }
                if rules.pass_bad == PassBad::Tag {
                    written.push(Written {
                        name: OUT,
                        key: series_key.clone(),
                        payload: root.to_string().into_bytes(),
                    });
                }
                if let Some(obj) = root.as_object_mut() {
                    obj.insert("quarantined".to_owned(), Value::Bool(true));
                }
                written.push(Written {
                    name: QUARANTINE,
                    key: series_key,
                    payload: root.to_string().into_bytes(),
                });
            }
        }
        Ok(written)
    }

    /// Inspection summary for debugging and replay verification.
    #[must_use]
    pub fn inspect(&self) -> Value {
        json!({
            "sensors": self.sensors.len(),
            "ok": self.totals.ok,
            "out_of_range": self.totals.out_of_range,
            "spike": self.totals.spike,
            "stuck": self.totals.stuck,
        })
    }

    /// Encodes the state into deterministic hash-partitioned chunks.
    #[must_use]
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        let mut chunks = vec![bytes(&self.totals)];
        chunks.extend(buckets(&self.sensors));
        chunks
    }

    /// Restores state from chunks produced by [`State::chunks`].
    ///
    /// # Errors
    ///
    /// Returns [`Unreadable`] if the chunks do not match this snapshot layout.
    pub fn restored(chunks: &[Vec<u8>]) -> Result<State, Unreadable> {
        let (totals_bytes, rest) = chunks.split_first().ok_or(Unreadable)?;
        if rest.len() != BUCKETS {
            return Err(Unreadable);
        }
        Ok(State {
            totals: serde_json::from_slice(totals_bytes).map_err(|_| Unreadable)?,
            sensors: gathered(rest)?,
        })
    }
}

fn round4(x: f64) -> f64 {
    let r = (x * 10_000.0).round() / 10_000.0;
    if r == 0.0 { 0.0 } else { r }
}

fn scalar_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn buckets<V: Serialize>(all: &BTreeMap<String, V>) -> impl Iterator<Item = Vec<u8>> {
    let mut buckets: Vec<Vec<(&String, &V)>> = (0..BUCKETS).map(|_| Vec::new()).collect();
    for (name, value) in all {
        if let Some(bucket) = buckets.get_mut(bucket_of(name)) {
            bucket.push((name, value));
        }
    }
    let written: Vec<Vec<u8>> = buckets.iter().map(bytes).collect();
    written.into_iter()
}

fn gathered<V: for<'a> Deserialize<'a>>(
    chunks: &[Vec<u8>],
) -> Result<BTreeMap<String, V>, Unreadable> {
    let mut all: Vec<(String, V)> = Vec::new();
    for chunk in chunks {
        let bucket: Vec<(String, V)> = serde_json::from_slice(chunk).map_err(|_| Unreadable)?;
        all.extend(bucket);
    }
    Ok(all.into_iter().collect())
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
