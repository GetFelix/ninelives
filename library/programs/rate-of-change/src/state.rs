//! Per-sensor slope and rolling Welford baseline drift tracking with chunked snapshots.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::text::time;
use crate::{ALERT, OUT, Rules};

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
const MICROS_PER_MIN: f64 = 60_000_000.0;
const STDDEV_EPS: f64 = 1e-12;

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
struct Tracker {
    last_value: f64,
    last_at: u64,
    /// Welford online baseline sample count.
    count: u64,
    /// Welford running mean.
    mean: f64,
    /// Welford running sum of squared deviations.
    m2: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Totals {
    processed: u64,
    alerts: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    totals: Totals,
    trackers: BTreeMap<String, Tracker>,
}

impl State {
    /// Evaluates one sensor reading for rate-of-change and baseline drift at `at` (microseconds).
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

        if !self.trackers.contains_key(&series_key) && self.trackers.len() >= rules.max_keys {
            return Err(Refused {
                code: code::TOO_MANY_KEYS,
                why: format!("already tracking {} sensors (max-keys)", rules.max_keys),
            });
        }

        let prev = self.trackers.get(&series_key).cloned();

        let slope_per_min = match &prev {
            Some(p) if at > p.last_at => {
                #[allow(clippy::cast_precision_loss)]
                let dt_mins = (at.saturating_sub(p.last_at) as f64) / MICROS_PER_MIN;
                if dt_mins > 0.0 {
                    (val - p.last_value) / dt_mins
                } else {
                    0.0
                }
            }
            _ => 0.0,
        };

        let (drift_sigma, baseline_mean) = match &prev {
            Some(p) if p.count >= rules.warmup && p.count >= 2 => {
                #[allow(clippy::cast_precision_loss)]
                let denom = p.count.saturating_sub(1) as f64;
                let variance = (p.m2 / denom).max(0.0);
                let stddev = variance.sqrt();
                if stddev > STDDEV_EPS {
                    ((val - p.mean) / stddev, Some(p.mean))
                } else {
                    (0.0, Some(p.mean))
                }
            }
            _ => (0.0, None),
        };

        let slope_out = round4(slope_per_min);
        let drift_out = round4(drift_sigma);

        let mut reasons = Vec::new();
        if let Some(lim) = rules.max_rise
            && slope_per_min > lim
        {
            reasons.push(format!("Rising at +{slope_out}/min (limit +{lim}/min)."));
        }
        if let Some(lim) = rules.max_fall
            && slope_per_min < -lim
        {
            reasons.push(format!("Falling at {slope_out}/min (limit -{lim}/min)."));
        }
        let drift_exceeded = rules.drift_sigma.is_some_and(|lim| drift_sigma.abs() > lim);
        if let Some(lim) = rules.drift_sigma
            && drift_exceeded
        {
            let mean_rounded = round4(baseline_mean.unwrap_or(val));
            reasons.push(format!(
                "Value {val} drifted {drift_out} sigma from baseline mean {mean_rounded} (limit {lim} sigma)."
            ));
        }

        // Update tracker: always track latest reading/timestamp; update Welford
        // baseline unless the reading itself tripped drift-sigma, so sustained
        // drift continues alerting instead of diluting its own baseline.
        let updated = match prev {
            None => Tracker {
                last_value: val,
                last_at: at,
                count: 1,
                mean: val,
                m2: 0.0,
            },
            Some(mut t) => {
                t.last_value = val;
                t.last_at = at.max(t.last_at);
                if !drift_exceeded {
                    t.count = t.count.saturating_add(1);
                    #[allow(clippy::cast_precision_loss)]
                    let n = t.count as f64;
                    let delta = val - t.mean;
                    t.mean += delta / n;
                    let delta2 = val - t.mean;
                    t.m2 += delta * delta2;
                }
                t
            }
        };
        self.trackers.insert(series_key.clone(), updated);
        self.totals.processed = self.totals.processed.saturating_add(1);

        let is_alert = !reasons.is_empty();
        if is_alert {
            self.totals.alerts = self.totals.alerts.saturating_add(1);
        }

        if let Some(obj) = root.as_object_mut() {
            obj.insert("slope_per_min".to_owned(), json!(slope_out));
            obj.insert("drift_sigma".to_owned(), json!(drift_out));
            obj.insert(
                "state".to_owned(),
                Value::String(if is_alert { "alert" } else { "ok" }.to_owned()),
            );
            if !obj.contains_key("ts") {
                obj.insert("ts".to_owned(), Value::String(time(at)));
            }
            if is_alert {
                obj.insert("reason".to_owned(), Value::String(reasons.join(" ")));
            } else {
                obj.remove("reason");
            }
        }

        let mut written = vec![Written {
            name: OUT,
            key: series_key.clone(),
            payload: root.to_string().into_bytes(),
        }];

        if is_alert {
            if let Some(obj) = root.as_object_mut() {
                obj.insert("alert".to_owned(), Value::Bool(true));
            }
            written.push(Written {
                name: ALERT,
                key: series_key,
                payload: root.to_string().into_bytes(),
            });
        }

        Ok(written)
    }

    /// Inspection summary for debugging and replay verification.
    #[must_use]
    pub fn inspect(&self) -> Value {
        json!({
            "sensors": self.trackers.len(),
            "processed": self.totals.processed,
            "alerts": self.totals.alerts,
        })
    }

    /// Encodes the state into deterministic hash-partitioned chunks.
    #[must_use]
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        let mut chunks = vec![bytes(&self.totals)];
        chunks.extend(buckets(&self.trackers));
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
            trackers: gathered(rest)?,
        })
    }
}

fn round4(x: f64) -> f64 {
    if !x.is_finite() {
        return 0.0;
    }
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
