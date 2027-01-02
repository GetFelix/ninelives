//! Stateful EWMA, median, and Hampel signal filters with deterministic snapshots.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::rules::Method;
use crate::text::time;
use crate::{OUT, Rules};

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
/// Consistency factor scaling MAD to standard deviation for Gaussian noise.
const MAD_SCALE: f64 = 1.4826;
const ZERO_EPS: f64 = 1e-12;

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

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Series {
    ema: Option<f64>,
    window: VecDeque<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Totals {
    processed: u64,
    outliers_replaced: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    totals: Totals,
    series: BTreeMap<String, Series>,
}

impl State {
    /// Denoises one sensor reading at broker time `at` (microseconds).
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

        let raw = root
            .pointer(&rules.value)
            .and_then(Value::as_f64)
            .filter(|n| n.is_finite())
            .ok_or_else(|| Refused {
                code: code::NO_FIELD,
                why: format!("missing finite numeric value at {}", rules.value),
            })?;

        if !self.series.contains_key(&series_key) && self.series.len() >= rules.max_keys {
            return Err(Refused {
                code: code::TOO_MANY_KEYS,
                why: format!("already tracking {} sensors (max-keys)", rules.max_keys),
            });
        }

        let entry = self.series.entry(series_key.clone()).or_default();

        // Maintain bounded rolling window regardless of method so switching
        // settings across a restart remains smooth and deterministic.
        entry.window.push_back(raw);
        while entry.window.len() > rules.window {
            entry.window.pop_front();
        }
        let next_ema = match entry.ema {
            Some(prev) => rules.alpha * raw + (1.0 - rules.alpha) * prev,
            None => raw,
        };
        entry.ema = Some(next_ema);

        let (smoothed, replaced) = match rules.method {
            Method::Ewma => (next_ema, false),
            Method::Median => (median_of(&entry.window), false),
            Method::Hampel => hampel_filter(&entry.window, raw, rules.hampel_sigma),
        };

        let smoothed = round4(smoothed);
        let raw_clean = round4(raw);

        self.totals.processed = self.totals.processed.saturating_add(1);
        if replaced {
            self.totals.outliers_replaced = self.totals.outliers_replaced.saturating_add(1);
        }

        if let Some(target) = root.pointer_mut(&rules.value) {
            *target = json!(smoothed);
        }
        if let Some(obj) = root.as_object_mut() {
            obj.insert("raw_value".to_owned(), json!(raw_clean));
            if rules.method == Method::Hampel {
                obj.insert("outlier_replaced".to_owned(), Value::Bool(replaced));
            }
            if !obj.contains_key("ts") {
                obj.insert("ts".to_owned(), Value::String(time(at)));
            }
        }

        Ok(vec![Written {
            name: OUT,
            key: series_key,
            payload: root.to_string().into_bytes(),
        }])
    }

    /// Inspection summary for debugging and replay verification.
    #[must_use]
    pub fn inspect(&self) -> Value {
        json!({
            "sensors": self.series.len(),
            "processed": self.totals.processed,
            "outliers_replaced": self.totals.outliers_replaced,
        })
    }

    /// Encodes the state into deterministic hash-partitioned chunks.
    #[must_use]
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        let mut chunks = vec![bytes(&self.totals)];
        chunks.extend(buckets(&self.series));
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
            series: gathered(rest)?,
        })
    }
}

fn median_of(window: &VecDeque<f64>) -> f64 {
    let mut sorted: Vec<f64> = window.iter().copied().collect();
    median_slice(&mut sorted)
}

fn median_slice(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    let len = values.len();
    let mid = len.checked_div(2).unwrap_or_default();
    if len.is_multiple_of(2) {
        let lo = values.get(mid.saturating_sub(1)).copied().unwrap_or(0.0);
        let hi = values.get(mid).copied().unwrap_or(0.0);
        (lo + hi) * 0.5
    } else {
        values.get(mid).copied().unwrap_or(0.0)
    }
}

fn hampel_filter(window: &VecDeque<f64>, current: f64, sigma_limit: f64) -> (f64, bool) {
    if window.len() < 3 {
        return (current, false);
    }
    let med = median_of(window);
    let mut deviations: Vec<f64> = window.iter().map(|x| (*x - med).abs()).collect();
    let mad = median_slice(&mut deviations);
    let scale = MAD_SCALE * mad;
    let diff = (current - med).abs();
    if scale > ZERO_EPS {
        if diff > sigma_limit * scale {
            (med, true)
        } else {
            (current, false)
        }
    } else if diff > ZERO_EPS {
        // Majority of samples are identical at `med`, so a deviating sample is an outlier.
        (med, true)
    } else {
        (current, false)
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
