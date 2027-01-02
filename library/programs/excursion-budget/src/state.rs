//! Per-device rolling excursion duration and degree-minutes tracking with sharded snapshots.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::text::{key_text, round2, span, time};
use crate::{ALERT, OUT, Rules};

/// Rejection codes matching felixd's stream library conventions.
pub mod code {
    /// The record is not a JSON object.
    pub const NOT_JSON: u32 = 1;
    /// A required field is missing or non-numeric.
    pub const NO_FIELD: u32 = 2;
    /// The configured `max-keys` limit has been reached.
    pub const TOO_MANY_KEYS: u32 = 3;
}

/// Number of snapshot shard chunks for per-device state.
const BUCKETS: usize = 32;
/// Maximum rolling time slots retained per device.
const MAX_SLOTS: u64 = 120;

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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Totals {
    processed: u64,
    breaches: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Slot {
    /// Latest timestamp contributing to this slot (used for rolling window expiration).
    end_at: u64,
    slot_id: u64,
    excursion_micros: u64,
    degree_minutes: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Tracked {
    last_at: u64,
    last_value: f64,
    last_excess: f64,
    breached: bool,
    breach_count: u64,
    slots: VecDeque<Slot>,
}

/// Durable excursion compliance state across all tracked devices.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    totals: Totals,
    devices: BTreeMap<String, Tracked>,
}

impl State {
    /// Evaluates one reading appended at `at` microseconds against the rolling compliance budget.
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

        let cur_excess = rules.excess(reading);
        let in_excursion = cur_excess > 0.0;
        let slot_micros = rules
            .window_micros
            .checked_div(MAX_SLOTS)
            .unwrap_or(1_000_000)
            .max(1_000_000);
        let cutoff = at.saturating_sub(rules.window_micros);

        let entry = self.devices.entry(key.clone()).or_insert_with(|| Tracked {
            last_at: at,
            last_value: reading,
            last_excess: cur_excess,
            breached: false,
            breach_count: 0,
            slots: VecDeque::new(),
        });

        // Evict excursion slices that have aged out of the rolling window.
        while entry
            .slots
            .front()
            .is_some_and(|slot| slot.end_at <= cutoff)
        {
            entry.slots.pop_front();
        }

        let dt = at.saturating_sub(entry.last_at).min(rules.window_micros);
        if dt > 0 && entry.last_excess > 0.0 {
            let avg_excess = if cur_excess > 0.0 {
                0.5 * (entry.last_excess + cur_excess)
            } else {
                0.5 * entry.last_excess
            };
            #[allow(clippy::cast_precision_loss)]
            let deg_min = avg_excess * (dt as f64 / 60_000_000.0);
            let slot_id = at.checked_div(slot_micros).unwrap_or_default();
            match entry.slots.back_mut() {
                Some(last) if last.slot_id == slot_id => {
                    last.end_at = at.max(last.end_at);
                    last.excursion_micros = last.excursion_micros.saturating_add(dt);
                    last.degree_minutes += deg_min;
                }
                _ => {
                    entry.slots.push_back(Slot {
                        end_at: at,
                        slot_id,
                        excursion_micros: dt,
                        degree_minutes: deg_min,
                    });
                }
            }
        }

        entry.last_at = at.max(entry.last_at);
        entry.last_value = reading;
        entry.last_excess = cur_excess;

        let mut total_micros = 0_u64;
        let mut total_deg_min = 0.0_f64;
        for slot in &entry.slots {
            total_micros = total_micros.saturating_add(slot.excursion_micros);
            total_deg_min += slot.degree_minutes;
        }

        let by_duration = total_micros >= rules.budget_micros;
        let by_deg_min = rules
            .max_degree_minutes
            .is_some_and(|max_dm| total_deg_min >= max_dm);
        let breached = by_duration || by_deg_min;
        let prev_breached = entry.breached;
        entry.breached = breached;
        if breached && !prev_breached {
            entry.breach_count = entry.breach_count.saturating_add(1);
            self.totals.breaches = self.totals.breaches.saturating_add(1);
        }
        self.totals.processed = self.totals.processed.saturating_add(1);

        #[allow(clippy::cast_precision_loss)]
        let excursion_secs = round2(total_micros as f64 / 1_000_000.0);
        #[allow(clippy::cast_precision_loss)]
        let budget_secs = round2(rules.budget_micros as f64 / 1_000_000.0);
        #[allow(clippy::cast_precision_loss)]
        let budget_pct = if rules.budget_micros > 0 {
            round2((total_micros as f64 / rules.budget_micros as f64) * 100.0)
        } else {
            0.0
        };
        let degree_minutes = round2(total_deg_min);
        let state_label = if breached {
            "breach"
        } else if in_excursion {
            "excursion"
        } else {
            "ok"
        };

        let ts = time(at);
        let status = json!({
            "device": key,
            "value": round2(reading),
            "state": state_label,
            "in_excursion": in_excursion,
            "excursion_secs": excursion_secs,
            "budget_secs": budget_secs,
            "budget_pct": budget_pct,
            "degree_minutes": degree_minutes,
            "breached": breached,
            "breach_count": entry.breach_count,
            "ts": ts,
        })
        .to_string()
        .into_bytes();

        let mut emitted = vec![Written {
            name: OUT,
            key: key.clone(),
            payload: status,
        }];

        if breached && !prev_breached {
            let reason = breach_reason(
                &key,
                excursion_secs,
                budget_secs,
                degree_minutes,
                rules,
                by_duration,
                by_deg_min,
            );
            let alert = json!({
                "device": key,
                "state": "breach",
                "value": round2(reading),
                "excursion_secs": excursion_secs,
                "budget_secs": budget_secs,
                "degree_minutes": degree_minutes,
                "reason": reason,
                "ts": ts,
            })
            .to_string()
            .into_bytes();
            emitted.push(Written {
                name: ALERT,
                key,
                payload: alert,
            });
        } else if !breached && prev_breached {
            let recovery = json!({
                "device": key,
                "state": "ok",
                "value": round2(reading),
                "excursion_secs": excursion_secs,
                "budget_secs": budget_secs,
                "degree_minutes": degree_minutes,
                "reason": format!(
                    "{key} returned within its compliance budget over the last {}.",
                    span(rules.window_micros)
                ),
                "ts": ts,
            })
            .to_string()
            .into_bytes();
            emitted.push(Written {
                name: ALERT,
                key,
                payload: recovery,
            });
        }

        Ok(emitted)
    }

    /// Inspectable summary of durable state.
    #[must_use]
    pub fn inspect(&self) -> Value {
        json!({
            "processed": self.totals.processed,
            "devices": self.devices.len(),
            "breaches": self.totals.breaches,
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

fn breach_reason(
    key: &str,
    excursion_secs: f64,
    budget_secs: f64,
    degree_minutes: f64,
    rules: &Rules,
    by_duration: bool,
    by_deg_min: bool,
) -> String {
    let win = span(rules.window_micros);
    match (by_duration, by_deg_min, rules.max_degree_minutes) {
        (true, true, Some(max_dm)) => format!(
            "{key} spent {excursion_secs}s in excursion (budget {budget_secs}s) and accumulated {degree_minutes} degree-minutes (limit {max_dm}) within {win}."
        ),
        (true, _, _) => format!(
            "{key} spent {excursion_secs}s in excursion within {win}, reaching the {budget_secs}s budget."
        ),
        (false, true, Some(max_dm)) => format!(
            "{key} accumulated {degree_minutes} degree-minutes within {win}, reaching the {max_dm} degree-minute limit."
        ),
        _ => format!("{key} breached its excursion budget within {win}."),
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
