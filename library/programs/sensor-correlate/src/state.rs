//! Per-device cross-sensor fault correlation state and FNV-1a sharded snapshots.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::text::{guard_matches, key_text, round3, scalar_text, time};
use crate::{ALERT, Mode, OUT, Rules};

/// Rejection codes matching felixd's stream library conventions.
pub mod code {
    /// The record is not a JSON object.
    pub const NOT_JSON: u32 = 1;
    /// A required field is missing or of an invalid type.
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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Totals {
    processed: u64,
    faults: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Tracked {
    alerting: bool,
    fault_count: u64,
    last_at: u64,
    last_primary: f64,
}

/// Durable correlation state across all tracked devices.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    totals: Totals,
    devices: BTreeMap<String, Tracked>,
}

impl State {
    /// Correlates sensor fields on one record appended at `at` microseconds.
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

        let primary = obj
            .pointer(&rules.primary)
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .ok_or_else(|| Refused {
                code: code::NO_FIELD,
                why: format!("missing or non-numeric primary field {}", rules.primary),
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

        let (faulting, reason, extra_secondary, extra_diff, extra_guard) = match rules.mode {
            Mode::Divergence => {
                let secondary = obj
                    .pointer(&rules.secondary)
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite())
                    .ok_or_else(|| Refused {
                        code: code::NO_FIELD,
                        why: format!("missing or non-numeric secondary field {}", rules.secondary),
                    })?;
                let diff = (primary - secondary).abs();
                let fault = diff > rules.max_diff;
                let reason = if fault {
                    format!(
                        "{key}: primary ({}) and secondary ({}) diverged by {}, over limit {}.",
                        round3(primary),
                        round3(secondary),
                        round3(diff),
                        rules.max_diff
                    )
                } else {
                    "Probes agree within limit.".to_owned()
                };
                (
                    fault,
                    reason,
                    Some(round3(secondary)),
                    Some(round3(diff)),
                    None,
                )
            }
            Mode::Guarded => {
                let guard_val = obj.pointer(&rules.guard).ok_or_else(|| Refused {
                    code: code::NO_FIELD,
                    why: format!("missing guard field {}", rules.guard),
                })?;
                let guard_str = scalar_text(guard_val).ok_or_else(|| Refused {
                    code: code::NO_FIELD,
                    why: format!("guard field {} must be a scalar value", rules.guard),
                })?;
                let active = guard_matches(guard_val, &rules.guard_value);
                let over = rules.above.filter(|a| primary > *a);
                let under = rules.below.filter(|b| primary < *b);
                let limit_hit = match (rules.above, rules.below) {
                    (None, None) => true,
                    _ => over.is_some() || under.is_some(),
                };
                let fault = active && limit_hit;
                let reason = if !fault {
                    "Operating within correlated limits.".to_owned()
                } else if let Some(a) = over {
                    format!(
                        "{key}: primary reading {} exceeded {} while {} is {}.",
                        round3(primary),
                        a,
                        rules.guard,
                        rules.guard_value
                    )
                } else if let Some(b) = under {
                    format!(
                        "{key}: primary reading {} fell below {} while {} is {}.",
                        round3(primary),
                        b,
                        rules.guard,
                        rules.guard_value
                    )
                } else {
                    format!(
                        "{key}: guard {} matched {} at primary reading {}.",
                        rules.guard,
                        rules.guard_value,
                        round3(primary)
                    )
                };
                (fault, reason, None, None, Some(guard_str))
            }
        };

        if !self.devices.contains_key(&key) && self.devices.len() >= rules.max_keys {
            return Err(Refused {
                code: code::TOO_MANY_KEYS,
                why: format!("already tracking {} devices (max-keys)", rules.max_keys),
            });
        }

        let entry = self.devices.entry(key.clone()).or_default();
        let prev_alerting = entry.alerting;
        entry.alerting = faulting;
        entry.last_at = at.max(entry.last_at);
        entry.last_primary = primary;
        if faulting && !prev_alerting {
            entry.fault_count = entry.fault_count.saturating_add(1);
            self.totals.faults = self.totals.faults.saturating_add(1);
        }
        self.totals.processed = self.totals.processed.saturating_add(1);

        let ts = time(at);
        let state_label = if faulting { "alert" } else { "ok" };
        let mut status = json!({
            "device": key,
            "mode": rules.mode.as_str(),
            "value": round3(primary),
            "primary": round3(primary),
            "state": state_label,
            "reason": reason,
            "fault_count": entry.fault_count,
            "ts": ts,
        });
        if let Some(map) = status.as_object_mut() {
            if let Some(sec) = extra_secondary {
                map.insert("secondary".to_owned(), json!(sec));
            }
            if let Some(d) = extra_diff {
                map.insert("diff".to_owned(), json!(d));
            }
            if let Some(g) = extra_guard {
                map.insert("guard".to_owned(), json!(g));
            }
        }

        let payload = status.to_string().into_bytes();
        let mut emitted = vec![Written {
            name: OUT,
            key: key.clone(),
            payload: payload.clone(),
        }];

        if faulting && !prev_alerting {
            emitted.push(Written {
                name: ALERT,
                key,
                payload,
            });
        } else if !faulting && prev_alerting {
            let mut recovery = status;
            if let Some(map) = recovery.as_object_mut() {
                map.insert(
                    "reason".to_owned(),
                    json!(format!("{key}: correlated fault cleared.")),
                );
            }
            emitted.push(Written {
                name: ALERT,
                key,
                payload: recovery.to_string().into_bytes(),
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
            "faults": self.totals.faults,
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
