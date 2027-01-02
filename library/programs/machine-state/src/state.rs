//! Per-machine debounced state machine, cycle accumulators, and sharded snapshots.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::text::{key_text, round_to, time};
use crate::{CYCLE, OUT, Rules};

/// Rejection codes matching felixd's stream library conventions.
pub mod code {
    /// The record is not a JSON object.
    pub const NOT_JSON: u32 = 1;
    /// A required field is missing or non-numeric.
    pub const NO_FIELD: u32 = 2;
    /// The configured `max-keys` limit has been reached.
    pub const TOO_MANY_KEYS: u32 = 3;
}

/// Number of snapshot shard chunks for per-machine state.
const BUCKETS: usize = 32;

/// Equipment operating state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Off,
    Idle,
    Running,
    Faulted,
}

impl Phase {
    /// Canonical lowercase name of this operating phase.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Phase::Off => "off",
            Phase::Idle => "idle",
            Phase::Running => "running",
            Phase::Faulted => "faulted",
        }
    }

    fn classify(rules: &Rules, value: f64) -> Phase {
        if rules.fault_above.is_some_and(|fault| value > fault) {
            Phase::Faulted
        } else if value > rules.run_above {
            Phase::Running
        } else if value > rules.idle_above {
            Phase::Idle
        } else {
            Phase::Off
        }
    }
}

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
    transitions: u64,
    cycles: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Pending {
    phase: Phase,
    since: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct ActiveCycle {
    started_at: u64,
    sum: f64,
    samples: u64,
    peak: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Machine {
    phase: Phase,
    state_since: u64,
    last_at: u64,
    last_value: f64,
    pending: Option<Pending>,
    runtime_micros: u64,
    cycle_count: u64,
    active_cycle: Option<ActiveCycle>,
}

/// Durable equipment state across all tracked machines.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    totals: Totals,
    machines: BTreeMap<String, Machine>,
}

impl State {
    /// Processes one analog sensor reading appended at `at` microseconds.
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

        if !self.machines.contains_key(&key) && self.machines.len() >= rules.max_keys {
            return Err(Refused {
                code: code::TOO_MANY_KEYS,
                why: format!("already tracking {} machines (max-keys)", rules.max_keys),
            });
        }

        let classified = Phase::classify(rules, reading);
        self.totals.processed = self.totals.processed.saturating_add(1);

        let mut emitted = Vec::new();
        match self.machines.get_mut(&key) {
            None => {
                let active_cycle = (classified == Phase::Running).then_some(ActiveCycle {
                    started_at: at,
                    sum: reading,
                    samples: 1,
                    peak: reading,
                });
                let fresh = Machine {
                    phase: classified,
                    state_since: at,
                    last_at: at,
                    last_value: reading,
                    pending: None,
                    runtime_micros: 0,
                    cycle_count: 0,
                    active_cycle,
                };
                emitted.push(transition_record(&key, None, &fresh, reading, at));
                self.machines.insert(key, fresh);
            }
            Some(machine) => {
                let dt = at.saturating_sub(machine.last_at);
                if machine.phase == Phase::Running {
                    machine.runtime_micros = machine.runtime_micros.saturating_add(dt);
                    if let Some(cycle) = machine.active_cycle.as_mut()
                        && classified == Phase::Running
                    {
                        cycle.sum += reading;
                        cycle.samples = cycle.samples.saturating_add(1);
                        if reading > cycle.peak {
                            cycle.peak = reading;
                        }
                    }
                }
                machine.last_at = at.max(machine.last_at);
                machine.last_value = reading;

                let commit = if classified == machine.phase {
                    machine.pending = None;
                    false
                } else if rules.debounce_micros == 0 {
                    true
                } else {
                    match &machine.pending {
                        Some(p) if p.phase == classified => {
                            at.saturating_sub(p.since) >= rules.debounce_micros
                        }
                        _ => {
                            machine.pending = Some(Pending {
                                phase: classified,
                                since: at,
                            });
                            false
                        }
                    }
                };

                if commit {
                    let prev = machine.phase;
                    if prev == Phase::Running {
                        machine.cycle_count = machine.cycle_count.saturating_add(1);
                        self.totals.cycles = self.totals.cycles.saturating_add(1);
                        if let Some(cycle) = machine.active_cycle.take() {
                            emitted.push(cycle_record(&key, machine, &cycle, classified, at));
                        }
                    }
                    if classified == Phase::Running {
                        machine.active_cycle = Some(ActiveCycle {
                            started_at: at,
                            sum: reading,
                            samples: 1,
                            peak: reading,
                        });
                    }
                    machine.phase = classified;
                    machine.state_since = at;
                    machine.pending = None;
                    self.totals.transitions = self.totals.transitions.saturating_add(1);
                    emitted.push(transition_record(&key, Some(prev), machine, reading, at));
                }
            }
        }

        Ok(emitted)
    }

    /// Inspectable summary of durable state.
    #[must_use]
    pub fn inspect(&self) -> Value {
        json!({
            "processed": self.totals.processed,
            "machines": self.machines.len(),
            "transitions": self.totals.transitions,
            "cycles": self.totals.cycles,
        })
    }

    /// Serializes state into 1 totals chunk + 32 FNV-1a sharded machine chunks.
    #[must_use]
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        let mut chunks = vec![bytes(&self.totals)];
        chunks.extend(buckets(&self.machines));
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
            machines: gathered(rest)?,
        })
    }
}

#[allow(clippy::cast_precision_loss)]
fn transition_record(
    key: &str,
    previous: Option<Phase>,
    machine: &Machine,
    value: f64,
    at: u64,
) -> Written {
    let runtime_secs = round_to(machine.runtime_micros as f64 / 1_000_000.0, 2);
    let hours = round_to(machine.runtime_micros as f64 / 3_600_000_000.0, 4);
    let payload = json!({
        "device": key,
        "state": machine.phase.as_str(),
        "previous_state": previous.map(Phase::as_str),
        "value": round_to(value, 3),
        "runtime_secs": runtime_secs,
        "hours": hours,
        "cycle_count": machine.cycle_count,
        "state_since": time(machine.state_since),
        "ts": time(at),
    })
    .to_string()
    .into_bytes();
    Written {
        name: OUT,
        key: key.to_owned(),
        payload,
    }
}

#[allow(clippy::cast_precision_loss)]
fn cycle_record(
    key: &str,
    machine: &Machine,
    cycle: &ActiveCycle,
    next_state: Phase,
    at: u64,
) -> Written {
    let cycle_secs = round_to(at.saturating_sub(cycle.started_at) as f64 / 1_000_000.0, 2);
    let avg_value = if cycle.samples > 0 {
        round_to(cycle.sum / (cycle.samples as f64), 3)
    } else {
        0.0
    };
    let peak_value = round_to(cycle.peak, 3);
    let runtime_secs = round_to(machine.runtime_micros as f64 / 1_000_000.0, 2);
    let total_runtime_hours = round_to(machine.runtime_micros as f64 / 3_600_000_000.0, 4);
    let payload = json!({
        "device": key,
        "cycle": machine.cycle_count,
        "started_at": time(cycle.started_at),
        "ended_at": time(at),
        "cycle_secs": cycle_secs,
        "avg_value": avg_value,
        "peak_value": peak_value,
        "runtime_secs": runtime_secs,
        "hours": total_runtime_hours,
        "total_runtime_hours": total_runtime_hours,
        "next_state": next_state.as_str(),
        "ts": time(at),
    })
    .to_string()
    .into_bytes();
    Written {
        name: CYCLE,
        key: key.to_owned(),
        payload,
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
