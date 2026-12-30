//! `nl-door`: NineLives' durable hybrid door workload (`docs/components/app-runner.md`,
//! "The door").
//!
//! Sits beside an app VM as a deterministic `felixd:workload@0.5.0` Wasm
//! workload binding one executor name (`guest` -> `ninelives:app/vm-<vm>@0.1.0`):
//!
//! 1. Validates every incoming call (`what`, `by` deadline, call-id deduplication).
//! 2. Emits a durable `guest` effect record on its output stream BEFORE
//!    `nl-guest` sends any byte into the VM (**R4**).
//! 3. Settles every response deterministically:
//!    - HTTP `< 500` -> `answered` (status, content_type, body)
//!    - HTTP `>= 500` or `not` -> `refused` (reason)
//!    - never started (`not_running`) -> `refused` (`not_running`)
//!    - lost / `unknown` after send -> retried while `by` allows iff `repeat == true`,
//!      else `unknown` (**R5**).
//! 4. Replays 100% offline with zero VM running: every call, effect request,
//!    and `nl-guest` outcome lives on the door's Felix streams.

#![deny(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Bound executor target name used in `Output::Request`.
pub const GUEST_TARGET: &str = "guest";

/// Output stream name for settled call answers.
pub const ANSWERS_OUT: &str = "out";

/// Maximum snapshot chunk size (1 MiB, matching felixd's chunking convention).
pub const SNAPSHOT_CHUNK_BYTES: usize = 1024 * 1024;

/// Maximum seen call IDs retained in deterministic state to prevent unbounded growth.
const MAX_SEEN_CALLS: usize = 16_384;

/// Maximum retry attempts for a `repeat = true` answer route.
const MAX_ATTEMPTS: u32 = 8;

/// One configured answer route (`settings.answers`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerRoute {
    /// Logical operation name callers pass in `what` (e.g. `"parse-receipt"`).
    pub what: String,
    /// 0-based index into the VM's `description.json` `answers` table.
    pub answer_index: u8,
    /// Whether an in-flight call lost to VM crash/restart may be retried while `by` allows (R5).
    #[serde(default)]
    pub repeat: bool,
    /// Guest-side timeout in milliseconds for each attempt.
    #[serde(default = "default_within_ms")]
    pub within_ms: u32,
}

fn default_within_ms() -> u32 {
    10_000
}

/// Configured rules for one `nl-door` instance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rules {
    /// Target VM name (for `ninelives:app/vm-<vm>@0.1.0` metadata & inspect).
    pub vm: String,
    /// Routes indexed by `what`.
    pub routes: BTreeMap<String, AnswerRoute>,
}

impl Rules {
    /// Parses `felixd` workload settings (`vm` and JSON `answers` array).
    pub fn read<I, K, V>(settings: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut vm = String::new();
        let mut raw_answers: Option<String> = None;
        for (k, v) in settings {
            match k.as_ref() {
                "vm" => vm = v.as_ref().trim().to_owned(),
                "answers" => raw_answers = Some(v.as_ref().to_owned()),
                other => return Err(format!("nl-door has no setting called {other}")),
            }
        }
        if vm.is_empty() {
            return Err("setting `vm` is required".to_owned());
        }
        let list: Vec<AnswerRoute> = match raw_answers {
            Some(s) if !s.trim().is_empty() => {
                serde_json::from_str(&s).map_err(|e| format!("setting `answers`: {e}"))?
            }
            _ => return Err("setting `answers` must be a non-empty JSON array".to_owned()),
        };
        if list.is_empty() {
            return Err("setting `answers` must list at least one answer route".to_owned());
        }
        let mut routes = BTreeMap::new();
        for route in list {
            if route.what.trim().is_empty() {
                return Err("answer route `what` cannot be empty".to_owned());
            }
            if routes.insert(route.what.clone(), route).is_some() {
                return Err("duplicate `what` in setting `answers`".to_owned());
            }
        }
        Ok(Self { vm, routes })
    }

    /// Executor kind name advertised by `nl-guest` for this door's VM.
    pub fn executor_kind(&self) -> String {
        format!("ninelives:app/vm-{}@0.1.0", self.vm)
    }
}

/// Incoming call record on `wl.<name>.in` or `wl.<name>.calls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    /// Caller-assigned unique call id (deduplicated deterministically).
    pub id: String,
    /// Operation name matching one [`AnswerRoute::what`].
    pub what: String,
    /// Absolute deadline in milliseconds since Unix epoch (`by`).
    pub by_ms: u64,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub param: Option<String>,
    /// UTF-8 or base64/raw JSON payload bytes forwarded to the container.
    #[serde(default)]
    pub body: Vec<u8>,
}

/// Guest outcome encoded by `nl-guest` inside `Outcome::Ok(bytes)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum GuestReply {
    Http {
        status: u16,
        #[serde(default)]
        content_type: String,
        #[serde(default)]
        body: Vec<u8>,
    },
    Not {
        reason: String,
    },
    NotRunning,
    Unknown,
    Fenced {
        current_epoch: u64,
    },
}

/// Host effect outcome handed to [`DoorState::step_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectOutcome {
    Ok(Vec<u8>),
    Error { code: String, detail: String },
    Timeout,
    Unknown,
    Backpressure,
}

/// Settled caller-visible answer written on `ANSWERS_OUT` (`out`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CallAnswer {
    Answered {
        id: String,
        what: String,
        status: u16,
        content_type: String,
        body: Vec<u8>,
    },
    Refused {
        id: String,
        what: String,
        reason: String,
    },
    Unknown {
        id: String,
        what: String,
    },
}

/// Effect payload emitted on bound name `guest` for `nl-guest` to execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestEffectBody {
    pub call_key: String,
    pub answer: u8,
    pub within_ms: u32,
    pub deadline_ms: u64,
    pub content_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    pub body: Vec<u8>,
}

/// Deterministic outputs produced by one step of [`DoorState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorOutput {
    /// Answer written to `out` stream, keyed by `call.id`.
    Answer { key: String, answer: CallAnswer },
    /// Durable effect request sent on bound target `guest` (`ninelives:app/vm-<vm>@0.1.0`).
    GuestEffect {
        key: String,
        payload: GuestEffectBody,
    },
}

/// Rejection error returned when a record on the input stream is malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    pub code: u32,
    pub detail: String,
}

/// Deterministic correlation key matching `felixd:workload@0.5.0`'s
/// `effect-id { input-offset, index }` (independent of holder epoch so replay
/// and failover match identically).
pub fn effect_slot(input_offset: u64, index: u32) -> String {
    format!("{input_offset}:{index}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingCall {
    call_id: String,
    what: String,
    answer_index: u8,
    repeat: bool,
    within_ms: u32,
    by_ms: u64,
    attempt: u32,
    content_type: String,
    param: Option<String>,
    body: Vec<u8>,
}

/// Cumulative deterministic counters exposed via `state::inspect()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoorStats {
    pub received: u64,
    pub duplicates_ignored: u64,
    pub answered: u64,
    pub refused: u64,
    pub expired: u64,
    pub retried: u64,
    pub unknown: u64,
}

/// Complete serializable state of one `nl-door` workload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoorState {
    /// Call IDs already accepted/settled, ordered by first-seen sequence for bounded eviction.
    seen: BTreeMap<String, u64>,
    seen_seq: u64,
    /// Pending effects keyed by deterministic slot `<input_offset>:<output_index>`.
    pending: BTreeMap<String, PendingCall>,
    pub stats: DoorStats,
}

impl DoorState {
    /// Processes one incoming call payload from `wl.<name>.in` or `wl.<name>.calls`
    /// at input offset `input_offset`.
    pub fn step_call(
        &mut self,
        rules: &Rules,
        now_ms: u64,
        input_offset: u64,
        payload: &[u8],
    ) -> Result<Vec<DoorOutput>, Reject> {
        let call: Call = serde_json::from_slice(payload).map_err(|e| Reject {
            code: 1,
            detail: format!("call is not valid JSON: {e}"),
        })?;
        if call.id.trim().is_empty() {
            return Err(Reject {
                code: 2,
                detail: "call id cannot be empty".to_owned(),
            });
        }
        self.stats.received = self.stats.received.saturating_add(1);

        // Idempotent deduplication by call id.
        if self.seen.contains_key(&call.id) {
            self.stats.duplicates_ignored = self.stats.duplicates_ignored.saturating_add(1);
            return Ok(Vec::new());
        }
        self.remember_seen(&call.id);

        let Some(route) = rules.routes.get(&call.what) else {
            self.stats.refused = self.stats.refused.saturating_add(1);
            return Ok(vec![DoorOutput::Answer {
                key: call.id.clone(),
                answer: CallAnswer::Refused {
                    id: call.id,
                    what: call.what,
                    reason: "unknown_what".to_owned(),
                },
            }]);
        };

        if call.by_ms <= now_ms {
            self.stats.expired = self.stats.expired.saturating_add(1);
            self.stats.refused = self.stats.refused.saturating_add(1);
            return Ok(vec![DoorOutput::Answer {
                key: call.id.clone(),
                answer: CallAnswer::Refused {
                    id: call.id,
                    what: call.what,
                    reason: "expired".to_owned(),
                },
            }]);
        }

        let remaining_ms = u32::try_from(call.by_ms.saturating_sub(now_ms)).unwrap_or(u32::MAX);
        let within_ms = route.within_ms.min(remaining_ms).max(1);
        let idempotency_key = format!("{}#1", call.id);
        let slot = effect_slot(input_offset, 0);
        let pending = PendingCall {
            call_id: call.id.clone(),
            what: call.what,
            answer_index: route.answer_index,
            repeat: route.repeat,
            within_ms: route.within_ms,
            by_ms: call.by_ms,
            attempt: 1,
            content_type: call.content_type.clone(),
            param: call.param.clone(),
            body: call.body.clone(),
        };
        let effect = GuestEffectBody {
            call_key: idempotency_key.clone(),
            answer: route.answer_index,
            within_ms,
            deadline_ms: call.by_ms,
            content_type: call.content_type,
            param: call.param,
            body: call.body,
        };
        self.pending.insert(slot, pending);
        Ok(vec![DoorOutput::GuestEffect {
            key: idempotency_key,
            payload: effect,
        }])
    }

    /// Processes one effect response from `nl-guest` on the door's response stream,
    /// correlating by `(req_input_offset, req_index)` and assigning any retry effect
    /// to `response_input_offset`.
    pub fn step_response(
        &mut self,
        now_ms: u64,
        response_input_offset: u64,
        req_input_offset: u64,
        req_index: u32,
        outcome: EffectOutcome,
    ) -> Vec<DoorOutput> {
        let slot = effect_slot(req_input_offset, req_index);
        let Some(pending) = self.pending.remove(&slot) else {
            return Vec::new();
        };
        match outcome {
            EffectOutcome::Ok(bytes) => match serde_json::from_slice::<GuestReply>(&bytes) {
                Ok(GuestReply::Http {
                    status,
                    content_type,
                    body,
                }) if status < 500 => {
                    self.stats.answered = self.stats.answered.saturating_add(1);
                    vec![DoorOutput::Answer {
                        key: pending.call_id.clone(),
                        answer: CallAnswer::Answered {
                            id: pending.call_id,
                            what: pending.what,
                            status,
                            content_type,
                            body,
                        },
                    }]
                }
                Ok(GuestReply::Http { status, .. }) => {
                    self.stats.refused = self.stats.refused.saturating_add(1);
                    vec![DoorOutput::Answer {
                        key: pending.call_id.clone(),
                        answer: CallAnswer::Refused {
                            id: pending.call_id,
                            what: pending.what,
                            reason: format!("http_{status}"),
                        },
                    }]
                }
                Ok(GuestReply::Not { reason }) => {
                    self.stats.refused = self.stats.refused.saturating_add(1);
                    vec![DoorOutput::Answer {
                        key: pending.call_id.clone(),
                        answer: CallAnswer::Refused {
                            id: pending.call_id,
                            what: pending.what,
                            reason,
                        },
                    }]
                }
                Ok(GuestReply::NotRunning) => {
                    self.stats.refused = self.stats.refused.saturating_add(1);
                    vec![DoorOutput::Answer {
                        key: pending.call_id.clone(),
                        answer: CallAnswer::Refused {
                            id: pending.call_id,
                            what: pending.what,
                            reason: "not_running".to_owned(),
                        },
                    }]
                }
                Ok(GuestReply::Unknown | GuestReply::Fenced { .. }) | Err(_) => {
                    self.retry_or_unknown(now_ms, response_input_offset, pending)
                }
            },
            EffectOutcome::Error { code, .. } => {
                let reason = if code == "not_running" || code == "no_executor" {
                    "not_running".to_owned()
                } else {
                    code
                };
                self.stats.refused = self.stats.refused.saturating_add(1);
                vec![DoorOutput::Answer {
                    key: pending.call_id.clone(),
                    answer: CallAnswer::Refused {
                        id: pending.call_id,
                        what: pending.what,
                        reason,
                    },
                }]
            }
            EffectOutcome::Timeout | EffectOutcome::Unknown | EffectOutcome::Backpressure => {
                self.retry_or_unknown(now_ms, response_input_offset, pending)
            }
        }
    }

    fn retry_or_unknown(
        &mut self,
        now_ms: u64,
        response_input_offset: u64,
        mut pending: PendingCall,
    ) -> Vec<DoorOutput> {
        // R5: Only retry if `repeat` is true AND deadline `by` still allows AND under attempt cap.
        if pending.repeat && now_ms < pending.by_ms && pending.attempt < MAX_ATTEMPTS {
            pending.attempt = pending.attempt.saturating_add(1);
            self.stats.retried = self.stats.retried.saturating_add(1);
            let remaining_ms =
                u32::try_from(pending.by_ms.saturating_sub(now_ms)).unwrap_or(u32::MAX);
            let within_ms = pending.within_ms.min(remaining_ms).max(1);
            let next_key = format!("{}#{}", pending.call_id, pending.attempt);
            let next_slot = effect_slot(response_input_offset, 0);
            let effect = GuestEffectBody {
                call_key: next_key.clone(),
                answer: pending.answer_index,
                within_ms,
                deadline_ms: pending.by_ms,
                content_type: pending.content_type.clone(),
                param: pending.param.clone(),
                body: pending.body.clone(),
            };
            self.pending.insert(next_slot, pending);
            return vec![DoorOutput::GuestEffect {
                key: next_key,
                payload: effect,
            }];
        }

        self.stats.unknown = self.stats.unknown.saturating_add(1);
        vec![DoorOutput::Answer {
            key: pending.call_id.clone(),
            answer: CallAnswer::Unknown {
                id: pending.call_id,
                what: pending.what,
            },
        }]
    }

    fn remember_seen(&mut self, id: &str) {
        self.seen_seq = self.seen_seq.saturating_add(1);
        if self.seen.len() >= MAX_SEEN_CALLS
            && let Some(oldest_key) = self
                .seen
                .iter()
                .min_by_key(|(_, seq)| *seq)
                .map(|(k, _)| k.clone())
        {
            self.seen.remove(&oldest_key);
        }
        self.seen.insert(id.to_owned(), self.seen_seq);
    }

    /// Encodes the full state into `<= 1 MiB` JSON chunks for `state::snapshot`.
    pub fn snapshot_chunks(&self) -> Vec<Vec<u8>> {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        if bytes.is_empty() {
            return Vec::new();
        }
        bytes
            .chunks(SNAPSHOT_CHUNK_BYTES)
            .map(<[u8]>::to_vec)
            .collect()
    }

    /// Restores state from chunks written by [`Self::snapshot_chunks`].
    pub fn restore_chunks(chunks: &[Vec<u8>]) -> Result<Self, String> {
        if chunks.is_empty() {
            return Ok(Self::default());
        }
        let total: usize = chunks.iter().map(Vec::len).sum();
        let mut whole = Vec::with_capacity(total);
        for c in chunks {
            whole.extend_from_slice(c);
        }
        serde_json::from_slice(&whole).map_err(|e| format!("bad nl-door snapshot: {e}"))
    }

    /// Human-readable JSON summary for `state::inspect()`.
    pub fn inspect(&self, rules: Option<&Rules>) -> Value {
        json!({
            "vm": rules.map_or("", |r| r.vm.as_str()),
            "executor_kind": rules.map(Rules::executor_kind).unwrap_or_default(),
            "routes": rules.map_or(0, |r| r.routes.len()),
            "in_flight": self.pending.len(),
            "seen": self.seen.len(),
            "stats": self.stats,
        })
    }
}

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod sys;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn sample_rules() -> Rules {
        Rules::read([
            ("vm", "openbao-vault"),
            (
                "answers",
                r#"[
                    {"what": "health", "answer_index": 0, "repeat": true, "within_ms": 2000},
                    {"what": "sign-cert", "answer_index": 1, "repeat": false, "within_ms": 5000}
                ]"#,
            ),
        ])
        .unwrap()
    }

    fn call_bytes(id: &str, what: &str, by_ms: u64, body: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&Call {
            id: id.to_owned(),
            what: what.to_owned(),
            by_ms,
            content_type: "application/json".to_owned(),
            param: None,
            body: body.to_vec(),
        })
        .unwrap()
    }

    #[test]
    fn validates_what_deadline_and_deduplicates_calls() {
        let rules = sample_rules();
        let mut st = DoorState::default();

        // Unknown `what` -> refused immediately with no guest effect.
        let out = st
            .step_call(&rules, 1_000, 1, &call_bytes("c-bad", "nope", 5_000, b""))
            .unwrap();
        assert_eq!(
            out,
            vec![DoorOutput::Answer {
                key: "c-bad".to_owned(),
                answer: CallAnswer::Refused {
                    id: "c-bad".to_owned(),
                    what: "nope".to_owned(),
                    reason: "unknown_what".to_owned(),
                },
            }]
        );

        // Expired `by_ms <= now_ms` -> refused immediately as `expired`.
        let out = st
            .step_call(&rules, 5_000, 2, &call_bytes("c-exp", "health", 5_000, b""))
            .unwrap();
        assert_eq!(
            out,
            vec![DoorOutput::Answer {
                key: "c-exp".to_owned(),
                answer: CallAnswer::Refused {
                    id: "c-exp".to_owned(),
                    what: "health".to_owned(),
                    reason: "expired".to_owned(),
                },
            }]
        );

        // Valid call emits durable guest effect; duplicate id is ignored.
        let out1 = st
            .step_call(&rules, 1_000, 3, &call_bytes("c-1", "health", 8_000, b"{}"))
            .unwrap();
        assert!(matches!(out1.as_slice(), [DoorOutput::GuestEffect { key, .. }] if key == "c-1#1"));
        let dup = st
            .step_call(&rules, 1_100, 4, &call_bytes("c-1", "health", 8_000, b"{}"))
            .unwrap();
        assert!(dup.is_empty());
        assert_eq!(st.stats.duplicates_ignored, 1);
    }

    #[test]
    fn enforces_http_mapping_and_repeat_vs_unknown_semantics_r4_r5() {
        let rules = sample_rules();
        let mut st = DoorState::default();

        // 1) HTTP 200 -> Answered
        let _ = st
            .step_call(&rules, 1_000, 10, &call_bytes("ok1", "health", 9_000, b""))
            .unwrap();
        let reply_200 = serde_json::to_vec(&GuestReply::Http {
            status: 200,
            content_type: "application/json".to_owned(),
            body: b"{\"sealed\":false}".to_vec(),
        })
        .unwrap();
        let ans = st.step_response(1_200, 11, 10, 0, EffectOutcome::Ok(reply_200));
        assert!(matches!(
            ans.as_slice(),
            [DoorOutput::Answer {
                answer: CallAnswer::Answered { status: 200, .. },
                ..
            }]
        ));

        // 2) HTTP 503 -> Refused("http_503")
        let _ = st
            .step_call(&rules, 1_000, 20, &call_bytes("e503", "health", 9_000, b""))
            .unwrap();
        let reply_503 = serde_json::to_vec(&GuestReply::Http {
            status: 503,
            content_type: "text/plain".to_owned(),
            body: b"sealed".to_vec(),
        })
        .unwrap();
        let ans = st.step_response(1_200, 21, 20, 0, EffectOutcome::Ok(reply_503));
        assert_eq!(
            ans,
            vec![DoorOutput::Answer {
                key: "e503".to_owned(),
                answer: CallAnswer::Refused {
                    id: "e503".to_owned(),
                    what: "health".to_owned(),
                    reason: "http_503".to_owned(),
                },
            }]
        );

        // 3) Lost in-flight question with repeat=true retries while `by` allows!
        let _ = st
            .step_call(
                &rules,
                1_000,
                30,
                &call_bytes("retry1", "health", 9_000, b""),
            )
            .unwrap();
        let retry = st.step_response(2_000, 31, 30, 0, EffectOutcome::Unknown);
        assert!(matches!(
            retry.as_slice(),
            [DoorOutput::GuestEffect { key, .. }] if key == "retry1#2"
        ));
        // If still unknown after deadline -> settles as Unknown!
        let expired_unknown = st.step_response(9_500, 32, 31, 0, EffectOutcome::Unknown);
        assert_eq!(
            expired_unknown,
            vec![DoorOutput::Answer {
                key: "retry1".to_owned(),
                answer: CallAnswer::Unknown {
                    id: "retry1".to_owned(),
                    what: "health".to_owned(),
                },
            }]
        );

        // 4) Lost in-flight question with repeat=false NEVER retries (R5) -> Unknown immediately!
        let _ = st
            .step_call(
                &rules,
                1_000,
                40,
                &call_bytes("sign1", "sign-cert", 9_000, b"csr"),
            )
            .unwrap();
        let no_retry = st.step_response(1_500, 41, 40, 0, EffectOutcome::Unknown);
        assert_eq!(
            no_retry,
            vec![DoorOutput::Answer {
                key: "sign1".to_owned(),
                answer: CallAnswer::Unknown {
                    id: "sign1".to_owned(),
                    what: "sign-cert".to_owned(),
                },
            }]
        );
    }

    #[test]
    fn offline_snapshot_and_replay_produce_identical_outputs_with_zero_vm() {
        let rules = sample_rules();
        let mut live = DoorState::default();

        // Step 1: call arrives and emits durable effect
        let out_a1 = live
            .step_call(&rules, 1_000, 50, &call_bytes("r1", "health", 10_000, b""))
            .unwrap();
        let snap = live.snapshot_chunks();

        // Step 2: guest answer arrives later on response stream
        let recorded_reply = serde_json::to_vec(&GuestReply::Http {
            status: 200,
            content_type: "application/json".to_owned(),
            body: b"{\"ok\":true}".to_vec(),
        })
        .unwrap();
        let out_a2 =
            live.step_response(1_300, 51, 50, 0, EffectOutcome::Ok(recorded_reply.clone()));

        // Offline replay from snapshot with ZERO VM / ZERO nl-guest!
        let mut replayed = DoorState::restore_chunks(&snap).unwrap();
        let out_b2 = replayed.step_response(1_300, 51, 50, 0, EffectOutcome::Ok(recorded_reply));

        assert_eq!(out_a1.len(), 1);
        assert_eq!(out_a2, out_b2);
        assert_eq!(live, replayed);
    }
}
