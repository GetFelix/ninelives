//! Bidirectional question/answer router for `nl-guest` (`docs/components/app-runner.md`).
//!
//! Bridges felixd executor requests (`ninelives:app/vm-<name>@0.1.0`) from
//! `nl-door` to the running guest's `nl-runner` virtio-serial channel while
//! enforcing:
//! - **Epoch fencing**: tracks the highest door holder `epoch` per VM and
//!   refuses requests carrying a lower epoch.
//! - **R4 / R5 (durable idempotency & no false "unsent")**: remembers settled
//!   question outcomes until their deadlines so a new holder on the same host
//!   receives the exact recorded outcome without re-sending; on disconnect or
//!   host restart, any in-flight or unremembered question resolves to
//!   [`QuestionOutcome::Unknown`].
//! - **R7 (bounded resources)**: caps concurrent in-flight questions at
//!   [`MAX_IN_FLIGHT`] (8) and total buffered request/response bytes per guest
//!   at [`MAX_GUEST_MEMORY_BYTES`] (16 MiB).

use std::collections::BTreeMap;

use nl_runner::channel::{
    AskHead, FromGuest, MAX_BODY_BYTES, MAX_CHUNK, MAX_IN_FLIGHT, NotReason, ToGuest,
};
use nl_vm_console::wire::vm_ok;
use serde::{Deserialize, Serialize};

/// Maximum memory buffered per guest across in-flight responses and settled
/// outcome cache (16 MiB, R7).
pub const MAX_GUEST_MEMORY_BYTES: usize = 16 * 1024 * 1024;

/// Maximum settled entries retained until deadline per VM.
const MAX_SETTLED_ENTRIES: usize = 1_024;

/// Returns the dynamic felixd executor kind for VM `vm`
/// (`ninelives:app/vm-<name>@0.1.0`), or `None` if `vm` is not a valid VM id.
pub fn executor_kind(vm: &str) -> Option<String> {
    vm_ok(vm).then(|| format!("ninelives:app/vm-{vm}@0.1.0"))
}

/// Request handed by `nl-door` (via felixd executor) to `nl-guest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionRequest {
    /// Idempotency key (`<call-id>#<attempt>`).
    pub call_key: String,
    /// Claim epoch of the `nl-door` holder issuing this effect.
    pub epoch: u64,
    /// 0-based index into the VM's `description.json` `answers` table.
    pub answer: u8,
    /// Guest-side timeout in milliseconds (`within_ms`).
    pub within_ms: u32,
    /// Absolute deadline in milliseconds since Unix epoch.
    pub deadline_ms: u64,
    /// HTTP `Content-Type` header for request body.
    #[serde(default)]
    pub content_type: String,
    /// Optional `{key}` path segment parameter.
    #[serde(default)]
    pub param: Option<String>,
    /// Request body bytes (capped by [`MAX_BODY_BYTES`]).
    #[serde(default)]
    pub body: Vec<u8>,
}

/// Outcome returned by `nl-guest` to `nl-door` on the response stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum QuestionOutcome {
    /// Guest returned an HTTP response (status `< 500` or `>= 500`; door maps status).
    Http {
        status: u16,
        content_type: String,
        body: Vec<u8>,
    },
    /// Guest refused or failed before answering (`FromGuest::Not`).
    Not { reason: NotReason },
    /// Question was in flight when channel closed / timed out, or state was lost
    /// across restart: guest may have acted, so never claim unsent (R4/R5).
    Unknown,
    /// Request's door holder epoch was lower than the highest epoch seen for this VM.
    Fenced { current_epoch: u64 },
}

/// Result of submitting a [`QuestionRequest`] to [`GuestRouter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitVerdict {
    /// Frames to write to the guest virtio-serial channel (`Ask` + `Bytes`).
    Send {
        question_id: u64,
        frames: Vec<ToGuest>,
    },
    /// Already settled, fenced, or rejected immediately without sending to guest.
    Immediate(QuestionOutcome),
}

struct InFlight {
    call_key: String,
    deadline_ms: u64,
    status: Option<u16>,
    content_type: String,
    body: Vec<u8>,
}

struct SettledEntry {
    deadline_ms: u64,
    outcome: QuestionOutcome,
    bytes: usize,
}

/// Host-side per-VM question/answer multiplexer and epoch fencer.
#[derive(Default)]
pub struct GuestRouter {
    highest_epoch: u64,
    next_question: u64,
    in_flight: BTreeMap<u64, InFlight>,
    in_flight_by_key: BTreeMap<String, u64>,
    settled: BTreeMap<String, SettledEntry>,
    buffered_bytes: usize,
}

impl GuestRouter {
    pub fn new() -> Self {
        Self {
            highest_epoch: 0,
            next_question: 1,
            in_flight: BTreeMap::new(),
            in_flight_by_key: BTreeMap::new(),
            settled: BTreeMap::new(),
            buffered_bytes: 0,
        }
    }

    pub fn highest_epoch(&self) -> u64 {
        self.highest_epoch
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Submits a question from `nl-door` to be sent to the guest.
    pub fn submit(&mut self, req: QuestionRequest, now_ms: u64) -> SubmitVerdict {
        self.purge_expired_settled(now_ms);

        if req.epoch < self.highest_epoch {
            return SubmitVerdict::Immediate(QuestionOutcome::Fenced {
                current_epoch: self.highest_epoch,
            });
        }
        if req.epoch > self.highest_epoch {
            self.highest_epoch = req.epoch;
        }

        // R5: If already settled before deadline, return remembered outcome immediately.
        if let Some(entry) = self.settled.get(&req.call_key) {
            return SubmitVerdict::Immediate(entry.outcome.clone());
        }

        // Already in flight for this exact call_key: do not send twice!
        if self.in_flight_by_key.contains_key(&req.call_key) {
            return SubmitVerdict::Immediate(QuestionOutcome::Not {
                reason: NotReason::Busy,
            });
        }

        if req.body.len() > MAX_BODY_BYTES {
            return SubmitVerdict::Immediate(QuestionOutcome::Not {
                reason: NotReason::TooLarge,
            });
        }

        if self.in_flight.len() >= MAX_IN_FLIGHT {
            return SubmitVerdict::Immediate(QuestionOutcome::Not {
                reason: NotReason::Busy,
            });
        }

        if self.buffered_bytes.saturating_add(req.body.len()) > MAX_GUEST_MEMORY_BYTES {
            return SubmitVerdict::Immediate(QuestionOutcome::Not {
                reason: NotReason::Busy,
            });
        }

        let question_id = self.next_question;
        self.next_question = self.next_question.saturating_add(1);

        let mut frames = Vec::new();
        frames.push(ToGuest::Ask {
            question: question_id,
            answer: req.answer,
            within_ms: req.within_ms,
            head: AskHead {
                key: req.call_key.clone(),
                content_type: req.content_type,
                param: req.param,
            },
        });

        if req.body.is_empty() {
            frames.push(ToGuest::Bytes {
                question: question_id,
                last: true,
                data: Vec::new(),
            });
        } else {
            let total_chunks = req.body.len().div_ceil(MAX_CHUNK);
            for (idx, chunk) in req.body.chunks(MAX_CHUNK).enumerate() {
                let last = idx.saturating_add(1) == total_chunks;
                frames.push(ToGuest::Bytes {
                    question: question_id,
                    last,
                    data: chunk.to_vec(),
                });
            }
        }

        self.in_flight_by_key
            .insert(req.call_key.clone(), question_id);
        self.in_flight.insert(
            question_id,
            InFlight {
                call_key: req.call_key,
                deadline_ms: req.deadline_ms,
                status: None,
                content_type: String::new(),
                body: Vec::new(),
            },
        );

        SubmitVerdict::Send {
            question_id,
            frames,
        }
    }

    /// Processes a guest response frame (`Answer`, `Bytes`, or `Not`).
    /// Returns `Some((call_key, outcome))` once the question finishes.
    pub fn on_guest_frame(
        &mut self,
        frame: FromGuest,
        now_ms: u64,
    ) -> Option<(String, QuestionOutcome)> {
        self.purge_expired_settled(now_ms);
        match frame {
            FromGuest::Answer {
                question,
                status,
                content_type,
            } => {
                if let Some(entry) = self.in_flight.get_mut(&question) {
                    entry.status = Some(status);
                    entry.content_type = content_type;
                }
                None
            }
            FromGuest::Bytes {
                question,
                last,
                data,
            } => {
                let overflow = {
                    let entry = self.in_flight.get_mut(&question)?;
                    let new_body_len = entry.body.len().saturating_add(data.len());
                    let new_total = self.buffered_bytes.saturating_add(data.len());
                    if new_body_len > MAX_BODY_BYTES || new_total > MAX_GUEST_MEMORY_BYTES {
                        true
                    } else {
                        entry.body.extend_from_slice(&data);
                        self.buffered_bytes = new_total;
                        false
                    }
                };
                if overflow {
                    return self.finish_question(
                        question,
                        QuestionOutcome::Not {
                            reason: NotReason::TooLarge,
                        },
                    );
                }
                if last {
                    let outcome = self.in_flight.get(&question).map(|e| match e.status {
                        Some(status) => QuestionOutcome::Http {
                            status,
                            content_type: e.content_type.clone(),
                            body: e.body.clone(),
                        },
                        None => QuestionOutcome::Unknown,
                    })?;
                    return self.finish_question(question, outcome);
                }
                None
            }
            FromGuest::Not { question, reason } => {
                self.finish_question(question, QuestionOutcome::Not { reason })
            }
            _ => None,
        }
    }

    /// Expires any in-flight questions past their deadline, returning
    /// `(call_key, ToGuest::Drop)` frames to send to the guest.
    pub fn expire_in_flight(&mut self, now_ms: u64) -> Vec<(String, ToGuest)> {
        self.purge_expired_settled(now_ms);
        let expired: Vec<u64> = self
            .in_flight
            .iter()
            .filter(|(_, q)| q.deadline_ms <= now_ms)
            .map(|(&id, _)| id)
            .collect();
        let mut drops = Vec::with_capacity(expired.len());
        for qid in expired {
            if let Some((call_key, _)) = self.finish_question(qid, QuestionOutcome::Unknown) {
                drops.push((call_key, ToGuest::Drop { question: qid }));
            }
        }
        drops
    }

    /// Called when the guest virtio-serial channel disconnects or breaks.
    /// Every in-flight question resolves to [`QuestionOutcome::Unknown`] (R4/R5).
    pub fn on_disconnect(&mut self, now_ms: u64) -> Vec<(String, QuestionOutcome)> {
        self.purge_expired_settled(now_ms);
        let ids: Vec<u64> = self.in_flight.keys().copied().collect();
        let mut settled = Vec::with_capacity(ids.len());
        for qid in ids {
            if let Some(pair) = self.finish_question(qid, QuestionOutcome::Unknown) {
                settled.push(pair);
            }
        }
        settled
    }

    /// Looks up a previously settled question by `call_key`, or returns
    /// [`QuestionOutcome::Unknown`] (never claims unsent for unknown history).
    pub fn lookup_or_unknown(&mut self, call_key: &str, now_ms: u64) -> QuestionOutcome {
        self.purge_expired_settled(now_ms);
        self.settled
            .get(call_key)
            .map_or(QuestionOutcome::Unknown, |e| e.outcome.clone())
    }

    fn finish_question(
        &mut self,
        question_id: u64,
        outcome: QuestionOutcome,
    ) -> Option<(String, QuestionOutcome)> {
        let entry = self.in_flight.remove(&question_id)?;
        self.in_flight_by_key.remove(&entry.call_key);
        self.buffered_bytes = self.buffered_bytes.saturating_sub(entry.body.len());

        let outcome_bytes = outcome_size(&outcome);
        if self.settled.len() >= MAX_SETTLED_ENTRIES
            && let Some(oldest_key) = self.settled.keys().next().cloned()
            && let Some(evicted) = self.settled.remove(&oldest_key)
        {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(evicted.bytes);
        }

        if self.buffered_bytes.saturating_add(outcome_bytes) <= MAX_GUEST_MEMORY_BYTES {
            self.buffered_bytes = self.buffered_bytes.saturating_add(outcome_bytes);
            self.settled.insert(
                entry.call_key.clone(),
                SettledEntry {
                    deadline_ms: entry.deadline_ms,
                    outcome: outcome.clone(),
                    bytes: outcome_bytes,
                },
            );
        }
        Some((entry.call_key, outcome))
    }

    fn purge_expired_settled(&mut self, now_ms: u64) {
        let expired: Vec<String> = self
            .settled
            .iter()
            .filter(|(_, e)| e.deadline_ms <= now_ms)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            if let Some(evicted) = self.settled.remove(&k) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(evicted.bytes);
            }
        }
    }
}

fn outcome_size(outcome: &QuestionOutcome) -> usize {
    match outcome {
        QuestionOutcome::Http {
            content_type, body, ..
        } => content_type.len().saturating_add(body.len()),
        QuestionOutcome::Not { .. } | QuestionOutcome::Unknown | QuestionOutcome::Fenced { .. } => {
            32
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use super::*;

    fn req(key: &str, epoch: u64, deadline_ms: u64, body: Vec<u8>) -> QuestionRequest {
        QuestionRequest {
            call_key: key.to_owned(),
            epoch,
            answer: 0,
            within_ms: 5_000,
            deadline_ms,
            content_type: "application/json".to_owned(),
            param: None,
            body,
        }
    }

    #[test]
    fn executor_kind_validates_vm_id() {
        assert_eq!(
            executor_kind("openbao-vault").as_deref(),
            Some("ninelives:app/vm-openbao-vault@0.1.0")
        );
        assert_eq!(executor_kind("../bad"), None);
    }

    #[test]
    fn routes_question_answer_and_remembers_outcome_until_deadline() {
        let mut r = GuestRouter::new();
        let verdict = r.submit(req("c1#1", 3, 10_000, b"{\"x\":1}".to_vec()), 1_000);
        let SubmitVerdict::Send {
            question_id,
            frames,
        } = verdict
        else {
            panic!("expected Send");
        };
        assert_eq!(frames.len(), 2);
        assert_eq!(r.in_flight_count(), 1);

        assert!(
            r.on_guest_frame(
                FromGuest::Answer {
                    question: question_id,
                    status: 200,
                    content_type: "application/json".to_owned(),
                },
                1_100,
            )
            .is_none()
        );
        let done = r
            .on_guest_frame(
                FromGuest::Bytes {
                    question: question_id,
                    last: true,
                    data: b"{\"ok\":true}".to_vec(),
                },
                1_105,
            )
            .unwrap();
        assert_eq!(done.0, "c1#1");
        assert_eq!(
            done.1,
            QuestionOutcome::Http {
                status: 200,
                content_type: "application/json".to_owned(),
                body: b"{\"ok\":true}".to_vec(),
            }
        );

        // Resubmission with same call_key from a newer holder returns cached outcome (R5).
        let replay = r.submit(req("c1#1", 4, 10_000, b"{\"x\":1}".to_vec()), 2_000);
        assert_eq!(replay, SubmitVerdict::Immediate(done.1));
    }

    #[test]
    fn fences_lower_epoch_holders() {
        let mut r = GuestRouter::new();
        let _ = r.submit(req("c1#1", 5, 10_000, Vec::new()), 1_000);
        let stale = r.submit(req("c2#1", 4, 10_000, Vec::new()), 1_000);
        assert_eq!(
            stale,
            SubmitVerdict::Immediate(QuestionOutcome::Fenced { current_epoch: 5 })
        );
    }

    #[test]
    fn disconnect_settles_in_flight_as_unknown_never_unsent() {
        let mut r = GuestRouter::new();
        let _ = r.submit(req("c1#1", 1, 10_000, b"hello".to_vec()), 1_000);
        let lost = r.on_disconnect(2_000);
        assert_eq!(lost, vec![("c1#1".to_owned(), QuestionOutcome::Unknown)]);
        assert_eq!(r.in_flight_count(), 0);
        assert_eq!(r.lookup_or_unknown("c1#1", 3_000), QuestionOutcome::Unknown);
        // Never-seen key also returns Unknown (after restart, never claims unsent).
        assert_eq!(
            r.lookup_or_unknown("before-restart#1", 3_000),
            QuestionOutcome::Unknown
        );
    }

    #[test]
    fn enforces_eight_in_flight_cap_and_deadline_drop() {
        let mut r = GuestRouter::new();
        for i in 0..MAX_IN_FLIGHT {
            let v = r.submit(req(&format!("q{i}#1"), 1, 5_000, Vec::new()), 1_000);
            assert!(matches!(v, SubmitVerdict::Send { .. }));
        }
        let ninth = r.submit(req("q9#1", 1, 5_000, Vec::new()), 1_000);
        assert_eq!(
            ninth,
            SubmitVerdict::Immediate(QuestionOutcome::Not {
                reason: NotReason::Busy
            })
        );

        let drops = r.expire_in_flight(6_000);
        assert_eq!(drops.len(), MAX_IN_FLIGHT);
        assert_eq!(r.in_flight_count(), 0);
    }
}
