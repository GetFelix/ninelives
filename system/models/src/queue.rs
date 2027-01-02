//! Pure deterministic queueing, backpressure, rate-limit hold-offs, and retry
//! accounting for `models` (models-and-people.md, #552 Pieces 3, 5 & 6).
//!
//! Design rules enforced:
//! - **In line:** at most [`MAX_IN_FLIGHT`] (16) calls out to a provider at a
//!   time and at most [`MAX_WAITING`] (256) waiting, scheduled across
//!   different askers in round-robin turn.
//! - **Hold-off:** HTTP 429 and 529 put a provider on hold until `now +
//!   retry_after` via the program's alarm.
//! - **Again:** on a lost answer, failed connection, or 5xx, `models` retries
//!   while `by` allows, up to [`MAX_RETRIES`] (2) times (3 attempts total),
//!   each time reserving within the budget.

use std::collections::{BTreeMap, VecDeque};

use serde_json::{Value, json};

use crate::calendar::Zone;
use crate::ledger::{Cost, Ledger, No};
use crate::limits::Limit;
use crate::pricing::{PriceTable, Provider};
use crate::provider::{
    AskRequest, RefusalCode, encode_answered, encode_expired, encode_refused, encode_unknown,
    extract_usage, reported_cost_micro_dollars, validate_ask,
};

/// Maximum concurrent calls in flight to one provider target.
pub const MAX_IN_FLIGHT: usize = 16;
/// Maximum calls waiting in line across all askers.
pub const MAX_WAITING: usize = 256;
/// Maximum retries after the first attempt (3 attempts total).
pub const MAX_RETRIES: u8 = 2;
/// Default hold-off duration when 429/529 gives no Retry-After (5 seconds).
pub const DEFAULT_HOLD_MICROS: u64 = 5_000_000;

/// One configured provider target bound by `models`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetConfig {
    pub provider: Provider,
    /// Optional address or local VM path (`/app/llm/server` for `nl-runner`).
    pub address: String,
}

/// Outcome of a single provider HTTP / local-VM attempt.
#[derive(Debug, Clone, PartialEq)]
pub enum AttemptOutcome {
    /// Provider returned an HTTP response (2xx, 4xx, 429, 5xx, 529).
    Response {
        status: u16,
        body: Value,
        /// Optional `Retry-After` delay in microseconds (for 429 / 529).
        retry_after_micros: Option<u64>,
    },
    /// Connection failed before the request reached the provider: budget is
    /// returned via [`Ledger::never_sent`].
    ConnectFailed { detail: String },
    /// Request was sent and the answer was lost: budget counts in full via
    /// [`Ledger::lost`] (M2).
    AnswerLost { detail: String },
}

/// Deterministic action emitted by [`Engine`] for the workload shell to execute.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Dispatch attempt `attempt` (1-based) of `call_id` to provider target `to`.
    Dispatch {
        call_id: String,
        attempt: u8,
        attempt_id: String,
        asker: String,
        to: String,
        path: String,
        request: Value,
    },
    /// Send a final answer record (`answered`, `refused`, `expired`, `unknown`)
    /// back to `asker` for `call_id`.
    Reply {
        call_id: String,
        asker: String,
        body: Value,
    },
    /// Arm the workload's alarm for `at_micros` (nearest deadline or hold-off
    /// expiry).
    SetAlarm { at_micros: u64 },
}

#[derive(Debug, Clone, PartialEq)]
struct PendingCall {
    call_id: String,
    asker: String,
    to: String,
    provider: Provider,
    model: String,
    path: String,
    request: Value,
    cost: Cost,
    /// Deadline in microseconds (`by`).
    by: u64,
    /// Attempts already made (0 while waiting for first dispatch).
    attempts: u8,
}

#[derive(Debug, Clone, PartialEq)]
struct InFlightCall {
    call: PendingCall,
    attempt_id: String,
}

/// Pure, deterministic `models` state machine combining [`Ledger`],
/// multi-provider [`PriceTable`], fair round-robin queueing, 429/529 hold-offs,
/// and retry accounting.
#[derive(Debug, Clone, PartialEq)]
pub struct Engine {
    pub ledger: Ledger,
    /// Configured targets (`"main"`, `"local"`, etc.) -> provider kind.
    targets: BTreeMap<String, TargetConfig>,
    /// Active in-flight calls keyed by `attempt_id` (`"<call_id>#<attempt>"`).
    in_flight: BTreeMap<String, InFlightCall>,
    /// Waiting queues per asker, for strict round-robin fairness.
    queues: BTreeMap<String, VecDeque<PendingCall>>,
    /// Round-robin ring of askers that currently have queued calls.
    turn_order: VecDeque<String>,
    /// Provider target -> hold-off expiry timestamp in microseconds.
    holds: BTreeMap<String, u64>,
}

impl Engine {
    pub fn new(targets: BTreeMap<String, TargetConfig>) -> Engine {
        Engine {
            ledger: Ledger::new(),
            targets,
            in_flight: BTreeMap::new(),
            queues: BTreeMap::new(),
            turn_order: VecDeque::new(),
            holds: BTreeMap::new(),
        }
    }

    /// Total calls currently waiting in line across all askers.
    pub fn waiting_len(&self) -> usize {
        self.queues.values().map(VecDeque::len).sum()
    }

    /// Active calls currently in flight to provider target `to`.
    pub fn in_flight_for(&self, to: &str) -> usize {
        self.in_flight
            .values()
            .filter(|entry| entry.call.to == to)
            .count()
    }

    /// Hold-off expiry timestamp (micros) for target `to`, if currently held.
    pub fn hold_until(&self, to: &str, now: u64) -> Option<u64> {
        self.holds.get(to).copied().filter(|&until| until > now)
    }

    /// Submits a new `getfelix:models/ask@1` call from `asker` with deadline `by`.
    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        &mut self,
        limits: &[Limit],
        zone: Zone,
        prices: &PriceTable,
        call_id: &str,
        asker: &str,
        ask: AskRequest,
        by: u64,
        now: u64,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        if by <= now {
            actions.push(Action::Reply {
                call_id: call_id.to_owned(),
                asker: asker.to_owned(),
                body: encode_expired("call deadline already passed"),
            });
            return actions;
        }
        let Some(target) = self.targets.get(&ask.to) else {
            actions.push(Action::Reply {
                call_id: call_id.to_owned(),
                asker: asker.to_owned(),
                body: encode_refused(
                    RefusalCode::NoSuchModel,
                    &format!("no target named {:?}", ask.to),
                    None,
                ),
            });
            return actions;
        };
        let provider = target.provider;
        let requires_money = limits
            .iter()
            .any(|l| l.is_money() && l.asker.as_deref().is_none_or(|name| name == asker));
        let validated = match validate_ask(provider, &ask, prices, requires_money) {
            Ok(v) => v,
            Err((code, detail)) => {
                actions.push(Action::Reply {
                    call_id: call_id.to_owned(),
                    asker: asker.to_owned(),
                    body: encode_refused(code, &detail, None),
                });
                return actions;
            }
        };

        let pending = PendingCall {
            call_id: call_id.to_owned(),
            asker: asker.to_owned(),
            to: ask.to,
            provider,
            model: validated.model,
            path: ask.path,
            request: ask.request,
            cost: validated.cost,
            by,
            attempts: 0,
        };

        // Try immediate dispatch if provider is not held, has a slot, and no
        // other calls are already waiting ahead in line.
        let can_dispatch_now = self.waiting_len() == 0
            && self.in_flight_for(&pending.to) < MAX_IN_FLIGHT
            && self.hold_until(&pending.to, now).is_none();

        if can_dispatch_now {
            match self.try_dispatch(pending, limits, zone, now) {
                DispatchTry::Dispatched(action) => {
                    actions.push(action);
                }
                DispatchTry::Refused(reply) => {
                    actions.push(reply);
                }
                DispatchTry::Queue(call) => {
                    self.enqueue_or_refuse(call, &mut actions);
                }
            }
        } else {
            self.enqueue_or_refuse(pending, &mut actions);
        }

        if let Some(alarm) = self.next_alarm(now) {
            actions.push(Action::SetAlarm { at_micros: alarm });
        }
        actions
    }

    /// Processes the outcome of an in-flight attempt and drains the fair queue.
    pub fn on_outcome(
        &mut self,
        limits: &[Limit],
        zone: Zone,
        prices: &PriceTable,
        attempt_id: &str,
        outcome: AttemptOutcome,
        now: u64,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some(entry) = self.in_flight.remove(attempt_id) else {
            return actions;
        };
        let call = entry.call;
        match outcome {
            AttemptOutcome::Response {
                status,
                body,
                retry_after_micros,
            } => {
                if status == 429 || status == 529 {
                    // Provider throttled/overloaded: request was not executed,
                    // so release reservation and hold the target.
                    self.ledger.never_sent(&entry.attempt_id);
                    let delay = retry_after_micros.unwrap_or(DEFAULT_HOLD_MICROS);
                    let until = now.saturating_add(delay);
                    self.holds
                        .entry(call.to.clone())
                        .and_modify(|cur| *cur = (*cur).max(until))
                        .or_insert(until);
                    if call.by > until && call.attempts <= MAX_RETRIES {
                        self.enqueue_or_refuse(call, &mut actions);
                    } else {
                        actions.push(Action::Reply {
                            call_id: call.call_id,
                            asker: call.asker,
                            body: encode_expired(&format!(
                                "provider returned HTTP {status} and retry would pass deadline"
                            )),
                        });
                    }
                } else if (500..=599).contains(&status) {
                    // 5xx: provider may have consumed tokens before failing;
                    // count reservation in full (M2) and retry if allowed.
                    self.ledger.lost(&entry.attempt_id);
                    self.retry_or_finish(
                        call,
                        limits,
                        zone,
                        now,
                        &format!("provider returned HTTP {status}"),
                        &mut actions,
                    );
                } else {
                    // 2xx / 4xx final response from provider.
                    let reported = extract_usage(call.provider, &body);
                    let actual_micros = reported.and_then(|r| {
                        prices
                            .lookup_for(call.provider, &call.model)
                            .map(|p| reported_cost_micro_dollars(p, r))
                    });
                    self.ledger
                        .settle_cost(&entry.attempt_id, reported, actual_micros);
                    let final_cost = match (reported, actual_micros, call.cost.micro_dollars) {
                        (Some(_), Some(actual), _) => Some(actual),
                        (_, None, Some(reserved)) => Some(reserved),
                        _ => None,
                    };
                    actions.push(Action::Reply {
                        call_id: call.call_id,
                        asker: call.asker,
                        body: encode_answered(status, body, reported, final_cost),
                    });
                }
            }
            AttemptOutcome::ConnectFailed { detail } => {
                // Never reached provider: return full reservation.
                self.ledger.never_sent(&entry.attempt_id);
                self.retry_or_finish(call, limits, zone, now, &detail, &mut actions);
            }
            AttemptOutcome::AnswerLost { detail } => {
                // Sent, answer lost: count reservation in full (M2).
                self.ledger.lost(&entry.attempt_id);
                self.retry_or_finish(call, limits, zone, now, &detail, &mut actions);
            }
        }

        self.drain(limits, zone, now, &mut actions);
        if let Some(alarm) = self.next_alarm(now) {
            actions.push(Action::SetAlarm { at_micros: alarm });
        }
        actions
    }

    /// Alarm handler: expires holds & timed-out queued calls, then dispatches
    /// queued calls fairly across askers.
    pub fn on_alarm(&mut self, limits: &[Limit], zone: Zone, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        self.holds.retain(|_, until| *until > now);
        self.expire_queued(now, &mut actions);
        self.drain(limits, zone, now, &mut actions);
        if let Some(alarm) = self.next_alarm(now) {
            actions.push(Action::SetAlarm { at_micros: alarm });
        }
        actions
    }

    fn retry_or_finish(
        &mut self,
        call: PendingCall,
        limits: &[Limit],
        zone: Zone,
        now: u64,
        detail: &str,
        actions: &mut Vec<Action>,
    ) {
        if call.by <= now {
            actions.push(Action::Reply {
                call_id: call.call_id,
                asker: call.asker,
                body: encode_expired(detail),
            });
            return;
        }
        if call.attempts > MAX_RETRIES {
            actions.push(Action::Reply {
                call_id: call.call_id,
                asker: call.asker,
                body: encode_unknown(&format!("{detail} (after {} attempts)", call.attempts)),
            });
            return;
        }
        // Retry within the budget: attempt immediate dispatch if slot available,
        // otherwise queue fairly.
        if self.in_flight_for(&call.to) < MAX_IN_FLIGHT && self.hold_until(&call.to, now).is_none()
        {
            match self.try_dispatch(call, limits, zone, now) {
                DispatchTry::Dispatched(a) => actions.push(a),
                DispatchTry::Refused(r) => actions.push(r),
                DispatchTry::Queue(c) => self.enqueue_or_refuse(c, actions),
            }
        } else {
            self.enqueue_or_refuse(call, actions);
        }
    }

    fn enqueue_or_refuse(&mut self, call: PendingCall, actions: &mut Vec<Action>) {
        if self.waiting_len() >= MAX_WAITING {
            actions.push(Action::Reply {
                call_id: call.call_id,
                asker: call.asker,
                body: encode_refused(
                    RefusalCode::OverBudget,
                    &format!("queue is full ({MAX_WAITING} calls already waiting)"),
                    None,
                ),
            });
            return;
        }
        let asker = call.asker.clone();
        let entry = self.queues.entry(asker.clone()).or_default();
        let was_empty = entry.is_empty();
        entry.push_back(call);
        if was_empty {
            self.turn_order.push_back(asker);
        }
    }

    fn expire_queued(&mut self, now: u64, actions: &mut Vec<Action>) {
        let mut next_ring = VecDeque::new();
        while let Some(asker) = self.turn_order.pop_front() {
            if let Some(q) = self.queues.get_mut(&asker) {
                let mut kept = VecDeque::new();
                while let Some(call) = q.pop_front() {
                    if call.by <= now {
                        actions.push(Action::Reply {
                            call_id: call.call_id,
                            asker: call.asker,
                            body: encode_expired("waited in line until deadline"),
                        });
                    } else {
                        kept.push_back(call);
                    }
                }
                if kept.is_empty() {
                    self.queues.remove(&asker);
                } else {
                    *q = kept;
                    next_ring.push_back(asker);
                }
            }
        }
        self.turn_order = next_ring;
    }

    /// Drains queued calls in fair round-robin order across askers.
    fn drain(&mut self, limits: &[Limit], zone: Zone, now: u64, actions: &mut Vec<Action>) {
        self.expire_queued(now, actions);
        let max_passes = self.turn_order.len().saturating_mul(MAX_IN_FLIGHT.max(1));
        let mut skipped_in_row = 0usize;
        let mut passes = 0usize;

        while let Some(asker) = self.turn_order.pop_front() {
            passes = passes.saturating_add(1);
            if passes > max_passes.saturating_add(MAX_WAITING) {
                self.turn_order.push_front(asker);
                break;
            }
            let Some(mut q) = self.queues.remove(&asker) else {
                continue;
            };
            let Some(call) = q.pop_front() else {
                continue;
            };
            let blocked_by_target = self.in_flight_for(&call.to) >= MAX_IN_FLIGHT
                || self.hold_until(&call.to, now).is_some();

            if blocked_by_target {
                q.push_front(call);
                self.queues.insert(asker.clone(), q);
                self.turn_order.push_back(asker);
                skipped_in_row = skipped_in_row.saturating_add(1);
                if skipped_in_row >= self.turn_order.len() {
                    break;
                }
                continue;
            }

            match self.try_dispatch(call, limits, zone, now) {
                DispatchTry::Dispatched(action) => {
                    actions.push(action);
                    skipped_in_row = 0;
                    if !q.is_empty() {
                        self.queues.insert(asker.clone(), q);
                        // Move this asker to the back of the ring so another
                        // asker goes next (fair round-robin).
                        self.turn_order.push_back(asker);
                    }
                }
                DispatchTry::Refused(reply) => {
                    actions.push(reply);
                    skipped_in_row = 0;
                    if !q.is_empty() {
                        self.queues.insert(asker.clone(), q);
                        self.turn_order.push_back(asker);
                    }
                }
                DispatchTry::Queue(call) => {
                    // Busy (waiting on in-flight budget reservations to settle).
                    q.push_front(call);
                    self.queues.insert(asker.clone(), q);
                    self.turn_order.push_back(asker);
                    skipped_in_row = skipped_in_row.saturating_add(1);
                    if skipped_in_row >= self.turn_order.len() {
                        break;
                    }
                }
            }
        }
    }

    fn try_dispatch(
        &mut self,
        mut call: PendingCall,
        limits: &[Limit],
        zone: Zone,
        now: u64,
    ) -> DispatchTry {
        let next_attempt = call.attempts.saturating_add(1);
        let attempt_id = format!("{}#{next_attempt}", call.call_id);
        match self
            .ledger
            .take_cost(limits, zone, &attempt_id, &call.asker, call.cost, now)
        {
            Ok(()) => {
                call.attempts = next_attempt;
                let action = Action::Dispatch {
                    call_id: call.call_id.clone(),
                    attempt: next_attempt,
                    attempt_id: attempt_id.clone(),
                    asker: call.asker.clone(),
                    to: call.to.clone(),
                    path: call.path.clone(),
                    request: call.request.clone(),
                };
                self.in_flight
                    .insert(attempt_id.clone(), InFlightCall { call, attempt_id });
                DispatchTry::Dispatched(action)
            }
            Err(No::Busy) => DispatchTry::Queue(call),
            Err(No::Over { limit, again }) => DispatchTry::Refused(Action::Reply {
                call_id: call.call_id,
                asker: call.asker,
                body: encode_refused(
                    RefusalCode::OverBudget,
                    &No::Over { limit, again }.to_string(),
                    Some(again),
                ),
            }),
            Err(No::TooLarge { limit }) => DispatchTry::Refused(Action::Reply {
                call_id: call.call_id,
                asker: call.asker,
                body: encode_refused(
                    RefusalCode::TooLarge,
                    &No::TooLarge { limit }.to_string(),
                    None,
                ),
            }),
            Err(No::CostUnknown { limit }) => DispatchTry::Refused(Action::Reply {
                call_id: call.call_id,
                asker: call.asker,
                body: encode_refused(
                    RefusalCode::CostUnknown,
                    &No::CostUnknown { limit }.to_string(),
                    None,
                ),
            }),
            Err(other) => DispatchTry::Refused(Action::Reply {
                call_id: call.call_id,
                asker: call.asker,
                body: encode_refused(RefusalCode::OverBudget, &other.to_string(), None),
            }),
        }
    }

    /// Nearest alarm timestamp needed to expire a queued call or clear a hold.
    pub fn next_alarm(&self, now: u64) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        for &until in self.holds.values() {
            if until > now {
                earliest = Some(earliest.map_or(until, |e| e.min(until)));
            }
        }
        for q in self.queues.values() {
            for call in q {
                if call.by > now {
                    earliest = Some(earliest.map_or(call.by, |e| e.min(call.by)));
                }
            }
        }
        earliest
    }

    /// Serializes the full engine state (ledger, in-flight calls, fair queue,
    /// and provider holds) for deterministic snapshots.
    pub fn state(&self) -> Value {
        let encode_call = |c: &PendingCall| {
            json!({
                "call_id": c.call_id,
                "asker": c.asker,
                "to": c.to,
                "provider": c.provider.as_str(),
                "model": c.model,
                "path": c.path,
                "request": c.request,
                "tokens": c.cost.tokens,
                "micro_dollars": c.cost.micro_dollars,
                "by": c.by,
                "attempts": c.attempts,
            })
        };
        let in_flight: Vec<Value> = self
            .in_flight
            .iter()
            .map(|(aid, entry)| json!({"attempt_id": aid, "call": encode_call(&entry.call)}))
            .collect();
        let queues: Vec<Value> = self
            .turn_order
            .iter()
            .filter_map(|asker| {
                let items: Vec<Value> = self.queues.get(asker)?.iter().map(encode_call).collect();
                Some(json!({"asker": asker, "calls": items}))
            })
            .collect();
        let holds: Vec<Value> = self
            .holds
            .iter()
            .map(|(to, until)| json!([to, until]))
            .collect();
        json!({
            "format": 1,
            "ledger": self.ledger.state(),
            "in_flight": in_flight,
            "queues": queues,
            "holds": holds,
        })
    }

    /// Restores an [`Engine`] from [`Engine::state`] with its configured targets.
    pub fn restore(state: &Value, targets: BTreeMap<String, TargetConfig>) -> Option<Engine> {
        if state.get("format")?.as_u64()? != 1 {
            return None;
        }
        let ledger = Ledger::restore(state.get("ledger")?)?;
        let decode_call = |v: &Value| -> Option<PendingCall> {
            let micro_dollars = match v.get("micro_dollars")? {
                Value::Null => None,
                other => Some(other.as_u64()?),
            };
            Some(PendingCall {
                call_id: v.get("call_id")?.as_str()?.to_owned(),
                asker: v.get("asker")?.as_str()?.to_owned(),
                to: v.get("to")?.as_str()?.to_owned(),
                provider: Provider::parse(v.get("provider")?.as_str()?)?,
                model: v.get("model")?.as_str()?.to_owned(),
                path: v.get("path")?.as_str()?.to_owned(),
                request: v.get("request")?.clone(),
                cost: Cost {
                    tokens: v.get("tokens")?.as_u64()?,
                    micro_dollars,
                },
                by: v.get("by")?.as_u64()?,
                attempts: u8::try_from(v.get("attempts")?.as_u64()?).ok()?,
            })
        };
        let mut in_flight = BTreeMap::new();
        for item in state.get("in_flight")?.as_array()? {
            let attempt_id = item.get("attempt_id")?.as_str()?.to_owned();
            let call = decode_call(item.get("call")?)?;
            in_flight.insert(attempt_id.clone(), InFlightCall { call, attempt_id });
        }
        let mut queues = BTreeMap::new();
        let mut turn_order = VecDeque::new();
        for entry in state.get("queues")?.as_array()? {
            let asker = entry.get("asker")?.as_str()?.to_owned();
            let mut q = VecDeque::new();
            for c in entry.get("calls")?.as_array()? {
                q.push_back(decode_call(c)?);
            }
            if !q.is_empty() {
                turn_order.push_back(asker.clone());
                queues.insert(asker, q);
            }
        }
        let mut holds = BTreeMap::new();
        for pair in state.get("holds")?.as_array()? {
            let [to, until] = pair.as_array()?.as_slice() else {
                return None;
            };
            holds.insert(to.as_str()?.to_owned(), until.as_u64()?);
        }
        Some(Engine {
            ledger,
            targets,
            in_flight,
            queues,
            turn_order,
            holds,
        })
    }
}

enum DispatchTry {
    Dispatched(Action),
    Refused(Action),
    Queue(PendingCall),
}
