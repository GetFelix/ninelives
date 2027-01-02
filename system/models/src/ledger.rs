//! What is set aside and what is spent, in tokens and in micro-dollars.
//!
//! Before a call goes out, the most it can cost is set aside
//! ([`Ledger::take`] or [`Ledger::take_cost`]). When its answer comes, what
//! the provider reported is spent and the rest comes back ([`Ledger::settle`]
//! or [`Ledger::settle_cost`]). A call whose answer was lost is spent in full
//! ([`Ledger::lost`]), and asking again is a call of its own.
//!
//! Two things hold after every step (M1, M2): what is spent and set aside in a
//! period is within each limit that was in force when the last call went out,
//! unless a provider reported more than was asked of it, and what is spent is
//! never less than what was reported.
//!
//! A call counts in the day it was set aside in, also when its answer comes
//! after midnight.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::calendar::Zone;
use crate::limits::{Cap, Limit};

/// Days that are kept: a month, and some for a clock that was wrong.
const DAYS: usize = 40;
/// Programs that are counted by name in a day.
const ASKERS: usize = 256;
/// Tokens that a request can cost beyond its bytes: what a provider adds
/// around messages and tools.
pub const AROUND: u64 = 1_000;

/// The most input tokens a request can cost. No token is less than a byte,
/// so its bytes plus [`AROUND`] are never too few.
pub fn most_in(request_bytes: usize) -> u64 {
    u64::try_from(request_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(AROUND)
}

/// The most that a request can cost, in tokens. No token is less than a byte,
/// so its bytes are never too few.
pub fn most(request_bytes: usize, most_out: u64) -> u64 {
    most_in(request_bytes).saturating_add(most_out)
}

/// Upper-bound reservation cost for a call in tokens and (when priced) in
/// micro-dollars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub tokens: u64,
    /// `None` when the model has no price in the price table: allowed only
    /// when no applicable limit is denominated in money.
    pub micro_dollars: Option<u64>,
}

impl Cost {
    pub fn tokens_only(tokens: u64) -> Cost {
        Cost {
            tokens,
            micro_dollars: None,
        }
    }

    pub fn priced(tokens: u64, micro_dollars: u64) -> Cost {
        Cost {
            tokens,
            micro_dollars: Some(micro_dollars),
        }
    }
}

/// What the provider reported for an answer. Tokens it read from or wrote to a
/// cache count as tokens in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reported {
    pub tokens_in: u64,
    pub tokens_out: u64,
    /// Subset of input tokens served from provider prompt cache (when reported).
    pub cache_read_tokens: u64,
}

impl Reported {
    pub fn new(tokens_in: u64, tokens_out: u64) -> Reported {
        Reported {
            tokens_in,
            tokens_out,
            cache_read_tokens: 0,
        }
    }

    pub fn total_tokens(&self) -> u64 {
        self.tokens_in
            .saturating_add(self.tokens_out)
            .saturating_add(self.cache_read_tokens)
    }
}

/// What one program did in one day.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Use {
    /// That went out, again or for the first time.
    pub calls: u64,
    pub tokens_in: u64,
    pub tokens_out: u64,
    /// Counted for answers that never came, or didn't say.
    pub tokens_lost: u64,
    /// Micro-dollars spent for settled answers.
    pub micro_dollars_spent: u64,
    /// Micro-dollars counted in full for lost or unpriced-usage answers.
    pub micro_dollars_lost: u64,
    pub refused: u64,
}

impl Use {
    pub fn tokens(&self) -> u64 {
        self.tokens_in
            .saturating_add(self.tokens_out)
            .saturating_add(self.tokens_lost)
    }

    pub fn micro_dollars(&self) -> u64 {
        self.micro_dollars_spent
            .saturating_add(self.micro_dollars_lost)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    asker: String,
    day: i64,
    tokens: u64,
    micro_dollars: Option<u64>,
}

/// Why a call doesn't go out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum No {
    /// It would go past this limit, which starts again at `again`, in
    /// microseconds. The one that keeps it back longest, if there are several.
    Over { limit: Limit, again: u64 },
    /// It costs more than this limit allows in a whole period.
    TooLarge { limit: Limit },
    /// A money limit applies, and this model has no known price.
    CostUnknown { limit: Limit },
    /// It fits what is spent, but not beside what is set aside for calls that
    /// are out now. Most of that comes back with their answers, so it can wait
    /// in line.
    Busy,
    /// More programs asked today than are counted.
    TooManyAskers,
    /// There is a call with this id already.
    Twice,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ledger {
    /// By day and program.
    days: BTreeMap<i64, BTreeMap<String, Use>>,
    /// By the call's id.
    held: BTreeMap<String, Held>,
}

impl Ledger {
    pub fn new() -> Ledger {
        Ledger::default()
    }

    /// Sets aside `tokens` for call `id` of `asker` at `now`, in microseconds,
    /// if that fits every limit. The limits are given each time, so new ones
    /// count what was spent under the old.
    pub fn take(
        &mut self,
        limits: &[Limit],
        zone: Zone,
        id: &str,
        asker: &str,
        tokens: u64,
        now: u64,
    ) -> Result<(), No> {
        self.take_cost(limits, zone, id, asker, Cost::tokens_only(tokens), now)
    }

    /// Sets aside `cost` (tokens and optional micro-dollars) for call `id` of
    /// `asker` at `now`, in microseconds, if that fits every token and money
    /// limit that applies.
    pub fn take_cost(
        &mut self,
        limits: &[Limit],
        zone: Zone,
        id: &str,
        asker: &str,
        cost: Cost,
        now: u64,
    ) -> Result<(), No> {
        let day = zone.day(now);
        if self.held.contains_key(id) {
            return Err(No::Twice);
        }
        let today = self.days.get(&day);
        if today.is_some_and(|d| d.len() >= ASKERS && !d.contains_key(asker)) {
            return Err(No::TooManyAskers);
        }
        let mut no: Option<No> = None;
        let mut latest = 0u64;
        for limit in limits {
            if limit.asker.as_deref().is_some_and(|name| name != asker) {
                continue;
            }
            let (needed, cap) = match limit.cap {
                Cap::Tokens(cap) => (cost.tokens, cap),
                Cap::MicroDollars(cap) => match cost.micro_dollars {
                    Some(needed) => (needed, cap),
                    None => {
                        no = Some(No::CostUnknown {
                            limit: limit.clone(),
                        });
                        break;
                    }
                },
            };
            if needed > cap {
                let limit = limit.clone();
                no = Some(No::TooLarge { limit });
                break;
            }
            let (spent, held) = self.counted(limit, day);
            let after = spent.saturating_add(needed);
            let again = zone.begins(limit.per.next(day));
            if after > cap && again > latest {
                let limit = limit.clone();
                no = Some(No::Over { limit, again });
                latest = again;
            } else if after.saturating_add(held) > cap && no.is_none() {
                no = Some(No::Busy);
            }
        }
        // Waiting in line is no refusal, and records nothing for this day.
        match no {
            Some(No::Busy) => return Err(No::Busy),
            Some(no) => {
                let of_day = self.of_day(day, asker);
                of_day.refused = of_day.refused.saturating_add(1);
                return Err(no);
            }
            None => {
                let of_day = self.of_day(day, asker);
                of_day.calls = of_day.calls.saturating_add(1);
            }
        }
        let held = Held {
            asker: asker.to_owned(),
            day,
            tokens: cost.tokens,
            micro_dollars: cost.micro_dollars,
        };
        self.held.insert(id.to_owned(), held);
        Ok(())
    }

    /// The answer to call `id` came, with what the provider reported, or
    /// without it, which counts in full. False if no call with that id is out:
    /// it was settled before, or counted as lost.
    pub fn settle(&mut self, id: &str, reported: Option<Reported>) -> bool {
        self.settle_cost(id, reported, None)
    }

    /// Settles call `id` with both reported token usage and optional computed
    /// micro-dollar cost.
    ///
    /// If `reported` is `None`, both tokens and reserved micro-dollars count
    /// in full as lost (M2). If `reported` is `Some` and `micro_dollars` is
    /// `None` while money was reserved, the reserved micro-dollars count in
    /// full as lost so spend is never undercounted.
    pub fn settle_cost(
        &mut self,
        id: &str,
        reported: Option<Reported>,
        micro_dollars: Option<u64>,
    ) -> bool {
        let Some(held) = self.held.remove(id) else {
            return false;
        };
        let of_day = self.of_day(held.day, &held.asker);
        match reported {
            Some(reported) => {
                let total_in = reported
                    .tokens_in
                    .saturating_add(reported.cache_read_tokens);
                of_day.tokens_in = of_day.tokens_in.saturating_add(total_in);
                of_day.tokens_out = of_day.tokens_out.saturating_add(reported.tokens_out);
                match (micro_dollars, held.micro_dollars) {
                    (Some(actual), _) => {
                        of_day.micro_dollars_spent =
                            of_day.micro_dollars_spent.saturating_add(actual);
                    }
                    (None, Some(reserved)) => {
                        of_day.micro_dollars_lost =
                            of_day.micro_dollars_lost.saturating_add(reserved);
                    }
                    (None, None) => {}
                }
            }
            None => {
                of_day.tokens_lost = of_day.tokens_lost.saturating_add(held.tokens);
                if let Some(reserved) = held.micro_dollars {
                    of_day.micro_dollars_lost = of_day.micro_dollars_lost.saturating_add(reserved);
                }
            }
        }
        true
    }

    /// The answer to call `id` won't come. It may have cost what was set aside,
    /// so it counts in full.
    pub fn lost(&mut self, id: &str) -> bool {
        self.settle_cost(id, None, None)
    }

    /// Call `id` never left: the provider wasn't reached. Everything comes
    /// back.
    pub fn never_sent(&mut self, id: &str) -> bool {
        self.held.remove(id).is_some()
    }

    /// Number of calls currently holding a budget reservation.
    pub fn in_flight(&self) -> usize {
        self.held.len()
    }

    /// Spent and set aside under a limit, in the period that `day` is in.
    fn counted(&self, limit: &Limit, day: i64) -> (u64, u64) {
        let period = limit.per.first(day)..limit.per.next(day);
        let counts = |asker: &str| limit.asker.as_deref().is_none_or(|name| name == asker);
        match limit.cap {
            Cap::Tokens(_) => {
                let spent = self
                    .days
                    .range(period.clone())
                    .flat_map(|(_, askers)| askers)
                    .filter(|(asker, _)| counts(asker))
                    .fold(0u64, |sum, (_, one)| sum.saturating_add(one.tokens()));
                let held = self
                    .held
                    .values()
                    .filter(|held| period.contains(&held.day) && counts(&held.asker))
                    .fold(0u64, |sum, held| sum.saturating_add(held.tokens));
                (spent, held)
            }
            Cap::MicroDollars(_) => {
                let spent = self
                    .days
                    .range(period.clone())
                    .flat_map(|(_, askers)| askers)
                    .filter(|(asker, _)| counts(asker))
                    .fold(0u64, |sum, (_, one)| {
                        sum.saturating_add(one.micro_dollars())
                    });
                let held = self
                    .held
                    .values()
                    .filter(|held| period.contains(&held.day) && counts(&held.asker))
                    .fold(0u64, |sum, held| {
                        sum.saturating_add(held.micro_dollars.unwrap_or(0))
                    });
                (spent, held)
            }
        }
    }

    /// For the page: spent and set aside under `limit` now, and when it starts
    /// again, in microseconds.
    pub fn stands(&self, limit: &Limit, zone: Zone, now: u64) -> (u64, u64, u64) {
        let day = zone.day(now);
        let (spent, held) = self.counted(limit, day);
        (spent, held, zone.begins(limit.per.next(day)))
    }

    /// Each day and program that is kept, the oldest first.
    pub fn uses(&self) -> impl Iterator<Item = (i64, &str, &Use)> {
        self.days.iter().flat_map(|(&day, askers)| {
            askers
                .iter()
                .map(move |(asker, one)| (day, asker.as_str(), one))
        })
    }

    fn of_day(&mut self, day: i64, asker: &str) -> &mut Use {
        // The oldest go first, but never the day that is asked for.
        while self.days.len() >= DAYS && !self.days.contains_key(&day) {
            self.days.pop_first();
        }
        let askers = self.days.entry(day).or_default();
        askers.entry(asker.to_owned()).or_default()
    }

    /// For a snapshot (format 2 includes micro-dollar accounting).
    pub fn state(&self) -> Value {
        let days: Vec<Value> = self
            .uses()
            .map(|(day, asker, u)| {
                json!([
                    day,
                    asker,
                    u.calls,
                    u.tokens_in,
                    u.tokens_out,
                    u.tokens_lost,
                    u.refused,
                    u.micro_dollars_spent,
                    u.micro_dollars_lost
                ])
            })
            .collect();
        let held: Vec<Value> = self
            .held
            .iter()
            .map(|(id, held)| json!([id, held.asker, held.day, held.tokens, held.micro_dollars]))
            .collect();
        json!({"format": 2, "days": days, "held": held})
    }

    /// From [`Ledger::state`] (format 1 or 2). `None` for anything else: a
    /// budget that forgot something isn't one.
    pub fn restore(state: &Value) -> Option<Ledger> {
        let mut ledger = Ledger::new();
        let format = state.get("format")?.as_u64()?;
        if format != 1 && format != 2 {
            return None;
        }
        for row in state.get("days")?.as_array()? {
            let [day, asker, counts @ ..] = row.as_array()?.as_slice() else {
                return None;
            };
            let counts: Option<Vec<u64>> = counts.iter().map(Value::as_u64).collect();
            let counts = counts?;
            let one = match (format, counts.as_slice()) {
                (1, &[calls, tokens_in, tokens_out, tokens_lost, refused]) => Use {
                    calls,
                    tokens_in,
                    tokens_out,
                    tokens_lost,
                    micro_dollars_spent: 0,
                    micro_dollars_lost: 0,
                    refused,
                },
                (
                    2,
                    &[
                        calls,
                        tokens_in,
                        tokens_out,
                        tokens_lost,
                        refused,
                        micro_dollars_spent,
                        micro_dollars_lost,
                    ],
                ) => Use {
                    calls,
                    tokens_in,
                    tokens_out,
                    tokens_lost,
                    micro_dollars_spent,
                    micro_dollars_lost,
                    refused,
                },
                _ => return None,
            };
            let askers = ledger.days.entry(day.as_i64()?).or_default();
            if askers.insert(asker.as_str()?.to_owned(), one).is_some() {
                return None;
            }
        }
        for row in state.get("held")?.as_array()? {
            let (id, asker, day, tokens, micro_dollars) = match (format, row.as_array()?.as_slice())
            {
                (1, [id, asker, day, tokens]) => (id, asker, day, tokens, None),
                (2, [id, asker, day, tokens, money]) => {
                    let money = match money {
                        Value::Null => None,
                        other => Some(other.as_u64()?),
                    };
                    (id, asker, day, tokens, money)
                }
                _ => return None,
            };
            let held = Held {
                asker: asker.as_str()?.to_owned(),
                day: day.as_i64()?,
                tokens: tokens.as_u64()?,
                micro_dollars,
            };
            if ledger.held.insert(id.as_str()?.to_owned(), held).is_some() {
                return None;
            }
        }
        Some(ledger)
    }
}

/// How a refusal reads in an answer's `detail`.
impl std::fmt::Display for No {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            No::Over { limit, .. } => write!(f, "it would go past \"{limit}\""),
            No::TooLarge { limit } => {
                write!(f, "it can cost more than \"{limit}\" allows in all")
            }
            No::CostUnknown { limit } => write!(
                f,
                "this model has no price in the price table, so \"{limit}\" cannot be checked"
            ),
            No::Busy => f.write_str("the rest of the budget is set aside for calls that are out"),
            No::TooManyAskers => write!(f, "more than {ASKERS} programs asked today"),
            No::Twice => f.write_str("there is a call with this id already"),
        }
    }
}

const _: () = assert!(DAYS > 31, "a month's limit needs its days");
