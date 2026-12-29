//! What is set aside and what is spent.
//!
//! Before a call goes out, the most it can cost is set aside ([`Ledger::take`]).
//! When its answer comes, what the provider reported is spent and the rest
//! comes back ([`Ledger::settle`]). A call whose answer was lost is spent in
//! full ([`Ledger::lost`]), and asking again is a call of its own.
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
use crate::limits::Limit;

/// Days that are kept: a month, and some for a clock that was wrong.
const DAYS: usize = 40;
/// Programs that are counted by name in a day.
const ASKERS: usize = 256;
/// Tokens that a request can cost beyond its bytes: what a provider adds
/// around messages and tools.
const AROUND: u64 = 1_000;

/// The most that a request can cost, in tokens. No token is less than a byte,
/// so its bytes are never too few.
pub fn most(request_bytes: usize, most_out: u64) -> u64 {
    u64::try_from(request_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(AROUND)
        .saturating_add(most_out)
}

/// What the provider reported for an answer. Tokens it read from or wrote to a
/// cache count as tokens in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reported {
    pub tokens_in: u64,
    pub tokens_out: u64,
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
    pub refused: u64,
}

impl Use {
    pub fn tokens(&self) -> u64 {
        self.tokens_in
            .saturating_add(self.tokens_out)
            .saturating_add(self.tokens_lost)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    asker: String,
    day: i64,
    tokens: u64,
}

/// Why a call doesn't go out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum No {
    /// It would go past this limit, which starts again at `again`, in
    /// microseconds. The one that keeps it back longest, if there are several.
    Over { limit: Limit, again: u64 },
    /// It costs more than this limit allows in a whole period.
    TooLarge { limit: Limit },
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
        let day = zone.day(now);
        if self.held.contains_key(id) {
            return Err(No::Twice);
        }
        let today = self.days.get(&day);
        if today.is_some_and(|d| d.len() >= ASKERS && !d.contains_key(asker)) {
            return Err(No::TooManyAskers);
        }
        let mut no: Option<No> = None;
        let mut latest = 0;
        for limit in limits {
            if limit.asker.as_deref().is_some_and(|name| name != asker) {
                continue;
            }
            if tokens > limit.tokens {
                let limit = limit.clone();
                no = Some(No::TooLarge { limit });
                break;
            }
            let (spent, held) = self.counted(limit, day);
            let after = spent.saturating_add(tokens);
            let again = zone.begins(limit.per.next(day));
            if after > limit.tokens && again > latest {
                let limit = limit.clone();
                no = Some(No::Over { limit, again });
                latest = again;
            } else if after.saturating_add(held) > limit.tokens && no.is_none() {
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
            tokens,
        };
        self.held.insert(id.to_owned(), held);
        Ok(())
    }

    /// The answer to call `id` came, with what the provider reported, or
    /// without it, which counts in full. False if no call with that id is out:
    /// it was settled before, or counted as lost.
    pub fn settle(&mut self, id: &str, reported: Option<Reported>) -> bool {
        let Some(held) = self.held.remove(id) else {
            return false;
        };
        let of_day = self.of_day(held.day, &held.asker);
        match reported {
            Some(reported) => {
                of_day.tokens_in = of_day.tokens_in.saturating_add(reported.tokens_in);
                of_day.tokens_out = of_day.tokens_out.saturating_add(reported.tokens_out);
            }
            None => of_day.tokens_lost = of_day.tokens_lost.saturating_add(held.tokens),
        }
        true
    }

    /// The answer to call `id` won't come. It may have cost what was set aside,
    /// so it counts in full.
    pub fn lost(&mut self, id: &str) -> bool {
        self.settle(id, None)
    }

    /// Call `id` never left: the provider wasn't reached. Everything comes
    /// back.
    pub fn never_sent(&mut self, id: &str) -> bool {
        self.held.remove(id).is_some()
    }

    /// Spent and set aside under a limit, in the period that `day` is in.
    fn counted(&self, limit: &Limit, day: i64) -> (u64, u64) {
        let period = limit.per.first(day)..limit.per.next(day);
        let counts = |asker: &str| limit.asker.as_deref().is_none_or(|name| name == asker);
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

    /// For a snapshot.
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
                    u.refused
                ])
            })
            .collect();
        let held: Vec<Value> = self
            .held
            .iter()
            .map(|(id, held)| json!([id, held.asker, held.day, held.tokens]))
            .collect();
        json!({"format": 1, "days": days, "held": held})
    }

    /// From [`Ledger::state`]. `None` for anything else: a budget that forgot
    /// something isn't one.
    pub fn restore(state: &Value) -> Option<Ledger> {
        let mut ledger = Ledger::new();
        if state.get("format")?.as_u64()? != 1 {
            return None;
        }
        for row in state.get("days")?.as_array()? {
            let [day, asker, counts @ ..] = row.as_array()?.as_slice() else {
                return None;
            };
            let counts: Option<Vec<u64>> = counts.iter().map(Value::as_u64).collect();
            let [calls, tokens_in, tokens_out, tokens_lost, refused] = *counts?.as_slice() else {
                return None;
            };
            let one = Use {
                calls,
                tokens_in,
                tokens_out,
                tokens_lost,
                refused,
            };
            let askers = ledger.days.entry(day.as_i64()?).or_default();
            if askers.insert(asker.as_str()?.to_owned(), one).is_some() {
                return None;
            }
        }
        for row in state.get("held")?.as_array()? {
            let [id, asker, day, tokens] = row.as_array()?.as_slice() else {
                return None;
            };
            let held = Held {
                asker: asker.as_str()?.to_owned(),
                day: day.as_i64()?,
                tokens: tokens.as_u64()?,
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
            No::Busy => f.write_str("the rest of the budget is set aside for calls that are out"),
            No::TooManyAskers => write!(f, "more than {ASKERS} programs asked today"),
            No::Twice => f.write_str("there is a call with this id already"),
        }
    }
}

const _: () = assert!(DAYS > 31, "a month's limit needs its days");
