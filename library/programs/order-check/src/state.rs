//! What it remembers, and the decision on one order.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::order::Order;
use crate::text::{MINUTE, money, span, time};
use crate::{DECISION, PAGE, Rules};

/// The rejection codes. The first two are those of felixd's library streams.
pub mod code {
    /// The record is not JSON.
    pub const NOT_JSON: u32 = 1;
    /// A field the check needs is missing or can't be used.
    pub const NO_FIELD: u32 = 2;
    /// The order was decided already.
    pub const DECIDED: u32 = 5;
    /// It holds a card's number.
    pub const CARD_NUMBER: u32 = 6;
}

/// The most cards remembered. Beyond it the one unused for longest is
/// forgotten, and its next order counts as its first.
pub(crate) const MOST_CARDS: usize = 10_000;
/// The newest orders of which a second copy is known.
pub(crate) const MOST_ORDERS: usize = 10_000;
/// The most orders remembered of one card: no rule counts further.
const MOST_OF_A_CARD: usize = 100;
/// The newest decisions the page has, of held orders and of the others.
const SHOWN: usize = 20;
/// The minutes the page has.
const MINUTES: usize = 60;
/// How many chunks of a snapshot the cards are spread over, and the orders.
/// Part of the snapshot layout.
const BUCKETS: usize = 32;

/// Why a record is passed over, with its reason on the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: u32,
    pub why: String,
}

/// One record it writes. An empty payload takes the key off the page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub name: &'static str,
    pub key: String,
    pub payload: Vec<u8>,
}

/// The snapshot is not one of this layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

/// What there is one of.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Totals {
    approved: u64,
    held: u64,
    /// In cents.
    approved_cents: u64,
    held_cents: u64,
    /// Orders that came again.
    again: u64,
    /// The orders on the page, oldest first.
    shown_held: VecDeque<String>,
    shown_others: VecDeque<String>,
    minutes: VecDeque<Minute>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Minute {
    /// In minutes since the Unix epoch.
    at: u64,
    approved: u64,
    held: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Card {
    /// When its last orders came, oldest first, in microseconds.
    orders: VecDeque<u64>,
    /// When the last one came.
    last: u64,
    /// One of its orders was approved.
    known: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    totals: Totals,
    cards: BTreeMap<String, Card>,
    /// The orders decided, each with the how-manieth it was.
    decided: BTreeMap<String, u64>,
}

/// A rule an order met: its name, and why it holds this order.
struct Met {
    rule: &'static str,
    why: String,
}

impl State {
    /// Decides the order in `record`, appended at `at` microseconds.
    ///
    /// # Errors
    ///
    /// Why there is no decision: it is not an order, or was decided before.
    pub fn take(&mut self, rules: &Rules, at: u64, record: &[u8]) -> Result<Vec<Written>, Refused> {
        let order = Order::read(record)?;
        if self.decided.contains_key(&order.id) {
            add(&mut self.totals.again, 1);
            return Err(Refused {
                code: code::DECIDED,
                why: format!("order {} was decided already", order.id),
            });
        }
        let met = self.judge(rules, at, &order);
        self.remember(&order, at, met.is_empty());
        Ok(self.write(&order, at, &met))
    }

    /// The rules `order` meets, counting it on its card.
    fn judge(&mut self, rules: &Rules, at: u64, order: &Order) -> Vec<Met> {
        if !self.cards.contains_key(&order.card) && self.cards.len() >= MOST_CARDS {
            let unused = self
                .cards
                .iter()
                .min_by_key(|(name, card)| (card.last, *name));
            if let Some(name) = unused.map(|(name, _)| name.clone()) {
                self.cards.remove(&name);
            }
        }
        let card = self.cards.entry(order.card.clone()).or_default();
        while card
            .orders
            .front()
            .is_some_and(|came| at.saturating_sub(*came) >= rules.within)
        {
            card.orders.pop_front();
        }
        let mut met = Vec::new();
        let before = card.orders.len();
        if u32::try_from(before).is_ok_and(|before| before >= rules.most_orders) {
            met.push(Met {
                rule: "Many orders on one card",
                why: format!(
                    "This is order number {} on this card within {}, and only {} may come that fast.",
                    before.saturating_add(1),
                    span(rules.within),
                    rules.most_orders
                ),
            });
        }
        if !card.known && order.cents > rules.first_over {
            met.push(Met {
                rule: "Large first order",
                why: format!(
                    "This card has no approved order yet, and {} is over {}, the most for a first one.",
                    money(order.cents),
                    money(rules.first_over)
                ),
            });
        }
        if order.card_country != order.ship_to && order.cents > rules.abroad_over {
            met.push(Met {
                rule: "Ships to another country",
                why: format!(
                    "The card is from {} and the order ships to {}. Over {}, that is held.",
                    order.card_country,
                    order.ship_to,
                    money(rules.abroad_over)
                ),
            });
        }
        card.orders.push_back(at);
        if card.orders.len() > MOST_OF_A_CARD {
            card.orders.pop_front();
        }
        card.last = at.max(card.last);
        card.known = card.known || met.is_empty();
        met
    }

    fn remember(&mut self, order: &Order, at: u64, approved: bool) {
        let totals = &mut self.totals;
        let minute = at.checked_div(MINUTE).unwrap_or_default();
        // A broker's clock may be behind the last one's.
        if totals.minutes.back().is_none_or(|last| last.at < minute) {
            totals.minutes.push_back(Minute {
                at: minute,
                ..Minute::default()
            });
        }
        let (count, cents) = if approved {
            (&mut totals.approved, &mut totals.approved_cents)
        } else {
            (&mut totals.held, &mut totals.held_cents)
        };
        add(count, 1);
        add(cents, order.cents);
        if let Some(last) = totals.minutes.back_mut() {
            add(
                if approved {
                    &mut last.approved
                } else {
                    &mut last.held
                },
                1,
            );
        }
        if self.decided.len() >= MOST_ORDERS {
            let oldest = self.decided.iter().min_by_key(|(_, n)| **n);
            if let Some(id) = oldest.map(|(id, _)| id.clone()) {
                self.decided.remove(&id);
            }
        }
        let number = self.count();
        self.decided.insert(order.id.clone(), number);
    }

    /// The decision, and what changed on the page.
    fn write(&mut self, order: &Order, at: u64, met: &[Met]) -> Vec<Written> {
        let held = !met.is_empty();
        let rules: Vec<&str> = met.iter().map(|m| m.rule).collect();
        let why: Vec<&str> = met.iter().map(|m| m.why.as_str()).collect();
        let decision = json!({
            "order": order.id,
            "decision": if held { "held" } else { "approved" },
            "rule": if held { rules.join(", ") } else { "none".to_owned() },
            "why": if held { why.join(" ") } else { "It met no rule.".to_owned() },
            "customer": order.customer,
            "items": order.items,
            "total": dollars(order.cents),
            "card": order.card,
            "card-country": order.card_country,
            "ship-to": order.ship_to,
            "at": time(at),
        });
        let decision = decision.to_string().into_bytes();
        let mut written = vec![
            Written {
                name: DECISION,
                key: order.id.clone(),
                payload: decision.clone(),
            },
            Written {
                name: PAGE,
                key: format!("order/{}", order.id),
                payload: decision,
            },
        ];
        let page = |key: String, value: Option<Value>| Written {
            name: PAGE,
            key,
            payload: value.map_or_else(Vec::new, |value| value.to_string().into_bytes()),
        };
        let shown = match held {
            true => &mut self.totals.shown_held,
            false => &mut self.totals.shown_others,
        };
        shown.push_back(order.id.clone());
        if shown.len() > SHOWN
            && let Some(old) = shown.pop_front()
        {
            written.push(page(format!("order/{old}"), None));
        }
        if let Some(last) = self.totals.minutes.back() {
            let minute = time(last.at.saturating_mul(MINUTE));
            let counts =
                json!({"minute": minute, "approved-then": last.approved, "held-then": last.held});
            written.push(page(format!("minute/{}", last.at), Some(counts)));
        }
        if self.totals.minutes.len() > MINUTES
            && let Some(old) = self.totals.minutes.pop_front()
        {
            written.push(page(format!("minute/{}", old.at), None));
        }
        written.push(page("totals".to_owned(), Some(self.totals())));
        written
    }

    fn count(&self) -> u64 {
        self.totals.approved.saturating_add(self.totals.held)
    }

    /// The figures, as the page has them.
    fn totals(&self) -> Value {
        json!({
            "decided": self.count(),
            "approved": self.totals.approved,
            "held": self.totals.held,
            "held-total": dollars(self.totals.held_cents),
            "approved-total": dollars(self.totals.approved_cents),
        })
    }

    /// The state, for a person who looks.
    #[must_use]
    pub fn inspect(&self) -> Value {
        let mut said = self.totals();
        if let Some(fields) = said.as_object_mut() {
            fields.insert("came-again".to_owned(), json!(self.totals.again));
            fields.insert("cards".to_owned(), json!(self.cards.len()));
        }
        said
    }

    /// The snapshot: a chunk for the totals, then the cards and then the
    /// decided orders, each spread over [`BUCKETS`] chunks by their names.
    /// felixd writes no chunk the last snapshot already has.
    #[must_use]
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        let mut chunks = vec![bytes(&self.totals)];
        chunks.extend(buckets(&self.cards));
        chunks.extend(buckets(&self.decided));
        chunks
    }

    /// The state [`State::chunks`] was taken of.
    ///
    /// # Errors
    ///
    /// The chunks are not of this layout.
    pub fn restored(chunks: &[Vec<u8>]) -> Result<State, Unreadable> {
        let (totals, rest) = chunks.split_first().ok_or(Unreadable)?;
        let (cards, decided) = rest.split_at_checked(BUCKETS).ok_or(Unreadable)?;
        if decided.len() != BUCKETS {
            return Err(Unreadable);
        }
        Ok(State {
            totals: serde_json::from_slice(totals).map_err(|_| Unreadable)?,
            cards: gathered(cards)?,
            decided: gathered(decided)?,
        })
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

/// Which chunk `name` is in: FNV-1a, which depends on nothing but the name.
fn bucket_of(name: &str) -> usize {
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    let of = u64::try_from(BUCKETS).unwrap_or(1);
    usize::try_from(hash.checked_rem(of).unwrap_or_default()).unwrap_or_default()
}

fn bytes(value: &impl Serialize) -> Vec<u8> {
    // Nothing here has a key that is not text, which is all that could fail.
    serde_json::to_vec(value).unwrap_or_default()
}

fn add(to: &mut u64, more: u64) {
    *to = to.saturating_add(more);
}

/// Cents as dollars, for JSON. Exact to the cent for any total it takes.
#[allow(clippy::cast_precision_loss)]
fn dollars(cents: u64) -> f64 {
    cents as f64 / 100.0
}
