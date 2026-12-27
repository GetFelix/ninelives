//! An order, as the shop sends it.

use serde_json::Value;

use crate::state::{Refused, code};

/// The longest text of an order that is kept, in bytes. A longer one is more
/// likely the wrong field than a name.
const MOST_TEXT: usize = 120;
/// The most an order can be, in cents: a billion.
const MOST_CENTS: f64 = 100_000_000_000.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Order {
    /// The shop's own number for it.
    pub(crate) id: String,
    pub(crate) customer: String,
    pub(crate) items: String,
    pub(crate) cents: u64,
    /// What the shop calls the card. Never its number.
    pub(crate) card: String,
    pub(crate) card_country: String,
    pub(crate) ship_to: String,
}

impl Order {
    pub(crate) fn read(record: &[u8]) -> Result<Order, Refused> {
        let record: Value = serde_json::from_slice(record).map_err(|_| Refused {
            code: code::NOT_JSON,
            why: "it is not JSON".to_owned(),
        })?;
        let order = Order {
            id: needed(&record, "order")?,
            customer: said(&record, "customer")?.unwrap_or_default(),
            items: said(&record, "items")?.unwrap_or_default(),
            cents: cents(&record)?,
            card: needed(&record, "card")?,
            card_country: needed(&record, "card-country")?.to_uppercase(),
            ship_to: needed(&record, "ship-to")?.to_uppercase(),
        };
        if looks_like_a_card_number(&order.card) {
            return Err(Refused {
                code: code::CARD_NUMBER,
                why: "card holds a card number: send the name your payment service gives the card"
                    .to_owned(),
            });
        }
        Ok(order)
    }
}

/// The text of `field`; a number counts as text, for order numbers.
fn said(record: &Value, field: &str) -> Result<Option<String>, Refused> {
    let text = match record.get(field) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(Value::Number(number)) => number.to_string(),
        Some(_) => return Err(no_field(format!("{field} is not text"))),
    };
    if text.len() > MOST_TEXT {
        return Err(no_field(format!("{field} is over {MOST_TEXT} bytes")));
    }
    Ok(Some(text))
}

fn needed(record: &Value, field: &str) -> Result<String, Refused> {
    let text = said(record, field)?.filter(|text| !text.is_empty());
    text.ok_or_else(|| no_field(format!("it has no {field}")))
}

/// The total to the cent.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // In range, by the check.
fn cents(record: &Value) -> Result<u64, Refused> {
    let total = record.get("total").and_then(Value::as_f64);
    let cents = total.map(|total| (total * 100.0).round());
    match cents {
        Some(cents) if (0.0..=MOST_CENTS).contains(&cents) => Ok(cents as u64),
        Some(_) => Err(no_field("total is not from 0 to 1,000,000,000".to_owned())),
        None => Err(no_field("it has no total".to_owned())),
    }
}

fn no_field(why: String) -> Refused {
    Refused {
        code: code::NO_FIELD,
        why,
    }
}

/// Twelve digits or more, with nothing but spaces and dashes between them, is
/// a card's number and has no place on a log that is kept.
fn looks_like_a_card_number(card: &str) -> bool {
    let digits = card.bytes().filter(u8::is_ascii_digit).count();
    let only = |b: u8| b.is_ascii_digit() || matches!(b, b' ' | b'-');
    digits >= 12 && card.bytes().all(only)
}
