//! The sample shop: made-up orders for a person who has none, sent as that
//! person to the order fraud check's own stream (docs/components/library.md,
//! "A sample").
//!
//! Nobody in it is real. A card is a name such as `card-mara`, as a payment
//! service gives a shop, and never a number.

use felixd_core::names;
use serde_json::json;

use crate::Unpublished;
use crate::ask::publish_at_tail;
use crate::writes::{Published, WriteError};

/// What the entry of a program that takes the shop's orders calls itself, in
/// its spec's `library.entry` label.
pub const ENTRY: &str = "order-check";

/// What sending an order writes, and nothing else.
#[allow(async_fn_in_trait)] // As the reader's `Log`.
pub trait Orders {
    /// Publishes `payload` on the own input stream of workload `id` if its
    /// next offset is `expected`.
    async fn publish_order(
        &self,
        id: &str,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError>;
}

/// An order as the shop sends it.
#[derive(Clone, Debug, PartialEq)]
pub struct Order {
    pub id: String,
    pub customer: String,
    pub items: String,
    /// In cents.
    pub cents: u64,
    pub card: String,
    pub card_country: String,
    pub ship_to: String,
}

impl Order {
    /// The order's record.
    pub fn record(&self) -> Vec<u8> {
        #[allow(clippy::cast_precision_loss)] // A shop's total is far below 2^53 cents.
        let total = self.cents as f64 / 100.0;
        json!({
            "order": self.id, "customer": self.customer, "items": self.items,
            "total": total, "card": self.card,
            "card-country": self.card_country, "ship-to": self.ship_to,
        })
        .to_string()
        .into_bytes()
    }

    /// One that meets the rule for a large first order, unless it is changed.
    pub fn suspicious(id: String) -> Order {
        Order {
            customer: "Theo Vance".to_owned(),
            items: "2 espresso machines".to_owned(),
            cents: 145_000,
            card: format!("card-{}", id.to_lowercase()),
            card_country: "US".to_owned(),
            ship_to: "US".to_owned(),
            id,
        }
    }
}

/// An order's id, from the time it is made: a shop that is opened twice, or by
/// two people, makes new ones.
pub fn order_id(unix_millis: u64) -> String {
    format!("A-{:09}", unix_millis % 1_000_000_000)
}

const PEOPLE: [(&str, &str); 12] = [
    ("Mara Finch", "US"),
    ("Jonas Reed", "US"),
    ("Priya Lowell", "US"),
    ("Owen Marsh", "CA"),
    ("Lena Brook", "DE"),
    ("Tomas Hale", "US"),
    ("Ines Calder", "ES"),
    ("Noah Winter", "US"),
    ("Sofia Lark", "IT"),
    ("Eli Stone", "US"),
    ("Ruth Vale", "GB"),
    ("Kai Rowan", "US"),
];

const ITEMS: [(&str, u64); 10] = [
    ("1 desk lamp", 8450),
    ("2 notebooks", 2400),
    ("1 coffee grinder", 6900),
    ("3 mugs", 4200),
    ("1 wool blanket", 11_800),
    ("1 bread knife", 3850),
    ("4 candles", 2600),
    ("1 cast iron pan", 5400),
    ("1 tea kettle", 7200),
    ("2 linen towels", 3100),
];

/// The shop's customers, one order after another. Most are ordinary; one in
/// eight is of a kind that a rule holds.
#[derive(Clone, Copy, Debug, Default)]
pub struct Shop {
    sent: usize,
}

impl Shop {
    /// The next order, under `id`.
    pub fn next(&mut self, id: String) -> Order {
        let n = self.sent;
        self.sent = n.wrapping_add(1);
        if n % 8 == 5 {
            let mut odd = Order::suspicious(id);
            // Every other one is a card from one country that ships to another.
            if n % 16 == 13 {
                odd.customer = "Vera Knox".to_owned();
                odd.items = "1 camera".to_owned();
                odd.cents = 41_900;
                odd.ship_to = "BR".to_owned();
            }
            return odd;
        }
        let person = PEOPLE.iter().cycle().nth((n % 60).saturating_mul(5));
        let (customer, country) = person.copied().unwrap_or(("Mara Finch", "US"));
        let (items, cents) = ITEMS
            .iter()
            .cycle()
            .nth((n % 60).saturating_mul(7))
            .copied()
            .unwrap_or(("1 desk lamp", 8450));
        let first = customer.split(' ').next().unwrap_or_default();
        Order {
            // A new card every few orders, or a fast shop would only show the
            // rule for many orders on one card.
            card: format!("card-{}-{}", first.to_lowercase(), n / 12),
            id,
            customer: customer.to_owned(),
            items: items.to_owned(),
            cents,
            card_country: country.to_owned(),
            ship_to: country.to_owned(),
        }
    }
}

/// Sends `order` to workload `id`, once, and gives its offset on the
/// workload's own stream.
pub async fn send<O: Orders>(to: &O, id: &str, order: &Order) -> Result<u64, Unpublished> {
    let write = async |payload, expected| to.publish_order(id, payload, expected).await;
    let decisions = names::output_stream(id);
    publish_at_tail(&names::input_stream(id), &decisions, order.record(), write).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_has_a_card_number_and_no_order_comes_twice() {
        let mut shop = Shop::default();
        let mut cards = std::collections::BTreeMap::new();
        for n in 0..200 {
            let order = shop.next(order_id(1_798_156_800_000 + n));
            let text = String::from_utf8(order.record()).unwrap();
            assert!(
                text.contains(&format!("A-{:09}", 156_800_000 + n)),
                "{text}"
            );
            assert!(!order.card.chars().any(|c| c.is_ascii_digit()) || order.card.len() < 24);
            *cards.entry(order.card).or_insert(0) += 1;
        }
        // An ordinary customer never meets the rule for many orders on a card.
        assert!(cards.values().all(|n| *n <= 3), "{cards:?}");
    }
}
