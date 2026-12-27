//! The rules, as a shop sets them.

use std::collections::BTreeMap;

use crate::text::duration;

/// The most orders on one card that the first rule can count to.
const MOST_ORDERS: u32 = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    /// Hold a card's next order after this many within [`Rules::within`].
    pub(crate) most_orders: u32,
    /// In microseconds.
    pub(crate) within: u64,
    /// Hold a card's first order over this, in cents.
    pub(crate) first_over: u64,
    /// Hold an order over this, in cents, that ships to another country than
    /// the card's.
    pub(crate) abroad_over: u64,
}

impl Rules {
    /// The rules in `settings`, each with its default when it is left out.
    ///
    /// # Errors
    ///
    /// Why they can't be used, for a person.
    pub fn read(settings: impl IntoIterator<Item = (String, String)>) -> Result<Rules, String> {
        let mut given: BTreeMap<String, String> = settings.into_iter().collect();
        let mut take = |name: &str, default: &str| {
            let text = given.remove(name).unwrap_or_else(|| default.to_owned());
            text.trim().to_owned()
        };
        let most = take("most-orders", "3");
        let within = take("within", "10m");
        let first_over = take("first-order-over", "500");
        let abroad_over = take("abroad-over", "100");
        if !given.is_empty() {
            let names: Vec<&str> = given.keys().map(String::as_str).collect();
            return Err(format!("no such setting: {}", names.join(", ")));
        }
        let rules = Rules {
            most_orders: most
                .parse()
                .ok()
                .filter(|n| (1..=MOST_ORDERS).contains(n))
                .ok_or_else(|| {
                    format!("most-orders is a whole number from 1 to {MOST_ORDERS}, not {most:?}")
                })?,
            within: duration(&within).filter(|t| *t > 0).ok_or_else(|| {
                format!("within is a length of time such as 90s, 10m, 2h or 1d, not {within:?}")
            })?,
            first_over: amount("first-order-over", &first_over)?,
            abroad_over: amount("abroad-over", &abroad_over)?,
        };
        Ok(rules)
    }
}

/// An amount of money, in cents.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // In range, by the check.
fn amount(name: &str, text: &str) -> Result<u64, String> {
    let cents = text.parse::<f64>().ok().map(|n| (n * 100.0).round());
    let cents = cents.filter(|cents| (0.0..=100_000_000_000.0).contains(cents));
    cents
        .map(|cents| cents as u64)
        .ok_or_else(|| format!("{name} is an amount from 0 to 1,000,000,000, not {text:?}"))
}
