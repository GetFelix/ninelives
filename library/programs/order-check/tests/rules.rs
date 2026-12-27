//! What each rule holds, in the words a person reads, and that nothing is
//! decided twice.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_order_check::{DECISION, PAGE, Refused, Rules, State, Written, code};
use serde_json::{Value, json};

/// 2026-12-26T00:00:00Z, in microseconds.
const T: u64 = 1_798_243_200_000_000;
const MINUTE: u64 = 60_000_000;

fn rules(given: &[(&str, &str)]) -> Rules {
    let owned = |(k, v): &(&str, &str)| ((*k).to_owned(), (*v).to_owned());
    Rules::read(given.iter().map(owned)).unwrap()
}

fn order(id: &str, card: &str, total: f64, ship_to: &str) -> Vec<u8> {
    json!({
        "order": id, "customer": "Mara Finch", "items": "1 desk lamp", "total": total,
        "card": card, "card-country": "US", "ship-to": ship_to,
    })
    .to_string()
    .into_bytes()
}

/// The decision among what was written.
fn decision(written: &[Written]) -> Value {
    let mut decisions = written.iter().filter(|w| w.name == DECISION);
    let first = serde_json::from_slice(&decisions.next().unwrap().payload).unwrap();
    assert_eq!(decisions.next(), None, "an order has one decision");
    first
}

fn page(written: &[Written], key: &str) -> Value {
    let found = written.iter().find(|w| w.name == PAGE && w.key == key);
    serde_json::from_slice(&found.unwrap().payload).unwrap()
}

#[test]
fn an_ordinary_order_is_approved() {
    let mut state = State::default();
    let written = state
        .take(&rules(&[]), T, &order("A-1", "card-a", 84.5, "US"))
        .unwrap();
    assert_eq!(
        decision(&written),
        json!({
            "order": "A-1", "decision": "approved", "rule": "none", "why": "It met no rule.",
            "customer": "Mara Finch", "items": "1 desk lamp", "total": 84.5, "card": "card-a",
            "card-country": "US", "ship-to": "US", "at": "2026-12-26T00:00:00Z",
        })
    );
    assert_eq!(page(&written, "order/A-1"), decision(&written));
    assert_eq!(
        page(&written, "totals"),
        json!({"decided": 1, "approved": 1, "held": 0, "held-total": 0.0, "approved-total": 84.5})
    );
}

#[test]
fn many_orders_on_one_card_are_held_until_it_slows_down() {
    let rules = rules(&[]);
    let mut state = State::default();
    let mut at = |n: u64, minutes: u64| {
        let order = order(&format!("A-{n}"), "card-a", 20.0, "US");
        decision(&state.take(&rules, T + minutes * MINUTE, &order).unwrap())
    };
    for n in 1..=3 {
        assert_eq!(at(n, n)["decision"], "approved");
    }
    let fourth = at(4, 4);
    assert_eq!(fourth["rule"], "Many orders on one card");
    assert_eq!(
        fourth["why"],
        "This is order number 4 on this card within 10 minutes, and only 3 may come that fast."
    );
    // The first two are ten minutes old or more by then, and the fourth counts.
    assert_eq!(at(5, 12)["decision"], "approved");
    assert_eq!(at(6, 12)["decision"], "held");
}

#[test]
fn a_large_first_order_is_held_until_the_card_has_an_approved_one() {
    let rules = rules(&[]);
    let mut state = State::default();
    let mut at = |id: &str, total: f64| {
        let order = order(id, "card-a", total, "US");
        decision(&state.take(&rules, T, &order).unwrap())
    };
    let first = at("A-1", 1450.0);
    assert_eq!(first["rule"], "Large first order");
    assert_eq!(
        first["why"],
        "This card has no approved order yet, and $1,450.00 is over $500.00, the most for a first one."
    );
    assert_eq!(
        at("A-2", 1450.0)["decision"],
        "held",
        "trying again is no way in"
    );
    assert_eq!(
        at("A-3", 500.0)["decision"],
        "approved",
        "the limit itself is fine"
    );
    assert_eq!(state.inspect()["held-total"], 2900.0);
}

#[test]
fn an_order_abroad_is_held_over_its_own_limit_and_every_rule_it_met_is_said() {
    let rules = rules(&[("abroad-over", "100")]);
    let mut state = State::default();
    let mut at = |id: &str, total: f64, to: &str| {
        let order = order(id, "card-a", total, to);
        decision(&state.take(&rules, T, &order).unwrap())
    };
    assert_eq!(at("A-1", 100.0, "br")["decision"], "approved");
    let held = at("A-2", 100.01, "br");
    assert_eq!(held["rule"], "Ships to another country");
    assert_eq!(
        held["why"],
        "The card is from US and the order ships to BR. Over $100.00, that is held."
    );
    let mut fresh = State::default();
    let both = fresh.take(&rules, T, &order("A-9", "card-z", 900.0, "BR"));
    let both = decision(&both.unwrap());
    assert_eq!(both["rule"], "Large first order, Ships to another country");
}

#[test]
fn an_order_that_comes_twice_is_decided_once() {
    let rules = rules(&[]);
    let mut state = State::default();
    let sent = order("A-1", "card-a", 20.0, "US");
    state.take(&rules, T, &sent).unwrap();
    let again = state.take(&rules, T + 1, &sent).unwrap_err();
    assert_eq!(again.code, code::DECIDED);
    assert_eq!(again.why, "order A-1 was decided already");
    assert_eq!(state.inspect()["decided"], 1);
}

#[test]
fn what_is_no_order_is_passed_over_with_the_reason() {
    let rules = rules(&[]);
    let mut state = State::default();
    let mut refused = |record: Value| {
        let Refused { code, why } = state
            .take(&rules, T, record.to_string().as_bytes())
            .unwrap_err();
        (code, why)
    };
    let mut without =
        json!({"order": 7, "total": 1, "card": "card-a", "card-country": "US", "ship-to": "US"});
    assert_eq!(
        refused(json!({})),
        (code::NO_FIELD, "it has no order".to_owned())
    );
    without["total"] = json!(-1);
    assert_eq!(refused(without.clone()).0, code::NO_FIELD);
    without["total"] = json!("12");
    assert_eq!(refused(without.clone()).1, "it has no total");
    without["total"] = json!(12);
    without["card"] = json!("4".repeat(16));
    assert_eq!(refused(without.clone()).0, code::CARD_NUMBER);
    without["card"] = json!("x".repeat(121));
    assert_eq!(refused(without.clone()).1, "card is over 120 bytes");
    without["card"] = json!("card-a");
    assert!(
        state
            .take(&rules, T, without.to_string().as_bytes())
            .is_ok()
    );
    let no = state.take(&rules, T, b"\xff").unwrap_err();
    assert_eq!(no.code, code::NOT_JSON);
}

#[test]
fn the_page_keeps_the_newest_and_the_last_hour() {
    let rules = rules(&[("most-orders", "1")]);
    let mut state = State::default();
    let mut kept: std::collections::BTreeMap<String, Value> = Default::default();
    // One order a minute on its own card, and every fifth a second on it.
    for n in 0..500_u64 {
        let card = format!("card-{}", if n % 5 == 4 { n - 1 } else { n });
        let sent = order(&format!("A-{n}"), &card, 10.0, "US");
        for written in state.take(&rules, T + n * MINUTE, &sent).unwrap() {
            if written.name != PAGE {
                continue;
            }
            match written.payload.is_empty() {
                true => assert!(kept.remove(&written.key).is_some(), "{}", written.key),
                false => {
                    let value = serde_json::from_slice(&written.payload).unwrap();
                    kept.insert(written.key, value);
                }
            }
        }
    }
    let of = |prefix: &str| kept.keys().filter(|k| k.starts_with(prefix)).count();
    assert_eq!((of("order/"), of("minute/")), (40, 60));
    let held = kept.values().filter(|v| v["decision"] == "held").count();
    assert_eq!(held, 20);
    assert_eq!(kept["totals"]["decided"], 500);
    assert_eq!(kept["totals"]["held"], 100);
}

#[test]
fn settings_that_cannot_be_used_are_refused_in_words() {
    let read = |k: &str, v: &str| Rules::read([(k.to_owned(), v.to_owned())]);
    for (k, v) in [
        ("most-orders", "0"),
        ("most-orders", "101"),
        ("most-orders", "2.5"),
        ("within", "0s"),
        ("within", "10"),
        ("first-order-over", "-1"),
        ("first-order-over", "lots"),
        ("abroad-over", "inf"),
        ("abroad-over", "NaN"),
    ] {
        assert!(read(k, v).unwrap_err().starts_with(k), "{k}={v}");
    }
    assert_eq!(read("over", "1").unwrap_err(), "no such setting: over");
    assert!(read("first-order-over", "0").is_ok());
}

#[test]
fn a_snapshot_reads_back_whole() {
    let rules = rules(&[]);
    let mut state = State::default();
    for n in 0..300_u64 {
        let sent = order(
            &format!("A-{n}"),
            &format!("card-{}", n % 40),
            n as f64 * 3.0,
            "CA",
        );
        state.take(&rules, T + n * 1_000_000, &sent).unwrap();
    }
    let chunks = state.chunks();
    assert_eq!(chunks.len(), 65);
    assert_eq!(State::restored(&chunks).unwrap(), state);
    assert!(State::restored(&chunks[..64]).is_err());
    assert!(State::restored(&[]).is_err());
}
