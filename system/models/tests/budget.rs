//! The setting, the calendar, and the budget over any order of calls, answers,
//! losses, midnights and restarts (M1, M2).
#![deny(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;

use nl_models::calendar::{Period, Zone, shown};
use nl_models::ledger::{Ledger, No, Reported, most};
use nl_models::limits::{self, Limit};
use serde_json::{Value, json};

const HOUR: u64 = 3_600_000_000;
const DAY: u64 = 24 * HOUR;
/// Friday, the 25th of December 2026, at noon in UTC.
const NOON: u64 = 1_798_200_000_000_000;

fn utc() -> Zone {
    Zone::read("UTC").expect("a zone")
}

fn read(text: &str) -> Vec<Limit> {
    limits::read(text).expect(text)
}

#[test]
fn the_setting_is_read_and_a_wrong_one_is_explained() {
    let text = "2000000 tokens a day; desk 500000 tokens a day ;\n desk 9 tokens a month";
    let all = read(text);
    assert_eq!(all.len(), 3);
    let again: Vec<String> = all.iter().map(Limit::to_string).collect();
    assert_eq!(read(&again.join("; ")), all);
    let money =
        read("20 USD a month; desk $5.25 a day; 500000 tokens a day; mail 1500000 microusd a week");
    assert_eq!(money.len(), 4);
    let money_again: Vec<String> = money.iter().map(Limit::to_string).collect();
    assert_eq!(read(&money_again.join("; ")), money);
    for (text, why) in [
        ("", "isn't a limit"),
        ("2000000", "isn't a limit"),
        ("2000000 tokens a day;", "isn't a limit"),
        ("2,000,000 tokens a day", "isn't a limit"),
        ("-5 tokens a day", "isn't a limit"),
        ("20 EUR a month", "isn't a limit"),
        ("20.1234567 USD a month", "isn't a limit"),
        ("5 tokens a year", "isn't a limit"),
        ("5 tokens per day", "isn't a limit"),
        ("Desk 5 tokens a day", "isn't a limit"),
        ("a b 5 tokens a day", "isn't a limit"),
        ("99999999999999999999 tokens a day", "isn't a limit"),
        ("desk 5 tokens a day", "all programs together"),
        ("5 tokens a day; 6 tokens a day", "same period"),
        ("5 USD a day; $6 a day", "same period"),
        (
            "9 tokens a day; a 5 tokens a week; a 6 tokens a week",
            "same period",
        ),
    ] {
        let said = limits::read(text).expect_err(text);
        assert!(said.contains(why), "{text:?}: {said}");
    }
    let many: Vec<String> = (0..64).map(|i| format!("p{i} 1 tokens a day")).collect();
    assert!(limits::read(&format!("1 tokens a day; {}", many.join(";"))).is_err());
}

#[test]
fn days_weeks_and_months_begin_where_the_setting_says() {
    for bad in [
        "",
        "utc",
        "CET",
        "Europe/Berlin",
        "+1",
        "+1:00",
        "+01",
        "+01:60",
        "+15:00",
        "01:00",
        "+ 1:00",
        "é",
    ] {
        assert_eq!(Zone::read(bad), None, "{bad}");
    }
    let (east, west) = (Zone::read("+05:30"), Zone::read("-08:00"));
    let (east, west) = (east.expect("a zone"), west.expect("a zone"));
    let day = utc().day(NOON);
    assert_eq!(shown(day), "2026-12-25");
    assert_eq!(east.day(NOON + 6 * HOUR + HOUR / 2), day + 1);
    assert_eq!(west.day(NOON - 5 * HOUR), day - 1);
    for zone in [utc(), east, west] {
        let begins = zone.begins(day);
        assert_eq!((zone.day(begins), zone.day(begins - 1)), (day, day - 1));
    }
    let week = Period::Week;
    assert_eq!(shown(week.first(day)), "2026-12-21");
    assert_eq!(shown(week.next(day)), "2026-12-28");
    for (from, first, next) in [
        (day, "2026-12-01", "2027-01-01"),
        (day + 31 + 7, "2027-02-01", "2027-03-01"),
        (day + 60, "2027-02-01", "2027-03-01"),
    ] {
        assert_eq!(shown(Period::Month.first(from)), first, "{}", shown(from));
        assert_eq!(shown(Period::Month.next(from)), next, "{}", shown(from));
    }
    // Every day of 60 years belongs to one period, and the next begins where
    // it ends.
    for day in 0..22_000 {
        for per in [Period::Day, Period::Week, Period::Month] {
            let (first, next) = (per.first(day), per.next(day));
            assert!(first <= day && day < next);
            assert_eq!((per.first(next), per.first(next - 1)), (next, first));
        }
    }
    // Times that no clock gives don't matter, as long as nothing breaks.
    for micros in [0, u64::MAX] {
        west.begins(Period::Month.next(west.day(micros)));
    }
}

#[test]
fn a_call_is_refused_by_the_limit_that_keeps_it_back() {
    let all = read("100 tokens a day; 250 tokens a month; desk 60 tokens a day");
    let mut ledger = Ledger::new();
    let mut take = |id: &str, asker: &str, tokens, now| {
        let taken = ledger.take(&all, utc(), id, asker, tokens, now);
        if taken.is_ok() {
            assert!(ledger.lost(id));
        }
        taken
    };
    assert_eq!(take("1", "desk", 60, NOON), Ok(()));
    let midnight = NOON + 12 * HOUR;
    let over = |limit: usize, again| {
        let limit = all[limit].clone();
        Err(No::Over { limit, again })
    };
    assert_eq!(take("2", "desk", 1, NOON), over(2, midnight));
    assert_eq!(take("3", "mail", 41, NOON), over(0, midnight));
    assert_eq!(take("4", "mail", 40, NOON), Ok(()));
    assert_eq!(take("5", "mail", 100, midnight), Ok(()));
    let january = NOON + 6 * DAY + 12 * HOUR;
    assert_eq!(take("6", "mail", 51, midnight + DAY), over(1, january));
    assert_eq!(take("7", "mail", 50, midnight + DAY), Ok(()));
    // Both are used up. The month keeps it back longer.
    assert_eq!(take("8", "mail", 60, midnight + DAY), over(1, january));
    assert_eq!(take("9", "mail", 60, january), Ok(()));
    let limit = all[2].clone();
    assert_eq!(take("10", "desk", 61, january), Err(No::TooLarge { limit }));

    let refused: u64 = ledger.uses().map(|(_, _, u)| u.refused).sum();
    assert_eq!(refused, 5);
    let (spent, held, again) = ledger.stands(&all[1], utc(), NOON);
    assert_eq!((spent, held, again), (250, 0, january));
}

#[test]
fn what_is_set_aside_comes_back_or_counts() {
    let all = read("100 tokens a day");
    let mut ledger = Ledger::new();
    let take =
        |ledger: &mut Ledger, id: &str, tokens| ledger.take(&all, utc(), id, "desk", tokens, NOON);
    assert_eq!(take(&mut ledger, "a", 70), Ok(()));
    assert_eq!(take(&mut ledger, "a", 1), Err(No::Twice));
    // It would fit once the first is answered, so it waits and isn't refused.
    assert_eq!(take(&mut ledger, "b", 40), Err(No::Busy));
    let used = |tokens_in, tokens_out| Some(Reported::new(tokens_in, tokens_out));
    assert!(ledger.settle("a", used(10, 5)));
    assert!(!ledger.settle("a", used(10, 5)), "once");
    assert_eq!(take(&mut ledger, "b", 40), Ok(()));
    assert!(ledger.lost("b"));
    assert!(
        !ledger.settle("b", used(1, 1)),
        "it counted in full already"
    );
    assert_eq!(take(&mut ledger, "c", 45), Ok(()));
    assert!(ledger.never_sent("c"));
    // A provider that reports more than was asked of it is believed.
    assert_eq!(take(&mut ledger, "d", 45), Ok(()));
    assert!(ledger.settle("d", used(500, 0)));
    assert!(matches!(take(&mut ledger, "e", 0), Err(No::Over { .. })));
    let (_, _, one) = ledger.uses().next().expect("a day");
    assert_eq!((one.tokens(), one.tokens_lost, one.calls), (555, 40, 4));
}

#[test]
fn busy_does_not_record_an_asker_or_evict_a_day() {
    // A new asker told to wait does not take a slot in the day's table.
    let daily = read("100 tokens a day");
    let mut ledger = Ledger::new();
    assert_eq!(ledger.take(&daily, utc(), "a", "desk", 70, NOON), Ok(()));
    assert_eq!(
        ledger.take(&daily, utc(), "b", "mail", 40, NOON),
        Err(No::Busy)
    );
    let askers: Vec<&str> = ledger.uses().map(|(_, asker, _)| asker).collect();
    assert_eq!(askers, ["desk"]);

    // With all 40 kept days full, a No::Busy call on a new day in the same
    // month does not evict the oldest kept day.
    let monthly = read("100 tokens a month");
    let mut ledger = Ledger::new();
    // 2026-11-21 through 2026-12-30 fills 40 days; day 40 is 2026-12-31.
    let start = NOON - 34 * DAY;
    assert_eq!(shown(utc().day(start)), "2026-11-21");
    assert_eq!(shown(utc().day(start + 39 * DAY)), "2026-12-30");
    assert_eq!(shown(utc().day(start + 40 * DAY)), "2026-12-31");
    for d in 0..39u64 {
        let id = format!("d{d}");
        assert_eq!(
            ledger.take(&monthly, utc(), &id, "desk", 1, start + d * DAY),
            Ok(())
        );
        assert!(ledger.lost(&id));
    }
    assert_eq!(
        ledger.take(&monthly, utc(), "held", "desk", 60, start + 39 * DAY),
        Ok(())
    );
    assert_eq!(
        ledger.take(&monthly, utc(), "wait", "mail", 20, start + 40 * DAY),
        Err(No::Busy)
    );
    let days: Vec<i64> = ledger.uses().map(|(day, _, _)| day).collect();
    assert_eq!(days.len(), 40);
    assert_eq!(days[0], utc().day(start));
    assert!(!days.contains(&utc().day(start + 40 * DAY)));
}

#[test]
fn a_call_counts_in_the_day_it_went_out() {
    let all = read("100 tokens a day");
    let mut ledger = Ledger::new();
    let midnight = NOON + 12 * HOUR;
    let taken = ledger.take(&all, utc(), "a", "desk", 100, midnight - 1);
    assert_eq!(taken, Ok(()));
    assert_eq!(ledger.take(&all, utc(), "b", "desk", 100, midnight), Ok(()));
    assert!(ledger.lost("a") && ledger.lost("b"));
    let days: Vec<_> = ledger
        .uses()
        .map(|(day, _, u)| (shown(day), u.tokens()))
        .collect();
    assert_eq!(
        days,
        [
            ("2026-12-25".to_owned(), 100),
            ("2026-12-26".to_owned(), 100)
        ]
    );
}

#[test]
fn new_limits_count_what_was_spent_under_the_old() {
    let mut ledger = Ledger::new();
    let old = read("100 tokens a day");
    assert_eq!(ledger.take(&old, utc(), "a", "desk", 100, NOON), Ok(()));
    assert!(ledger.lost("a"));
    let new = read("150 tokens a week");
    assert!(ledger.take(&new, utc(), "b", "desk", 51, NOON).is_err());
    assert!(ledger.take(&new, utc(), "b", "desk", 50, NOON).is_ok());
}

#[test]
fn it_stays_small_and_keeps_a_whole_month() {
    let all = read("1000 tokens a month");
    let mut ledger = Ledger::new();
    let first = NOON - 24 * DAY;
    for i in 0..300u64 {
        let taken = ledger.take(&all, utc(), "x", &format!("p{i}"), 1, first);
        assert_eq!(taken == Err(No::TooManyAskers), i >= 256, "{i}");
        ledger.lost("x");
    }
    for day in 0..31 {
        ledger
            .take(&all, utc(), "x", "desk", 1, first + day * DAY + DAY)
            .expect("fits");
        ledger.lost("x");
    }
    let (spent, _, _) = ledger.stands(&all[0], utc(), NOON);
    assert_eq!(spent, 256 + 30, "December's 31 days");
    for day in 0..500 {
        let _ = ledger.take(&all, utc(), "x", "desk", 1, NOON + day * DAY);
        ledger.lost("x");
    }
    assert!(ledger.uses().count() < 256 + 40);
}

#[test]
fn a_state_that_is_not_one_is_refused() {
    let mut ledger = Ledger::new();
    ledger
        .take(&read("100 tokens a day"), utc(), "a", "desk", 7, NOON)
        .expect("fits");
    let good = ledger.state();
    assert_eq!(Ledger::restore(&good).as_ref(), Some(&ledger));
    assert_eq!(Ledger::restore(&Ledger::new().state()), Some(Ledger::new()));
    let change = |change: &dyn Fn(&mut Value)| {
        let mut bad = good.clone();
        change(&mut bad);
        assert_eq!(Ledger::restore(&bad), None, "{bad}");
    };
    change(&|s| s["format"] = json!(3));
    change(&|s| s["held"] = Value::Null);
    change(&|s| s["held"][0][3] = json!(-1));
    change(&|s| s["days"][0][2] = json!("1"));
    change(&|s| s["days"][0] = json!([1, "desk"]));
    change(&|s| s["days"] = json!([s["days"][0], s["days"][0]]));
    change(&|s| s["held"] = json!([s["held"][0], s["held"][0]]));
}

#[test]
fn the_most_a_request_can_cost_is_never_too_low() {
    assert_eq!(most(500, 1_024), 2_524);
    assert_eq!(most(usize::MAX, u64::MAX), u64::MAX);
}

/// A budget as simple as it can be: every call that went out, with what it
/// counts for, added up anew each time.
#[derive(Default)]
struct Simple {
    /// Id, asker, day, most, and what it came to.
    calls: Vec<(String, String, i64, u64, Option<u64>)>,
}

impl Simple {
    fn sum(&self, limit: &Limit, day: i64) -> u64 {
        let inside = |(_, asker, of, _, _): &&(String, String, i64, u64, Option<u64>)| {
            limit.per.first(*of) == limit.per.first(day)
                && limit.asker.as_ref().is_none_or(|name| name == asker)
        };
        let counts = |call: &(String, String, i64, u64, Option<u64>)| call.4.unwrap_or(call.3);
        self.calls.iter().filter(inside).map(counts).sum()
    }
}

#[test]
fn any_order_of_calls_answers_losses_and_restarts_keeps_to_the_limits() {
    let all = read(
        "5000 tokens a day; 20000 tokens a week; 50000 tokens a month; a 1500 tokens a day; \
         b 9000 tokens a week",
    );
    let zone = Zone::read("+01:00").expect("a zone");
    let (mut taken, mut refused) = (0, 0);
    for seed in 1..=20u64 {
        let mut seed = seed;
        // SplitMix64, so that a failure can be run again.
        let mut any = move |below: u64| {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) % below
        };
        let (mut ledger, mut simple) = (Ledger::new(), Simple::default());
        let mut reported: BTreeMap<String, u64> = BTreeMap::new();
        let mut now = NOON;
        for step in 0..1_500 {
            now += any(3 * HOUR);
            let day = zone.day(now);
            let out: Vec<usize> = (0..simple.calls.len())
                .filter(|&i| simple.calls[i].4.is_none())
                .collect();
            if out.is_empty() || any(3) > 0 {
                let asker = ["a", "b", "c"][usize::try_from(any(3)).expect("small")];
                let (id, tokens) = (format!("{step}"), any(1_800));
                let fits = all
                    .iter()
                    .filter(|l| l.asker.as_deref().is_none_or(|name| name == asker))
                    .all(|l| simple.sum(l, day) + tokens <= l.amount());
                let result = ledger.take(&all, zone, &id, asker, tokens, now);
                assert_eq!(result.is_ok(), fits, "{step}: {result:?}");
                if fits {
                    simple.calls.push((id, asker.into(), day, tokens, None));
                    taken += 1;
                } else {
                    refused += 1;
                }
            } else {
                let which = usize::try_from(any(out.len() as u64)).expect("small");
                let call = &mut simple.calls[out[which]];
                match any(4) {
                    0 => {
                        assert!(ledger.lost(&call.0));
                        call.4 = Some(call.3);
                    }
                    1 => {
                        assert!(ledger.never_sent(&call.0));
                        call.4 = Some(0);
                    }
                    _ => {
                        let used = any(call.3 + 1);
                        let tokens_in = any(used + 1);
                        let tokens_out = used - tokens_in;
                        let what = Reported::new(tokens_in, tokens_out);
                        assert!(ledger.settle(&call.0, Some(what)));
                        call.4 = Some(used);
                        *reported.entry(call.1.clone()).or_default() += used;
                    }
                }
            }
            // The next holder starts from the state.
            ledger = Ledger::restore(&ledger.state()).expect("its own state");
            for limit in &all {
                let (spent, held, _) = ledger.stands(limit, zone, now);
                assert_eq!(spent + held, simple.sum(limit, day), "{limit}");
                assert!(spent + held <= limit.amount(), "M1: {limit}");
            }
        }
        // M2, over the days that are kept: all of them would be more.
        let kept = ledger.uses().next().expect("a day").0;
        for asker in ["a", "b", "c"] {
            let spent: u64 = ledger
                .uses()
                .filter(|(_, name, _)| *name == asker)
                .map(|(_, _, u)| u.tokens())
                .sum();
            let calls = simple.calls.iter().filter(|c| c.1 == asker && c.2 >= kept);
            let least: u64 = calls.filter_map(|c| c.4).sum();
            assert_eq!(spent, least, "{asker}");
            assert!(reported[asker] > 0);
        }
    }
    assert!(taken > 5_000 && refused > 2_000, "{taken} {refused}");
}
