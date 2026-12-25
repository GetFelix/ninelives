use serde_json::{Value, json};

use crate::Figure;
use crate::rules::*;

fn body() -> Value {
    json!({"of": "node/*", "figure": "cpu", "above": 900, "for_s": 300, "tell": "oncall", "again_s": 14400})
}

fn rule(change: &[(&str, Value)]) -> Result<Rule, Refused> {
    let mut body = body();
    for (key, value) in change {
        if value.is_null() {
            body.as_object_mut().unwrap().remove(*key);
        } else {
            body[*key] = value.clone();
        }
    }
    Rule::read(&body)
}

#[test]
fn a_rule_as_it_is_asked_for() {
    let got = rule(&[]).unwrap();
    assert_eq!((got.kind, got.name.as_deref()), (Kind::Node, None));
    assert_eq!(got.watch, Watch::Figure(Figure::Cpu));
    assert_eq!(
        (got.above, got.for_ms, got.again_ms),
        (900, 300_000, Some(14_400_000))
    );
    assert!(got.covers(Kind::Node, "core-2") && !got.covers(Kind::Vm, "core-2"));
    let one = rule(&[
        ("of", json!("vm/shop")),
        ("for_s", Value::Null),
        ("again_s", Value::Null),
    ])
    .unwrap();
    assert!(one.covers(Kind::Vm, "shop") && !one.covers(Kind::Vm, "shop2"));
    assert_eq!((one.for_ms, one.again_ms), (0, None));
    for (key, value, why) in [
        ("extra", json!(1), Refused::Fields),
        ("of", json!("core-2"), Refused::Of),
        ("of", json!("net/x"), Refused::Of),
        ("of", json!("vm/a*"), Refused::Of),
        ("of", json!("vm/"), Refused::Of),
        ("figure", json!("temperature"), Refused::Figure),
        ("above", json!(1000), Refused::Above),
        ("above", json!(-1), Refused::Above),
        ("above", Value::Null, Refused::Above),
        ("for_s", json!(86_401), Refused::For),
        ("again_s", json!(5), Refused::Again),
        ("tell", json!("https://x"), Refused::Tell),
    ] {
        assert_eq!(rule(&[(key, value.clone())]), Err(why), "{key} {value}");
    }
    let quiet = |more: &[(&str, Value)]| {
        let mut all = vec![
            ("figure", json!("quiet")),
            ("above", json!(120)),
            ("for_s", Value::Null),
        ];
        all.extend(more.iter().cloned());
        rule(&all)
    };
    assert_eq!(quiet(&[]).unwrap().watch, Watch::Quiet);
    assert_eq!(quiet(&[("above", json!(20))]), Err(Refused::Above));
    assert_eq!(quiet(&[("for_s", json!(60))]), Err(Refused::For));
    assert_eq!(Rule::read(&json!([])), Err(Refused::Fields));
}

/// Runs 10-second reports from second 0 on, and gives each event with the
/// second it came at. `None` is a report that lacks the figure.
fn run(rule: &Rule, values: impl IntoIterator<Item = Option<u64>>) -> Vec<(u64, Event)> {
    let mut state = State::default();
    let mut out = Vec::new();
    for (n, value) in values.into_iter().enumerate() {
        let end = (n as u64 + 1) * 10_000;
        if let Some(event) = state.report(rule, end, 10_000, value) {
            out.push((end / 1000, event));
        }
    }
    out
}

fn times(value: u64, n: usize) -> impl Iterator<Item = Option<u64>> {
    std::iter::repeat_n(Some(value), n)
}

fn minute() -> Rule {
    rule(&[("for_s", json!(60)), ("again_s", json!(600))]).unwrap()
}

#[test]
fn it_starts_and_ends_after_the_time_in_the_rule() {
    let got = run(
        &minute(),
        times(100, 3).chain(times(950, 10)).chain(times(900, 10)),
    );
    assert_eq!(
        got,
        [
            (90, Event::Start { since_ms: 30_000 }),
            (
                190,
                Event::End {
                    since_ms: 30_000,
                    until_ms: 130_000
                }
            ),
        ]
    );
}

#[test]
fn a_peak_tells_nobody_and_a_dip_ends_nothing() {
    let peaks = (0..100).map(|n| Some(if n % 6 == 5 { 0 } else { 999 }));
    assert_eq!(run(&minute(), peaks), []);
    let dips = times(999, 6).chain((0..100).map(|n| Some(if n % 6 == 5 { 999 } else { 0 })));
    let got = run(&minute(), dips);
    assert_eq!(got[0].0, 60);
    assert!(
        got[1..]
            .iter()
            .all(|(_, e)| *e == Event::Again { since_ms: 0 }),
        "{got:?}"
    );
    let at: Vec<u64> = got[1..].iter().map(|(at, _)| *at).collect();
    assert_eq!(at, [660]);
}

#[test]
fn with_no_time_in_the_rule_each_report_decides() {
    let rule = rule(&[("for_s", Value::Null)]).unwrap();
    let got = run(&rule, [Some(901), Some(902), Some(900)]);
    assert_eq!(
        got,
        [
            (10, Event::Start { since_ms: 0 }),
            (
                30,
                Event::End {
                    since_ms: 0,
                    until_ms: 20_000
                }
            ),
        ]
    );
}

/// F3: a figure that is missing is neither over nor under.
#[test]
fn what_is_missing_says_nothing() {
    let holes = (0..12).map(|n| (n % 2 == 0).then_some(999));
    assert_eq!(run(&minute(), holes)[0].0, 70);
    // After more than a minute of nothing it starts over.
    let gap = times(999, 5)
        .chain(std::iter::repeat_n(None, 7))
        .chain(times(999, 6));
    assert_eq!(
        run(&minute(), gap),
        [(180, Event::Start { since_ms: 120_000 })]
    );
    let mut state = State::default();
    let rule = minute();
    for n in 1..=6 {
        state.report(&rule, n * 10_000, 10_000, Some(999));
    }
    assert_eq!(state.firing(), Some(0));
    assert_eq!(
        state.report(&rule, 60_000, 10_000, Some(0)),
        None,
        "told twice of one time"
    );
    state.report(&rule, 70_000, 10_000, Some(0));
    // It was coming to its end when the machine went quiet for ten minutes.
    assert_eq!(
        state.report(&rule, 700_000, 10_000, Some(0)),
        Some(Event::Again { since_ms: 0 })
    );
    assert_eq!(state.firing(), Some(0));
    assert_eq!(
        state.gone(710_000),
        Some(Event::End {
            since_ms: 0,
            until_ms: 710_000
        })
    );
    assert_eq!(State::default().gone(5), None);
}

/// F4: nothing comes from the machine, so the alarm does it.
#[test]
fn a_machine_that_goes_quiet() {
    let rule = rule(&[
        ("figure", json!("quiet")),
        ("above", json!(120)),
        ("for_s", Value::Null),
        ("again_s", json!(600)),
    ])
    .unwrap();
    let mut state = State::default();
    assert_eq!(state.alarm(&rule), None, "there is no such machine yet");
    state.heard(10_000);
    state.heard(20_000);
    assert_eq!(state.heard(15_000), None);
    assert_eq!(state.alarm(&rule), Some(140_000));
    assert_eq!(state.look(&rule, 139_999), None);
    assert_eq!(
        state.look(&rule, 140_000),
        Some(Event::Start { since_ms: 20_000 })
    );
    assert_eq!(state.look(&rule, 140_000), None);
    assert_eq!(state.alarm(&rule), Some(740_000));
    assert_eq!(state.heard(20_000), None, "a copy of the last report");
    assert_eq!(
        state.look(&rule, 740_000),
        Some(Event::Again { since_ms: 20_000 })
    );
    assert_eq!(
        state.heard(800_000),
        Some(Event::End {
            since_ms: 20_000,
            until_ms: 800_000
        })
    );
    assert_eq!(state.alarm(&rule), Some(920_000));
}

#[test]
fn what_starts_together_is_one_message() {
    let mut out = Together::default();
    assert_eq!(out.alarm(), None);
    for n in 0..20 {
        out.add("oncall", 1000 + n * 1000, n);
    }
    out.add("team", 9000, 99);
    assert_eq!(out.alarm(), Some(31_000));
    assert_eq!(out.take(30_999), []);
    assert_eq!(
        out.take(31_000),
        [("oncall".to_owned(), (0..20).collect::<Vec<_>>())]
    );
    assert_eq!(out.take(60_000), [("team".to_owned(), vec![99])]);
    assert_eq!(out.alarm(), None);
}

/// The page tries a rule on minutes, and finds what reports would.
#[test]
fn a_preview_over_minutes() {
    let rule = rule(&[]).unwrap();
    let day = |n: u64| match n {
        100..110 | 400.. => Some(950),
        200..204 => Some(999),
        300..330 => None,
        _ => Some(100),
    };
    let steps = |to: u64| (0..to).map(move |n| ((n + 1) * 60_000, day(n)));
    let got = preview(&rule, 60_000, steps(410));
    assert_eq!(got, [(6_000_000, Some(6_600_000)), (24_000_000, None)]);
    let quiet = self::rule(&[
        ("figure", json!("quiet")),
        ("above", json!(600)),
        ("for_s", Value::Null),
    ])
    .unwrap();
    assert_eq!(
        preview(&quiet, 60_000, steps(410)),
        [(18_000_000, Some(331 * 60_000))]
    );
    assert_eq!(preview(&quiet, 60_000, steps(309)), []);
}
