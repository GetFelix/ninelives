use std::collections::BTreeMap;

use super::figures;
use crate::Figure::{self, *};
use crate::Figures;
use crate::fold::*;

const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;
const DAY: u64 = 24 * HOUR;
/// 2026-12-24 21:00 UTC.
const T: u64 = 1_798_146_000_000;

fn cpu(value: u64) -> Figures {
    figures(&[(Cpu, value)])
}

/// A report, and what is to be written then.
fn add(fold: &mut Fold, of: &str, f: &Figures, span: u64, ended: u64, at: u64) -> Vec<Written> {
    fold.add(of, f, span, ended, at);
    fold.pass(at, usize::MAX)
}

/// The cache that the outputs make, and how often each key was written.
#[derive(Default)]
struct Cache(BTreeMap<String, Written>, usize);

impl Cache {
    fn put(&mut self, written: Vec<Written>) {
        for w in written {
            let old = self.0.insert(w.key(), w.clone());
            assert!(
                old.is_none_or(|o| !o.last),
                "written after its last: {}",
                w.key()
            );
            self.1 += 1;
        }
    }

    fn steps(&self, key: &str, figure: Figure) -> Vec<Option<(u64, u64)>> {
        View::read(self.0[key].value.as_bytes())
            .unwrap()
            .steps(figure)
            .to_vec()
    }
}

#[test]
fn keys_are_in_utc_and_in_order() {
    assert_eq!(Length::Hour.key(T), "m/2026-12-24T21");
    assert_eq!(Length::Day.key(T), "h/2026-12-24");
    assert_eq!(Length::Month.key(T), "d/2026-12");
    let day = |n: u64| Length::Day.key(n * DAY);
    assert_eq!(day(0), "h/1970-01-01");
    assert_eq!(day(11_015), "h/2000-02-28");
    assert_eq!(day(11_016), "h/2000-02-29");
    assert_eq!(day(11_017), "h/2000-03-01");
    assert_eq!(day(20_088), "h/2024-12-31");
    assert_eq!(day(20_089), "h/2025-01-01");
    assert_eq!(day(47_540), "h/2100-02-28");
    assert_eq!(day(47_541), "h/2100-03-01");
    for n in 0..60_000 {
        assert!(day(n) < day(n + 1), "{n}");
    }
}

#[test]
fn minutes_have_the_average_and_the_highest() {
    let mut fold = Fold::default();
    let mut cache = Cache::default();
    // A minute with six reports, one with one, one with none, and one more.
    for (n, value) in [100, 200, 300, 100, 200, 901].into_iter().enumerate() {
        let end = T + 10_000 * (n as u64 + 1);
        cache.put(add(&mut fold, "node/a", &cpu(value), 10_000, end, end));
    }
    assert_eq!(
        cache.steps("node/a/m/2026-12-24T21", Cpu),
        [Some((300, 901))]
    );
    cache.put(add(
        &mut fold,
        "node/a",
        &cpu(50),
        10_000,
        T + 90_000,
        T + 90_000,
    ));
    assert_eq!(
        cache.steps("node/a/m/2026-12-24T21", Cpu),
        [Some((300, 901))]
    );
    cache.put(add(
        &mut fold,
        "node/a",
        &cpu(7),
        10_000,
        T + 200_000,
        T + 200_000,
    ));
    cache.put(fold.pass(T + 240_000, usize::MAX));
    assert_eq!(
        cache.steps("node/a/m/2026-12-24T21", Cpu),
        [Some((300, 901)), Some((50, 50)), None, Some((7, 7))]
    );
    assert!(cache.steps("node/a/m/2026-12-24T21", Mem).is_empty());
    let view = View::read(cache.0["node/a/m/2026-12-24T21"].value.as_bytes()).unwrap();
    assert_eq!((view.start_ms, view.step_ms), (T, MIN));
}

/// An average counts each report for the time it spans.
#[test]
fn a_long_span_counts_for_more() {
    let mut fold = Fold::default();
    add(&mut fold, "node/a", &cpu(0), 30_000, T + 30_000, T + 30_000);
    add(
        &mut fold,
        "node/a",
        &cpu(1000),
        10_000,
        T + 40_000,
        T + 40_000,
    );
    let mut cache = Cache::default();
    cache.put(fold.pass(T + MIN, usize::MAX));
    assert_eq!(
        cache.steps("node/a/m/2026-12-24T21", Cpu),
        [Some((250, 1000))]
    );
}

#[test]
fn a_report_that_waited_goes_where_it_belongs() {
    let mut fold = Fold::default();
    let mut cache = Cache::default();
    let end = T + HOUR;
    add(
        &mut fold,
        "node/a",
        &cpu(100),
        10_000,
        end - 50_000,
        end - 50_000,
    );
    // Sent after the hour is over, about its last seconds.
    let at = end + 55_000;
    cache.put(add(&mut fold, "node/a", &cpu(300), 10_000, end - 5000, at));
    assert!(!cache.0["node/a/m/2026-12-24T21"].last);
    cache.put(fold.pass(end + 2 * MIN, usize::MAX));
    let written = &cache.0["node/a/m/2026-12-24T21"];
    assert!(written.last);
    assert_eq!(
        cache.steps("node/a/m/2026-12-24T21", Cpu)[59],
        Some((200, 300))
    );
    // One that is older than any may be changes nothing.
    let before = fold.clone();
    add(
        &mut fold,
        "node/a",
        &cpu(999),
        10_000,
        end - 5000,
        end + 121_000,
    );
    add(
        &mut fold,
        "node/a",
        &Figures::default(),
        10_000,
        end + 121_000,
        end + 121_000,
    );
    assert_eq!(fold.pass(0, usize::MAX), []);
    let mut same = before;
    same.pass(end + 121_000, usize::MAX);
    assert_eq!(fold, same);
}

/// A day of 10-second reports of two machines, one of which is off for two
/// hours, folded in one go and with a restart from the state at every hour.
#[test]
fn a_day_is_the_same_however_it_is_folded() {
    let value = |n: u64| (n * 7919) % 1001;
    let day = T - 21 * HOUR;
    let run = |restart: bool| {
        let mut fold = Fold::default();
        let mut cache = Cache::default();
        for n in 1..=DAY / 10_000 {
            let end = day + n * 10_000;
            if restart && n % 360 == 5 {
                fold = fold.clone();
            }
            cache.put(add(&mut fold, "node/a", &cpu(value(n)), 10_000, end, end));
            if !(5 * 360 + 1..=7 * 360).contains(&n) {
                cache.put(add(&mut fold, "node/b", &cpu(value(n)), 10_000, end, end));
            }
        }
        cache.put(fold.pass(day + DAY + 2 * MIN, usize::MAX));
        cache
    };
    let one = run(false);
    let two = run(true);
    assert!(one.0 == two.0);
    let a = one.steps("node/a/h/2026-12-24", Cpu);
    assert_eq!(a.len(), 24);
    let hour: Vec<u64> = (3 * 360 + 1..=4 * 360).map(value).collect();
    assert_eq!(
        a[3],
        Some((hour.iter().sum::<u64>() / 360, *hour.iter().max().unwrap()))
    );
    let b = one.steps("node/b/h/2026-12-24", Cpu);
    assert_eq!((b[4].is_some(), b[6], b[8]), (true, None, a[8]));
    assert!(!one.0.contains_key("node/b/m/2026-12-24T06"));
    assert!(one.0["node/a/h/2026-12-24"].last && !one.0["node/a/d/2026-12"].last);
    let all = one.steps("node/a/d/2026-12", Cpu);
    assert_eq!((all.len(), all[22]), (24, None));
    let whole: Vec<u64> = (1..=8640).map(value).collect();
    assert_eq!(all[23], Some((whole.iter().sum::<u64>() / 8640, 1000)));
    // Each minute, each hour, and nothing between.
    assert!(one.1 < 2 * (24 * 61 + 26 + 2) + 10, "{}", one.1);
}

#[test]
fn months_have_their_own_lengths() {
    // February 29 2028 into March.
    let mar = 21_244 * DAY;
    assert_eq!(Length::Day.key(mar), "h/2028-03-01");
    let mut fold = Fold::default();
    let mut cache = Cache::default();
    add(&mut fold, "vm/x/y", &cpu(5), 10_000, mar - 1, mar - 1);
    // A span that ends with the month is the month's.
    add(&mut fold, "vm/x/y", &cpu(7), 10_000, mar, mar);
    cache.put(fold.pass(mar + 2 * MIN, usize::MAX));
    assert!(cache.0["vm/x/y/d/2028-02"].last);
    let steps = cache.steps("vm/x/y/d/2028-02", Cpu);
    assert_eq!((steps.len(), steps[28]), (29, Some((6, 7))));
    assert_eq!(cache.0.len(), 3);
    assert_eq!(
        fold,
        {
            let mut f = Fold::default();
            f.pass(mar + 2 * MIN, usize::MAX);
            f
        },
        "nothing is left open"
    );
}

#[test]
fn time_only_goes_forward() {
    let mut fold = Fold::default();
    add(&mut fold, "node/a", &cpu(5), 10_000, T + 1000, T + 1000);
    // Another broker leads, and its clock is behind.
    assert_eq!(
        add(
            &mut fold,
            "node/a",
            &cpu(7),
            10_000,
            T - 2 * HOUR,
            T - 2 * HOUR
        ),
        []
    );
    // A report from the future is of now.
    add(&mut fold, "node/a", &cpu(9), 10_000, T + 5 * HOUR, T + 2000);
    let mut cache = Cache::default();
    cache.put(fold.pass(T + MIN, usize::MAX));
    assert_eq!(cache.steps("node/a/m/2026-12-24T21", Cpu), [Some((7, 9))]);
    add(&mut fold, "node/a", &cpu(9), u64::MAX, u64::MAX, u64::MAX);
    fold.pass(u64::MAX, usize::MAX);
}

/// What one VM's views take when all are full.
#[test]
fn a_full_hour_is_small() {
    let mut all = Figures::default();
    for figure in Figure::ALL {
        all.set(figure, Some(8_388_608));
    }
    let mut fold = Fold::default();
    let mut cache = Cache::default();
    for n in 1..=60 {
        cache.put(add(
            &mut fold,
            "vm/o/n",
            &all,
            60_000,
            T + n * MIN,
            T + n * MIN,
        ));
    }
    cache.put(fold.pass(T + HOUR + 2 * MIN, usize::MAX));
    let len = cache.0["vm/o/n/m/2026-12-24T21"].value.len();
    assert!(len < 8 << 10, "{len}");
}

#[test]
fn now_and_what_is_no_view() {
    assert_eq!(
        now(&cpu(3), T),
        format!("{{\"at\":{T},\"cpu\":3,\"format\":1}}")
    );
    assert_eq!(
        now_node(&cpu(3), &BTreeMap::new(), T),
        now(&cpu(3), T),
        "empty services are omitted"
    );
    let services = BTreeMap::from([(
        "broker".to_owned(),
        BTreeMap::from([("led".to_owned(), 12), ("up".to_owned(), 1)]),
    )]);
    assert_eq!(
        now_node(&cpu(3), &services, T),
        format!(
            "{{\"at\":{T},\"cpu\":3,\"format\":1,\"services\":{{\"broker\":{{\"led\":12,\"up\":1}}}}}}"
        )
    );
    for raw in [
        "",
        "{}",
        "{\"format\":2,\"start\":0,\"step_ms\":1}",
        "{\"format\":1,\"start\":0,\"step_ms\":0}",
        "{\"format\":1,\"start\":0,\"step_ms\":1,\"cpu\":[]}",
    ] {
        assert_eq!(View::read(raw.as_bytes()), None, "{raw}");
    }
}

/// The views of 40 machines, 5 at a time: each is written, and none waits while
/// others are written twice.
#[test]
fn a_step_writes_only_so_much() {
    let mut fold = Fold::default();
    for n in 0..40 {
        fold.add(
            &format!("node/{n:02}"),
            &cpu(n),
            10_000,
            T + 10_000,
            T + 10_000,
        );
    }
    let mut seen = Vec::new();
    let mut at = T + MIN;
    while seen.len() < 40 {
        let written = fold.pass(at, 5);
        assert!((1..=5).contains(&written.len()), "{}", written.len());
        seen.extend(written.into_iter().map(|w| w.of));
        // Another minute begins before all are through.
        at += 25_000;
        fold.add("node/00", &cpu(7), 10_000, at, at);
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 40);
    // At the end of an hour there are two for each, and all are finished.
    fold.pass(T + HOUR + 2 * MIN, 5);
    let mut last = 0;
    for _ in 0..100 {
        let written = fold.pass(T + HOUR + 2 * MIN, 5);
        assert!(written.len() <= 5 + 2, "{}", written.len());
        last += written.iter().filter(|w| w.last).count();
    }
    assert!(last >= 35, "{last}");
}
