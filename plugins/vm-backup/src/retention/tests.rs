use super::*;

// UTC, 2026: Wed Dec 23 18:00 and 06:00, Tue Dec 22 23:59:59, Mon Dec 21
// 00:00, Sun Dec 20 12:00, Mon Nov 30 12:00; and Fri Jan 1 2027 00:00.
const D23A: i64 = 1_798_048_800;
const D23B: i64 = 1_798_005_600;
const D22: i64 = 1_797_983_999;
const D21: i64 = 1_797_811_200;
const D20: i64 = 1_797_768_000;
const N30: i64 = 1_796_040_000;
const J01: i64 = 1_798_761_600;

fn set() -> Vec<Backup<'static>> {
    vec![
        Backup {
            id: "d20",
            time: D20,
        },
        Backup {
            id: "d23b",
            time: D23B,
        },
        Backup {
            id: "n30",
            time: N30,
        },
        Backup {
            id: "d22",
            time: D22,
        },
        Backup {
            id: "d23a",
            time: D23A,
        },
        Backup {
            id: "d21",
            time: D21,
        },
    ]
}

fn kept(p: &Plan) -> Vec<&str> {
    p.keep.iter().map(|(id, _)| id.as_str()).collect()
}

#[test]
fn the_newest_few() {
    let p = plan(
        &Policy {
            last: 2,
            ..Policy::default()
        },
        &set(),
    )
    .unwrap();
    assert_eq!(kept(&p), ["d23a", "d23b"]);
    assert_eq!(p.prune, ["d22", "d21", "d20", "n30"]);
}

#[test]
fn the_newest_of_each_day() {
    let p = plan(
        &Policy {
            daily: 3,
            ..Policy::default()
        },
        &set(),
    )
    .unwrap();
    // Dec 23 twice: only its newest. Dec 22 ends a second before midnight.
    assert_eq!(kept(&p), ["d23a", "d22", "d21"]);
}

#[test]
fn weeks_start_on_monday() {
    let p = plan(
        &Policy {
            weekly: 3,
            ..Policy::default()
        },
        &set(),
    )
    .unwrap();
    // Mon Dec 21 to Wed Dec 23 is one week; Sun Dec 20 the week before.
    assert_eq!(kept(&p), ["d23a", "d20", "n30"]);
}

#[test]
fn months_across_a_year() {
    let mut s = set();
    s.push(Backup {
        id: "j01",
        time: J01,
    });
    let p = plan(
        &Policy {
            monthly: 3,
            ..Policy::default()
        },
        &s,
    )
    .unwrap();
    assert_eq!(kept(&p), ["j01", "d23a", "n30"]);
}

#[test]
fn rules_add_up_and_say_why() {
    let p = plan(
        &Policy {
            last: 1,
            daily: 2,
            weekly: 2,
            monthly: 1,
        },
        &set(),
    )
    .unwrap();
    assert_eq!(
        p.keep,
        [
            (
                "d23a".to_owned(),
                vec![Reason::Last, Reason::Daily, Reason::Weekly, Reason::Monthly]
            ),
            ("d22".to_owned(), vec![Reason::Daily]),
            ("d20".to_owned(), vec![Reason::Weekly]),
        ]
    );
    assert_eq!(p.prune, ["d23b", "d21", "n30"]);
}

#[test]
fn the_order_given_does_not_matter() {
    let policy = Policy {
        last: 1,
        daily: 2,
        weekly: 2,
        monthly: 2,
    };
    let want = plan(&policy, &set()).unwrap();
    let mut s = set();
    s.reverse();
    assert_eq!(plan(&policy, &s).unwrap(), want);
    // Two at one time: the larger id counts as newer, either way round.
    let tie = [Backup { id: "a", time: D21 }, Backup { id: "b", time: D21 }];
    let one = Policy {
        last: 1,
        ..Policy::default()
    };
    assert_eq!(kept(&plan(&one, &tie).unwrap()), ["b"]);
    let swapped = [tie[1], tie[0]];
    assert_eq!(kept(&plan(&one, &swapped).unwrap()), ["b"]);
}

#[test]
fn refusals() {
    assert_eq!(
        plan(&Policy::default(), &set()),
        Err(PolicyError::KeepsNothing)
    );
    let one = Policy {
        last: 1,
        ..Policy::default()
    };
    assert_eq!(
        plan(&one, &[Backup { id: "x", time: -1 }]),
        Err(PolicyError::Time { id: "x".into() })
    );
    assert_eq!(
        plan(
            &one,
            &[Backup {
                id: "x",
                time: MAX_TIME + 1
            }]
        ),
        Err(PolicyError::Time { id: "x".into() })
    );
    assert_eq!(
        plan(
            &one,
            &[
                Backup { id: "x", time: D20 },
                Backup { id: "y", time: D21 },
                Backup { id: "x", time: D22 }
            ]
        ),
        Err(PolicyError::Duplicate { id: "x".into() })
    );
    assert_eq!(plan(&one, &[]), Ok(Plan::default()));
}

#[test]
fn calendar() {
    // Days since 1970 for dates the calculation must get right.
    assert_eq!(year_month(0), (1970, 1));
    assert_eq!(year_month(11_017), (2000, 3));
    assert_eq!(year_month(11_016), (2000, 2));
    assert_eq!(year_month(19_782), (2024, 2));
    assert_eq!(year_month(19_783), (2024, 3));
    assert_eq!(year_month(20_810), (2026, 12));
    assert_eq!(year_month(2_932_896), (9999, 12));
    // 1970-01-05 was a Monday, and the Monday of its own week.
    assert_eq!(buckets(4 * DAY)[1], 4);
    assert_eq!(buckets(10 * DAY)[1], 4);
    assert_eq!(buckets(11 * DAY)[1], 11);
}
