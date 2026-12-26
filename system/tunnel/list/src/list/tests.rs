#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use super::*;

const ISSUER: &str = "https://issuer.example";
const START: u64 = 1_790_000_000_000;
const S: u64 = 1000;

fn report(machine: &str, incarnation: u8, key: u8) -> Report {
    Report {
        machine: machine.to_owned(),
        incarnation: format!("{incarnation:02x}").repeat(16),
        place: Place {
            key: Key([key; 32]),
            address: [10, 0, 0, key].into(),
        },
    }
}

/// Appended by the machine it is about.
fn say(list: &mut List, report: &Report, at: u64) -> Result<Option<Vec<String>>, Refused> {
    let by = principal(ISSUER, &report.machine, &report.incarnation);
    let machines = list.step(&report.write(), ISSUER, &by, at)?;
    Ok(machines.map(|m| m.0.into_keys().collect()))
}

fn names(of: &[&str]) -> Result<Option<Vec<String>>, Refused> {
    Ok(Some(of.iter().map(|s| (*s).to_owned()).collect()))
}

#[test]
fn a_list_is_written_when_it_changes() {
    let mut list = List::default();
    let (a, b) = (report("a", 1, 1), report("b", 2, 2));
    assert_eq!(say(&mut list, &a, START), names(&["a"]));
    assert_eq!(say(&mut list, &b, START + S), names(&["a", "b"]));
    assert_eq!(say(&mut list, &a, START + 30 * S), Ok(None));
    // A restart gives it a new key.
    let a = report("a", 1, 3);
    let by = principal(ISSUER, "a", &a.incarnation);
    let machines = list
        .step(&a.write(), ISSUER, &by, START + 60 * S)
        .unwrap()
        .unwrap();
    assert_eq!(machines.0["a"], a.place);
    assert_eq!(Machines::read(machines.write().as_bytes()), Some(machines));
}

/// K3: nobody speaks for another machine.
#[test]
fn a_report_counts_from_its_machine_alone() {
    let mut list = List::default();
    let a = report("a", 1, 1);
    say(&mut list, &a, START).unwrap();
    let before = list.clone();
    let forged = report("a", 1, 9);
    for by in [
        principal(ISSUER, "b", &forged.incarnation),
        principal(ISSUER, "a", &"02".repeat(16)),
        principal("https://other.example", "a", &forged.incarnation),
        String::new(),
    ] {
        let said = list.step(&forged.write(), ISSUER, &by, START + 60 * S);
        assert_eq!(said, Err(Refused::Machine));
    }
    assert_eq!(list, before);
}

/// By `sha256sum`, from the subject that the design names (0009).
#[test]
fn a_principal_is_the_hash_of_the_subject() {
    let hash = "4ae64b48cfb4121b7f9e212c3c089b8a2ae2aa24a81ad9420824feec43a06dce";
    assert_eq!(principal(ISSUER, "core-2", &"0f".repeat(16)), hash);
}

/// K4: a key, or one with its place in the tunnel, stays with its owner, also
/// while the owner is away.
#[test]
fn a_key_has_one_machine() {
    let mut list = List::default();
    let a = report("a", 1, 1);
    say(&mut list, &a, START).unwrap();
    let mut b = report("b", 2, 1);
    assert_eq!(say(&mut list, &b, START + S), Err(Refused::Key));
    b.place.key.0[31] = 7;
    assert_eq!(say(&mut list, &b, START + S), Err(Refused::Key));
    b.place.key.0[7] = 7;
    say(&mut list, &b, START + S).unwrap();
    let mut at = START + S;
    while at < START + 20 * 60 * S {
        at += 30 * S;
        say(&mut list, &b, at).unwrap();
    }
    b.place.key = a.place.key;
    assert_eq!(say(&mut list, &b, at + 30 * S), Err(Refused::Key));
    assert!(say(&mut list, &a, at + 31 * S).unwrap().is_some());
}

/// Two machines may say the same address: one of them moved, or lies, and
/// WireGuard sends nothing to it that the right key doesn't open.
#[test]
fn an_address_may_be_said_twice() {
    let mut list = List::default();
    say(&mut list, &report("a", 1, 1), START).unwrap();
    let mut b = report("b", 2, 2);
    b.place.address = [10, 0, 0, 1].into();
    assert_eq!(say(&mut list, &b, START + S), names(&["a", "b"]));
}

/// K2: a machine that says nothing is out of the list within five minutes, by
/// the reports of the others.
#[test]
fn a_silent_machine_goes() {
    let mut list = List::default();
    let (a, b) = (report("a", 1, 1), report("b", 2, 2));
    say(&mut list, &a, START).unwrap();
    say(&mut list, &b, START).unwrap();
    let mut gone = None;
    for n in 1..=20 {
        let at = START + n * 30 * S;
        if let Some(left) = say(&mut list, &a, at).unwrap() {
            assert_eq!((left.as_slice(), gone), (["a".to_owned()].as_slice(), None));
            gone = Some(at - START);
        }
    }
    assert_eq!(gone, Some(GONE_MS));
    // And is back with its next word.
    assert_eq!(say(&mut list, &b, START + 700 * S), names(&["a", "b"]));
}

/// K5: after hours without Felix, the first machine to speak cuts nobody off.
#[test]
fn an_outage_is_not_silence() {
    let mut list = List::default();
    let all: Vec<Report> = (1..=5).map(|n| report(&format!("m{n}"), n, n)).collect();
    for m in &all {
        say(&mut list, m, START).unwrap();
    }
    let back = START + 6 * 60 * 60 * S;
    for (m, n) in all.iter().zip(0..) {
        assert_eq!(say(&mut list, m, back + n * 6 * S), Ok(None));
    }
}

/// A clock that goes back at the broker makes nobody silent and nobody young.
#[test]
fn time_that_goes_back() {
    let mut list = List::default();
    let (a, b) = (report("a", 1, 1), report("b", 2, 2));
    say(&mut list, &a, START).unwrap();
    say(&mut list, &b, START).unwrap();
    for n in 0..20 {
        let at = START - n * 60 * S;
        assert_eq!(say(&mut list, &a, at), Ok(None));
    }
    assert_eq!(list.clock_ms, 0);
}

/// K6: a joining of the cluster that a later one replaced never comes back.
#[test]
fn a_replaced_joining_is_refused() {
    let mut list = List::default();
    say(&mut list, &report("a", 1, 1), START).unwrap();
    assert!(
        say(&mut list, &report("a", 2, 2), START + S)
            .unwrap()
            .is_some()
    );
    let old = report("a", 1, 3);
    assert_eq!(say(&mut list, &old, START + 60 * S), Err(Refused::Replaced));
    for n in 3..=9 {
        let at = START + u64::from(n) * 60 * S;
        say(&mut list, &report("a", n, n), at).unwrap();
    }
    assert_eq!(list.machines["a"].replaced.len(), REPLACED);
    assert_eq!(
        say(&mut list, &old, START + 900 * S),
        Err(Refused::Replaced)
    );
}

/// One machine can't make all the others work without end.
#[test]
fn a_machine_that_changes_all_the_time() {
    let mut list = List::default();
    let mut lists = 0;
    for n in 0..600u64 {
        let key = u8::try_from(1 + n % 200).unwrap();
        let said = say(&mut list, &report("a", 1, key), START + n * 100);
        lists += u32::from(matches!(said, Ok(Some(_))));
    }
    assert!((5..=6).contains(&lists), "{lists} lists in a minute");
}

#[test]
fn a_full_list_takes_nobody_new() {
    let many = |n: usize| {
        let mut m = report(&format!("m{n}"), 1, 1);
        m.place.key.0[..2].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
        m
    };
    let mut list = List::default();
    for n in 0..MAX_MACHINES {
        say(&mut list, &many(n), START).unwrap();
    }
    let one_more = many(MAX_MACHINES);
    assert_eq!(say(&mut list, &one_more, START + S), Err(Refused::Full));
    // The list still fits a record, and a reader takes it.
    list.written.clear();
    let whole = list.changed(0).unwrap();
    let raw = whole.write();
    assert!(raw.len() < 200 << 10, "{} bytes", raw.len());
    assert_eq!(
        Machines::read(raw.as_bytes()).unwrap().0.len(),
        MAX_MACHINES
    );
    // When some have gone, there is room, and the one that is longest away is
    // forgotten first.
    let mut list = List::default();
    for n in 0..MAX_MACHINES {
        say(&mut list, &many(n), START + u64::try_from(n).unwrap()).unwrap();
    }
    for n in 1..=11 {
        say(&mut list, &many(1), START + n * 30 * S).unwrap();
    }
    assert!(
        say(&mut list, &one_more, START + 340 * S)
            .unwrap()
            .is_some()
    );
    assert!(!list.machines.contains_key("m0"));
    assert_eq!(list.machines.len(), MAX_MACHINES);
}

/// The same list is written again after an hour, for a reader whose log was
/// trimmed.
#[test]
fn an_old_list_is_written_again() {
    let mut list = List::default();
    let a = report("a", 1, 1);
    say(&mut list, &a, START).unwrap();
    let mut written = Vec::new();
    for n in 1..=250 {
        if say(&mut list, &a, START + n * 30 * S).unwrap().is_some() {
            written.push(n * 30 * S);
        }
    }
    assert_eq!(written, [AGAIN_MS, 2 * AGAIN_MS]);
}

/// What was silent for a month is forgotten, and its key is free.
#[test]
fn a_month_later() {
    let mut list = List::default();
    let (a, b) = (report("a", 1, 1), report("b", 2, 2));
    say(&mut list, &a, START).unwrap();
    let minutes = FORGOTTEN_MS / (60 * S);
    for n in 0..minutes {
        say(&mut list, &b, START + n * 60 * S).unwrap();
    }
    assert!(list.machines.contains_key("a"));
    say(&mut list, &b, START + minutes * 60 * S).unwrap();
    assert!(!list.machines.contains_key("a"));
}
