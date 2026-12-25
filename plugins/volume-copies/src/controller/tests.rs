#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

const GIB: u64 = 1 << 30;

fn machine() -> Machine {
    Machine {
        room_bytes: 100 * GIB,
        labels: BTreeSet::new(),
        plugins: BTreeSet::from([crate::PLUGIN.to_owned()]),
    }
}

fn asked(c: &mut Controller, from: &str, ask: Ask) -> Result<(), Refusal> {
    let out = c.step(Input::Asked {
        from: from.into(),
        volume: "v".into(),
        ask,
    });
    out.into_iter()
        .find_map(|o| match o {
            Output::Answer { outcome, .. } => Some(outcome),
            _ => None,
        })
        .unwrap()
}

/// Two machines, v placed on both, both copies made, start 1 on a opened.
fn running() -> Controller {
    let mut c = Controller::default();
    for name in ["a", "b"] {
        c.step(Input::Machine {
            name: name.into(),
            facts: machine(),
        });
        c.step(Input::Lease {
            machine: name.into(),
            held: true,
        });
    }
    let out = c.step(Input::Make {
        volume: "v".into(),
        length: 10 * GIB,
        labels: BTreeSet::new(),
    });
    assert_eq!(
        out[0],
        Output::Placed {
            volume: "v".into(),
            machines: ["a".into(), "b".into()]
        }
    );
    asked(&mut c, "a", Ask::Made { copy: "ca".into() }).unwrap();
    asked(&mut c, "b", Ask::Made { copy: "cb".into() }).unwrap();
    c.step(Input::Start {
        volume: "v".into(),
        start: Start {
            number: 1,
            machine: "a".into(),
        },
    });
    asked(&mut c, "a", Ask::Open { start: 1 }).unwrap();
    c
}

fn record(c: &Controller) -> &Record {
    c.volumes.get("v").unwrap()
}

#[test]
fn placing_counts_both_copies_and_says_when_nothing_fits() {
    let mut c = running();
    assert_eq!(c.promised().get("a"), Some(&(10 * GIB)));
    assert_eq!(c.promised().get("b"), Some(&(10 * GIB)));
    // 95 GiB more doesn't fit beside the 10 promised on each.
    let out = c.step(Input::Make {
        volume: "w".into(),
        length: 95 * GIB,
        labels: BTreeSet::new(),
    });
    assert!(matches!(&out[..], [Output::Unplaced { passed, .. }] if passed.len() == 2));
    assert!(!c.volumes.contains_key("w"));
    // Making v again changes nothing.
    assert!(
        c.step(Input::Make {
            volume: "v".into(),
            length: GIB,
            labels: BTreeSet::new()
        })
        .is_empty()
    );
}

#[test]
fn starts_only_go_up() {
    let mut c = running();
    let old = Start {
        number: 1,
        machine: "b".into(),
    };
    assert_eq!(
        c.step(Input::Start {
            volume: "v".into(),
            start: old.clone()
        }),
        vec![Output::StaleStart {
            volume: "v".into(),
            start: old
        }]
    );
    assert_eq!(
        record(&c).newest.as_ref().map(|s| s.machine.as_str()),
        Some("a")
    );
}

#[test]
fn a_drop_and_a_takeover_that_race_have_one_winner() {
    // a, cut off from b, drops b's copy; vm-ha starts the VM on b. Whichever
    // the log has first wins.
    let mut first_drop = running();
    let g = record(&first_drop).generation;
    first_drop.step(Input::Start {
        volume: "v".into(),
        start: Start {
            number: 2,
            machine: "b".into(),
        },
    });
    let g2 = record(&first_drop).generation;
    assert_eq!(g, g2, "a start changes no generation");
    asked(
        &mut first_drop,
        "a",
        Ask::Drop {
            copy: "cb".into(),
            epoch: 1,
            generation: g,
        },
    )
    .unwrap();
    assert_eq!(
        asked(&mut first_drop, "b", Ask::Open { start: 2 }),
        Err(Refusal::NotCurrent)
    );

    let mut first_open = running();
    first_open.step(Input::Start {
        volume: "v".into(),
        start: Start {
            number: 2,
            machine: "b".into(),
        },
    });
    asked(&mut first_open, "b", Ask::Open { start: 2 }).unwrap();
    assert_eq!(
        asked(
            &mut first_open,
            "a",
            Ask::Drop {
                copy: "cb".into(),
                epoch: 1,
                generation: g
            }
        ),
        Err(Refusal::NotHolder)
    );
    assert_eq!(record(&first_open).holder.as_deref(), Some("b"));
    assert_eq!(record(&first_open).epoch, 2);
}

#[test]
fn use_copy_waits_for_the_holders_lease_and_the_operators_word() {
    let mut c = running();
    let g = record(&c).generation;
    asked(
        &mut c,
        "a",
        Ask::Drop {
            copy: "cb".into(),
            epoch: 1,
            generation: g,
        },
    )
    .unwrap();
    let use_b = |confirmed_off| Input::UseCopy {
        volume: "v".into(),
        machine: "b".into(),
        confirmed_off,
    };
    let answer = |out: Vec<Output>| {
        out.into_iter().find_map(|o| match o {
            Output::Answer { outcome, .. } => Some(outcome),
            _ => None,
        })
    };
    assert_eq!(answer(c.step(use_b(true))), Some(Err(Refusal::HolderAlive)));
    c.step(Input::Lease {
        machine: "a".into(),
        held: false,
    });
    assert_eq!(
        answer(c.step(use_b(false))),
        Some(Err(Refusal::NotConfirmed))
    );
    assert_eq!(answer(c.step(use_b(true))), Some(Ok(())));
    assert_eq!(record(&c).hosts(), BTreeSet::from(["b".to_owned()]));
    // b may now open for a new start; a, back, may not.
    c.step(Input::Start {
        volume: "v".into(),
        start: Start {
            number: 2,
            machine: "b".into(),
        },
    });
    asked(&mut c, "b", Ask::Open { start: 2 }).unwrap();
    assert_eq!(
        asked(&mut c, "a", Ask::Open { start: 1 }),
        Err(Refusal::NotCurrent)
    );
}

#[test]
fn delete_names_every_machine_with_a_file() {
    let mut c = running();
    let out = c.step(Input::Delete { volume: "v".into() });
    assert_eq!(
        out,
        vec![Output::Deleted {
            volume: "v".into(),
            machines: BTreeSet::from(["a".to_owned(), "b".to_owned()])
        }]
    );
    assert!(c.promised().is_empty());
    assert_eq!(
        asked(
            &mut c,
            "a",
            Ask::Close {
                epoch: 1,
                generation: 0
            }
        ),
        Err(Refusal::Unknown)
    );
}
