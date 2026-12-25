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
            at: 0,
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
    asked(
        &mut c,
        "a",
        Ask::Open {
            start: 1,
            copy: "ca".into(),
        },
    )
    .unwrap();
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
        asked(
            &mut first_drop,
            "b",
            Ask::Open {
                start: 2,
                copy: "cb".into()
            }
        ),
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
    asked(
        &mut first_open,
        "b",
        Ask::Open {
            start: 2,
            copy: "cb".into(),
        },
    )
    .unwrap();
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
        at: 10,
    });
    assert_eq!(
        answer(c.step(use_b(false))),
        Some(Err(Refusal::NotConfirmed))
    );
    assert_eq!(answer(c.step(use_b(true))), Some(Ok(())));
    // The old holder is over: a higher epoch, no holder, and its own add of
    // its drifted copy is refused when it comes back.
    assert_eq!(record(&c).epoch, 2);
    assert_eq!(record(&c).holder, None);
    let g = record(&c).generation;
    assert_eq!(
        asked(
            &mut c,
            "a",
            Ask::Add {
                copy: "cb".into(),
                epoch: 1,
                generation: g
            }
        ),
        Err(Refusal::NotHolder)
    );
    // And a copy that already counts can't be used again.
    assert_eq!(
        answer(c.step(use_b(true))),
        Some(Err(Refusal::AlreadyCurrent))
    );
    assert_eq!(record(&c).hosts(), BTreeSet::from(["b".to_owned()]));
    // b may now open for a new start; a, back, may not.
    c.step(Input::Start {
        volume: "v".into(),
        start: Start {
            number: 2,
            machine: "b".into(),
        },
    });
    asked(
        &mut c,
        "b",
        Ask::Open {
            start: 2,
            copy: "cb".into(),
        },
    )
    .unwrap();
    assert_eq!(
        asked(
            &mut c,
            "a",
            Ask::Open {
                start: 1,
                copy: "ca".into()
            }
        ),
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

/// Three machines; v on a and b, opened on a.
fn three() -> Controller {
    let mut c = Controller::default();
    for name in ["a", "b", "c"] {
        c.step(Input::Machine {
            name: name.into(),
            facts: machine(),
        });
        c.step(Input::Lease {
            machine: name.into(),
            held: true,
            at: 0,
        });
    }
    // c has the least room, so v goes to a and b.
    c.machines.get_mut("c").unwrap().room_bytes = 50 * GIB;
    c.step(Input::Make {
        volume: "v".into(),
        length: 10 * GIB,
        labels: BTreeSet::new(),
    });
    asked(&mut c, "a", Ask::Made { copy: "ca".into() }).unwrap();
    asked(&mut c, "b", Ask::Made { copy: "cb".into() }).unwrap();
    c.step(Input::Start {
        volume: "v".into(),
        start: Start {
            number: 1,
            machine: "a".into(),
        },
    });
    asked(
        &mut c,
        "a",
        Ask::Open {
            start: 1,
            copy: "ca".into(),
        },
    )
    .unwrap();
    c
}

#[test]
fn a_machine_away_for_fifteen_minutes_has_its_copy_made_again() {
    let mut c = three();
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
    c.step(Input::Lease {
        machine: "b".into(),
        held: false,
        at: 100,
    });
    // Not yet: a reboot is shorter than this.
    assert!(c.step(Input::Tick { at: 100 + AWAY - 1 }).is_empty());
    let out = c.step(Input::Tick { at: 100 + AWAY });
    assert_eq!(
        out[0],
        Output::Rebuild {
            volume: "v".into(),
            gone: "b".into(),
            new: "c".into()
        }
    );
    assert_eq!(c.promised().get("c"), Some(&(10 * GIB)));
    // Once only.
    assert!(c.step(Input::Tick { at: 100 + 2 * AWAY }).is_empty());

    // c makes its file, the holder fills it and adds it: b's copy leaves.
    asked(&mut c, "c", Ask::Made { copy: "cc".into() }).unwrap();
    assert!(!record(&c).current.contains("cc"));
    let g = record(&c).generation;
    let out = c.step(Input::Asked {
        from: "a".into(),
        volume: "v".into(),
        ask: Ask::Add {
            copy: "cc".into(),
            epoch: 1,
            generation: g,
        },
    });
    assert!(out.contains(&Output::Dropped {
        volume: "v".into(),
        machine: "b".into()
    }));
    let r = record(&c);
    assert_eq!(r.hosts(), BTreeSet::from(["a".to_owned(), "c".to_owned()]));
    assert_eq!(r.placed, BTreeSet::from(["a".to_owned(), "c".to_owned()]));
    assert!(r.copy_on("b").is_none());
    assert!(!c.promised().contains_key("b"));

    // b comes back: its copy is no longer listed, and it can't make one.
    c.step(Input::Lease {
        machine: "b".into(),
        held: true,
        at: 5000,
    });
    assert_eq!(
        asked(&mut c, "b", Ask::Made { copy: "cb2".into() }),
        Err(Refusal::NotPlaced)
    );
}

#[test]
fn a_machine_back_in_time_keeps_its_copy_and_two_machines_cannot_rebuild() {
    let mut c = three();
    c.step(Input::Lease {
        machine: "b".into(),
        held: false,
        at: 100,
    });
    c.step(Input::Lease {
        machine: "b".into(),
        held: true,
        at: 200,
    });
    assert!(c.step(Input::Tick { at: 100 + AWAY }).is_empty());

    let mut c = running();
    c.step(Input::Lease {
        machine: "b".into(),
        held: false,
        at: 100,
    });
    assert!(c.step(Input::Tick { at: 100 + AWAY }).is_empty());
    assert_eq!(record(&c).placed.len(), 2);
}

fn lease(c: &mut Controller, machine: &str, held: bool, at: i64) -> Vec<Output> {
    c.step(Input::Lease {
        machine: machine.into(),
        held,
        at,
    })
}

#[test]
fn a_machine_back_while_its_copy_is_made_again_keeps_it() {
    let mut c = three();
    lease(&mut c, "b", false, 100);
    c.step(Input::Tick { at: 100 + AWAY });
    asked(&mut c, "c", Ask::Made { copy: "cc".into() }).unwrap();
    let out = lease(&mut c, "b", true, 100 + AWAY + 1);
    assert_eq!(
        out[0],
        Output::Dropped {
            volume: "v".into(),
            machine: "c".into()
        }
    );
    let r = record(&c);
    assert_eq!(r.placed, BTreeSet::from(["a".to_owned(), "b".to_owned()]));
    assert_eq!(r.hosts(), r.placed);
    assert!(r.replacing.is_empty());
    // An add that was on its way finds no such copy.
    let g = r.generation;
    let late = Ask::Add {
        copy: "cc".into(),
        epoch: 1,
        generation: g,
    };
    assert_eq!(asked(&mut c, "a", late), Err(Refusal::NoSuchCopy));
    assert!(record(&c).copies.contains_key("cb"));
}

#[test]
fn before_the_first_open_a_copy_made_again_takes_the_old_ones_place() {
    let mut c = Controller::default();
    for name in ["a", "b", "c"] {
        c.step(Input::Machine {
            name: name.into(),
            facts: machine(),
        });
        lease(&mut c, name, true, 0);
    }
    c.machines.get_mut("c").unwrap().room_bytes = 50 * GIB;
    c.step(Input::Make {
        volume: "v".into(),
        length: 10 * GIB,
        labels: BTreeSet::new(),
    });
    asked(&mut c, "a", Ask::Made { copy: "ca".into() }).unwrap();
    asked(&mut c, "b", Ask::Made { copy: "cb".into() }).unwrap();
    lease(&mut c, "b", false, 100);
    c.step(Input::Tick { at: 100 + AWAY });
    asked(&mut c, "c", Ask::Made { copy: "cc".into() }).unwrap();
    // Two copies count, never three: the holder writes to one peer.
    let two = BTreeSet::from(["ca".to_owned(), "cc".to_owned()]);
    assert_eq!(record(&c).current, two);
    assert!(record(&c).copy_on("b").is_none());
}
