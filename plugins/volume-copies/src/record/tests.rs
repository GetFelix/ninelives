#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

fn placed() -> Record {
    Record {
        length: 1 << 30,
        placed: BTreeSet::from(["a".to_owned(), "b".to_owned()]),
        ..Record::default()
    }
}

fn made() -> Record {
    let r = placed();
    let r = r.ask("a", &Ask::Made { copy: "ca".into() }).unwrap();
    r.ask("b", &Ask::Made { copy: "cb".into() }).unwrap()
}

fn started(r: &Record, number: u64, machine: &str) -> Record {
    Record {
        newest: Some(Start {
            number,
            machine: machine.into(),
        }),
        ..r.clone()
    }
}

fn opened_on_a() -> Record {
    started(&made(), 1, "a")
        .ask("a", &Ask::Open { start: 1 })
        .unwrap()
}

#[test]
fn made_copies_count_before_the_first_open_only() {
    let r = made();
    assert_eq!(
        r.current,
        BTreeSet::from(["ca".to_owned(), "cb".to_owned()])
    );
    assert_eq!(r.hosts(), BTreeSet::from(["a".to_owned(), "b".to_owned()]));
    assert_eq!(r.generation, 2);

    // A machine the volume isn't placed on, a second copy on one machine,
    // and a copy id already used are refused.
    assert_eq!(
        placed().ask("c", &Ask::Made { copy: "cc".into() }),
        Err(Refusal::NotPlaced)
    );
    assert_eq!(
        r.ask("a", &Ask::Made { copy: "ca2".into() }),
        Err(Refusal::NotPlaced)
    );

    // After an open, a copy made again (here on b, after its file was
    // deleted) counts only once the holder adds it.
    let mut r = opened_on_a();
    r.copies.remove("cb");
    r.current.remove("cb");
    let r = r.ask("b", &Ask::Made { copy: "cb2".into() }).unwrap();
    assert_eq!(r.current, BTreeSet::from(["ca".to_owned()]));
    assert_eq!(r.copies.get("cb2").map(String::as_str), Some("b"));
}

#[test]
fn open_takes_the_newest_start_on_its_own_machine() {
    let r = made();
    assert_eq!(
        r.ask("a", &Ask::Open { start: 1 }),
        Err(Refusal::NotNewestStart)
    );
    let r = started(&r, 3, "a");
    assert_eq!(
        r.ask("a", &Ask::Open { start: 2 }),
        Err(Refusal::NotNewestStart)
    );
    assert_eq!(
        r.ask("b", &Ask::Open { start: 3 }),
        Err(Refusal::NotNewestStart)
    );
    let opened = r.ask("a", &Ask::Open { start: 3 }).unwrap();
    assert_eq!(opened.epoch, 1);
    assert_eq!(opened.holder.as_deref(), Some("a"));
    assert_eq!(
        opened.start,
        Some(Start {
            number: 3,
            machine: "a".into()
        })
    );
    assert!(!opened.clean);
    // The first open of a fresh volume keeps both copies.
    assert_eq!(opened.current.len(), 2);
}

#[test]
fn a_replaced_vm_never_gets_its_disk_back() {
    // Start 1 ran on a; start 2 moved the VM to b, which opened, and a's
    // copy caught up and counts again. a's service restarts under the old
    // QEMU and asks again for start 1, and for 2: a current copy is not enough.
    let r = started(&opened_on_a(), 2, "b")
        .ask("b", &Ask::Open { start: 2 })
        .unwrap();
    let r = r
        .ask(
            "b",
            &Ask::Add {
                copy: "ca".into(),
                epoch: 2,
                generation: r.generation,
            },
        )
        .unwrap();
    assert!(r.current.contains("ca"));
    assert_eq!(
        r.ask("a", &Ask::Open { start: 1 }),
        Err(Refusal::NotNewestStart)
    );
    assert_eq!(
        r.ask("a", &Ask::Open { start: 2 }),
        Err(Refusal::NotNewestStart)
    );
}

#[test]
fn after_an_unclean_holder_only_the_openers_copy_counts() {
    // a crashed holding it. b takes over for a new start: a's copy may have
    // writes b's lacks or the other way round, so only b's counts until
    // they've been compared and b adds a's back.
    let r = started(&opened_on_a(), 2, "b")
        .ask("b", &Ask::Open { start: 2 })
        .unwrap();
    assert_eq!(r.epoch, 2);
    assert_eq!(r.current, BTreeSet::from(["cb".to_owned()]));
    assert_eq!(r.hosts(), BTreeSet::from(["b".to_owned()]));

    // The same after a's own service restarts under the VM it holds.
    let r = opened_on_a().ask("a", &Ask::Open { start: 1 }).unwrap();
    assert_eq!(r.epoch, 2);
    assert_eq!(r.current, BTreeSet::from(["ca".to_owned()]));
}

#[test]
fn after_a_clean_close_both_copies_count() {
    let r = opened_on_a();
    let r = r
        .ask(
            "a",
            &Ask::Close {
                epoch: 1,
                generation: r.generation,
            },
        )
        .unwrap();
    assert!(r.clean);
    let r = started(&r, 2, "b")
        .ask("b", &Ask::Open { start: 2 })
        .unwrap();
    assert_eq!(r.current.len(), 2);
    assert!(!r.clean);
}

#[test]
fn drop_add_close_come_from_the_holder_at_its_epoch_and_generation() {
    let r = opened_on_a();
    let g = r.generation;
    // Not the holder, an old epoch, a moved generation.
    assert_eq!(
        r.ask(
            "b",
            &Ask::Drop {
                copy: "ca".into(),
                epoch: 1,
                generation: g
            }
        ),
        Err(Refusal::NotHolder)
    );
    assert_eq!(
        r.ask(
            "a",
            &Ask::Drop {
                copy: "cb".into(),
                epoch: 0,
                generation: g
            }
        ),
        Err(Refusal::NotHolder)
    );
    assert_eq!(
        r.ask(
            "a",
            &Ask::Close {
                epoch: 1,
                generation: g.wrapping_sub(1)
            }
        ),
        Err(Refusal::Generation)
    );
    // The holder's own copy is never dropped; a copy that isn't current can't be.
    assert_eq!(
        r.ask(
            "a",
            &Ask::Drop {
                copy: "ca".into(),
                epoch: 1,
                generation: g
            }
        ),
        Err(Refusal::LastCopy)
    );
    assert_eq!(
        r.ask(
            "a",
            &Ask::Drop {
                copy: "cx".into(),
                epoch: 1,
                generation: g
            }
        ),
        Err(Refusal::NoSuchCopy)
    );

    let dropped = r
        .ask(
            "a",
            &Ask::Drop {
                copy: "cb".into(),
                epoch: 1,
                generation: g,
            },
        )
        .unwrap();
    assert_eq!(dropped.hosts(), BTreeSet::from(["a".to_owned()]));
    assert_eq!(dropped.generation, g + 1);
    // An add decided before the drop is refused (V5): the late add after a
    // peer failed mid catch-up.
    assert_eq!(
        dropped.ask(
            "a",
            &Ask::Add {
                copy: "cb".into(),
                epoch: 1,
                generation: g
            }
        ),
        Err(Refusal::Generation)
    );
    let added = dropped
        .ask(
            "a",
            &Ask::Add {
                copy: "cb".into(),
                epoch: 1,
                generation: g + 1,
            },
        )
        .unwrap();
    assert_eq!(added.current.len(), 2);
    assert_eq!(
        added.ask(
            "a",
            &Ask::Add {
                copy: "cb".into(),
                epoch: 1,
                generation: g + 2
            }
        ),
        Err(Refusal::NoSuchCopy)
    );
}
