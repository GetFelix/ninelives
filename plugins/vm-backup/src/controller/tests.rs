#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

const DAY: i64 = 86_400;
const T0: i64 = 1_800_000_000;

struct Log {
    c: Controller,
    offset: u64,
}

impl Log {
    fn new() -> Self {
        Log {
            c: Controller::new(),
            offset: 0,
        }
    }
    fn at(&mut self, at_s: i64, input: Input) -> Vec<Output> {
        self.offset += 1;
        self.c.step(Record {
            at_s,
            offset: self.offset,
            input,
        })
    }
}

fn daily(last: u32) -> Option<Schedule> {
    Some(Schedule {
        every_s: DAY,
        keep: Policy {
            last,
            ..Policy::default()
        },
    })
}

fn asked(out: &[Output]) -> Vec<(String, What)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Ask { step, what, .. } => Some((step.clone(), what.clone())),
            _ => None,
        })
        .collect()
}

fn placed(log: &mut Log, at: i64, vm: &str, host: &str) -> Vec<Output> {
    log.at(
        at,
        Input::Placed {
            vm: vm.to_owned(),
            host: Some(host.to_owned()),
        },
    )
}

/// Starts and ends a backup step, recording `backup` at `at`.
fn back_up(log: &mut Log, step: &str, at: i64) -> Vec<Output> {
    log.at(
        at,
        Input::Started {
            step: step.to_owned(),
        },
    );
    log.at(
        at + 60,
        Input::Ended {
            step: step.to_owned(),
            ended: Ended::BackedUp,
        },
    )
}

#[test]
fn a_scheduled_vm_is_backed_up_once_a_schedule_old_and_pruned_after() {
    let mut log = Log::new();
    log.at(
        T0,
        Input::Schedule {
            vm: "web-1".into(),
            schedule: daily(2),
        },
    );
    // Nowhere yet: nothing to ask.
    assert!(log.at(T0, Input::Tick).is_empty());
    let out = placed(&mut log, T0, "web-1", "pve-2");
    let a = asked(&out);
    assert_eq!(a.len(), 1);
    let first = a[0].0.clone();
    assert!(matches!(&a[0].1, What::BackUp { vm, .. } if vm == "web-1"));
    // One at a time per VM.
    assert!(asked(&log.at(T0 + 10, Input::Now { vm: "web-1".into() })).is_empty());
    let out = back_up(&mut log, &first, T0 + 100);
    assert!(out.contains(&Output::Recorded {
        vm: "web-1".into(),
        backup: first.clone(),
        time: T0 + 100
    }));
    // The asked-for one goes now that the first is done.
    let a = asked(&out);
    assert_eq!(a.len(), 1);
    let second = a[0].0.clone();
    back_up(&mut log, &second, T0 + 300);
    // Not again until a day after the last.
    assert!(asked(&log.at(T0 + DAY, Input::Tick)).is_empty());
    let a = asked(&log.at(T0 + DAY + 300, Input::Tick));
    assert_eq!(a.len(), 1);
    // The third recorded: retention keeps two, so the first is pruned.
    let out = back_up(&mut log, &a[0].0.clone(), T0 + DAY + 400);
    let prunes: Vec<_> = asked(&out)
        .into_iter()
        .filter(|(_, w)| matches!(w, What::Prune { .. }))
        .collect();
    assert_eq!(
        prunes[0].1,
        What::Prune {
            vm: "web-1".into(),
            backups: vec![first]
        }
    );
}

#[test]
fn a_collection_waits_for_backups_and_none_start_beside_it() {
    let mut log = Log::new();
    log.at(
        T0,
        Input::Schedule {
            vm: "a".into(),
            schedule: daily(30),
        },
    );
    log.at(
        T0,
        Input::Schedule {
            vm: "b".into(),
            schedule: daily(30),
        },
    );
    let first = asked(&placed(&mut log, T0, "a", "pve-1"))[0].0.clone();
    back_up(&mut log, &first, T0);
    // A week on: b's backup is live; the collection is due and waits, and
    // a's backup does not start.
    let b = asked(&placed(&mut log, T0 + 7 * DAY - 10, "b", "pve-2"));
    assert_eq!(b.len(), 2, "a and b both due before the collection is");
    let (b_step, a_step) = if matches!(&b[0].1, What::BackUp { vm, .. } if vm == "b") {
        (b[0].0.clone(), b[1].0.clone())
    } else {
        (b[1].0.clone(), b[0].0.clone())
    };
    log.at(
        T0 + 7 * DAY,
        Input::Started {
            step: b_step.clone(),
        },
    );
    back_up(&mut log, &a_step, T0 + 7 * DAY + 1);
    let out = log.at(T0 + 7 * DAY + 100, Input::Now { vm: "a".into() });
    assert!(
        asked(&out).is_empty(),
        "b still backs up, so nothing starts"
    );
    // b ends: the collection goes, and still no backup beside it.
    let out = log.at(
        T0 + 7 * DAY + 200,
        Input::Ended {
            step: b_step,
            ended: Ended::Failed("bucket".into()),
        },
    );
    let a = asked(&out);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].1, What::Collect);
    let c = a[0].0.clone();
    assert!(asked(&log.at(T0 + 7 * DAY + 300, Input::Tick)).is_empty());
    log.at(T0 + 7 * DAY + 300, Input::Started { step: c.clone() });
    let out = log.at(
        T0 + 7 * DAY + 400,
        Input::Ended {
            step: c,
            ended: Ended::Collected,
        },
    );
    // Then the backups go again, the one asked for among them.
    assert!(
        asked(&out)
            .iter()
            .any(|(_, w)| matches!(w, What::BackUp { vm, .. } if vm == "a"))
    );
}

#[test]
fn a_late_start_is_refused_and_an_unknown_end_holds_a_collection_back() {
    let mut log = Log::new();
    log.at(
        T0,
        Input::Schedule {
            vm: "a".into(),
            schedule: daily(3),
        },
    );
    let step = asked(&placed(&mut log, T0, "a", "pve-1"))[0].0.clone();
    // Never started within its deadline: given up, and a late report is
    // refused.
    let out = log.at(T0 + BACKUP_DEADLINE + 1, Input::Tick);
    assert!(out.contains(&Output::GaveUp { step: step.clone() }));
    assert!(!log.c.is_live(&step));
    let out = log.at(
        T0 + BACKUP_DEADLINE + 2,
        Input::Started { step: step.clone() },
    );
    assert!(out.contains(&Output::Refuse { step }));

    // A backup whose machine went away: live until its deadline and the
    // grace have passed since it started, so no collection before then.
    let mut log = Log::new();
    log.at(
        T0,
        Input::Schedule {
            vm: "a".into(),
            schedule: daily(3),
        },
    );
    let first = asked(&placed(&mut log, T0, "a", "pve-1"))[0].0.clone();
    back_up(&mut log, &first, T0);
    let t = T0 + 7 * DAY - 5;
    let s = asked(&log.at(t, Input::Now { vm: "a".into() }))[0]
        .0
        .clone();
    log.at(t + 1, Input::Started { step: s.clone() });
    log.at(
        t + 2,
        Input::Ended {
            step: s.clone(),
            ended: Ended::Unknown,
        },
    );
    assert!(log.c.is_live(&s));
    assert!(asked(&log.at(t + BACKUP_DEADLINE, Input::Tick)).is_empty());
    let out = log.at(t + 1 + BACKUP_DEADLINE + GRACE + 1, Input::Tick);
    assert!(!log.c.is_live(&s));
    assert_eq!(asked(&out)[0].1, What::Collect);
}

#[test]
fn bad_schedules_are_not_kept_and_a_removed_one_stops_backups() {
    let mut log = Log::new();
    let keeps_nothing = Some(Schedule {
        every_s: DAY,
        keep: Policy::default(),
    });
    log.at(
        T0,
        Input::Schedule {
            vm: "a".into(),
            schedule: keeps_nothing,
        },
    );
    let too_often = Some(Schedule {
        every_s: 60,
        keep: Policy {
            last: 1,
            ..Policy::default()
        },
    });
    log.at(
        T0,
        Input::Schedule {
            vm: "a".into(),
            schedule: too_often,
        },
    );
    assert!(asked(&placed(&mut log, T0, "a", "pve-1")).is_empty());
    // Asked for as soon as a good schedule is there.
    let s = asked(&log.at(
        T0,
        Input::Schedule {
            vm: "a".into(),
            schedule: daily(1),
        },
    ))[0]
        .0
        .clone();
    back_up(&mut log, &s, T0 + 2);
    log.at(
        T0 + 3,
        Input::Schedule {
            vm: "a".into(),
            schedule: None,
        },
    );
    assert!(asked(&log.at(T0 + 2 * DAY, Input::Tick)).is_empty());
}

#[test]
fn a_collection_that_fails_or_never_starts_does_not_hold_backups_back() {
    let mut log = Log::new();
    log.at(
        T0,
        Input::Schedule {
            vm: "a".into(),
            schedule: daily(30),
        },
    );
    let first = asked(&placed(&mut log, T0, "a", "pve-1"))[0].0.clone();
    placed(&mut log, T0, "b", "pve-2");
    back_up(&mut log, &first, T0);
    let collect_host = |out: &[Output]| {
        out.iter().find_map(|o| match o {
            Output::Ask {
                step,
                host,
                what: What::Collect,
                ..
            } => Some((step.clone(), host.clone())),
            _ => None,
        })
    };
    let t = T0 + 8 * DAY;
    let (c, host) = collect_host(&log.at(t, Input::Tick)).unwrap();
    assert_eq!(host, "pve-1");
    log.at(t + 1, Input::Started { step: c.clone() });
    let out = log.at(
        t + 2,
        Input::Ended {
            step: c,
            ended: Ended::Failed("denied".into()),
        },
    );
    // Not again at once: the backup it held back goes.
    let a = asked(&out);
    assert_eq!(a.len(), 1);
    assert!(matches!(&a[0].1, What::BackUp { vm, .. } if vm == "a"));
    back_up(&mut log, &a[0].0, t + 10);
    // A day later, on the other machine, which never starts it.
    let (_, host) = collect_host(&log.at(t + DAY, Input::Tick)).unwrap();
    assert_eq!(host, "pve-2");
    let out = log.at(t + DAY + COLLECT_DEADLINE + 1, Input::Tick);
    assert!(matches!(out[0], Output::GaveUp { .. }));
    assert!(matches!(asked(&out)[0].1, What::BackUp { .. }));
}

#[test]
fn a_backup_whose_outcome_comes_late_is_still_recorded() {
    let mut log = Log::new();
    log.at(
        T0,
        Input::Schedule {
            vm: "a".into(),
            schedule: daily(1),
        },
    );
    let step = asked(&placed(&mut log, T0, "a", "pve-1"))[0].0.clone();
    log.at(
        T0 + 1,
        Input::Ended {
            step: step.clone(),
            ended: Ended::Unknown,
        },
    );
    // Its start report comes after all, so it may run a day from then.
    log.at(T0 + 100, Input::Started { step: step.clone() });
    log.at(T0 + 50 + BACKUP_DEADLINE + GRACE, Input::Tick);
    assert!(log.c.is_live(&step));
    log.at(T0 + 101 + BACKUP_DEADLINE + GRACE, Input::Tick);
    assert!(!log.c.is_live(&step));
    let late = Input::Ended {
        step: step.clone(),
        ended: Ended::BackedUp,
    };
    let out = log.at(T0 + 3 * DAY, late.clone());
    assert!(out.contains(&Output::Recorded {
        vm: "a".into(),
        backup: step.clone(),
        time: T0 + 100,
    }));
    // Once.
    assert!(
        !log.at(T0 + 3 * DAY, late)
            .iter()
            .any(|o| matches!(o, Output::Recorded { .. }))
    );
}

#[test]
fn an_unknown_end_after_a_backup_was_let_go_still_lets_its_outcome_count() {
    let mut log = Log::new();
    log.at(
        T0,
        Input::Schedule {
            vm: "web".to_owned(),
            schedule: daily(2),
        },
    );
    let out = placed(&mut log, T0, "web", "h1");
    let (step, _) = asked(&out).remove(0);
    log.at(T0 + 10, Input::Started { step: step.clone() });
    // Let go of: past its deadline and the grace, with no outcome.
    log.at(T0 + 2 * DAY, Input::Tick);
    assert!(!log.c.is_live(&step) && log.c.knows(&step));
    log.at(
        T0 + 2 * DAY + 1,
        Input::Ended {
            step: step.clone(),
            ended: Ended::Unknown,
        },
    );
    assert!(log.c.knows(&step));
    let out = log.at(
        T0 + 2 * DAY + 2,
        Input::Ended {
            step: step.clone(),
            ended: Ended::BackedUp,
        },
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Recorded { backup, .. } if *backup == step))
    );
}

#[test]
fn a_backup_let_go_of_is_forgotten_after_a_week() {
    let mut log = Log::new();
    log.at(
        T0,
        Input::Schedule {
            vm: "web".to_owned(),
            schedule: daily(2),
        },
    );
    let out = placed(&mut log, T0, "web", "h1");
    let (step, _) = asked(&out).remove(0);
    log.at(T0 + 10, Input::Started { step: step.clone() });
    log.at(T0 + 2 * DAY, Input::Tick);
    assert!(log.c.knows(&step));
    log.at(T0 + 10 * DAY, Input::Tick);
    assert!(!log.c.knows(&step));
}

#[test]
fn a_vm_that_goes_takes_its_backup_now_with_it() {
    let mut log = Log::new();
    // Wanted before the VM's machine is known.
    log.at(
        T0,
        Input::Now {
            vm: "web".to_owned(),
        },
    );
    log.at(
        T0,
        Input::Placed {
            vm: "web".to_owned(),
            host: None,
        },
    );
    let out = placed(&mut log, T0, "web", "h1");
    assert!(asked(&out).is_empty());
}

#[test]
fn a_missed_backup_says_so_until_one_is_taken() {
    let mut log = Log::new();
    let told = |out: &[Output]| -> Vec<Option<(String, i64, String)>> {
        let told = out.iter().filter_map(|o| match o {
            Output::Missed {
                vm,
                backup,
                at_s,
                why,
            } => {
                assert_eq!(vm, "a");
                Some(Some((backup.clone(), *at_s, why.clone())))
            }
            Output::Mended { .. } => Some(None),
            _ => None,
        });
        told.collect()
    };
    placed(&mut log, T0, "a", "pve-1");
    let ask = |log: &mut Log, at: i64| {
        let out = log.at(at, Input::Now { vm: "a".into() });
        asked(&out)[0].0.clone()
    };
    let failed = |step: &str| Input::Ended {
        step: step.to_owned(),
        ended: Ended::Failed("a is running".into()),
    };
    let first = ask(&mut log, T0);
    let out = log.at(T0 + 5, failed(&first));
    let why = "a is running".to_owned();
    assert_eq!(told(&out), [Some((first, T0 + 5, why))]);
    // Taken: said once.
    let second = ask(&mut log, T0 + 10);
    assert_eq!(told(&back_up(&mut log, &second, T0 + 11)), [None]);
    let third = ask(&mut log, T0 + 100);
    assert_eq!(told(&back_up(&mut log, &third, T0 + 101)), []);
    // Never started.
    let fourth = ask(&mut log, T0 + 200);
    let out = log.at(T0 + 201 + BACKUP_DEADLINE, Input::Tick);
    assert_eq!(told(&out)[0].as_ref().unwrap().0, fourth);
    assert_eq!(told(&out)[0].as_ref().unwrap().2, NOT_STARTED);
    // Started, and no end came.
    let t = T0 + 5 * DAY;
    let fifth = ask(&mut log, t);
    let step = fifth.clone();
    log.at(t + 1, Input::Started { step });
    let out = log.at(t + 2 + BACKUP_DEADLINE + GRACE, Input::Tick);
    assert_eq!(told(&out)[0].as_ref().unwrap().2, NO_END);
    // The VM goes: nothing is left to say of it, nor of its last step.
    let last = ask(&mut log, t + 3 * DAY);
    let vm = "a".to_owned();
    let out = log.at(t + 3 * DAY + 1, Input::Placed { vm, host: None });
    assert_eq!(told(&out), [None]);
    assert_eq!(told(&log.at(t + 3 * DAY + 2, failed(&last))), []);
}
