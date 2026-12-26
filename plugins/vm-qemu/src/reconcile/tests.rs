#![allow(clippy::unwrap_used)]

use super::*;
use crate::spec::{Disk, Source, VmId};

fn desired(version: u64, power: Power) -> Desired {
    Desired {
        version,
        power,
        spec: VmSpec {
            id: VmId::new("vm-7f3c").unwrap(),
            vcpus: 2,
            memory_mib: 2048,
            disks: vec![Disk {
                bus: crate::Bus::Virtio,
                source: Source::Volume("vm-boot".into()),
                serial: "boot".to_owned(),
                read_only: false,
                boot: true,
            }],
            nics: Vec::new(),
            firmware: crate::Firmware::Uefi {
                vars: "vm-vars".into(),
            },
            cloud_init: None,
            app: None,
        },
        stop: Stop::default(),
        restarts: 0,
    }
}

fn ready() -> History {
    History {
        acted: 0,
        crashes: 0,
        disks_open: true,
        guest_off: false,
        restarted: Some(0),
        attach: false,
    }
}

const NOW: u64 = 1_000_000;

#[test]
fn starts_once_its_disks_are_open() {
    let d = desired(3, Power::On);
    let closed = History {
        disks_open: false,
        ..ready()
    };
    assert_eq!(
        next(Some(&d), Qemu::Absent, closed, Claim::Held, NOW),
        Step::OpenDisks { version: 3 }
    );
    assert_eq!(
        next(Some(&d), Qemu::Absent, ready(), Claim::Held, NOW),
        Step::Start {
            version: 3,
            spec: Box::new(d.spec.clone())
        }
    );
    assert_eq!(
        next(
            Some(&d),
            Qemu::Running { version: 3 },
            ready(),
            Claim::Held,
            NOW
        ),
        Step::Nothing
    );
}

#[test]
fn silence_never_kills_a_running_vm() {
    for claim in [Claim::InDoubt, Claim::Lost] {
        for d in [
            None,
            Some(desired(3, Power::Off)),
            Some(desired(4, Power::On)),
        ] {
            for qemu in [
                Qemu::Running { version: 3 },
                Qemu::Starting {
                    since: 0,
                    version: 3,
                },
                Qemu::Stopping { since: 0 },
                Qemu::Absent,
            ] {
                assert_eq!(next(d.as_ref(), qemu, ready(), claim, NOW), Step::Nothing);
            }
        }
    }
}

#[test]
fn fenced_drains_whatever_the_claim() {
    for claim in [Claim::Held, Claim::InDoubt, Claim::Lost] {
        assert_eq!(
            next(
                Some(&desired(3, Power::On)),
                Qemu::Fenced,
                ready(),
                claim,
                NOW
            ),
            Step::Drain
        );
    }
}

#[test]
fn a_cache_behind_moves_nothing_backwards() {
    let acted = History {
        acted: 5,
        ..ready()
    };
    assert_eq!(
        next(
            Some(&desired(4, Power::Off)),
            Qemu::Running { version: 5 },
            acted,
            Claim::Held,
            NOW
        ),
        Step::Nothing
    );
    assert_eq!(
        next(
            Some(&desired(5, Power::Off)),
            Qemu::Running { version: 5 },
            acted,
            Claim::Held,
            NOW
        ),
        Step::PowerDown(Why::Off)
    );
    // A driver that restarted before it wrote what it acted on still sees
    // the version QEMU was started for.
    assert_eq!(
        next(
            Some(&desired(4, Power::Off)),
            Qemu::Running { version: 5 },
            ready(),
            Claim::Held,
            NOW
        ),
        Step::Nothing
    );
}

#[test]
fn off_powers_down_then_kills_after_the_grace() {
    let d = desired(3, Power::Off);
    assert_eq!(
        next(
            Some(&d),
            Qemu::Running { version: 3 },
            ready(),
            Claim::Held,
            NOW
        ),
        Step::PowerDown(Why::Off)
    );
    let stopping = Qemu::Stopping { since: NOW };
    assert_eq!(
        next(Some(&d), stopping, ready(), Claim::Held, NOW + 1),
        Step::WaitUntil(NOW + STOP_GRACE_MS)
    );
    assert_eq!(
        next(
            Some(&d),
            stopping,
            ready(),
            Claim::Held,
            NOW + STOP_GRACE_MS
        ),
        Step::Kill(Why::StopTimeout)
    );
    for qemu in [
        Qemu::Absent,
        Qemu::Exited {
            at: NOW,
            asked: true,
        },
    ] {
        assert_eq!(
            next(Some(&d), qemu, ready(), Claim::Held, NOW),
            Step::Nothing
        );
    }
}

#[test]
fn deleted_stops_then_releases() {
    assert_eq!(
        next(
            None,
            Qemu::Running { version: 3 },
            ready(),
            Claim::Held,
            NOW
        ),
        Step::PowerDown(Why::Deleted)
    );
    assert_eq!(
        next(
            None,
            Qemu::Exited {
                at: NOW,
                asked: true
            },
            ready(),
            Claim::Held,
            NOW
        ),
        Step::Release
    );
    assert_eq!(
        next(None, Qemu::Absent, ready(), Claim::Held, NOW),
        Step::Release
    );
}

/// F5: a running VM whose entry gets another spec (a disk attached, more
/// memory) is neither powered down nor killed for it; the new spec is the
/// one its next start takes, after a stop or a crash alike.
#[test]
fn a_new_spec_waits_for_the_next_start() {
    let d = desired(4, Power::On);
    let running = Qemu::Running { version: 3 };
    assert_eq!(
        next(Some(&d), running, ready(), Claim::Held, NOW),
        Step::Nothing
    );
    for now in [NOW, NOW + STOP_GRACE_MS + 1] {
        assert_eq!(
            next(Some(&d), running, ready(), Claim::Held, now),
            Step::Nothing
        );
    }
    // Stopped and started: the new spec, at once.
    let off = desired(5, Power::Off);
    assert_eq!(
        next(Some(&off), running, ready(), Claim::Held, NOW),
        Step::PowerDown(Why::Off)
    );
    let on = Desired {
        spec: d.spec.clone(),
        ..desired(6, Power::On)
    };
    assert_eq!(
        next(
            Some(&on),
            Qemu::Exited {
                at: NOW,
                asked: true
            },
            ready(),
            Claim::Held,
            NOW
        ),
        Step::Start {
            version: 6,
            spec: Box::new(on.spec.clone())
        }
    );
    // After a crash, at the crash's wait, the new spec too.
    assert_eq!(
        next(
            Some(&d),
            Qemu::Exited {
                at: NOW,
                asked: false
            },
            History {
                crashes: 1,
                ..ready()
            },
            Claim::Held,
            NOW + FIRST_BACKOFF_MS
        ),
        Step::Start {
            version: 4,
            spec: Box::new(d.spec.clone())
        }
    );
}

#[test]
fn a_start_that_never_answers_is_killed() {
    let d = desired(3, Power::On);
    let starting = Qemu::Starting {
        since: NOW,
        version: 3,
    };
    assert_eq!(
        next(Some(&d), starting, ready(), Claim::Held, NOW + 1),
        Step::WaitUntil(NOW + START_TIMEOUT_MS)
    );
    assert_eq!(
        next(
            Some(&d),
            starting,
            ready(),
            Claim::Held,
            NOW + START_TIMEOUT_MS
        ),
        Step::Kill(Why::StartTimeout)
    );
    // Wanted off or gone meanwhile: it cannot be asked until it answers,
    // and is not waited for longer.
    for d in [None, Some(desired(4, Power::Off))] {
        let step = |now| next(d.as_ref(), starting, ready(), Claim::Held, now);
        assert_eq!(step(NOW), Step::WaitUntil(NOW + START_TIMEOUT_MS));
        assert_eq!(step(NOW + START_TIMEOUT_MS), Step::Kill(Why::StartTimeout));
    }
}

#[test]
fn crashes_restart_with_a_growing_wait() {
    let d = desired(3, Power::On);
    let crashed = Qemu::Exited {
        at: NOW,
        asked: false,
    };
    for (crashes, wait) in [
        (0, 10_000),
        (1, 10_000),
        (2, 20_000),
        (3, 40_000),
        (9, 300_000),
    ] {
        let h = History { crashes, ..ready() };
        assert_eq!(
            next(Some(&d), crashed, h, Claim::Held, NOW),
            Step::WaitUntil(NOW + wait),
            "{crashes}"
        );
        assert!(matches!(
            next(Some(&d), crashed, h, Claim::Held, NOW + wait),
            Step::Start { version: 3, .. }
        ));
    }
    assert_eq!(backoff_ms(u32::MAX), MAX_BACKOFF_MS);
}

#[test]
fn step_names() {
    assert_eq!(Step::Drain.name(), "drain");
    assert_eq!(Step::OpenDisks { version: 1 }.name(), "open-disks");
    assert_eq!(Step::PowerDown(Why::Off).name(), "power-down");
}

/// F6: a guest that powers itself off is not started again for the entry
/// the driver had acted on; a newer one starts it, and one that asks for it
/// off changes nothing.
#[test]
fn a_guest_that_powered_itself_off_stays_off_until_asked_again() {
    let d = desired(3, Power::On);
    let off = Qemu::Exited {
        at: NOW,
        asked: true,
    };
    let held = History {
        guest_off: true,
        ..ready()
    };
    for now in [NOW, NOW + MAX_BACKOFF_MS + 1] {
        assert_eq!(next(Some(&d), off, held, Claim::Held, now), Step::Nothing);
    }
    assert_eq!(
        next(Some(&desired(3, Power::Off)), off, held, Claim::Held, NOW),
        Step::Nothing
    );
    // The loop says no hold once an entry newer than any acted on comes.
    let again = desired(4, Power::On);
    assert_eq!(
        next(Some(&again), off, ready(), Claim::Held, NOW),
        Step::Start {
            version: 4,
            spec: Box::new(again.spec.clone())
        }
    );
    // Deleted meanwhile: released as any stopped VM.
    assert_eq!(next(None, off, held, Claim::Held, NOW), Step::Release);
}

/// vm/stop@1's `how` and `within_s`: a forced stop pulls the plug at once,
/// and a clean one waits the stop's own time, not the default's.
#[test]
fn a_stop_takes_its_own_way_and_time() {
    let running = Qemu::Running { version: 1 };
    let forced = Desired {
        stop: Stop {
            forced: true,
            within_ms: None,
        },
        ..desired(2, Power::Off)
    };
    assert_eq!(
        next(Some(&forced), running, ready(), Claim::Held, NOW),
        Step::ForceOff(Why::Off)
    );
    assert_eq!(Step::ForceOff(Why::Off).name(), "force-off");
    // Powering down already when the forced stop comes: killed now.
    let stopping = Qemu::Stopping { since: NOW - 1 };
    assert_eq!(
        next(Some(&forced), stopping, ready(), Claim::Held, NOW),
        Step::Kill(Why::StopTimeout)
    );
    // Its own time: 30 s, then the kill.
    let within = Desired {
        stop: Stop {
            forced: false,
            within_ms: Some(30_000),
        },
        ..desired(2, Power::Off)
    };
    assert_eq!(
        next(Some(&within), running, ready(), Claim::Held, NOW),
        Step::PowerDown(Why::Off)
    );
    let stopping = Qemu::Stopping { since: NOW };
    assert_eq!(
        next(Some(&within), stopping, ready(), Claim::Held, NOW),
        Step::WaitUntil(NOW + 30_000)
    );
    assert_eq!(
        next(Some(&within), stopping, ready(), Claim::Held, NOW + 30_000),
        Step::Kill(Why::StopTimeout)
    );
    // Wanted on again meanwhile, or deleted: the default's time.
    let on = Desired {
        stop: within.stop,
        ..desired(3, Power::On)
    };
    assert_eq!(
        next(Some(&on), stopping, ready(), Claim::Held, NOW),
        Step::WaitUntil(NOW + STOP_GRACE_MS)
    );
    assert_eq!(
        next(None, stopping, ready(), Claim::Held, NOW),
        Step::WaitUntil(NOW + STOP_GRACE_MS)
    );
    // A deleted VM is never forced: the power button first.
    assert_eq!(
        next(None, running, ready(), Claim::Held, NOW),
        Step::PowerDown(Why::Deleted)
    );
}

/// `vm/restart@1`: a QEMU started from an entry with fewer restarts is
/// stopped by the restart's own way, then started with the newest spec; once
/// it runs from that entry nothing more happens. A driver that doesn't know
/// the entry it runs from restarts nothing.
#[test]
fn a_restart_stops_it_and_starts_it_again() {
    let running = Qemu::Running { version: 3 };
    let ran = |restarted| History {
        acted: 3,
        restarted,
        ..ready()
    };
    let asked = Desired {
        restarts: 1,
        ..desired(4, Power::On)
    };
    assert_eq!(
        next(Some(&asked), running, ran(Some(0)), Claim::Held, NOW),
        Step::PowerDown(Why::Restart)
    );
    // Powering down, with the restart's own time.
    let within = Desired {
        stop: Stop {
            forced: false,
            within_ms: Some(30_000),
        },
        ..asked.clone()
    };
    let stopping = Qemu::Stopping { since: NOW };
    assert_eq!(
        next(Some(&within), stopping, ran(Some(0)), Claim::Held, NOW),
        Step::WaitUntil(NOW + 30_000)
    );
    // Off by its stop: started again from the newest entry.
    let off = Qemu::Exited {
        at: NOW,
        asked: true,
    };
    assert!(matches!(
        next(Some(&asked), off, ran(Some(0)), Claim::Held, NOW),
        Step::Start { version: 4, .. }
    ));
    // A forced restart pulls the plug.
    let forced = Desired {
        stop: Stop {
            forced: true,
            within_ms: None,
        },
        ..asked.clone()
    };
    assert_eq!(
        next(Some(&forced), running, ran(Some(0)), Claim::Held, NOW),
        Step::ForceOff(Why::Restart)
    );
    // Running from that entry, or one the driver doesn't know: nothing.
    for restarted in [Some(1), Some(2), None] {
        assert_eq!(
            next(Some(&asked), running, ran(restarted), Claim::Held, NOW),
            Step::Nothing,
            "{restarted:?}"
        );
    }
    // A VM wanted off isn't restarted: it is stopped as asked.
    let off_too = Desired {
        restarts: 1,
        ..desired(4, Power::Off)
    };
    assert_eq!(
        next(Some(&off_too), running, ran(Some(0)), Claim::Held, NOW),
        Step::PowerDown(Why::Off)
    );
}

/// A newer entry that only adds disks is given to the running guest; any
/// other change, or the same version, waits for its next start.
#[test]
fn added_disks_are_attached_while_it_runs() {
    let running = Qemu::Running { version: 3 };
    let attach = History {
        attach: true,
        acted: 3,
        ..ready()
    };
    assert_eq!(
        next(
            Some(&desired(4, Power::On)),
            running,
            attach,
            Claim::Held,
            NOW
        ),
        Step::Attach { version: 4 }
    );
    let other = History {
        attach: false,
        ..attach
    };
    assert_eq!(
        next(
            Some(&desired(4, Power::On)),
            running,
            other,
            Claim::Held,
            NOW
        ),
        Step::Nothing
    );
    let same = Qemu::Running { version: 4 };
    assert_eq!(
        next(Some(&desired(4, Power::On)), same, attach, Claim::Held, NOW),
        Step::Nothing
    );
    // Wanted off: stopped, nothing attached.
    assert_eq!(
        next(
            Some(&desired(4, Power::Off)),
            running,
            attach,
            Claim::Held,
            NOW
        ),
        Step::PowerDown(Why::Off)
    );
    assert_eq!(Step::Attach { version: 4 }.name(), "attach");
}
