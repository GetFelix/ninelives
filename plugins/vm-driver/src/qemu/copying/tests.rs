#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::super::Refusal;
use super::super::tests::{FakeLauncher, Host, again, host, key, spec};
use super::*;
use crate::plugin::Hypervisor as _;

const KEY: &str = "vm-qemu.copy.shop-try.node-3";

fn vm(name: &str) -> VmId {
    VmId::new(name).unwrap()
}

/// A copy of web-1 and web-2.
fn ask(phase: Phase) -> Ask {
    let id = |id: &str| VolumeId::new(id).unwrap();
    let part = |name: &str| Part {
        vm: vm(name),
        of_copy: vm(&format!("try-{name}")),
        volumes: vec![(id(&format!("{name}-root")), id(&format!("t-{name}")))],
    };
    Ask {
        copy: id("shop-try"),
        ends: 900,
        phase,
        vms: vec![part("web-1"), part("web-2")],
    }
}

/// A host with web-1 running, and web-2 too if `both`.
async fn runs(name: &str, both: bool) -> (Host, FakeLauncher) {
    let (h, l) = host(name);
    for name in ["web-1", "web-2"].into_iter().take(1 + usize::from(both)) {
        let mut s = spec();
        s.id = vm(name);
        h.open_disks(&s, 3, 5, &key("open-disks")).await.unwrap();
        h.start(&s, 3, 5, &key("start")).await.unwrap();
    }
    (h, l)
}

fn standing(l: &FakeLauncher) -> usize {
    l.0.paused.lock().unwrap().len()
}

/// How many stood still at each clone.
fn watch(h: &Host, l: &FakeLauncher) -> Arc<Mutex<Vec<usize>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (at, l) = (seen.clone(), l.clone());
    let look = move || at.lock().unwrap().push(standing(&l));
    *h.volumes.at_clone.lock().unwrap() = Some(Box::new(look));
    seen
}

fn asked(h: &Host) -> Vec<String> {
    std::mem::take(&mut *h.volumes.copied.lock().unwrap())
}

fn why(h: &Host) -> String {
    match h.see_copy(KEY) {
        Seen {
            state: State::GaveUp(why),
            holds: false,
        } => why,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn all_stand_still_from_the_first_clone_until_every_machine_has_cloned() {
    let (h, l) = runs("copy-phases", true).await;
    let at = watch(&h, &l);
    h.copy(KEY, "ready", &ask(Phase::Ready)).await;
    assert_eq!(
        h.see_copy(KEY),
        Seen {
            state: State::Ready,
            holds: false
        }
    );
    assert_eq!(asked(&h), ["ready web-1@5", "ready web-2@5"]);
    assert_eq!(standing(&l), 0);

    h.copy(KEY, "clone", &ask(Phase::Clone)).await;
    assert_eq!(
        h.see_copy(KEY),
        Seen {
            state: State::Cloned,
            holds: true
        }
    );
    // Prepared once.
    assert_eq!(asked(&h), ["clone web-1@5", "clone web-2@5"]);
    assert_eq!(*at.lock().unwrap(), [2, 2]);
    assert_eq!(standing(&l), 2);
    tokio::time::sleep(Duration::from_millis(30)).await;

    h.copy(KEY, "go-on", &ask(Phase::GoOn)).await;
    let Seen {
        state: State::Done(still),
        holds: false,
    } = h.see_copy(KEY)
    else {
        panic!("{:?}", h.see_copy(KEY));
    };
    assert!((30..5_000).contains(&still), "{still}");
    assert_eq!(standing(&l), 0);
    assert_eq!(h.copies(), [KEY]);
    h.let_go(KEY);
    assert!(h.copies().is_empty());
}

#[tokio::test]
async fn an_app_on_one_machine_goes_on_at_once() {
    let (h, l) = runs("copy-whole", true).await;
    let at = watch(&h, &l);
    h.copy(KEY, "clone", &ask(Phase::Whole)).await;
    assert!(matches!(
        h.see_copy(KEY),
        Seen {
            state: State::Done(_),
            holds: false
        }
    ));
    assert_eq!(*at.lock().unwrap(), [2, 2]);
    assert_eq!(asked(&h).len(), 4);
    assert_eq!(standing(&l), 0);
}

/// Snapshots of web-1's and web-2's volumes, their own.
fn snapshot() -> Ask {
    let id = |id: &str| VolumeId::new(id).unwrap();
    let part = |name: &str| Part {
        vm: vm(name),
        of_copy: vm(name),
        volumes: vec![(id(&format!("{name}-root")), id("noon"))],
    };
    Ask {
        copy: id("web-noon"),
        ends: 0,
        phase: Phase::Snapshot,
        vms: vec![part("web-1"), part("web-2")],
    }
}

/// A running VM's snapshots (0033): nothing prepared, both stand still while
/// every snapshot is taken, then go on.
#[tokio::test]
async fn running_vms_stand_still_for_their_snapshots_and_go_on() {
    let (h, l) = runs("copy-snapshot", true).await;
    let at = watch(&h, &l);
    h.copy(KEY, "clone", &snapshot()).await;
    assert!(matches!(
        h.see_copy(KEY),
        Seen {
            state: State::Done(_),
            holds: false
        }
    ));
    assert_eq!(*at.lock().unwrap(), [2, 2]);
    assert_eq!(asked(&h), ["snapshot web-1@5", "snapshot web-2@5"]);
    assert_eq!(standing(&l), 0);
}

#[tokio::test]
async fn a_refused_snapshot_gives_up_and_lets_all_go_on() {
    let (h, l) = runs("copy-snapshot-no", true).await;
    *h.volumes.no.lock().unwrap() = Some(("snapshot web-2".to_owned(), Refusal::Pieces));
    h.copy(KEY, "clone", &snapshot()).await;
    assert_eq!(why(&h), format!("web-2: {}", Refusal::Pieces));
    // The pauses end as they are dropped.
    for _ in 0..200 {
        if standing(&l) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(standing(&l), 0);
}

/// Nobody writes to the volumes of a VM that is off, as long as it stays off.
#[tokio::test]
async fn a_vm_that_is_off_is_cloned_as_it_is_and_must_stay_off() {
    let (h, _) = runs("copy-off", false).await;
    h.copy(KEY, "clone", &ask(Phase::Whole)).await;
    assert!(matches!(h.see_copy(KEY).state, State::Done(_)));
    assert_eq!(asked(&h)[3], "clone web-2@0");

    h.let_go(KEY);
    h.copy(KEY, "clone", &ask(Phase::Clone)).await;
    let mut s = spec();
    s.id = vm("web-2");
    h.start(&s, 1, 5, &key("start")).await.unwrap();
    // Though it ended again.
    h.kill(&s.id, &key("kill")).await.unwrap();
    h.copy(KEY, "go-on", &ask(Phase::GoOn)).await;
    assert_eq!(why(&h), "web-2 didn't stand still until all were cloned");
}

#[tokio::test]
async fn what_goes_wrong_gives_up_and_lets_all_go_on() {
    for (at, reason, stood) in [
        ("ready web-2", Refusal::Room, false),
        ("clone web-2", Refusal::NoClones, true),
    ] {
        let (h, l) = runs(&format!("copy-no-{stood}"), true).await;
        *h.volumes.no.lock().unwrap() = Some((at.to_owned(), reason));
        h.copy(KEY, "clone", &ask(Phase::Clone)).await;
        assert_eq!(why(&h), format!("web-2: {reason}"));
        let stops = l.0.commands.lock().unwrap().iter().any(|c| c == "stop");
        assert_eq!(stops, stood);
        for _ in 0..200 {
            if standing(&l) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(standing(&l), 0);
    }
    // One can't be paused: the other goes on.
    let (h, l) = runs("copy-stopping", true).await;
    h.vms.lock().unwrap().get_mut("web-2").unwrap().stopping = Some(1);
    h.copy(KEY, "clone", &ask(Phase::Clone)).await;
    assert_eq!(why(&h), "web-2: the VM doesn't run here");
    assert!(asked(&h).iter().all(|a| a.starts_with("ready")));
    drop((h, l));
}

#[tokio::test]
async fn a_word_that_comes_too_late_or_to_another_driver_is_no_moment() {
    let (h, l) = runs("copy-late", true).await;
    h.copy(KEY, "clone", &ask(Phase::Clone)).await;
    tokio::time::sleep(LONGEST_PAUSE + Duration::from_millis(500)).await;
    assert_eq!(standing(&l), 0);
    h.copy(KEY, "go-on", &ask(Phase::GoOn)).await;
    assert_eq!(why(&h), "web-1 didn't stand still until all were cloned");

    let h2 = again(&l, &h.run);
    h2.adopt().await.unwrap();
    assert_eq!(h2.see_copy(KEY), Seen::default());
    h2.copy(KEY, "go-on", &ask(Phase::GoOn)).await;
    assert_eq!(why(&h2), "the driver started again in between");
}

/// 0035: a copy's VMs stand still while the machine has little room.
#[tokio::test]
async fn a_vm_stands_still_for_room_until_there_is_more() {
    let (h, l) = runs("copy-room", true).await;
    h.tend().await.unwrap();
    assert_eq!(standing(&l), 0);
    h.volumes.low.lock().unwrap().push(vm("web-2"));
    for _ in 0..2 {
        h.tend().await.unwrap();
        assert_eq!(standing(&l), 1);
        // The driver's own look leaves it as it is.
        assert!(h.see(&vm("web-2")).await.unwrap().stands);
        assert!(!h.see(&vm("web-1")).await.unwrap().stands);
        assert_eq!(standing(&l), 1);
    }
    h.volumes.low.lock().unwrap().clear();
    h.tend().await.unwrap();
    assert_eq!(standing(&l), 0);
    assert!(!h.see(&vm("web-2")).await.unwrap().stands);
    // One that isn't here is nobody's to stop.
    h.volumes.low.lock().unwrap().push(vm("web-9"));
    h.tend().await.unwrap();
    assert_eq!(standing(&l), 0);
}

#[tokio::test]
async fn multi_disk_vm_snapshot_pauses_once_and_sends_all_disks_together() {
    let (h, l) = runs("copy-multi-disk-snap", false).await;
    let at = watch(&h, &l);
    let id = |s: &str| VolumeId::new(s).unwrap();
    let multi = Ask {
        copy: id("snap-42"),
        ends: 0,
        phase: Phase::Snapshot,
        vms: vec![Part {
            vm: vm("web-1"),
            of_copy: vm("web-1"),
            volumes: vec![
                (id("web-1-root"), id("snap-42")),
                (id("web-1-wal"), id("snap-42")),
                (id("web-1-data"), id("snap-42")),
            ],
        }],
    };
    h.copy(KEY, "clone", &multi).await;
    assert!(matches!(
        h.see_copy(KEY),
        Seen {
            state: State::Done(_),
            holds: false
        }
    ));
    assert_eq!(*at.lock().unwrap(), [1]);
    assert_eq!(asked(&h), ["snapshot web-1@5"]);
    assert_eq!(
        *h.volumes.snap_pairs.lock().unwrap(),
        vec![vec![
            ("web-1-root".to_owned(), "snap-42".to_owned()),
            ("web-1-wal".to_owned(), "snap-42".to_owned()),
            ("web-1-data".to_owned(), "snap-42".to_owned()),
        ]]
    );
    assert_eq!(standing(&l), 0);
}

#[tokio::test]
async fn hundred_multi_disk_snapshots_leave_no_pauses_or_entries_behind() {
    let (h, l) = runs("copy-snap-load", false).await;
    let id = |s: &str| VolumeId::new(s).unwrap();
    for i in 0..100u32 {
        let snap_id = format!("snap-{i}");
        let copy_key = format!("vm-qemu.copy.{snap_id}.node-3");
        let req = Ask {
            copy: id(&snap_id),
            ends: 0,
            phase: Phase::Snapshot,
            vms: vec![Part {
                vm: vm("web-1"),
                of_copy: vm("web-1"),
                volumes: vec![
                    (id("web-1-root"), id(&snap_id)),
                    (id("web-1-data"), id(&snap_id)),
                ],
            }],
        };
        if i % 10 == 0 {
            *h.volumes.no.lock().unwrap() = Some(("snapshot web-1".to_owned(), Refusal::Room));
            h.copy(&copy_key, "clone", &req).await;
            assert!(matches!(h.see_copy(&copy_key).state, State::GaveUp(_)));
            *h.volumes.no.lock().unwrap() = None;
            for _ in 0..100 {
                if standing(&l) == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } else {
            h.copy(&copy_key, "clone", &req).await;
            assert!(matches!(
                h.see_copy(&copy_key),
                Seen {
                    state: State::Done(_),
                    holds: false
                }
            ));
        }
        assert_eq!(standing(&l), 0);
        h.let_go(&copy_key);
    }
    assert!(h.copies().is_empty());
    assert_eq!(h.volumes.snap_pairs.lock().unwrap().len(), 100);
}
