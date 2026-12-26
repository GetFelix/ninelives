#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use super::super::tests::{FakeLauncher, Host, again as another_driver, host, key, spec};
use super::*;
use crate::plugin::Hypervisor as _;

/// Long enough that a busy machine answers well within it.
const SHORT: Duration = Duration::from_secs(1);

async fn running(name: &str) -> (Host, FakeLauncher) {
    let (h, l) = host(name);
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    (h, l)
}

fn stands(l: &FakeLauncher) -> bool {
    !l.0.paused.lock().unwrap().is_empty()
}

/// How often the guest was let go on.
fn conts(l: &FakeLauncher) -> usize {
    let commands = l.0.commands.lock().unwrap();
    commands.iter().filter(|c| *c == "cont").count()
}

async fn goes_on(l: &FakeLauncher) {
    for _ in 0..300 {
        if !stands(l) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the guest never went on");
}

fn why(e: &anyhow::Error) -> Option<Refused> {
    e.downcast_ref::<Refused>().copied()
}

#[tokio::test]
async fn a_guest_stands_still_until_it_is_let_go_on() {
    let (h, l) = running("pause").await;
    let p = h.pause(&spec().id, SHORT).await.unwrap();
    assert!(stands(&l));
    // One pause at a time.
    let e = h.pause(&spec().id, SHORT).await.unwrap_err();
    assert_eq!(why(&e), Some(Refused::Paused));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let Paused::Held(took) = p.resume().await else {
        panic!("broken");
    };
    assert!(took >= Duration::from_millis(50) && took < SHORT);
    assert!(!stands(&l));
    // And again after it.
    let p = h.pause(&spec().id, SHORT).await.unwrap();
    assert!(matches!(p.resume().await, Paused::Held(_)));
}

#[tokio::test]
async fn it_goes_on_by_itself_at_the_limit_or_when_nobody_holds_it() {
    let (h, l) = running("pause-limit").await;
    let p = h.pause(&spec().id, SHORT).await.unwrap();
    let asked = Instant::now();
    goes_on(&l).await;
    assert!(asked.elapsed() < SHORT * 2);
    // Too late: what was done meanwhile doesn't count.
    assert_eq!(p.resume().await, Paused::Broken);

    let p = h.pause(&spec().id, LONGEST_PAUSE).await.unwrap();
    let asked = Instant::now();
    drop(p);
    goes_on(&l).await;
    assert!(asked.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn no_limit_is_longer_than_the_longest() {
    let (h, l) = running("pause-longest").await;
    let asked = Instant::now();
    let p = h
        .pause(&spec().id, Duration::from_secs(3600))
        .await
        .unwrap();
    while stands(&l) {
        assert!(asked.elapsed() < LONGEST_PAUSE + Duration::from_secs(1));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(p.resume().await, Paused::Broken);
}

#[tokio::test]
async fn a_flush_longer_than_the_limit_is_no_pause() {
    let (h, l) = running("pause-flush").await;
    *l.0.flush.lock().unwrap() = SHORT * 2;
    let e = h.pause(&spec().id, SHORT).await.unwrap_err();
    assert_eq!(why(&e), None);
    // Told only once the guest goes on and can be paused again.
    assert!(!stands(&l));
    // A shorter one is part of the limit.
    *l.0.flush.lock().unwrap() = SHORT / 3;
    let p = h.pause(&spec().id, SHORT).await.unwrap();
    assert!(matches!(p.resume().await, Paused::Held(t) if t >= SHORT / 3));
}

#[tokio::test]
async fn a_session_that_breaks_never_leaves_it_standing() {
    for (command, times) in [("stop", 1), ("cont", 1), ("cont", 3)] {
        let (h, l) = running(&format!("pause-{command}-{times}")).await;
        l.0.hang_up
            .lock()
            .unwrap()
            .extend(std::iter::repeat_n(command.to_owned(), times));
        match h.pause(&spec().id, SHORT).await {
            // Whether it stood is known here, and that it goes on is sure.
            Ok(p) => assert!(matches!(p.resume().await, Paused::Held(_))),
            Err(_) => assert_eq!(command, "stop"),
        }
        goes_on(&l).await;
        assert!(conts(&l) >= 1);
    }
}

#[tokio::test]
async fn only_a_vm_that_runs_here_is_paused() {
    let (h, _) = host("pause-none");
    let e = h.pause(&spec().id, SHORT).await.unwrap_err();
    assert_eq!(why(&e), Some(Refused::NotRunning));
    let (h, _) = running("pause-stopping").await;
    h.power_down(&spec().id, &key("power-down")).await.unwrap();
    let e = h.pause(&spec().id, SHORT).await.unwrap_err();
    assert_eq!(why(&e), Some(Refused::NotRunning));
}

#[tokio::test]
async fn a_look_waits_for_the_pause_and_does_not_end_it() {
    let (h, l) = running("pause-look").await;
    let p = h.pause(&spec().id, LONGEST_PAUSE).await.unwrap();
    let id = spec().id;
    let (seen, how) = tokio::join!(h.see(&id), async {
        tokio::time::sleep(SHORT).await;
        assert!(stands(&l));
        p.resume().await
    });
    assert!(matches!(how, Paused::Held(t) if t >= SHORT));
    assert!(matches!(
        seen.unwrap().qemu,
        nl_vm_qemu::Qemu::Running { .. }
    ));
}

#[tokio::test]
async fn a_guest_that_a_dead_driver_left_standing_goes_on() {
    let (h, l) = running("pause-dead").await;
    l.0.paused.lock().unwrap().insert(0);
    let h2 = another_driver(&l, &h.run);
    h2.adopt().await.unwrap();
    h2.see(&spec().id).await.unwrap();
    assert!(!stands(&l));
}

/// The same with a real QEMU, where qemu-system-x86_64 is installed: a disk
/// whose flush takes a while makes the stop take as long.
#[test]
fn a_real_qemu_stands_still_and_goes_on() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::process::{Command as Process, Stdio};

    if Process::new("qemu-system-x86_64")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let dir = std::env::temp_dir().join(format!("nl-vm-pause-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("qmp.sock");
    let mut child = Process::new("qemu-system-x86_64")
        .args(["-nodefaults", "-no-user-config", "-display", "none"])
        .args(["-machine", "q35", "-accel", "tcg", "-m", "64"])
        .args([
            "-blockdev",
            "driver=null-co,node-name=d,size=1048576,latency-ns=400000000,read-zeroes=on",
            "-device",
            "virtio-blk-pci,drive=d,share-rw=on",
        ])
        .arg("-qmp")
        .arg(format!("unix:{},server=on,wait=off", path.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if UnixStream::connect(&path).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Something to flush.
    let write = || {
        let mut s = UnixStream::connect(&path).unwrap();
        let mut lines = BufReader::new(s.try_clone().unwrap()).lines();
        lines.next().unwrap().unwrap();
        for line in [
            r#"{"execute":"qmp_capabilities"}"#,
            r#"{"execute":"human-monitor-command","arguments":{"command-line":"qemu-io d \"write 0 4k\""}}"#,
        ] {
            writeln!(s, "{line}").unwrap();
            let reply = lines.next().unwrap().unwrap();
            assert_eq!(
                reply,
                r#"{"return": {}}"#.replace(
                    "{}",
                    if line.contains("human") {
                        r#""""#
                    } else {
                        "{}"
                    }
                )
            );
        }
    };
    let state = || {
        let mut s = Session::handshake(UnixStream::connect(&path).unwrap()).unwrap();
        s.status().unwrap()
    };
    let held = |limit: Duration, resume: bool| {
        let (stands, mut stood) = oneshot::channel();
        let (ask, asked) = channel();
        if resume {
            ask.send(()).unwrap();
        }
        let mark = Mark {
            pauses: Arc::default(),
            vm: String::new(),
        };
        let how = hold(&path, Instant::now() + limit, stands, &asked, mark);
        drop(ask);
        (stood.try_recv().unwrap().is_ok(), how)
    };
    write();
    let (stood, how) = held(Duration::from_secs(5), true);
    assert!(stood);
    assert!(
        matches!(how, Paused::Held(t) if t >= Duration::from_millis(400)),
        "{how:?}"
    );
    assert_eq!(state(), RunState::Running);
    write();
    // The flush is longer than this limit.
    assert_eq!(
        held(Duration::from_millis(200), true),
        (false, Paused::Broken)
    );
    assert_eq!(state(), RunState::Running);
    // Nothing to flush, and nobody lets it go on.
    assert_eq!(
        held(Duration::from_millis(500), false),
        (true, Paused::Broken)
    );
    assert_eq!(state(), RunState::Running);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
