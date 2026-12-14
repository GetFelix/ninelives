//! `init probe`, the test image's service program (`src/probe.rs`): only a
//! build with the `test-image` feature has it, and a production build
//! answers it with the usage line, exit 2, as any unknown command.

#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::process::Command;

const INIT: &str = env!("CARGO_BIN_EXE_init");

#[cfg(not(feature = "test-image"))]
#[test]
fn a_production_init_has_no_probe() {
    for args in [&["probe", "exit", "0"][..], &["probe", "deaf"]] {
        let out = Command::new(INIT).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("runs only as PID 1"));
    }
}

#[cfg(feature = "test-image")]
#[test]
fn exit_ends_with_the_status_it_was_given() {
    for code in [0, 3, 255] {
        let out = Command::new(INIT)
            .args(["probe", "exit", &code.to_string()])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code));
    }
    let out = Command::new(INIT)
        .args(["probe", "exit", "256"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

/// `deaf` outlives a `SIGTERM` and ends only with `SIGKILL`.
#[cfg(all(feature = "test-image", target_os = "linux"))]
#[test]
fn deaf_ignores_sigterm_until_killed() {
    use std::io::Read;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = Command::new(INIT)
        .args(["probe", "deaf"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The line comes after the signals are blocked.
    let mut stdout = child.stdout.take().unwrap();
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while stdout.read(&mut byte).unwrap() == 1 && byte != *b"\n" {
        line.extend_from_slice(&byte);
    }
    assert!(
        String::from_utf8_lossy(&line).contains("every signal blocked"),
        "{line:?}"
    );
    let pid = child.id().to_string();
    let term = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(term.success());
    let until = Instant::now() + Duration::from_millis(500);
    while Instant::now() < until {
        assert!(child.try_wait().unwrap().is_none(), "it ended on SIGTERM");
        std::thread::sleep(Duration::from_millis(50));
    }
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "{status:?}");
}
