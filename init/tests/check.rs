//! `init check` as CI runs it: the binary, not as PID 1, on a file
//! (init.md, "The config"). Exit 0 for a valid config, 1 for an invalid
//! one, 2 for usage or a file it cannot read.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::process::Command;

const INIT: &str = env!("CARGO_BIN_EXE_init");

fn example() -> String {
    let md = include_str!("../../docs/components/init.md");
    let section = &md[md.find("### The config").unwrap()..];
    let start = section.find("```toml\n").unwrap() + "```toml\n".len();
    let end = start + section[start..].find("```").unwrap();
    section[start..end].to_string()
}

fn write(dir: &std::path::Path, name: &str, text: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

fn tempdir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-init-check-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn a_valid_config_passes() {
    let dir = tempdir();
    let path = write(&dir, "ok.toml", &example());
    let out = Command::new(INIT).arg("check").arg(&path).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok, 1 services"));
}

#[test]
fn an_invalid_config_fails_and_names_each_problem() {
    let dir = tempdir();
    let text = example().replacen("uid = 1105", "uid = 0", 1).replacen(
        "version = 1",
        "version = 1\ntypo = 1",
        1,
    );
    let path = write(&dir, "bad.toml", &text);
    let out = Command::new(INIT).arg("check").arg(&path).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown key `typo`"), "{err}");
    assert!(err.contains("must not be 0"), "{err}");
    assert!(out.stdout.is_empty());
}

#[test]
fn a_missing_file_a_directory_and_bad_usage_exit_2() {
    let dir = tempdir();
    for args in [
        vec!["check".into(), dir.join("missing.toml").into_os_string()],
        vec!["check".into(), dir.clone().into_os_string()],
        vec!["check".into()],
        vec!["mount".into(), "/".into()],
    ] {
        let out = Command::new(INIT).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_fifo_is_refused_without_blocking() {
    let dir = tempdir();
    let fifo = dir.join("fifo.toml");
    let _ = std::fs::remove_file(&fifo);
    let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(status.success());
    let out = Command::new(INIT).arg("check").arg(&fifo).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a regular file"));
}
