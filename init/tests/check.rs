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

/// A directory for one test, removed when it ends.
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for TempDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

fn tempdir(test: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("nl-init-check-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    TempDir(dir)
}

const JOIN: &str = r#"
[[service]]
name = "join"
roles = ["core", "storage", "worker"]
phase = 2
kind = "once"
first_boot = true
exec = ["/usr/lib/ninelives/nl-join"]
uid = 1003
gid = 1003
seccomp = "/usr/lib/ninelives/seccomp/join.bpf"
landlock = {}
stop_timeout_s = 5
run_timeout_s = 300
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "128M", io_weight = 100, pids_max = 16 }
"#;

#[test]
fn a_valid_config_passes() {
    let dir = tempdir("a_valid_config_passes");
    let path = write(&dir, "ok.toml", &format!("{}{JOIN}", example()));
    let out = Command::new(INIT).arg("check").arg(&path).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok, 2 services"));
}

#[test]
fn an_invalid_config_fails_and_names_each_problem() {
    let dir = tempdir("an_invalid_config_fails_and_names_each_problem");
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
    let dir = tempdir("a_missing_file_a_directory_and_bad_usage_exit_2");
    for args in [
        vec!["check".into(), dir.join("missing.toml").into_os_string()],
        vec!["check".into(), dir.to_path_buf().into_os_string()],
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
    let dir = tempdir("a_fifo_is_refused_without_blocking");
    let fifo = dir.join("fifo.toml");
    let _ = std::fs::remove_file(&fifo);
    let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(status.success());
    let out = Command::new(INIT).arg("check").arg(&fifo).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a regular file"));
}
