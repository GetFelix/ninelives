//! `nl-backup` as its caller runs it: descriptors inherited, exit status
//! and output. The steps themselves are `service`'s unit tests; the S3
//! connection is `https.rs`'s.

#![cfg(all(feature = "host", target_os = "linux"))]
#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs::{self, File};
use std::os::fd::AsRawFd as _;
use std::path::PathBuf;
use std::process::{Command, Output};

fn temp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("nl-backup-bin-{}-{name}", std::process::id()))
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nl-backup"))
        .args(args)
        .output()
        .unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// A file the child inherits at the same number.
fn inherited(path: &PathBuf) -> File {
    let f = File::create(path).unwrap();
    rustix::io::fcntl_setfd(&f, rustix::io::FdFlags::empty()).unwrap();
    f
}

#[test]
fn help_and_usage() {
    let o = run(&["--help"]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("back-up --vm VM"));
    let o = run(&["list"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("no --config"), "{}", stderr(&o));
}

#[test]
fn a_descriptor_not_passed_is_refused() {
    let o = run(&[
        "--config",
        "/nonexistent.conf",
        "restore",
        "--vm",
        "a",
        "--backup",
        "b",
        "--disk",
        "vda=1000",
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("descriptor 1000"), "{}", stderr(&o));
}

#[test]
fn descriptors_are_taken_before_the_config_is_read() {
    let path = temp("disk");
    let disk = inherited(&path);
    let fd = disk.as_raw_fd().to_string();
    let o = run(&[
        "--config",
        "/nonexistent.conf",
        "restore",
        "--vm",
        "a",
        "--backup",
        "b",
        "--disk",
        &format!("vda={fd}"),
    ]);
    // The descriptor was there; the config was the first thing missing.
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("/nonexistent.conf"), "{}", stderr(&o));
    drop(disk);
    let _ = fs::remove_file(path);
}

#[test]
fn a_bad_secret_stops_before_the_bucket() {
    let dir = temp("cfg");
    fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, body: &str| {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        p.to_str().unwrap().to_owned()
    };
    let access = file("access", "AKIA1\n");
    let secret = file("secret", "s3cret\n");
    let key = file("key", "not hex\n");
    let config = file(
        "conf",
        &format!(
            "endpoint 127.0.0.1\nport 1\nregion us-east-1\nbucket nl-backups\nprefix c\n\
             ca /nonexistent.pem\naccess-key-file {access}\nsecret-key-file {secret}\n\
             repository-key-file {key}\n"
        ),
    );
    let o = run(&["--config", &config, "list"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("repository-key-file"), "{}", stderr(&o));
    let _ = fs::remove_dir_all(dir);
}
