#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::fd::OwnedFd;
use std::path::PathBuf;

use rustix::fs::{CWD, FileType, Mode, OFlags, mknodat, open};
use rustix::io::read;

use super::*;

/// A fresh directory under the system's temporary one.
fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nl-restart-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn fifo(d: &Path) -> PathBuf {
    let p = d.join("restart-broker");
    mknodat(CWD, &p, FileType::Fifo, Mode::from_raw_mode(0o620), 0).unwrap();
    p
}

/// The init's end: read and write, so the FIFO always has a reader, and
/// non-blocking.
fn reader(p: &Path) -> OwnedFd {
    open(p, OFlags::RDWR | OFlags::NONBLOCK, Mode::empty()).unwrap()
}

#[test]
fn a_request_is_one_byte_the_init_reads() {
    let d = dir("one");
    let p = fifo(&d);
    let init = reader(&p);
    assert!(matches!(ask(&p), Asked::Asked));
    assert!(matches!(ask(&p), Asked::Asked));
    let mut buf = [0u8; 8];
    assert_eq!(read(&init, &mut buf).unwrap(), 2);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn without_a_reader_it_says_so_and_never_blocks() {
    let d = dir("none");
    let p = fifo(&d);
    assert!(matches!(ask(&p), Asked::NoReader));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_full_fifo_already_holds_a_request() {
    let d = dir("full");
    let p = fifo(&d);
    let _init = reader(&p);
    let mut asked = 0usize;
    loop {
        match ask(&p) {
            Asked::Asked => asked += 1,
            Asked::Waiting => break,
            other => panic!("{other:?}"),
        }
        assert!(asked < 1 << 20, "never full");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn anything_but_a_fifo_is_refused() {
    let d = dir("other");
    assert!(matches!(ask(&d.join("missing")), Asked::Failed(_)));
    let file = d.join("file");
    std::fs::write(&file, b"").unwrap();
    assert!(matches!(ask(&file), Asked::Failed(_)));
    assert_eq!(std::fs::read(&file).unwrap(), b"");
    let link = d.join("link");
    std::os::unix::fs::symlink(fifo(&d), &link).unwrap();
    assert!(matches!(ask(&link), Asked::Failed(_)));
    let _ = std::fs::remove_dir_all(&d);
}
