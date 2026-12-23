use std::fs;
use std::io::Read as _;

use rustix::fs::{Mode, OFlags};

use super::*;
use crate::journal::NAME;
use crate::request::Kind;
use crate::testutil::{BOOT, NOW, TempDir, boot, request, rid};

fn me() -> Me {
    Me {
        machine: "core-2".into(),
        boot: boot(BOOT),
    }
}

fn yes(n: u8) -> Answer {
    Answer {
        request: request(n),
        accepted: true,
    }
}

/// A FIFO in `dir`, held open for reading as the init holds it.
fn fifo(dir: &TempDir) -> (std::path::PathBuf, fs::File) {
    let path = dir.path().join("request");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &path,
        rustix::fs::FileType::Fifo,
        Mode::from_raw_mode(0o620),
        0,
    )
    .unwrap();
    let reader = rustix::fs::open(
        &path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    (path, fs::File::from(reader))
}

fn drain(reader: &mut fs::File) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(buf.get(..n).unwrap());
    }
    out
}

#[test]
fn an_admitted_request_writes_its_byte_once_across_restarts() {
    let d = TempDir::new();
    let (path, mut reader) = fifo(&d);
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    let rec = request(1).encode();
    let out = handle(&me(), &mut j, &path, rec.as_bytes(), Some(&yes(1)), || NOW);
    assert!(matches!(out, Outcome::Acted(_)), "{out}");
    assert_eq!(drain(&mut reader), b"r");

    // The same request again, then after a restart: nothing more.
    let out = handle(&me(), &mut j, &path, rec.as_bytes(), Some(&yes(1)), || NOW);
    assert!(
        matches!(out, Outcome::Skipped(_, Skip::AlreadyActed)),
        "{out}"
    );
    drop(j);
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    let out = handle(&me(), &mut j, &path, rec.as_bytes(), Some(&yes(1)), || NOW);
    assert!(
        matches!(out, Outcome::Skipped(_, Skip::AlreadyActed)),
        "{out}"
    );
    assert_eq!(drain(&mut reader), b"");

    // A power-off writes p.
    let mut off = request(2);
    off.kind = Kind::PowerOff;
    let out = handle(
        &me(),
        &mut j,
        &path,
        off.encode().as_bytes(),
        Some(&Answer {
            request: off.clone(),
            accepted: true,
        }),
        || NOW,
    );
    assert!(matches!(out, Outcome::Acted(_)), "{out}");
    assert_eq!(drain(&mut reader), b"p");
}

#[test]
fn nothing_but_an_admitted_request_reaches_the_fifo_or_the_journal() {
    let d = TempDir::new();
    let (path, mut reader) = fifo(&d);
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    let rec = request(1).encode();
    let bad = rec.replace("kind reboot", "kind reimage");
    let out = handle(&me(), &mut j, &path, bad.as_bytes(), Some(&yes(1)), || NOW);
    assert!(matches!(out, Outcome::Ignored(_)), "{out}");
    let out = handle(&me(), &mut j, &path, rec.as_bytes(), None, || NOW);
    assert!(matches!(out, Outcome::Skipped(_, Skip::NoAnswer)), "{out}");
    let out = handle(&me(), &mut j, &path, rec.as_bytes(), Some(&yes(1)), || {
        NOW + 301
    });
    assert!(
        matches!(out, Outcome::Skipped(_, Skip::PastDeadline)),
        "{out}"
    );
    assert_eq!(drain(&mut reader), b"");
    assert_eq!(fs::read_to_string(d.path().join(NAME)).unwrap(), "");
}

#[test]
fn a_fifo_with_no_reader_spends_the_request() {
    let d = TempDir::new();
    let (path, reader) = fifo(&d);
    drop(reader);
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    let rec = request(1).encode();
    let out = handle(&me(), &mut j, &path, rec.as_bytes(), Some(&yes(1)), || NOW);
    match &out {
        Outcome::NotSent(_, e) => assert_eq!(e.raw_os_error(), Some(6), "ENXIO"),
        other => panic!("{other}"),
    }
    assert!(j.has(&rid(1)));
}

#[test]
fn a_journal_that_cannot_record_keeps_the_fifo_quiet() {
    let d = TempDir::new();
    let (path, mut reader) = fifo(&d);
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    for n in 100..164 {
        j.record(&request(n)).unwrap();
    }
    let rec = request(1).encode();
    let out = handle(&me(), &mut j, &path, rec.as_bytes(), Some(&yes(1)), || NOW);
    assert!(matches!(out, Outcome::NotRecorded(..)), "{out}");
    assert_eq!(drain(&mut reader), b"");
}

#[test]
fn a_disk_that_stalls_past_the_deadline_stops_nothing() {
    let d = TempDir::new();
    let (path, mut reader) = fifo(&d);
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    let rec = request(1).encode();
    let reads = std::cell::Cell::new(0);
    let clock = || {
        reads.set(reads.get() + 1);
        if reads.get() == 1 { NOW } else { NOW + 301 }
    };
    let out = handle(&me(), &mut j, &path, rec.as_bytes(), Some(&yes(1)), clock);
    assert!(matches!(out, Outcome::Late(_)), "{out}");
    assert_eq!(drain(&mut reader), b"");
    assert!(j.has(&rid(1)));
}

#[test]
fn another_machines_record_is_not_logged() {
    let mut r = request(1);
    r.machine = "core-3".into();
    let d = TempDir::new();
    let (path, _reader) = fifo(&d);
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    let out = handle(
        &me(),
        &mut j,
        &path,
        r.encode().as_bytes(),
        Some(&yes(1)),
        || NOW,
    );
    assert!(!out.logged());
    let power = request(1).encode().replace("kind reboot", "kind power");
    let out = handle(&me(), &mut j, &path, power.as_bytes(), None, || NOW);
    assert!(!out.logged(), "{out}");
    let out = handle(
        &me(),
        &mut j,
        &path,
        request(1).encode().as_bytes(),
        Some(&yes(1)),
        || NOW,
    );
    assert!(out.logged());
    assert_eq!(
        out.to_string(),
        format!(
            "request {} reboot machine core-2 boot {BOOT} by \"gabriel@getfelix.dev\": acted",
            "01".repeat(16)
        )
    );
}
