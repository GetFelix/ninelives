use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::testutil::{BOOT, OTHER_BOOT, TempDir, boot, request, rid};

fn read(dir: &TempDir) -> String {
    fs::read_to_string(dir.path().join(NAME)).unwrap()
}

#[test]
fn a_new_journal_is_empty_and_private() {
    let d = TempDir::new();
    let j = Journal::open(d.path(), boot(BOOT)).unwrap();
    assert!(!j.has(&rid(1)));
    assert_eq!(read(&d), "");
    let mode = fs::metadata(d.path().join(NAME))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!d.path().join(TEMP).exists());
}

#[test]
fn a_recorded_request_is_still_there_after_a_restart() {
    let d = TempDir::new();
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    j.record(&request(1)).unwrap();
    assert!(j.has(&rid(1)));
    drop(j);
    assert_eq!(read(&d), format!("{BOOT} {} reboot\n", "01".repeat(16)));
    let j = Journal::open(d.path(), boot(BOOT)).unwrap();
    assert!(j.has(&rid(1)));
    assert!(!j.has(&rid(2)));
}

#[test]
fn another_boots_journal_is_emptied() {
    let d = TempDir::new();
    let mut j = Journal::open(d.path(), boot(OTHER_BOOT)).unwrap();
    let mut r = request(1);
    r.boot = boot(OTHER_BOOT);
    j.record(&r).unwrap();
    drop(j);
    let j = Journal::open(d.path(), boot(BOOT)).unwrap();
    assert!(!j.has(&rid(1)));
    assert_eq!(read(&d), "");
}

#[test]
fn a_torn_last_line_is_dropped_and_the_rest_kept() {
    let d = TempDir::new();
    let whole = format!("{BOOT} {} reboot\n", "01".repeat(16));
    fs::write(d.path().join(NAME), format!("{whole}{BOOT} 0202")).unwrap();
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    assert!(j.has(&rid(1)));
    assert!(!j.has(&rid(2)));
    assert_eq!(read(&d), whole);
    j.record(&request(3)).unwrap();
    assert_eq!(
        read(&d),
        format!("{whole}{BOOT} {} reboot\n", "03".repeat(16))
    );
}

#[test]
fn a_journal_in_no_journals_form_is_refused() {
    for text in [
        "\n".to_owned(),
        format!("{BOOT} {} reboot extra\n", "01".repeat(16)),
        format!("{BOOT} {} power\n", "01".repeat(16)),
        format!("{BOOT}  {} reboot\n", "01".repeat(16)),
    ] {
        let d = TempDir::new();
        fs::write(d.path().join(NAME), &text).unwrap();
        assert!(
            matches!(
                Journal::open(d.path(), boot(BOOT)),
                Err(JournalError::Corrupt)
            ),
            "{text:?}"
        );
    }
    let d = TempDir::new();
    fs::write(d.path().join(NAME), vec![b'x'; MAX_LEN + 1]).unwrap();
    assert!(matches!(
        Journal::open(d.path(), boot(BOOT)),
        Err(JournalError::Corrupt)
    ));
}

#[test]
fn a_full_journal_refuses() {
    let d = TempDir::new();
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    for n in 0..u8::try_from(MAX_LINES).unwrap() {
        j.record(&request(n)).unwrap();
    }
    assert!(matches!(j.record(&request(200)), Err(JournalError::Full)));
    drop(j);
    let j = Journal::open(d.path(), boot(BOOT)).unwrap();
    assert!(j.has(&rid(0)));
}

#[test]
fn a_symlinked_journal_is_not_followed() {
    let d = TempDir::new();
    let target = d.path().join("elsewhere");
    fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(&target, d.path().join(NAME)).unwrap();
    assert!(matches!(
        Journal::open(d.path(), boot(BOOT)),
        Err(JournalError::Io(_))
    ));
}

#[test]
fn a_failed_write_is_the_last_until_it_is_opened_again() {
    let d = TempDir::new();
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    j.record(&request(1)).unwrap();
    // A descriptor that cannot be written, as a full disk would refuse it.
    let good = std::mem::replace(&mut j.file, File::open(d.path().join(NAME)).unwrap());
    assert!(matches!(j.record(&request(2)), Err(JournalError::Io(_))));
    j.file = good;
    assert!(matches!(j.record(&request(3)), Err(JournalError::Broken)));
    let mut j = Journal::open(d.path(), boot(BOOT)).unwrap();
    assert!(j.has(&rid(1)) && !j.has(&rid(2)));
    j.record(&request(3)).unwrap();
}
