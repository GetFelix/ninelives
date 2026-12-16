use super::*;

const BOOT: &str = "0f6c2a3e-6d3c-4c58-9c55-6a4b1f3e2d10\n";

#[test]
fn a_note_reads_back_as_written() {
    for note in [
        Note::Left(4242),
        Note::Checked(0),
        Note::Checked(DAEMON_ALIVE),
    ] {
        assert_eq!(parse(&text(note, BOOT), BOOT), note);
    }
}

#[test]
fn no_note_or_another_boots_or_a_broken_one_is_fresh() {
    assert_eq!(parse("", BOOT), Note::Fresh);
    let other = text(Note::Left(4242), "6a4b1f3e-0000-4c58-9c55-0f6c2a3e2d10");
    assert_eq!(parse(&other, BOOT), Note::Fresh);
    let id = BOOT.trim();
    for broken in [
        id.to_owned(),
        format!("{id} left"),
        format!("{id} left -1"),
        format!("{id} left x"),
        format!("{id} gone 1"),
        format!("{id} left 1 2"),
        format!("{id} checked 99999999999"),
    ] {
        assert_eq!(parse(&broken, BOOT), Note::Fresh, "{broken}");
    }
}

#[test]
fn the_next_instance_must_be_alone_in_its_run_group() {
    assert!(alone("900\n", 900));
    assert!(!alone("900\n901\n", 900));
    assert!(!alone("901\n", 900));
    assert!(!alone("", 900));
}

#[test]
fn the_first_instance_sees_itself_and_its_daemon() {
    assert!(holds_both("900\n901\n", 900, 901));
    assert!(holds_both("901\n900\n", 900, 901));
    assert!(!holds_both("900\n", 900, 901));
}

#[test]
fn the_exit_it_means_is_none_of_the_failure_bits() {
    for bit in [
        DAEMON_ALIVE,
        DAEMON_NOT_LEFT,
        DAEMON_UNREADABLE,
        DAEMON_NOTE,
    ] {
        assert_eq!(DAEMON_LEFT & bit, 0);
    }
    let all = DAEMON_ALIVE | DAEMON_NOT_LEFT | DAEMON_UNREADABLE | DAEMON_NOTE;
    assert!(all < 256);
}
