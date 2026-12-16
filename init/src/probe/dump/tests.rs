use super::*;

const BOOT: &str = "0f6c2a3e-6d3c-4c58-9c55-6a4b1f3e2d10\n";

#[test]
fn a_note_reads_back_as_written() {
    for note in [Note::Aborting, Note::Checked(0), Note::Checked(DUMP_FILE)] {
        assert_eq!(parse(&text(note, BOOT), BOOT), note);
    }
}

#[test]
fn no_note_or_another_boots_or_a_broken_one_is_fresh() {
    assert_eq!(parse("", BOOT), Note::Fresh);
    assert_eq!(text(Note::Fresh, BOOT), "");
    let other = text(Note::Aborting, "6a4b1f3e-0000-4c58-9c55-0f6c2a3e2d10");
    assert_eq!(parse(&other, BOOT), Note::Fresh);
    let id = BOOT.trim();
    for broken in [
        id.to_owned(),
        format!("{id} aborting now"),
        format!("{id} checked"),
        format!("{id} checked x"),
        format!("{id} checked 1 2"),
        format!("{id} checked 99999999999"),
        format!("{id} crashed"),
    ] {
        assert_eq!(parse(&broken, BOOT), Note::Fresh, "{broken:?}");
    }
}

#[test]
fn only_the_note_counts_as_nothing_left() {
    let names = |n: &[&str]| n.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert!(left_behind(&names(&[NOTE])).is_empty());
    assert!(left_behind(&[]).is_empty());
    assert_eq!(
        left_behind(&names(&["core.412", NOTE, "core"])),
        ["core", "core.412"]
    );
    assert_eq!(left_behind(&names(&["dump.tmp"])), ["dump.tmp"]);
}

#[test]
fn the_bits_are_apart_and_fit_an_exit_code() {
    let bits = [DUMP_NOT_DUMPABLE, DUMP_FILE, DUMP_UNREADABLE, DUMP_NOTE];
    let all = bits.iter().fold(0, |a, b| {
        assert_eq!(a & b, 0);
        a | b
    });
    assert!(all < 256);
}
