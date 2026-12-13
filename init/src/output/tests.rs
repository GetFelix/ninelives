use super::*;

#[test]
fn output_is_held_up_to_the_bound_and_the_rest_is_counted() {
    let mut held = Held::default();
    assert!(!held.keep(b"hello\n"));
    assert_eq!(held.bytes(), b"hello\n");
    assert_eq!(held.dropped(), 0);

    let big = vec![b'x'; HELD_MAX];
    assert!(held.keep(&big), "the first loss is reported");
    assert_eq!(held.bytes().len(), HELD_MAX);
    assert_eq!(held.dropped(), 6);
    assert!(
        held.bytes().starts_with(b"hello\n"),
        "the oldest bytes stay"
    );

    assert!(!held.keep(b"more"), "a later loss is only counted");
    assert_eq!(held.dropped(), 10);
    assert_eq!(held.bytes().len(), HELD_MAX);
}

#[test]
fn an_empty_read_changes_nothing() {
    let mut held = Held::default();
    assert!(!held.keep(b""));
    assert!(held.bytes().is_empty());
    assert_eq!(held.dropped(), 0);
}

#[test]
fn a_wakeup_reads_a_bounded_amount() {
    assert!(READ_BYTES.saturating_mul(MAX_READS) <= HELD_MAX);
}
