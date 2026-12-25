#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use super::*;

#[test]
fn a_new_map_is_not_trusted() {
    let mut r = Regions::new();
    r.note(0, 1);
    assert!(!r.trusted());
    assert_eq!(r.noted(), None);
    r.equal();
    assert!(r.trusted());
    assert!(r.noted().unwrap().is_empty());
}

#[test]
fn writes_note_every_region_they_touch() {
    let mut r = Regions::new();
    r.equal();
    r.note(REGION - 1, 2);
    r.note(5 * REGION, REGION);
    r.note(9 * REGION, 0);
    r.note(u64::MAX - 1, 10);
    let want = BTreeSet::from([0, 1, 5, u64::MAX / REGION]);
    assert_eq!(r.noted(), Some(&want));
    assert!(!r.clear_of(REGION, 1));
    assert!(r.clear_of(2 * REGION, REGION));
}

#[test]
fn what_the_peer_answered_comes_back_if_it_fails_before_a_flush() {
    let mut r = Regions::new();
    r.equal();
    r.note(0, 1);
    r.sent(0);
    r.answered(3 * REGION, 1);
    assert!(r.noted().unwrap().is_empty());
    // The peer lost power before it flushed: both are owed again.
    r.peer_failed();
    assert_eq!(r.noted(), Some(&BTreeSet::from([0, 3])));
    // Sent and flushed: gone for good.
    r.sent(0);
    r.sent(3);
    r.flushed();
    r.peer_failed();
    assert!(r.noted().unwrap().is_empty());
}
