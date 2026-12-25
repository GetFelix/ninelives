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
    r.sent(1);
    assert!(!r.noted().unwrap().contains(&1));
}
