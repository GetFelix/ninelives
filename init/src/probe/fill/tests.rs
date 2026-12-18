use super::*;

const Q: u64 = 8 << 20;

#[test]
fn a_refusal_at_the_quota_passes() {
    assert_eq!(fill_problems(Q - 8192, Q, Some(EDQUOT)), 0);
    assert_eq!(fill_problems(Q, Q, Some(EDQUOT)), 0);
    assert_eq!(fill_problems(Q - SLACK, Q, Some(EDQUOT)), 0);
}

#[test]
fn a_refusal_far_short_of_the_quota_fails() {
    assert_eq!(fill_problems(Q - SLACK - 1, Q, Some(EDQUOT)), FILL_SHORT);
    assert_eq!(fill_problems(0, Q, Some(EDQUOT)), FILL_SHORT);
}

#[test]
fn no_refusal_or_one_past_the_quota_fails() {
    assert_eq!(fill_problems(Q + SLACK, Q, None), FILL_OVER);
    assert_eq!(fill_problems(Q + 1, Q, Some(EDQUOT)), FILL_OVER);
}

#[test]
fn the_partition_filling_first_is_not_the_quota() {
    // ENOSPC
    assert_eq!(fill_problems(Q - 8192, Q, Some(28)), FILL_OTHER_ERROR);
    // A write that took nothing and said nothing.
    assert_eq!(fill_problems(Q - 8192, Q, Some(0)), FILL_OTHER_ERROR);
}

#[test]
fn every_later_write_must_be_refused_by_the_quota() {
    assert_eq!(later_problems(&[Err(EDQUOT), Err(EDQUOT)]), 0);
    assert_eq!(later_problems(&[Err(EDQUOT), Ok(4096)]), FILL_LATER);
    assert_eq!(later_problems(&[Err(28)]), FILL_LATER);
}

#[test]
fn edquot_is_linuxs() {
    assert_eq!(EDQUOT, libc::EDQUOT);
}
