use super::*;

#[test]
fn a_refusal_counts_only_from_the_filter() {
    assert!(!wrong(Want::Refused, Err(REFUSED)));
    // EPERM is the kernel's own answer, so the filter did not refuse it.
    assert!(wrong(Want::Refused, Err(1)));
    assert!(wrong(Want::Refused, Ok(())));
}

#[test]
fn a_call_on_itself_must_work() {
    assert!(!wrong(Want::Done, Ok(())));
    assert!(wrong(Want::Done, Err(REFUSED)));
    assert!(wrong(Want::Done, Err(1)));
}

#[test]
fn the_errno_is_the_filters_deny() {
    assert_eq!(
        u32::try_from(REFUSED).unwrap(),
        crate::own_filter::DENY & 0xffff
    );
}

#[test]
fn each_ending_reads_plainly() {
    assert_eq!(said(Ok(())), "done");
    assert_eq!(said(Err(REFUSED)), "refused (EKEYREJECTED)");
    assert_eq!(said(Err(1)), "failed with errno 1");
}
