#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::testutil::{frame, ip, lease_options};
use crate::wire::Reason;

#[test]
fn an_ack_that_passes_the_bounds_is_answered_with_its_reply() {
    let f = frame(5, "10.0.2.15", &lease_options(5));
    let a = ipc::decode_answer(&answer(&ipc::encode_frame(&f).unwrap()).unwrap()).unwrap();
    let Answer::Reply(r) = a else { panic!("{a:?}") };
    assert_eq!(r.yiaddr, ip("10.0.2.15"));
}

#[test]
fn an_offer_outside_the_bounds_is_ignored_with_the_bound_it_failed() {
    let f = frame(5, "127.0.0.9", &lease_options(2));
    let a = ipc::decode_answer(&answer(&ipc::encode_frame(&f).unwrap()).unwrap()).unwrap();
    assert_eq!(a, Answer::Ignored(Reason::Address));
}

#[test]
fn a_nak_has_no_lease_to_check() {
    let f = frame(5, "0.0.0.0", &[(53, vec![6]), (54, vec![10, 0, 2, 2])]);
    let a = ipc::decode_answer(&answer(&ipc::encode_frame(&f).unwrap()).unwrap()).unwrap();
    assert!(matches!(a, Answer::Reply(r) if r.kind == Kind::Nak));
}

#[test]
fn garbage_is_ignored_and_a_malformed_message_refused() {
    let a = ipc::decode_answer(&answer(&ipc::encode_frame(&[1, 2, 3]).unwrap()).unwrap()).unwrap();
    assert_eq!(a, Answer::Ignored(Reason::Short));
    assert!(answer(&[9, 9]).is_err());
}
