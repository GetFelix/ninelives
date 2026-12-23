use super::*;
use crate::testutil::{BOOT, NOW, OTHER_BOOT, boot, request, rid};

fn me() -> Me {
    Me {
        machine: "core-2".into(),
        boot: boot(BOOT),
    }
}

fn yes(n: u8) -> Answer {
    Answer {
        request: rid(n),
        accepted: true,
    }
}

#[test]
fn a_request_that_passes_every_check_acts() {
    assert_eq!(
        decide(&me(), &request(1), Some(&yes(1)), false, NOW),
        Ok(())
    );
}

#[test]
fn each_check_alone_stops_it() {
    let mut other_machine = request(1);
    other_machine.machine = "core-3".into();
    assert_eq!(
        decide(&me(), &other_machine, Some(&yes(1)), false, NOW),
        Err(Skip::OtherMachine)
    );
    let mut other_boot = request(1);
    other_boot.boot = boot(OTHER_BOOT);
    assert_eq!(
        decide(&me(), &other_boot, Some(&yes(1)), false, NOW),
        Err(Skip::OtherBoot)
    );
    assert_eq!(
        decide(&me(), &request(1), None, false, NOW),
        Err(Skip::NoAnswer)
    );
    assert_eq!(
        decide(&me(), &request(1), Some(&yes(2)), false, NOW),
        Err(Skip::NoAnswer),
        "an answer for another request"
    );
    let no = Answer {
        request: rid(1),
        accepted: false,
    };
    assert_eq!(
        decide(&me(), &request(1), Some(&no), false, NOW),
        Err(Skip::Refused)
    );
    assert_eq!(
        decide(&me(), &request(1), Some(&yes(1)), true, NOW),
        Err(Skip::AlreadyActed)
    );
}

#[test]
fn the_deadline_is_inclusive_and_at_most_900_s_ahead() {
    let mut r = request(1);
    r.deadline = NOW;
    assert_eq!(decide(&me(), &r, Some(&yes(1)), false, NOW), Ok(()));
    assert_eq!(
        decide(&me(), &r, Some(&yes(1)), false, NOW + 1),
        Err(Skip::PastDeadline)
    );
    r.deadline = NOW + MAX_AHEAD_S;
    assert_eq!(decide(&me(), &r, Some(&yes(1)), false, NOW), Ok(()));
    r.deadline = NOW + MAX_AHEAD_S + 1;
    assert_eq!(
        decide(&me(), &r, Some(&yes(1)), false, NOW),
        Err(Skip::TooFarAhead)
    );
}

#[test]
fn the_first_failing_check_names_the_reason() {
    let mut r = request(1);
    r.machine = "core-3".into();
    r.boot = boot(OTHER_BOOT);
    r.deadline = 0;
    assert_eq!(decide(&me(), &r, None, true, NOW), Err(Skip::OtherMachine));
}
