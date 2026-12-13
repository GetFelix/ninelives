use std::time::Duration;

use super::*;

const fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[test]
fn the_interval_is_a_third_of_the_timeout_and_at_most_ten_seconds() {
    assert_eq!(interval(Some(60)), PET_EVERY);
    assert_eq!(interval(Some(30)), PET_EVERY);
    assert_eq!(interval(Some(15)), s(5));
    assert_eq!(
        interval(Some(MIN_TIMEOUT_S)),
        Duration::from_nanos(3_333_333_333)
    );
    assert_eq!(interval(Some(MAX_TIMEOUT_S)), PET_EVERY);
}

#[test]
fn a_tiny_or_unknown_timeout_still_has_a_bounded_interval() {
    assert_eq!(interval(Some(0)), MIN_PET);
    assert_eq!(interval(Some(1)), Duration::from_nanos(333_333_333));
    assert_eq!(interval(None), UNKNOWN_PET);
}

#[test]
fn the_first_pet_is_due_at_once() {
    let schedule = Schedule::new(s(10), s(100));
    assert!(schedule.due(s(100)));
    assert_eq!(schedule.bound(s(100), None), Duration::ZERO);
}

#[test]
fn a_pet_moves_the_next_one_an_interval_on() {
    let mut schedule = Schedule::new(s(10), s(100));
    schedule.petted(s(101));
    assert!(!schedule.due(s(110)));
    assert!(schedule.due(s(111)));
    assert_eq!(schedule.bound(s(104), None), s(7));
}

#[test]
fn a_wait_sleeps_until_its_limit_or_the_next_pet() {
    let mut schedule = Schedule::new(s(10), s(0));
    schedule.petted(s(0));
    assert_eq!(schedule.bound(s(2), Some(s(3))), s(3));
    assert_eq!(schedule.bound(s(2), Some(s(30))), s(8));
    // A pet that is late does not make the wait negative.
    assert_eq!(schedule.bound(s(20), Some(s(30))), Duration::ZERO);
}

#[test]
fn the_open_is_recorded_with_what_it_found() {
    assert_eq!(Opened::Absent.result(), "absent");
    assert_eq!(Opened::Absent.error(), None);
    assert_eq!(Opened::Petting(Ok(60)).result(), "petting");
    assert_eq!(Opened::Petting(Ok(60)).error(), None);
    assert_eq!(
        Opened::Petting(Err(22)).result(),
        "petting at the driver's timeout"
    );
    assert_eq!(Opened::Petting(Err(22)).error(), Some(22));
}

#[test]
fn only_kthreadd_as_pid_2_marks_the_machines_own_init() {
    assert!(is_kthreadd(b"2 (kthreadd) S 0 0 0 0 -1 2129984 0 0"));
    assert!(is_kthreadd(b"2 (kthreadd) I 0 0 0"));
    // A process in a namespace, whatever its name, has a parent.
    assert!(!is_kthreadd(b"2 (kthreadd) S 1 2 2 0 -1"));
    assert!(!is_kthreadd(b"2 (launcher) S 1 2 2 0 -1"));
    assert!(!is_kthreadd(b"3 (kthreadd) S 0 0 0"));
    assert!(!is_kthreadd(b"2 (kthreadd) S 01 0"));
    assert!(!is_kthreadd(b"2 (kthreadd) S 0"));
    assert!(!is_kthreadd(b""));
}

#[test]
fn a_namespace_leaves_the_device_alone_and_says_so() {
    assert_eq!(Opened::Namespace.result(), "not the machine's init");
    assert_eq!(Opened::Namespace.error(), None);
}
