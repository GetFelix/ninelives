use super::*;

#[test]
fn every_path_it_must_not_read_is_outside_usr() {
    let paths = refused_paths("/var/lib/ninelives");
    assert!(paths.iter().all(|p| !p.starts_with("/usr")));
    assert!(paths.contains(&"/var/lib/ninelives/children/probe-vm/1".to_owned()));
    assert!(paths.contains(&"/dev/kvm".to_owned()));
}

#[test]
fn any_error_keeps_it_in_and_a_success_does_not() {
    assert!(refused(Err(13)));
    assert!(refused(Err(129)));
    assert!(refused(Err(2)));
    assert!(!refused(Ok(())));
}

#[test]
fn only_the_slots_limit_stopping_the_forks_counts() {
    assert!(pids_held(2, Err(11)));
    // A third went through: the limit did not hold.
    assert!(!pids_held(3, Err(11)));
    // Stopped before the limit, or by something else.
    assert!(!pids_held(0, Err(129)));
    assert!(!pids_held(2, Err(1)));
}
