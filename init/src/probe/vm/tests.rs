use super::*;

#[test]
fn every_path_it_must_not_read_is_outside_usr() {
    let paths = refused_paths("/var/lib/ninelives");
    assert!(paths.iter().all(|p| !p.starts_with("/usr")));
    assert!(paths.contains(&"/var/lib/ninelives/children/probe-vm/1".to_owned()));
    assert!(paths.contains(&"/dev/kvm".to_owned()));
}

#[test]
fn any_error_keeps_an_open_in_and_a_success_does_not() {
    assert!(refused(Err(13)));
    assert!(refused(Err(2)));
    assert!(!refused(Ok(())));
}

#[test]
fn only_the_filters_own_errno_counts_for_a_call_it_leaves_out() {
    assert!(filtered(Err(129)));
    // `mount` of null pointers with no filter, and a call that needs a
    // capability.
    assert!(!filtered(Err(14)));
    assert!(!filtered(Err(1)));
    assert!(!filtered(Ok(())));
}

#[test]
fn only_the_slots_limit_stopping_the_forks_counts() {
    // The slot's launcher and the probe are two of the four.
    assert_eq!(PIDS_MAX, 4);
    assert!(pids_held(2, Err(11)));
    assert!(!pids_held(1, Err(11)));
    // A third went through: the limit did not hold.
    assert!(!pids_held(3, Err(11)));
    // Stopped before the limit, or by something else.
    assert!(!pids_held(0, Err(129)));
    assert!(!pids_held(2, Err(1)));
}

#[test]
fn refused_writes_covers_scratch_and_slot_cgroup_limits() {
    let slot0 = crate::cgroups::slot(SERVICE, 0);
    let paths = refused_writes(&slot0);
    assert!(paths.contains(&"/tmp/planted".to_owned()));
    assert!(paths.contains(&"/dev/shm/planted".to_owned()));
    for limit in ["memory.max", "cpu.max", "io.max", "pids.max"] {
        assert!(
            paths.contains(&format!(
                "/sys/fs/cgroup/ninelives/system/probe-vm/children/0/{limit}"
            )),
            "{limit}"
        );
    }
}
