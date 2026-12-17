use super::{
    Target, attach_refused, mem_refused, name, self_mem_refused, traceme_byte, traceme_report,
    vm_read_refused,
};

#[test]
fn only_eperm_is_a_refused_attach() {
    assert!(attach_refused(Err(1)));
    assert!(!attach_refused(Ok(())));
    // EKEYREJECTED is a filter's answer, and this probe runs under none.
    assert!(!attach_refused(Err(129)));
    assert!(!attach_refused(Err(3)));
}

#[test]
fn a_compiled_out_or_refused_read_passes() {
    assert!(vm_read_refused(Err(38)));
    assert!(vm_read_refused(Err(1)));
    assert!(!vm_read_refused(Ok(8)));
    assert!(!vm_read_refused(Err(14)));
}

#[test]
fn pid_1s_mem_may_be_hidden_but_the_siblings_must_be_refused() {
    assert!(mem_refused(Target::Sibling, Err(13)));
    assert!(mem_refused(Target::Sibling, Err(1)));
    // hidepid hides PID 1, never its own uid's processes.
    assert!(!mem_refused(Target::Sibling, Err(2)));
    assert!(mem_refused(Target::Init, Err(2)));
    assert!(!mem_refused(Target::Sibling, Ok(())));
    assert!(!mem_refused(Target::Init, Ok(())));
}

#[test]
fn the_self_write_must_be_refused_by_landlock_or_the_kernel() {
    assert!(self_mem_refused(Err(13)));
    assert!(self_mem_refused(Err(5)));
    assert!(!self_mem_refused(Ok(())));
    assert!(!self_mem_refused(Err(2)));
}

#[test]
fn the_siblings_report_round_trips() {
    assert_eq!(traceme_report(&[traceme_byte(Err(1))]), Some(true));
    assert_eq!(traceme_report(&[traceme_byte(Ok(()))]), Some(false));
    assert_eq!(traceme_report(&[traceme_byte(Err(16))]), Some(false));
    assert_eq!(traceme_report(&[]), None);
    assert_eq!(traceme_report(b"00"), None);
}

#[test]
fn targets_are_named() {
    assert_eq!(name(Target::Sibling, 42), "its sibling 42");
    assert_eq!(name(Target::Init, 1), "PID 1");
}
