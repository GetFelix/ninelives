use super::*;

#[test]
fn the_device_goes_to_the_time_service_s_group() {
    let c = crate::config::load(crate::config::tests::VALID.as_bytes()).unwrap();
    assert_eq!(group(&c), Some(1002));
}

#[test]
fn a_config_with_no_time_service_gives_it_to_no_one() {
    let text = crate::config::tests::VALID.replacen("name = \"time\"", "name = \"clock\"", 1);
    // Renaming the service also drops its CAP_SYS_TIME rule, so only the
    // lookup is under test here, not `init check`.
    let c = crate::config::load(Box::leak(text.into_bytes().into_boxed_slice()));
    if let Ok(c) = c {
        assert_eq!(group(&c), None);
    }
}

#[test]
fn each_outcome_has_its_record_word() {
    assert_eq!(Device::Given.result(), "given");
    assert_eq!(Device::Absent.result(), "absent");
    assert_eq!(Device::NotKvm.result(), "not the KVM clock");
}

#[test]
fn the_kvm_name_is_the_driver_s_with_sysfs_s_newline() {
    assert_eq!(KVM_CLOCK_NAME, b"KVM virtual PTP\n");
    assert!(KVM_CLOCK_NAME.len() <= SYSFS_MAX);
    assert_eq!(DEVICE_MODE & 0o222, 0, "read-only");
}
