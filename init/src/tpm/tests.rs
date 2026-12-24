use super::*;

#[test]
fn a_device_number_is_major_colon_minor_and_a_newline() {
    assert_eq!(parse_device_number(b"253:65536\n"), Some((253, 65536)));
    assert_eq!(parse_device_number(b"10:224\n"), Some((10, 224)));
}

#[test]
fn anything_else_is_not_a_device_number() {
    for bad in [
        &b"253:0"[..],
        b"253\n",
        b":0\n",
        b"253:\n",
        b"+1:0\n",
        b"1:-0\n",
        b"1: 0\n",
        b"1:0\n\n",
        b"4294967296:0\n",
        b"\xff:0\n",
        b"",
    ] {
        assert_eq!(parse_device_number(bad), None, "{bad:?}");
    }
}

#[test]
fn a_log_is_copied_whole_up_to_the_joins_bound() {
    assert!(fits(0));
    assert!(fits(MAX_EVENT_LOG));
    assert!(!fits(MAX_EVENT_LOG.saturating_add(1)));
}

#[test]
fn a_config_without_a_join_has_no_holder() {
    let c = crate::config::load(include_bytes!("../../../images/init.toml")).unwrap();
    assert!(c.services.iter().all(|s| !s.first_boot));
    assert_eq!(holder(&c), None);
}

#[test]
fn results_read_as_the_records_say_them() {
    assert_eq!(Device::Given.result(), "given");
    assert_eq!(Device::Absent.result(), "absent");
    assert_eq!(Log::Copied.result(), "copied");
    assert_eq!(Log::Absent.result(), "absent");
    assert_eq!(Log::TooLong.result(), "too long");
}
