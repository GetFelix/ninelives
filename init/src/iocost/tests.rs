use super::*;

#[test]
fn the_line_names_the_disk_and_only_turns_the_controller_on() {
    assert_eq!(qos_line(b"8:0\n").as_deref(), Some("8:0 enable=1"));
    assert_eq!(qos_line(b"259:0").as_deref(), Some("259:0 enable=1"));
    assert_eq!(qos_line(b"252:16\n").as_deref(), Some("252:16 enable=1"));
}

#[test]
fn anything_but_a_device_number_writes_nothing() {
    for bad in [
        &b""[..],
        b"\n",
        b"8",
        b"8:",
        b":0",
        b"8:0:1",
        b" 8:0",
        b"8:0 enable=0",
        b"-8:0",
        b"8:0\n\n",
        b"99999999999:0",
        b"\xff:0",
    ] {
        assert_eq!(qos_line(bad), None, "{bad:?}");
    }
}

#[test]
fn the_record_says_what_happened() {
    assert_eq!(Enabled::On.result(), "enabled");
    assert_eq!(Enabled::Namespace.result(), "not the machine's init");
}
