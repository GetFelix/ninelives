// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use super::*;

const EV_SYN: u16 = 0x00;
const KEY_SLEEP: u16 = 142;

/// One record of `size` bytes: a time that is all ones (so it never looks
/// like a field), then type, code and value.
fn event(size: usize, kind: u16, code: u16, value: i32) -> Vec<u8> {
    let mut r = vec![0xff; size - TAIL];
    r.extend_from_slice(&kind.to_ne_bytes());
    r.extend_from_slice(&code.to_ne_bytes());
    r.extend_from_slice(&value.to_ne_bytes());
    r
}

fn press(size: usize) -> Vec<u8> {
    event(size, EV_KEY, KEY_POWER, 1)
}

#[test]
fn the_bitmap_constants_match_the_kernel() {
    // KEY_MAX is 0x2ff.
    assert_eq!(KEY_BITS_LEN, 0x2ff / 8 + 1);
    assert_eq!(
        KEY_POWER_BYTE * 8 + KEY_POWER_MASK.trailing_zeros() as usize,
        usize::from(KEY_POWER)
    );
}

#[test]
fn a_device_reports_key_power_only_with_its_bit() {
    let mut bits = [0u8; KEY_BITS_LEN];
    assert!(!reports_key_power(&bits));
    bits[KEY_POWER_BYTE] = !KEY_POWER_MASK;
    bits[KEY_POWER_BYTE - 1] = 0xff;
    bits[KEY_POWER_BYTE + 1] = 0xff;
    assert!(
        !reports_key_power(&bits),
        "neighbouring keys are not the button"
    );
    bits[KEY_POWER_BYTE] = KEY_POWER_MASK;
    assert!(reports_key_power(&bits));
}

#[test]
fn a_press_counts_on_both_time_sizes() {
    for size in [16, 24] {
        assert_eq!(presses(&press(size), size), 1, "record size {size}");
    }
}

#[test]
fn the_acpi_buttons_burst_is_one_press() {
    // What the ACPI button sends: press, sync, release, sync.
    let size = 24;
    let mut buf = press(size);
    buf.extend(event(size, EV_SYN, 0, 0));
    buf.extend(event(size, EV_KEY, KEY_POWER, 0));
    buf.extend(event(size, EV_SYN, 0, 0));
    assert_eq!(presses(&buf, size), 1);
}

#[test]
fn releases_repeats_and_other_keys_do_not_count() {
    let size = 24;
    for (kind, code, value) in [
        (EV_KEY, KEY_POWER, 0),
        (EV_KEY, KEY_POWER, 2),
        (EV_KEY, KEY_POWER, -1),
        (EV_KEY, KEY_SLEEP, 1),
        (EV_SYN, KEY_POWER, 1),
        (0x04, KEY_POWER, 1),
    ] {
        assert_eq!(
            presses(&event(size, kind, code, value), size),
            0,
            "{kind} {code} {value}"
        );
    }
}

#[test]
fn short_and_malformed_reads_count_nothing_extra() {
    let size = 24;
    assert_eq!(presses(&[], size), 0);
    let one = press(size);
    assert_eq!(presses(&one[..size - 1], size), 0, "a short record");
    let mut buf = press(size);
    buf.extend_from_slice(&one[..10]);
    assert_eq!(presses(&buf, size), 1, "a trailing partial record");
    // A record size too small for the fields reads nothing.
    for bad in [0, 1, TAIL - 1] {
        assert_eq!(presses(&one, bad), 0, "record size {bad}");
    }
}

#[test]
fn several_presses_in_one_read_all_count() {
    let size = 16;
    let buf: Vec<u8> = (0..5).flat_map(|_| press(size)).collect();
    assert_eq!(presses(&buf, size), 5);
}

fn id(bus: u16) -> [u8; INPUT_ID_LEN] {
    let mut id = [0u8; INPUT_ID_LEN];
    id[..2].copy_from_slice(&bus.to_ne_bytes());
    // Vendor, product and version do not matter.
    id[2..].copy_from_slice(&[0xff; 6]);
    id
}

#[test]
fn only_a_host_bus_device_with_key_power_is_the_button() {
    const BUS_USB: u16 = 0x03;
    const BUS_I8042: u16 = 0x11;
    const BUS_VIRTUAL: u16 = 0x06;
    let mut power = [0u8; KEY_BITS_LEN];
    power[KEY_POWER_BYTE] = KEY_POWER_MASK;
    let none = [0u8; KEY_BITS_LEN];
    assert!(is_power_button(&id(BUS_HOST), &power));
    assert!(
        !is_power_button(&id(BUS_HOST), &none),
        "a host device without the key"
    );
    for bus in [BUS_USB, BUS_I8042, BUS_VIRTUAL, 0] {
        assert!(
            !is_power_button(&id(bus), &power),
            "a keyboard on bus {bus:#x}"
        );
    }
}

#[test]
fn event_devices_are_numbered_in_the_kernels_order() {
    assert_eq!(event_number(b"event0"), Some(0));
    assert_eq!(event_number(b"event10"), Some(10));
    let mut names: Vec<&[u8]> = vec![b"event10", b"event2", b"event1"];
    names.sort_by_key(|n| event_number(n));
    assert_eq!(names, [b"event1".as_slice(), b"event2", b"event10"]);
    for bad in [
        &b"event"[..],
        b"mouse0",
        b"event-1",
        b"event1a",
        b"js0",
        b"event99999999999",
        b"by-path",
    ] {
        assert_eq!(
            event_number(bad),
            None,
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn a_wakeup_with_nothing_ready_asks_for_nothing() {
    assert_eq!(wakeup(&[]), Wakeup::default());
    assert_eq!(wakeup(&[Read::Idle, Read::Presses(0)]), Wakeup::default());
}

#[test]
fn any_press_in_a_wakeup_asks_once() {
    let w = wakeup(&[Read::Idle, Read::Presses(2), Read::Presses(1)]);
    assert_eq!(
        w,
        Wakeup {
            pressed: true,
            lost: vec![]
        }
    );
}

#[test]
fn a_lost_device_is_dropped_by_index_and_its_presses_still_count() {
    let w = wakeup(&[
        Read::Presses(0),
        Read::Lost {
            presses: 1,
            errno: 19,
        },
        Read::Idle,
        Read::Lost {
            presses: 0,
            errno: 5,
        },
    ]);
    assert_eq!(
        w,
        Wakeup {
            pressed: true,
            lost: vec![(1, 19), (3, 5)]
        }
    );
    let w = wakeup(&[Read::Lost {
        presses: 0,
        errno: 19,
    }]);
    assert!(!w.pressed);
}
