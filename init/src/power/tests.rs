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
