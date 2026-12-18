use super::*;

#[test]
fn each_line_is_numbered_and_ends_the_same_length() {
    let first = line(0);
    let later = line(123_456);
    assert_eq!(first.len(), LINE);
    assert_eq!(first.last(), Some(&b'\n'));
    assert!(first.starts_with(b"probe-flood 00000000000000000000 ."));
    assert!(later.starts_with(b"probe-flood 00000000000000123456 ."));
    assert_eq!(later.iter().filter(|b| **b == b'\n').count(), 1);
}

#[test]
fn the_largest_number_still_fits() {
    let last = line(u64::MAX);
    assert!(last.starts_with(b"probe-flood 18446744073709551615 "));
    assert_eq!(last.last(), Some(&b'\n'));
}

#[test]
fn one_write_is_64_kib_of_whole_lines() {
    assert_eq!((LINE * LINES_PER_WRITE) % LINE, 0);
    assert_eq!(LINE * LINES_PER_WRITE, 64 << 10);
}

#[test]
fn writing_all_passes_and_less_fails() {
    assert_eq!(flood_problems(8 << 20, 8 << 20), 0);
    assert_eq!(flood_problems((8 << 20) - 1, 8 << 20), FLOOD_WRITE);
    assert_eq!(flood_problems(0, 8 << 20), FLOOD_WRITE);
}
