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

#[test]
fn the_first_part_is_not_paced_and_the_rest_is() {
    assert_eq!(pause(64 << 10), None);
    assert_eq!(pause(FAST_MIB << 20), None);
    assert_eq!(pause((FAST_MIB << 20) + 1), Some(PAUSE));
    assert_eq!(pause(48 << 20), Some(PAUSE));
}

#[test]
fn the_paced_part_alone_is_twice_what_one_output_file_holds() {
    // The test image asks for 48 MiB, and a file is renamed at 16 MiB.
    let paced = 48 - FAST_MIB;
    assert!(paced >= 2 * 16);
    let writes = (paced << 20) / (LINE * LINES_PER_WRITE) as u64;
    assert_eq!(
        PAUSE * u32::try_from(writes).unwrap(),
        Duration::from_millis(2048)
    );
}
