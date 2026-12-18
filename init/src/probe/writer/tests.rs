use super::*;

#[test]
fn the_block_is_one_page_of_numbered_lines() {
    let b = block();
    assert_eq!(b.len(), BLOCK);
    assert!(b.starts_with(b"probe-writer block line 00 ."));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), BLOCK / 64);
    let last = b.get(BLOCK - 64..).unwrap_or_default();
    assert!(last.starts_with(b"probe-writer block line 63 ."));
    assert_eq!(block(), b, "the same every time");
}
