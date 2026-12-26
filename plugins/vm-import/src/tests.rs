#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

mod build;
mod conf;
mod disk;
mod export;
mod plan;
mod vma;

/// RFC 1321's own examples, and lengths on both sides of where the padding
/// needs a second block (from coreutils' md5sum).
#[test]
fn md5_is_md5() {
    let hex = |b: &[u8]| -> String {
        crate::md5::md5(b)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    assert_eq!(hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        hex(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"),
        "57edf4a22be3c955ac49da2e2107b67a"
    );
    for (n, sum) in [
        (55, "ef1772b6dff9a122358552954ad0df65"),
        (56, "3b0c8ac703f828b04c6c197006d17218"),
        (64, "014842d480b571495a4a0363793f7367"),
        (12800, "a7a8f7b75f475478cb2656d15455a0f2"),
    ] {
        assert_eq!(hex(&vec![b'a'; n]), sum, "{n}");
    }
}

#[test]
fn text_from_a_backup_cannot_steer_a_terminal() {
    assert_eq!(
        crate::printable("a\u{1b}[2Jb\u{202e}c", 20),
        "a\u{fffd}[2Jb\u{fffd}c"
    );
    assert_eq!(crate::printable("abcdef", 3), "abc…");
    assert_eq!(crate::printable("abc", 3), "abc");
}
