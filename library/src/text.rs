//! What the words and names of an entry may be. A client shows them to a
//! person beside its own, so they cannot pass for more than text.

/// 1 to `most` of `a-z`, `0-9` and `-`: a publisher, an entry, a program, a
/// name, a setting, a felixd view.
pub(crate) fn is_id(text: &str, most: usize) -> bool {
    (1..=most).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Why `text` may not be shown as one line of plain text, up to `most`
/// characters.
pub(crate) fn line_problem(text: &str, most: usize) -> Option<String> {
    let count = text.chars().count();
    if text.trim().is_empty() {
        return Some("is empty".to_owned());
    }
    if text.trim() != text {
        return Some("starts or ends with a space".to_owned());
    }
    if count > most {
        return Some(format!("is {count} characters, over {most}"));
    }
    if let Some(c) = text.chars().find(|c| hides(*c)) {
        return Some(format!(
            "holds U+{:04X}, which does not show as text",
            u32::from(c)
        ));
    }
    if let Some(c) = text.chars().find(|c| matches!(c, '<' | '>' | '`')) {
        return Some(format!("holds {c}, and markup is not shown"));
    }
    if text.contains("://") || text.contains("](") {
        return Some("holds a link".to_owned());
    }
    None
}

/// A control character, or one that reorders, joins or hides the text around
/// it, so what a person reads is not what is there.
fn hides(c: char) -> bool {
    c.is_control()
        || matches!(
            u32::from(c),
            0x00AD
                | 0x061C
                | 0x115F..=0x1160
                | 0x17B4..=0x17B5
                | 0x180B..=0x180F
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF0..=0xFFFB
                | 0xE0000..=0xE0FFF
        )
}

/// The seconds in `90s`, `5m`, `2h` or `1d`, as the stream workloads read
/// them (felixd's `stream-kit`).
pub(crate) fn seconds(text: &str) -> Option<u64> {
    let unit = text.chars().next_back()?;
    let each: u64 = match unit {
        's' => 1,
        'm' => 60,
        'h' => 60 * 60,
        'd' => 24 * 60 * 60,
        _ => return None,
    };
    let digits = text.strip_suffix(unit)?;
    let plain = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    let count: u32 = plain.then(|| digits.parse().ok())??;
    u64::from(count).checked_mul(each)
}

/// Whether `text` is a JSON pointer to a field: `/a/b`, `~` written `~0` and
/// `/` within a name `~1`.
pub(crate) fn is_pointer(text: &str) -> bool {
    let escapes = text
        .split('~')
        .skip(1)
        .all(|after| after.starts_with('0') || after.starts_with('1'));
    text.starts_with('/') && escapes && !text.chars().any(char::is_control)
}

/// `bytes` as lower case hex digits.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_what_it_looks_like() {
        assert_eq!(line_problem("Threshold alert, 40 °C", 40), None);
        for bad in [
            "",
            "   ",
            " a",
            "a\nb",
            "a\u{202e}b",
            "a\u{200b}b",
            "<b>a</b>",
            "`a`",
            "see https://example.com",
            "[a](b)",
            "abcdef",
        ] {
            assert!(line_problem(bad, 5).is_some(), "{bad:?}");
        }
    }

    #[test]
    fn a_length_of_time_is_a_whole_number_and_a_unit() {
        assert_eq!(seconds("90s"), Some(90));
        assert_eq!(seconds("1d"), Some(86_400));
        assert_eq!(seconds("4294967295d"), Some(4_294_967_295 * 86_400));
        for bad in [
            "",
            "s",
            "5",
            "+5s",
            "-5s",
            "1.5h",
            "5 m",
            "5w",
            "4294967296s",
            "5é",
        ] {
            assert_eq!(seconds(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_field_is_a_json_pointer() {
        for good in ["/temp", "/a/0", "/", "/a~1b", "/a~0b"] {
            assert!(is_pointer(good), "{good:?}");
        }
        for bad in ["", "temp", "/a~", "/a~2", "/a\n"] {
            assert!(!is_pointer(bad), "{bad:?}");
        }
    }
}
