//! Host names, as an address on the web has them.

/// A name may have 253 bytes. Its certificate's file is written beside its place
/// first, as `.<name>.pem.new`, and a file's name ends at 255.
const LONGEST: usize = 246;

/// Whether `name` is a whole host name that a certificate can be for: letters
/// in lower case, digits and hyphens, at least two parts. It holds no slash and
/// no dot of its own, so it is safe as a file's name too. An address in digits
/// isn't one, and neither is a wildcard. A name in other letters is written in
/// its `xn--` form.
pub fn valid(name: &str) -> bool {
    let part = |part: &str| {
        (1..=63).contains(&part.len())
            && !part.starts_with('-')
            && !part.ends_with('-')
            && part
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    };
    let last = name.rsplit('.').next().unwrap_or_default();
    name.len() <= LONGEST
        && name.contains('.')
        && name.split('.').all(part)
        && !last.bytes().all(|b| b.is_ascii_digit())
}

/// The host that a browser's `host` header names, without a port, or `None` if
/// it isn't one.
pub fn asked(header: &str) -> Option<String> {
    let name = match header.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        Some(_) => return None,
        None => header,
    };
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    valid(&name).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_name_is_whole_and_plain() {
        let long = "a".repeat(63);
        for good in [
            "receipts.example.org",
            "a.b",
            "xn--caf-dma.example",
            "1.2.3.example",
            &format!("{long}.org"),
        ] {
            assert!(valid(good), "{good}");
        }
        for bad in [
            "",
            "localhost",
            "*.example.org",
            "Example.org",
            "a..org",
            ".example.org",
            "example.org.",
            "-a.org",
            "a-.org",
            "a_b.org",
            "../x.org",
            "a/b.org",
            "10.0.0.1",
            "café.example",
            "a b.org",
            &format!("{long}a.org"),
            &format!("{}org", "abcdefg.".repeat(40)),
        ] {
            assert!(!valid(bad), "{bad}");
        }
    }

    #[test]
    fn a_header_names_a_host() {
        for good in [
            "example.org",
            "EXAMPLE.org.",
            "example.org:80",
            "example.org:",
        ] {
            assert_eq!(asked(good).as_deref(), Some("example.org"), "{good}");
        }
        for bad in [
            "",
            ":80",
            "[::1]:80",
            "10.0.0.1",
            "example.org:x",
            "example.org\r\n",
            "a@example.org",
        ] {
            assert_eq!(asked(bad), None, "{bad}");
        }
    }
}
