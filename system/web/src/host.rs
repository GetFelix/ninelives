//! RFC 1123 host names for open web addresses.
//!
//! Matches `web/src/host.rs` so admission, `/web/<host>`, `fx web`, and
//! `nl-web` enforce the exact same hostname rules.

/// Maximum length of an open host name. A certificate file is written beside
/// its target as `.<name>.pem.new`, and Linux filenames cap at 255 bytes.
pub const LONGEST_HOST: usize = 246;

/// Returns whether `name` is a valid lowercase RFC 1123 FQDN suitable for a
/// web address and TLS certificate: lowercase ASCII letters, digits, and
/// hyphens, at least two labels, no leading/trailing hyphens per label, TLD
/// not all digits, no wildcards, no slashes, and at most [`LONGEST_HOST`]
/// bytes.
pub fn valid_host(name: &str) -> bool {
    let label_ok = |part: &str| {
        (1..=63).contains(&part.len())
            && !part.starts_with('-')
            && !part.ends_with('-')
            && part
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    };
    let last = name.rsplit('.').next().unwrap_or_default();
    name.len() <= LONGEST_HOST
        && name.contains('.')
        && name.split('.').all(label_ok)
        && !last.bytes().all(|b| b.is_ascii_digit())
}

/// Extracts and normalizes the host name from an HTTP `Host` header value
/// (stripping optional `:port` and trailing `.` and lowercasing), returning
/// `None` if it is not a valid host name.
pub fn asked_host(header: &str) -> Option<String> {
    let name = match header.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        Some(_) => return None,
        None => header,
    };
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    valid_host(&name).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_rfc1123_hosts() {
        let label63 = "a".repeat(63);
        for good in [
            "receipts.example.org",
            "a.b",
            "xn--caf-dma.example",
            "1.2.3.example",
            "openbao.localhost",
            "forgejo.localhost",
            "caddy.localhost",
            "sub.myapp.localhost",
            &format!("{label63}.org"),
        ] {
            assert!(valid_host(good), "expected valid: {good}");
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
            "a b.org",
            &format!("{label63}a.org"),
            &format!("{}org", "abcdefg.".repeat(40)),
        ] {
            assert!(!valid_host(bad), "expected invalid: {bad}");
        }
    }

    #[test]
    fn parses_host_header() {
        assert_eq!(
            asked_host("Receipts.Example.Org:443").as_deref(),
            Some("receipts.example.org")
        );
        assert_eq!(
            asked_host("OpenBao.Localhost:8080").as_deref(),
            Some("openbao.localhost")
        );
        assert_eq!(
            asked_host("forgejo.localhost:8080").as_deref(),
            Some("forgejo.localhost")
        );
        assert_eq!(
            asked_host("receipts.example.org.").as_deref(),
            Some("receipts.example.org")
        );
        assert_eq!(asked_host("localhost:8080"), None);
        assert_eq!(asked_host("10.0.0.1:443"), None);
        assert_eq!(asked_host("bad:port"), None);
    }
}
