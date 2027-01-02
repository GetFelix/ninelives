//! JSON pointer validation and RFC 3339 UTC timestamp formatting.

/// Whether `text` is a valid RFC 6901 JSON pointer (`/a/b`).
pub(crate) fn is_pointer(text: &str) -> bool {
    let escapes = text
        .split('~')
        .skip(1)
        .all(|after| after.starts_with('0') || after.starts_with('1'));
    text.starts_with('/') && escapes && !text.chars().any(char::is_control)
}

/// Converts a numeric epoch timestamp (seconds, milliseconds, or microseconds)
/// to microseconds since the Unix epoch.
pub(crate) fn epoch_to_micros(raw: f64) -> Option<u64> {
    if !raw.is_finite() || raw < 0.0 {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let value = raw.trunc() as u64;
    if value >= 100_000_000_000_000 {
        // Already microseconds (>= ~1973 in us).
        Some(value)
    } else if value >= 100_000_000_000 {
        // Milliseconds (>= ~1973 in ms).
        value.checked_mul(1_000)
    } else {
        // Seconds.
        value.checked_mul(1_000_000)
    }
}

/// `micros` since the Unix epoch as RFC 3339 in UTC, to the second.
#[allow(clippy::arithmetic_side_effects)] // No u64 of microseconds comes near a bound.
pub(crate) fn time(micros: u64) -> String {
    let seconds = micros / 1_000_000;
    let (days, of_day) = (seconds / 86_400, seconds % 86_400);
    // Civil date from days, by Howard Hinnant's algorithm.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        of_day / 3_600,
        of_day / 60 % 60,
        of_day % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_pointers_and_formats_timestamps() {
        for good in ["/topic", "/payload", "/a/0", "/a~1b", "/a~0b"] {
            assert!(is_pointer(good), "{good:?}");
        }
        for bad in ["", "topic", "/a~", "/a~2", "/a\n"] {
            assert!(!is_pointer(bad), "{bad:?}");
        }
        assert_eq!(time(1_798_156_800_000_000), "2026-12-25T00:00:00Z");
        assert_eq!(
            epoch_to_micros(1_798_156_800.0),
            Some(1_798_156_800_000_000)
        );
        assert_eq!(
            epoch_to_micros(1_798_156_800_000.0),
            Some(1_798_156_800_000_000)
        );
        assert_eq!(
            epoch_to_micros(1_798_156_800_000_000.0),
            Some(1_798_156_800_000_000)
        );
        assert_eq!(epoch_to_micros(-1.0), None);
        assert_eq!(epoch_to_micros(f64::NAN), None);
    }
}
