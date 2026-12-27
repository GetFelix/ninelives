//! Times and amounts, as people read them.

/// Microseconds in a minute.
pub(crate) const MINUTE: u64 = 60_000_000;

/// A length of time in microseconds, written as a whole number and `s`, `m`,
/// `h` or `d`, such as `90s`.
pub(crate) fn duration(text: &str) -> Option<u64> {
    let unit: u64 = match text.chars().next_back()? {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        _ => return None,
    };
    // The unit is one byte.
    let digits = text.get(..text.len().checked_sub(1)?)?;
    let count: u32 = digits.parse().ok()?;
    u64::from(count).checked_mul(unit)?.checked_mul(1_000_000)
}

/// `micros` in the largest unit that says it exactly: `10 minutes`.
pub(crate) fn span(micros: u64) -> String {
    let seconds = micros.checked_div(1_000_000).unwrap_or_default();
    let units = [
        (86_400, "day"),
        (3_600, "hour"),
        (60, "minute"),
        (1, "second"),
    ];
    for (size, unit) in units {
        let count = seconds.checked_div(size).unwrap_or_default();
        if count > 0 && seconds.is_multiple_of(size) {
            let many = if count == 1 { "" } else { "s" };
            return format!("{count} {unit}{many}");
        }
    }
    "no time".to_owned()
}

/// Cents as `$1,450.00`.
pub(crate) fn money(cents: u64) -> String {
    let (whole, part) = (
        cents.checked_div(100).unwrap_or_default().to_string(),
        cents.checked_rem(100).unwrap_or_default(),
    );
    let mut said = String::from("$");
    for (n, digit) in whole.chars().enumerate() {
        let left = whole.len().saturating_sub(n);
        if n > 0 && left.is_multiple_of(3) {
            said.push(',');
        }
        said.push(digit);
    }
    format!("{said}.{part:02}")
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
    fn times_and_amounts_read_as_people_write_them() {
        assert_eq!(money(0), "$0.00");
        assert_eq!(money(5), "$0.05");
        assert_eq!(money(99_999), "$999.99");
        assert_eq!(money(145_000), "$1,450.00");
        assert_eq!(money(123_456_789), "$1,234,567.89");
        assert_eq!(duration("10m"), Some(10 * MINUTE));
        for bad in ["", "m", "1.5h", "-1s", "10", "10 m", "4294967296s", "3é"] {
            assert_eq!(duration(bad), None, "{bad:?}");
        }
        assert_eq!(span(10 * MINUTE), "10 minutes");
        assert_eq!(span(90_000_000), "90 seconds");
        assert_eq!(span(60 * MINUTE), "1 hour");
        assert_eq!(time(1_798_243_261_500_000), "2026-12-26T00:01:01Z");
        assert_eq!(time(951_782_400_000_000), "2000-02-29T00:00:00Z");
        // No time a broker could give stops it.
        assert!(time(u64::MAX).ends_with('Z'));
    }
}
