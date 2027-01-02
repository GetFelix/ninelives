//! Duration parsing, JSON pointer validation, and RFC 3339 formatting.

/// Whether `text` is a valid RFC 6901 JSON pointer (`/a/b`).
pub(crate) fn is_pointer(text: &str) -> bool {
    let escapes = text
        .split('~')
        .skip(1)
        .all(|after| after.starts_with('0') || after.starts_with('1'));
    text.starts_with('/') && escapes && !text.chars().any(char::is_control)
}

/// Parses a duration such as `90s`, `2m`, `1h`, or `1d` into microseconds.
pub(crate) fn duration(text: &str) -> Option<u64> {
    let unit = text.chars().next_back()?;
    let each: u64 = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        _ => return None,
    };
    let digits = text.strip_suffix(unit)?;
    let plain = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    let count: u32 = plain.then(|| digits.parse().ok())??;
    u64::from(count).checked_mul(each)?.checked_mul(1_000_000)
}

/// Formats microseconds as human-readable duration (`2 minutes`, `90 seconds`).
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
            let suffix = if count == 1 { "" } else { "s" };
            return format!("{count} {unit}{suffix}");
        }
    }
    if seconds == 0 {
        "0 seconds".to_owned()
    } else {
        format!("{seconds} seconds")
    }
}

/// `micros` since the Unix epoch as RFC 3339 in UTC, to the second.
#[allow(clippy::arithmetic_side_effects)] // No u64 of microseconds comes near a bound.
pub(crate) fn time(micros: u64) -> String {
    let seconds = micros / 1_000_000;
    let (days, of_day) = (seconds / 86_400, seconds % 86_400);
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
