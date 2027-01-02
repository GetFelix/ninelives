//! Parsing and formatting helpers for `excursion-budget`.

use serde_json::Value;

/// Whether `text` is a valid RFC 6901 JSON pointer to a field (`/a/b`).
pub(crate) fn is_pointer(text: &str) -> bool {
    let escapes = text
        .split('~')
        .skip(1)
        .all(|after| after.starts_with('0') || after.starts_with('1'));
    text.starts_with('/') && escapes && !text.chars().any(char::is_control)
}

/// Parses a plain finite number (`digits`, optional `-` and `.`), matching
/// `nl_library::rule::number`.
pub(crate) fn number(text: &str) -> Option<f64> {
    let plain = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-'));
    let value: f64 = plain.then(|| text.parse().ok())??;
    value.is_finite().then_some(value)
}

/// Parses a duration such as `90s`, `5m`, `2h`, `1d` into microseconds.
pub(crate) fn duration_micros(text: &str) -> Option<u64> {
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

/// Extracts a non-empty string key from a JSON scalar value.
pub(crate) fn key_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Rounds `value` to 2 decimal places and normalizes `-0.0` to `0.0`.
pub(crate) fn round2(value: f64) -> f64 {
    let rounded = (value * 100.0).round() / 100.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}

/// `micros` in a concise human-readable span, e.g. `24 hours` or `30 minutes`.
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
            let plural = if count == 1 { "" } else { "s" };
            return format!("{count} {unit}{plural}");
        }
    }
    format!("{seconds} seconds")
}

/// `micros` since the Unix epoch as RFC 3339 in UTC, to the second.
#[allow(clippy::arithmetic_side_effects)]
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
