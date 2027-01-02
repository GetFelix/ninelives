//! Parsing and formatting helpers for `machine-state`.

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

/// Parses a duration such as `0s`, `10s`, `5m`, `2h`, `1d` into microseconds.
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

/// Rounds `value` to `decimals` places and normalizes `-0.0` to `0.0`.
pub(crate) fn round_to(value: f64, decimals: u8) -> f64 {
    let factor = match decimals {
        0 => 1.0,
        1 => 10.0,
        2 => 100.0,
        3 => 1_000.0,
        _ => 10_000.0,
    };
    let rounded = (value * factor).round() / factor;
    if rounded == 0.0 { 0.0 } else { rounded }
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
