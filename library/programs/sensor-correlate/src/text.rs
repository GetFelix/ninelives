//! Parsing and formatting helpers for `sensor-correlate`.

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

/// Extracts a non-empty string key from a JSON scalar value.
pub(crate) fn key_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Extracts a comparable scalar text representation for a guard field.
pub(crate) fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Checks whether a JSON guard value matches the configured `guard-value` string,
/// handling both exact text matches (`"closed"`, `"false"`) and numeric equality (`0.0 == "0"`).
pub(crate) fn guard_matches(value: &Value, expected: &str) -> bool {
    match value {
        Value::String(s) => s == expected,
        Value::Bool(b) => b.to_string() == expected,
        Value::Number(n) => {
            if n.to_string() == expected {
                return true;
            }
            match (n.as_f64(), expected.parse::<f64>().ok()) {
                (Some(a), Some(b)) => a.is_finite() && b.is_finite() && a == b,
                _ => false,
            }
        }
        _ => false,
    }
}

/// Rounds `value` to 3 decimal places and normalizes `-0.0` to `0.0`.
pub(crate) fn round3(value: f64) -> f64 {
    let rounded = (value * 1_000.0).round() / 1_000.0;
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
