//! Times as clients read them: RFC 3339 in UTC, to the second.

/// `micros` since the Unix epoch, such as `2026-12-25T00:00:00Z`.
pub(crate) fn text(micros: u64) -> String {
    let seconds = micros / 1_000_000;
    let (days, of_day) = (seconds / 86_400, seconds % 86_400);
    let (year, month, day) = civil(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        of_day / 3600,
        of_day / 60 % 60,
        of_day % 60
    )
}

/// The civil date `days` after 1970-01-01, by Howard Hinnant's algorithm. A
/// `u64` of microseconds ends in the year 586524, far below any overflow here.
#[expect(clippy::arithmetic_side_effects)]
fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// Whether `text` is a time in the form [`text`] writes, digit for digit. Two
/// such compare as text the way they do as times. A day that no month has is
/// let through: nothing is computed from one.
pub(crate) fn is_text(text: &str) -> bool {
    const FORM: &[u8; 20] = b"0000-10-30T20:50:50Z";
    let form = text.len() == FORM.len()
        && text.bytes().zip(FORM).all(|(b, form)| match form {
            b'0'..=b'9' => b.is_ascii_digit(),
            _ => b == *form,
        });
    let part = |from: usize, to: usize| {
        text.get(from..to)
            .and_then(|part| part.parse::<u32>().ok())
            .unwrap_or(u32::MAX)
    };
    form && (1..=12).contains(&part(5, 7))
        && (1..=31).contains(&part(8, 10))
        && part(11, 13) < 24
        && part(14, 16) < 60
        && part(17, 19) < 60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_one_way() {
        for (micros, written) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400_000_000, "2000-02-29T00:00:00Z"),
            (1_798_242_245_999_999, "2026-12-25T23:44:05Z"),
        ] {
            assert_eq!(text(micros), written);
            assert!(is_text(written));
        }
        for bad in [
            "",
            "2026-12-25",
            "2026-12-25T00:00:00+00:00",
            "2026-12-25T00:00:00.0Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-12-32T00:00:00Z",
            "2026-12-25T24:00:00Z",
            "2026-12-25t00:00:00z",
        ] {
            assert!(!is_text(bad), "{bad:?}");
        }
    }
}
