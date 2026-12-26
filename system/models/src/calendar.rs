//! When a day, a week and a month begin, some way from UTC.
//!
//! A module has no list of time zones, and one that it carried would age
//! inside it. So the setting is the distance from UTC, and midnight moves by an
//! hour where clocks do.

const DAY: i64 = 86_400;
const MICROS: i64 = 1_000_000;

/// The distance from UTC in seconds, east of it above zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Zone(i64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Period {
    Day,
    /// From Monday.
    Week,
    Month,
}

impl Zone {
    /// `UTC`, `+01:00` or `-08:00`, as far as places on Earth go.
    pub fn read(text: &str) -> Option<Zone> {
        let text = text.trim();
        if text == "UTC" {
            return Some(Zone(0));
        }
        let (sign, rest) = match text.split_at_checked(1)? {
            ("+", rest) => (1i64, rest),
            ("-", rest) => (-1i64, rest),
            _ => return None,
        };
        let (hours, minutes) = rest.split_once(':')?;
        let number = |text: &str| -> Option<i64> {
            let two = text.len() == 2 && text.bytes().all(|b| b.is_ascii_digit());
            two.then(|| text.parse().ok())?
        };
        let (hours, minutes) = (number(hours)?, number(minutes)?);
        let all = hours.checked_mul(60)?.checked_add(minutes)?;
        if minutes > 59 || all > 14 * 60 {
            return None;
        }
        Some(Zone(sign.checked_mul(all)?.checked_mul(60)?))
    }

    /// The day that `micros` is in, counted from the first of January 1970.
    pub fn day(self, micros: u64) -> i64 {
        let seconds = i64::try_from(micros).unwrap_or(i64::MAX).div_euclid(MICROS);
        seconds.saturating_add(self.0).div_euclid(DAY)
    }

    /// The moment that a day begins, in microseconds.
    pub fn begins(self, day: i64) -> u64 {
        let seconds = day.saturating_mul(DAY).saturating_sub(self.0);
        u64::try_from(seconds.saturating_mul(MICROS)).unwrap_or(0)
    }
}

impl Period {
    pub fn word(self) -> &'static str {
        match self {
            Period::Day => "day",
            Period::Week => "week",
            Period::Month => "month",
        }
    }

    /// The first day of the period that `day` is in.
    pub fn first(self, day: i64) -> i64 {
        match self {
            Period::Day => day,
            // The first of January 1970 was a Thursday.
            Period::Week => day.saturating_sub(day.saturating_add(3).rem_euclid(7)),
            Period::Month => {
                let (_, _, of_month) = date(day);
                day.saturating_sub(of_month).saturating_add(1)
            }
        }
    }

    /// The first day of the one after it.
    pub fn next(self, day: i64) -> i64 {
        let first = self.first(day);
        match self {
            Period::Day => first.saturating_add(1),
            Period::Week => first.saturating_add(7),
            // 31 days on is always in the next month, whatever its length.
            Period::Month => self.first(first.saturating_add(31)),
        }
    }
}

/// Year, month and day of the month (Howard Hinnant's `civil_from_days`).
#[allow(clippy::arithmetic_side_effects)] // Of a day that fits in 2^45.
fn date(day: i64) -> (i64, i64, i64) {
    let z = day.clamp(-(1 << 45), 1 << 45) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, doy - (153 * mp + 2) / 5 + 1)
}

/// `2026-12-25`.
pub fn shown(day: i64) -> String {
    let (year, month, day) = date(day);
    format!("{year:04}-{month:02}-{day:02}")
}
