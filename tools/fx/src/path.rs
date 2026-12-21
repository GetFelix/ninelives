//! Paths in fx's tree, and the felixd streams they name.
//!
//! Until the name service (#11) the mapping is fixed:
//! `/proc/<id>` is workload `<id>`'s output stream, `/stream/<name>` a stream
//! in the workload namespace, `/sys/<name>` stream `sys.<name>` in the system
//! namespace.

use std::fmt;

use crate::at::Target;

/// The longest stream name fx accepts, as Felix's own limit.
const MAX_STREAM_LEN: usize = 255;

/// Which of the two namespaces a stream is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Space {
    /// The workload namespace, such as `default`.
    Workload,
    /// Its system namespace, `<namespace>.sys`, for `sys.*` streams.
    System,
}

/// One stream, by its name and namespace.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct StreamRef {
    pub(crate) space: Space,
    pub(crate) name: String,
}

impl StreamRef {
    /// The stream felixd means by `name`: `sys.*` streams are in the system
    /// namespace, everything else in the workload namespace.
    pub(crate) fn named(name: &str) -> StreamRef {
        let space = if name.starts_with("sys.") {
            Space::System
        } else {
            Space::Workload
        };
        StreamRef {
            space,
            name: name.to_owned(),
        }
    }

    /// The workload whose output stream this is, if it is one.
    pub(crate) fn output_of(&self) -> Option<&str> {
        match self.space {
            Space::Workload => output_of(&self.name),
            Space::System => None,
        }
    }

    /// The workload whose response stream this is, if it is one.
    pub(crate) fn response_of(&self) -> Option<&str> {
        match self.space {
            Space::Workload => response_of(&self.name),
            Space::System => None,
        }
    }
}

impl fmt::Display for StreamRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// A record's place: a stream and an offset on it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct At {
    pub(crate) stream: StreamRef,
    pub(crate) offset: u64,
}

impl fmt::Display for At {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.stream, self.offset)
    }
}

/// Why a path was refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BadPath(pub(crate) &'static str);

impl fmt::Display for BadPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Parses `<path>@<offset>`.
pub(crate) fn parse_at(text: &str) -> Result<At, BadPath> {
    let Some((path, offset)) = text.split_once('@') else {
        return Err(BadPath(
            "give a record as <path>@<offset>, such as /proc/stats@41",
        ));
    };
    if offset.is_empty() || !offset.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BadPath("the offset after @ is a decimal number"));
    }
    let offset = offset
        .parse::<u64>()
        .map_err(|_| BadPath("the offset after @ is too large"))?;
    Ok(At {
        stream: parse_path(path)?,
        offset,
    })
}

/// Parses the workload path `fx at` takes, `/proc/<id>`, to the id.
pub(crate) fn parse_workload(path: &str) -> Result<String, BadPath> {
    let Some(id) = path.strip_prefix("/proc/") else {
        return Err(BadPath(
            "fx at rebuilds a workload's state, so give /proc/<id>",
        ));
    };
    if !valid_id(id) {
        return Err(BadPath(
            "a workload id is 1 to 64 characters of a-z, 0-9 and '-'",
        ));
    }
    Ok(id.to_owned())
}

/// Parses where `fx at` stops: a decimal input offset, or an RFC 3339 time
/// such as `2026-10-24T14:02:00Z` or `2026-10-24T07:02:00.5-07:00`.
pub(crate) fn parse_position(text: &str) -> Result<Target, BadPath> {
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text
            .parse::<u64>()
            .map(Target::Offset)
            .map_err(|_| BadPath("the offset is too large"));
    }
    rfc3339_micros(text).map(Target::Time).ok_or(BadPath(
        "give an input offset, such as 41, or a time in RFC 3339, such as 2026-10-24T14:02:00Z",
    ))
}

/// Microseconds since the Unix epoch for an RFC 3339 time, if `text` is one
/// at or after 1970. Fractions below a microsecond are dropped. Index sums
/// stay below the text's length plus 10; values are checked where they grow.
#[allow(clippy::arithmetic_side_effects)]
fn rfc3339_micros(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    let num = |from: usize, len: usize| -> Option<u64> {
        let digits = b.get(from..from.checked_add(len)?)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(digits).ok()?.parse().ok()
    };
    let sep = |at: usize, c: u8| b.get(at) == Some(&c);
    if !(sep(4, b'-') && sep(7, b'-') && sep(10, b'T') && sep(13, b':') && sep(16, b':')) {
        return None;
    }
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, minute, second) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut at = 19;
    let mut micros = 0u64;
    if sep(at, b'.') {
        let digits = b
            .get(at.checked_add(1)?..)?
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if digits == 0 || digits > 9 {
            return None;
        }
        for i in 0..6 {
            let digit = if i < digits { num(at + 1 + i, 1)? } else { 0 };
            micros = micros.checked_mul(10)?.checked_add(digit)?;
        }
        at = at.checked_add(1)?.checked_add(digits)?;
    }
    let offset_secs: i64 = match b.get(at..)? {
        b"Z" => 0,
        [sign @ (b'+' | b'-'), ..] if b.len() == at + 6 && sep(at + 3, b':') => {
            let (h, m) = (num(at + 1, 2)?, num(at + 4, 2)?);
            if h > 23 || m > 59 {
                return None;
            }
            let secs = i64::try_from(h.checked_mul(3600)?.checked_add(m.checked_mul(60)?)?).ok()?;
            if *sign == b'+' {
                secs
            } else {
                secs.checked_neg()?
            }
        }
        _ => return None,
    };
    let days = days_from_civil(year, month, day)?;
    let local = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    let utc = i64::try_from(local).ok()?.checked_sub(offset_secs)?;
    u64::try_from(utc)
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(micros)
}

fn days_in(year: u64, month: u64) -> u64 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to a date on or after it (Hinnant's algorithm), for
/// a month of 1 to 12.
#[allow(clippy::arithmetic_side_effects)]
fn days_from_civil(year: u64, month: u64, day: u64) -> Option<u64> {
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y / 400;
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153u64.checked_mul(mp)?.checked_add(2)? / 5)
        .checked_add(day)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Parses a path to the one stream it names.
pub(crate) fn parse_path(path: &str) -> Result<StreamRef, BadPath> {
    if let Some(id) = path.strip_prefix("/proc/") {
        if !valid_id(id) {
            return Err(BadPath(
                "a workload id is 1 to 64 characters of a-z, 0-9 and '-'",
            ));
        }
        return Ok(StreamRef {
            space: Space::Workload,
            name: output_stream(id),
        });
    }
    if let Some(name) = path.strip_prefix("/stream/") {
        if name.starts_with("sys.") {
            return Err(BadPath(
                "system streams are under /sys/, such as /sys/specs",
            ));
        }
        if !valid_stream(name) {
            return Err(BadPath(
                "a stream name is 1 to 255 characters of A-Z, a-z, 0-9, '.', '_' and '-'",
            ));
        }
        return Ok(StreamRef {
            space: Space::Workload,
            name: name.to_owned(),
        });
    }
    if let Some(name) = path.strip_prefix("/sys/") {
        let full = format!("sys.{name}");
        if name.is_empty() || !valid_stream(&full) {
            return Err(BadPath(
                "a system stream name is 1 to 251 characters of A-Z, a-z, 0-9, '.', '_' and '-'",
            ));
        }
        return Ok(StreamRef {
            space: Space::System,
            name: full,
        });
    }
    Err(BadPath("a path starts with /proc/, /stream/ or /sys/"))
}

/// felixd's id rule: 1 to 64 bytes of `a-z`, `0-9` and `-`.
pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A stream name fx will ask Felix for.
pub(crate) fn valid_stream(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_STREAM_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The stream workload `id` writes its outputs to, as felixd names it.
pub(crate) fn output_stream(id: &str) -> String {
    format!("wl.{id}.out")
}

/// The stream a workload with several inputs records their merge order on.
pub(crate) fn merge_stream(id: &str) -> String {
    format!("wl.{id}.merge")
}

/// The stream felixd's executor answers a workload's effect requests on,
/// merged in as its last input when its spec binds effects.
pub(crate) fn response_stream(id: &str) -> String {
    format!("wl.{id}.resp")
}

/// The workload whose response stream `stream` is, as felixd's `response_of`.
pub(crate) fn response_of(stream: &str) -> Option<&str> {
    stream
        .strip_prefix("wl.")
        .and_then(|s| s.strip_suffix(".resp"))
        .filter(|id| valid_id(id))
}

/// The workload whose output stream `stream` is, as felixd's `output_of`.
pub(crate) fn output_of(stream: &str) -> Option<&str> {
    stream
        .strip_prefix("wl.")
        .and_then(|s| s.strip_suffix(".out"))
        .filter(|id| valid_id(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::at::Target;

    #[test]
    fn i8_proc_maps_to_the_output_stream_felixd_names() {
        let at = parse_at("/proc/stats@41").unwrap();
        assert_eq!(at.stream, StreamRef::named("wl.stats.out"));
        assert_eq!(at.offset, 41);
        assert_eq!(at.stream.output_of(), Some("stats"));
        assert_eq!(output_of(&output_stream("a-1")), Some("a-1"));
    }

    #[test]
    fn i8_each_kind_of_path_names_one_stream() {
        assert_eq!(
            parse_path("/stream/sensors.temp").unwrap(),
            StreamRef {
                space: Space::Workload,
                name: "sensors.temp".into()
            }
        );
        assert_eq!(
            parse_path("/sys/specs").unwrap(),
            StreamRef {
                space: Space::System,
                name: "sys.specs".into()
            }
        );
        assert_eq!(StreamRef::named("sys.specs").space, Space::System);
        assert_eq!(StreamRef::named("wl.x.out").space, Space::Workload);
    }

    #[test]
    fn i8_refuses_paths_that_do_not_name_exactly_one_stream() {
        for bad in [
            "/proc/stats",
            "/proc/stats@",
            "/proc/stats@-1",
            "/proc/stats@+1",
            "/proc/stats@1@2",
            "/proc/stats@99999999999999999999999",
            "/proc/@1",
            "/proc/Stats@1",
            "/proc/stats/@1",
            "/proc/a.b@1",
            "/stream/@1",
            "/stream/sys.specs@1",
            "/stream/a b@1",
            "/stream/a/b@1",
            "/sys/@1",
            "/sys/a\u{1b}@1",
            "proc/stats@1",
            "/elsewhere/x@1",
            "",
        ] {
            assert!(parse_at(bad).is_err(), "{bad:?} was accepted");
        }
        let long = "a".repeat(65);
        assert!(parse_at(&format!("/proc/{long}@1")).is_err());
        assert!(parse_at(&format!("/proc/{}@1", "a".repeat(64))).is_ok());
        assert!(parse_at(&format!("/stream/{}@1", "a".repeat(256))).is_err());
    }

    #[test]
    fn output_of_needs_a_valid_id() {
        assert_eq!(output_of("wl.Stats.out"), None);
        assert_eq!(output_of("wl..out"), None);
        assert_eq!(output_of("wl.stats.merge"), None);
        assert_eq!(StreamRef::named("sys.wl.x.out").output_of(), None);
    }

    #[test]
    fn fx_at_takes_a_workload_and_an_offset_or_time() {
        assert_eq!(parse_workload("/proc/stats").unwrap(), "stats");
        for bad in ["/stream/in", "/proc/", "/proc/Stats", "/proc/a@1", "stats"] {
            assert!(parse_workload(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_position("41").unwrap(), Target::Offset(41));
        assert_eq!(parse_position("0").unwrap(), Target::Offset(0));
        assert!(parse_position("18446744073709551616").is_err());
        let secs = |s: u64| Target::Time(s * 1_000_000);
        assert_eq!(parse_position("1970-01-01T00:00:00Z").unwrap(), secs(0));
        assert_eq!(
            parse_position("2026-10-24T14:02:00Z").unwrap(),
            secs(1_792_850_520)
        );
        assert_eq!(
            parse_position("2026-10-24T07:02:00-07:00").unwrap(),
            secs(1_792_850_520)
        );
        assert_eq!(
            parse_position("2026-10-24T15:32:00+01:30").unwrap(),
            secs(1_792_850_520)
        );
        assert_eq!(
            parse_position("2024-02-29T23:59:59Z").unwrap(),
            secs(1_709_251_199)
        );
        assert_eq!(
            parse_position("9999-12-31T23:59:59Z").unwrap(),
            secs(253_402_300_799)
        );
        assert_eq!(
            parse_position("1970-01-01T00:00:00.5Z").unwrap(),
            Target::Time(500_000)
        );
        // Below a microsecond is dropped.
        assert_eq!(
            parse_position("1970-01-01T00:00:01.123456789Z").unwrap(),
            Target::Time(1_123_456)
        );
        for bad in [
            "",
            "41x",
            "-1",
            "2026-10-24 14:02:00Z",
            "2026-10-24T14:02:00",
            "2026-10-24T14:02Z",
            "2026-10-24T24:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "1969-12-31T23:59:59Z",
            "1970-01-01T00:00:00+00:01",
            "2026-10-24T14:02:00+0700",
            "2026-10-24T14:02:00.Z",
            "2026-10-24T14:02:00.1234567890Z",
            "2026-10-24T14:02:00Zjunk",
            "２026-10-24T14:02:00Z",
        ] {
            assert!(parse_position(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn response_of_is_the_stream_felixd_answers_requests_on() {
        assert_eq!(response_stream("weather"), "wl.weather.resp");
        assert_eq!(
            StreamRef::named("wl.weather.resp").response_of(),
            Some("weather")
        );
        assert_eq!(response_of("wl.Weather.resp"), None);
        assert_eq!(response_of("wl.weather.out"), None);
        assert_eq!(StreamRef::named("sys.wl.x.resp").response_of(), None);
    }
}
