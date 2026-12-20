//! Paths in fx's tree, and the felixd streams they name.
//!
//! Until the name service (#11) the mapping is fixed:
//! `/proc/<id>` is workload `<id>`'s output stream, `/stream/<name>` a stream
//! in the workload namespace, `/sys/<name>` stream `sys.<name>` in the system
//! namespace.

use std::fmt;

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
