//! How often data should reach a workload's inputs, and whether it does.
//!
//! What is expected is a label of the workload's spec, `expect.<n>=30s` for
//! its `n`-th input, counted from 1 as [`cluster::Standing`] lists them. A
//! person sets it, felixd carries it and nothing acts on it. An input without
//! one may be silent for as long as it likes.
//!
//! [`cluster::Standing`]: crate::cluster::Standing

use std::collections::BTreeMap;
use std::fmt;

use felixd_core::labels::Labels;
use felixd_core::names;
use felixd_core::spec::WorkloadSpec;

use crate::cluster;
use crate::walk::{Log, ReadError};

/// A label's key is this and the input's number.
const LABEL: &str = "expect.";
const DAY: u64 = 86_400;
/// The longest time that can be expected between records.
const MOST: u64 = 30 * DAY;
/// The least that a record may be late by, for the way it takes and the time
/// between two looks.
const SLACK: u64 = 10;

/// At least one record in this time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pace(u64);

impl Pace {
    /// One record in `seconds`, from a second to 30 days.
    pub fn of(seconds: u64) -> Option<Pace> {
        (1..=MOST).contains(&seconds).then_some(Pace(seconds))
    }

    /// `30s`, `5m`, `2h` or `1d`.
    pub fn read(text: &str) -> Result<Pace, String> {
        let unit = |unit| text.strip_suffix(unit);
        let (number, seconds) = match (unit('s'), unit('m'), unit('h'), unit('d')) {
            (Some(n), ..) => (n, 1),
            (_, Some(n), ..) => (n, 60),
            (_, _, Some(n), _) => (n, 3_600),
            (.., Some(n)) => (n, DAY),
            _ => ("", 0),
        };
        // `parse` takes a sign.
        let digits = number.bytes().all(|b| b.is_ascii_digit());
        let number: Option<u64> = digits.then(|| number.parse().ok()).flatten();
        number
            .and_then(|n| Pace::of(n.checked_mul(seconds)?))
            .ok_or_else(|| "a time is a number and s, m, h or d, from 1s to 30d".to_owned())
    }

    pub fn seconds(self) -> u64 {
        self.0
    }

    /// How long nothing may come before it counts as stopped: half as long
    /// again as expected, and at least ten seconds more.
    pub fn allows(self) -> u64 {
        self.0.saturating_add((self.0 / 2).max(SLACK))
    }
}

/// As [`Pace::read`] takes it, in the largest unit that says it exactly.
impl fmt::Display for Pace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (seconds, unit) in [(DAY, 'd'), (3_600, 'h'), (60, 'm')] {
            if self.0.is_multiple_of(seconds) {
                return write!(f, "{}{unit}", self.0.checked_div(seconds).unwrap_or(0));
            }
        }
        write!(f, "{}s", self.0)
    }
}

/// A time in words, such as `1 minute 30 seconds`: its two largest units.
pub fn words(seconds: u64) -> String {
    let mut left = seconds;
    let mut said = Vec::new();
    for (unit, name) in [(DAY, "day"), (3_600, "hour"), (60, "minute"), (1, "second")] {
        let n = left.checked_div(unit).unwrap_or(0);
        left = left.checked_rem(unit).unwrap_or(0);
        if n > 0 {
            said.push(format!("{n} {name}{}", if n == 1 { "" } else { "s" }));
        } else if !said.is_empty() {
            break;
        }
        if said.len() == 2 {
            break;
        }
    }
    if said.is_empty() {
        return "0 seconds".to_owned();
    }
    said.join(" ")
}

/// The label of input `n`, counted from 1.
pub fn label(n: usize) -> String {
    format!("{LABEL}{n}")
}

/// What the spec says of its inputs, by number. A label can be written past
/// what this crate checks, so one can be no time.
pub fn paces(spec: &WorkloadSpec) -> BTreeMap<usize, Result<Pace, String>> {
    let of = |labels: &Labels, n: usize| labels.get(&label(n)).map(|text| (n, Pace::read(text)));
    (1..=spec.inputs.len())
        .filter_map(|n| of(&spec.labels, n))
        .collect()
}

/// The labels of `spec` that say what is expected of its inputs, and no other.
pub fn kept(spec: &WorkloadSpec) -> Labels {
    let all = spec.labels.iter();
    all.filter(|(key, _)| key.starts_with(LABEL))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// `spec`'s labels with input `input` expected at `pace`, or at none. The input
/// has to be one it has.
pub fn with(spec: &WorkloadSpec, input: usize, pace: Option<Pace>) -> Result<Labels, String> {
    let inputs = spec.inputs.len();
    if !(1..=inputs).contains(&input) {
        let has = if inputs == 1 { "1 input" } else { "inputs" };
        let which = if inputs == 1 {
            String::new()
        } else {
            format!(" 1 to {inputs}")
        };
        return Err(format!("it has {has}{which}, and no input {input}"));
    }
    let mut labels = spec.labels.clone();
    match pace {
        Some(pace) => labels.insert(label(input), pace.to_string()),
        None => labels.remove(&label(input)),
    };
    Ok(labels)
}

/// An input that data is expected on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    /// Counted from 1.
    pub input: usize,
    pub stream: String,
    pub pace: Result<Pace, String>,
    pub last: Last,
    /// How many milliseconds ago a look first found the last record, when an
    /// earlier look had found another one. The brokers' clock can be off from
    /// the reader's, as a virtual machine's is after the computer slept, and
    /// then this says better how old the record is.
    pub seen_ago: Option<u64>,
}

/// The last record of data on an input. What felixd writes on a workload's
/// output stream for itself, such as a claim, is none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Last {
    At {
        offset: u64,
        /// When its broker took it, in microseconds since 1970.
        micros: u64,
    },
    /// There never was one. `since` is when the workload's spec was recorded.
    Never {
        since: Option<u64>,
    },
    /// There was one, and Felix has let go of all records since.
    LetGo,
    /// The records at the end are felixd's own, further back than a look goes.
    Hidden,
    Unread(ReadError),
}

/// How an input does against what is expected of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// The last record is this many seconds old.
    Arrives {
        ago: u64,
    },
    /// Nothing came for longer than [`Pace::allows`]. `ago` is how long for,
    /// when it is known.
    Stopped {
        ago: Option<u64>,
    },
    /// Nothing came yet, and it is not late.
    Waits,
    /// Nothing ever came, for this many seconds, which is too long.
    NeverCame {
        waited: u64,
    },
    Unknown,
}

impl Standing {
    /// Whether to tell somebody.
    pub fn late(self) -> bool {
        matches!(self, Standing::Stopped { .. } | Standing::NeverCame { .. })
    }
}

impl Expected {
    /// How it stands at `now`, in microseconds since 1970.
    pub fn stands(&self, now: u64) -> Standing {
        let Ok(pace) = self.pace else {
            return Standing::Unknown;
        };
        let since = |micros: u64| now.saturating_sub(micros) / 1_000_000;
        match self.last {
            Last::At { micros, .. } => {
                let seen = self.seen_ago.map_or(u64::MAX, |ms| ms / 1_000);
                let ago = since(micros).min(seen);
                if ago > pace.allows() {
                    Standing::Stopped { ago: Some(ago) }
                } else {
                    Standing::Arrives { ago }
                }
            }
            Last::Never { since: Some(at) } if since(at) > pace.allows() => {
                Standing::NeverCame { waited: since(at) }
            }
            Last::Never { .. } => Standing::Waits,
            Last::LetGo => Standing::Stopped { ago: None },
            Last::Hidden | Last::Unread(_) => Standing::Unknown,
        }
    }
}

/// A pace that the times of an input's last records would keep, in
/// microseconds and in any order: the longest time between two of them, rounded
/// up to one a person would say. One time far longer than all others is taken
/// for a stop, such as the one that made somebody look, and passed over. `None`
/// with fewer than [`ENOUGH`] records.
pub fn suggest(times: &[u64]) -> Option<Pace> {
    const ROUND: [u64; 17] = [
        1,
        2,
        5,
        10,
        15,
        30,
        60,
        120,
        300,
        600,
        900,
        1_800,
        3_600,
        2 * 3_600,
        6 * 3_600,
        12 * 3_600,
        DAY,
    ];
    if times.len() < ENOUGH {
        return None;
    }
    let mut times = times.to_vec();
    times.sort_unstable();
    let mut gaps: Vec<u64> = times
        .windows(2)
        .filter_map(|w| Some(w.get(1)?.saturating_sub(*w.first()?)))
        .collect();
    gaps.sort_unstable();
    let longest = gaps.pop()?;
    let next = gaps.pop()?;
    let gap = if longest > next.max(1_000_000).saturating_mul(FAR) {
        next
    } else {
        longest
    };
    // A record a little late keeps the pace, since that has slack of its own.
    let seconds = gap.saturating_add(500_000) / 1_000_000;
    let round = ROUND.into_iter().find(|s| *s >= seconds);
    Pace::of(round.unwrap_or_else(|| seconds.div_ceil(DAY).saturating_mul(DAY)))
}

/// When the last data on `stream` was written, in microseconds since 1970 and
/// oldest first, from its last 64 records at most.
pub async fn recent<L: Log>(log: &L, stream: &str) -> Result<Vec<u64>, ReadError> {
    let (_, records) = cluster::end_of(log, stream, RECENT).await?;
    let output = names::output_of(stream).is_some();
    let data = records
        .iter()
        .filter(|r| !output || cluster::written(&r.payload).is_some());
    Ok(data.map(|r| r.timestamp_micros).collect())
}

const RECENT: u64 = 64;

/// How many times longer than the next longest a stop is.
const FAR: u64 = 5;

/// The fewest records that [`suggest`] goes by.
pub const ENOUGH: usize = 10;

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects, clippy::unwrap_used)]
    use super::*;

    fn pace(text: &str) -> Pace {
        Pace::read(text).unwrap()
    }

    #[test]
    fn a_pace_is_a_number_and_a_unit() {
        for (text, seconds, said) in [
            ("1s", 1, "1s"),
            ("90s", 90, "90s"),
            ("120s", 120, "2m"),
            ("36h", 129_600, "36h"),
            ("30d", MOST, "30d"),
        ] {
            assert_eq!(pace(text).seconds(), seconds);
            assert_eq!(pace(text).to_string(), said);
        }
        for bad in [
            "", "s", "5", "0s", "31d", "-1s", "+1s", "1.5s", "1 s", "5w", "1ms",
        ] {
            assert!(Pace::read(bad).is_err(), "{bad:?}");
        }
        assert!(Pace::read("99999999999999999999s").is_err());
        assert!(Pace::read("999999999999999999d").is_err());
    }

    #[test]
    fn a_time_is_said_in_its_two_largest_units() {
        for (seconds, said) in [
            (0, "0 seconds"),
            (1, "1 second"),
            (90, "1 minute 30 seconds"),
            (3_605, "1 hour"),
            (93_784, "1 day 2 hours"),
        ] {
            assert_eq!(words(seconds), said);
        }
    }

    #[test]
    fn a_short_pace_has_ten_seconds_more_and_a_long_one_half() {
        assert_eq!(pace("1s").allows(), 11);
        assert_eq!(pace("20s").allows(), 30);
        assert_eq!(pace("1h").allows(), 5_400);
    }

    const NOW: u64 = 1_700_000_000_000_000;

    fn on(text: &str, last: Last, seen_ago: Option<u64>) -> Standing {
        let input = Expected {
            input: 1,
            stream: "load".to_owned(),
            pace: Pace::read(text),
            last,
            seen_ago,
        };
        input.stands(NOW)
    }

    fn at(seconds: u64) -> Last {
        Last::At {
            offset: 7,
            micros: NOW - seconds * 1_000_000,
        }
    }

    #[test]
    fn data_has_stopped_once_nothing_came_for_longer_than_allowed() {
        assert_eq!(on("1s", at(11), None), Standing::Arrives { ago: 11 });
        assert_eq!(on("1s", at(12), None), Standing::Stopped { ago: Some(12) });
        assert_eq!(on("1s", Last::LetGo, None), Standing::Stopped { ago: None });
        // The brokers' clock is an hour behind, and the record came just now.
        assert_eq!(
            on("1s", at(3_600), Some(1_500)),
            Standing::Arrives { ago: 1 }
        );
        // It is ahead.
        let ahead = Last::At {
            offset: 7,
            micros: NOW + 9_000_000,
        };
        assert_eq!(on("1s", ahead, None), Standing::Arrives { ago: 0 });
    }

    #[test]
    fn an_input_that_never_had_data_is_late_from_when_it_was_asked_for() {
        let never = |ago: u64| Last::Never {
            since: Some(NOW - ago * 1_000_000),
        };
        assert_eq!(on("1m", never(90), None), Standing::Waits);
        let late = on("1m", never(91), None);
        assert_eq!(late, Standing::NeverCame { waited: 91 });
        assert!(late.late());
        assert_eq!(on("1m", Last::Never { since: None }, None), Standing::Waits);
    }

    #[test]
    fn what_is_not_known_is_not_late() {
        let unread = Last::Unread(ReadError::Refused("no".to_owned()));
        for last in [Last::Hidden, unread] {
            assert_eq!(on("1s", last, None), Standing::Unknown);
        }
        assert_eq!(on("soon", at(900), None), Standing::Unknown);
    }

    #[test]
    fn the_times_of_data_leave_out_felixds_own_records() {
        use crate::testing::{MemLog, claim, output, run};
        let mut log = MemLog::default();
        log.put("wl.a.out", 0, claim(1, None, "node-a"));
        log.put("wl.a.out", 1, output(1, 0, b"x"));
        log.put("load", 0, claim(1, None, "a reading that looks like one"));
        assert_eq!(run(recent(&log, "wl.a.out")), Ok(vec![NOW + 1]));
        assert_eq!(run(recent(&log, "load")), Ok(vec![NOW]));
        assert_eq!(run(recent(&log, "nobody")), Ok(vec![]));
    }

    #[test]
    fn a_pace_is_suggested_from_the_longest_time_between_records() {
        let every = |seconds: u64| (0..12).map(|n| n * seconds * 1_000_000).collect::<Vec<_>>();
        assert_eq!(suggest(&every(1)), Some(pace("1s")));
        assert_eq!(suggest(&every(45)), Some(pace("1m")));
        assert_eq!(suggest(&every(3 * DAY - 5)), Some(pace("3d")));
        // A little late is not another pace.
        let mut late = every(5);
        late.push(60_400_000);
        assert_eq!(suggest(&late), Some(pace("5s")));
        // One stop is no pace, and two are.
        let mut stopped = every(1);
        stopped.push(41_000_000);
        assert_eq!(suggest(&stopped), Some(pace("1s")));
        stopped.push(71_000_000);
        assert_eq!(suggest(&stopped), Some(pace("30s")));
        // All at once is at least one a second.
        assert_eq!(suggest(&[7; 12]), Some(pace("1s")));
        assert_eq!(suggest(&every(40 * DAY)), None);
        assert_eq!(suggest(&[1, 2, 3]), None);
    }
}
