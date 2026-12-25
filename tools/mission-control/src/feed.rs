//! Where the pages' data comes from: the sample, or a cluster.
//!
//! A page never asks for data and gets a bare value. It gets a [`Read`],
//! which says whether the value is there, how old it is, or why it is not,
//! so a page cannot show an old or missing answer as a current one.

// The sample only ever gives values. A cluster's reads use the other states.
#![cfg_attr(not(test), allow(dead_code))]

use dioxus::prelude::*;

use crate::data::{self, Workload};
use crate::teams::NOW_MS;

/// What the pages read, one signal each. Whoever feeds it writes the signals,
/// and every page that read one follows.
#[derive(Clone, Copy)]
pub(crate) struct Feed {
    pub(crate) workloads: Signal<Read<Vec<Workload>>>,
}

impl Feed {
    /// The sample cluster, as it stands at 14:05:00.
    pub(crate) fn sample() -> Feed {
        Feed {
            workloads: Signal::new(Read::ready(data::workloads(), NOW_MS)),
        }
    }
}

/// Milliseconds since 1970, UTC.
pub(crate) type Millis = u64;

/// What is known of one thing a page reads.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum Read<T> {
    /// Asked for, nothing back yet.
    Loading,
    /// Read at `at`, and followed since.
    Ready { value: T, at: Millis },
    /// Read, and there is nothing.
    Empty { at: Millis },
    /// The last value read, at `at`; reading it again fails with `why`.
    Stale { value: T, at: Millis, why: String },
    /// The token does not hold `grant`.
    Refused { grant: String },
    /// Never read: `why`.
    Failed { why: String },
}

/// Why a read gave no value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Problem {
    Refused { grant: String },
    Failed { why: String },
}

/// A value that can hold nothing, so an empty answer reads as empty.
pub(crate) trait Hollow {
    fn hollow(&self) -> bool;
}

impl<T> Hollow for Vec<T> {
    fn hollow(&self) -> bool {
        self.is_empty()
    }
}

impl<T: Hollow> Read<T> {
    pub(crate) fn ready(value: T, at: Millis) -> Read<T> {
        if value.hollow() {
            Read::Empty { at }
        } else {
            Read::Ready { value, at }
        }
    }

    /// What is known after reading again at `at`. A failure keeps the last
    /// value and says how old it is. A refusal drops it: a person who may no
    /// longer read something is not shown it.
    pub(crate) fn then(self, again: Result<T, Problem>, at: Millis) -> Read<T> {
        match (again, self) {
            (Ok(value), _) => Read::ready(value, at),
            (Err(Problem::Refused { grant }), _) => Read::Refused { grant },
            (
                Err(Problem::Failed { why }),
                Read::Ready { value, at } | Read::Stale { value, at, .. },
            ) => Read::Stale { value, at, why },
            (Err(Problem::Failed { why }), _) => Read::Failed { why },
        }
    }
}

impl<T> Read<T> {
    /// The value to show, current or not.
    pub(crate) fn value(&self) -> Option<&T> {
        match self {
            Read::Ready { value, .. } | Read::Stale { value, .. } => Some(value),
            _ => None,
        }
    }

    /// Nothing is there, as opposed to not known.
    pub(crate) fn empty(&self) -> bool {
        matches!(self, Read::Empty { .. })
    }

    /// What to tell the person about `what` (such as "workloads"), unless it
    /// is current.
    pub(crate) fn notice(&self, what: &str) -> Option<Notice> {
        let (title, detail, bad) = match self {
            Read::Ready { .. } => return None,
            Read::Loading => (format!("Reading {what}…"), String::new(), false),
            Read::Empty { .. } => (format!("No {what} yet."), String::new(), false),
            Read::Stale { at, why, .. } => (
                format!("Out of date: these {what} were read at {}.", utc(*at)),
                why.clone(),
                true,
            ),
            Read::Refused { grant } => (
                format!("Your token may not read {what}."),
                format!("It needs the grant {grant}."),
                true,
            ),
            Read::Failed { why } => (format!("Could not read {what}."), why.clone(), true),
        };
        Some(Notice { title, detail, bad })
    }
}

/// One line on a read that is not current, and why.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Notice {
    pub(crate) title: String,
    pub(crate) detail: String,
    /// Something is wrong, rather than not there yet.
    pub(crate) bad: bool,
}

/// `HH:MM:SS UTC`.
pub(crate) fn utc(at: Millis) -> String {
    let s = at / 1000;
    format!(
        "{:02}:{:02}:{:02} UTC",
        (s / 3600) % 24,
        (s / 60) % 60,
        s % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: Millis = 1_797_689_100_000;

    fn failed() -> Problem {
        Problem::Failed {
            why: "the connection closed".to_string(),
        }
    }

    fn refused() -> Problem {
        Problem::Refused {
            grant: "cache.read on workloads".to_string(),
        }
    }

    #[test]
    fn a_first_read_is_ready_empty_refused_or_failed() {
        let first = |r| Read::Loading.then(r, AT);
        assert_eq!(
            first(Ok(vec![1])),
            Read::Ready {
                value: vec![1],
                at: AT
            }
        );
        assert_eq!(first(Ok(vec![])), Read::Empty { at: AT });
        assert!(matches!(first(Err(refused())), Read::Refused { .. }));
        assert!(matches!(first(Err(failed())), Read::Failed { .. }));
    }

    #[test]
    fn a_failure_keeps_the_last_value_and_the_time_it_was_read() {
        let once = Read::ready(vec![1], AT).then(Err(failed()), AT + 5_000);
        let twice = once.clone().then(Err(failed()), AT + 9_000);
        for read in [once, twice] {
            assert_eq!(read.value(), Some(&vec![1]));
            let said = read.notice("workloads").unwrap();
            assert!(said.bad);
            assert!(said.title.contains(&utc(AT)), "{}", said.title);
            assert_eq!(said.detail, "the connection closed");
        }
    }

    #[test]
    fn a_refusal_takes_the_value_away() {
        let stale = Read::ready(vec![1], AT).then(Err(failed()), AT);
        for before in [Read::ready(vec![1], AT), stale] {
            let read = before.then(Err(refused()), AT);
            assert_eq!(read.value(), None);
            let said = read.notice("workloads").unwrap();
            assert!(said.detail.contains("cache.read on workloads"));
        }
    }

    #[test]
    fn a_good_read_ends_every_other_state() {
        let states = [
            Read::Loading,
            Read::Empty { at: AT },
            Read::ready(vec![1], AT).then(Err(failed()), AT),
            Read::Refused {
                grant: String::new(),
            },
            Read::Failed { why: String::new() },
        ];
        for before in states {
            let read = before.then(Ok(vec![2]), AT + 1);
            assert_eq!(read.value(), Some(&vec![2]));
            assert_eq!(read.notice("workloads"), None);
        }
    }

    #[test]
    fn nothing_there_is_not_a_fault() {
        let said = Read::<Vec<u8>>::Empty { at: AT }.notice("workloads");
        assert_eq!(said.map(|n| n.bad), Some(false));
        let said = Read::<Vec<u8>>::Loading.notice("workloads");
        assert_eq!(said.map(|n| n.bad), Some(false));
    }

    #[test]
    fn times_are_utc() {
        assert_eq!(utc(0), "00:00:00 UTC");
        assert_eq!(utc(86_399_999), "23:59:59 UTC");
    }
}
