//! What a program reads, how often data should come on it, and whether it
//! does. On a cluster the reader works that out (`read`, in the desktop build),
//! and a change is a request of the person's own (src/starting.rs).

// Only the desktop build makes most of these; the pages show them all.
#![cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]

use dioxus::prelude::*;

use crate::connect;
use crate::feed::Place;
use crate::start::Halted;

#[cfg(all(feature = "desktop", unix))]
pub(crate) mod read;

/// One stream a program reads.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Input {
    /// Its place among the program's, from 1.
    pub(crate) number: usize,
    /// As fx takes it, such as `/stream/load`.
    pub(crate) path: String,
    /// What is expected of it. Without, it may be silent for as long as it
    /// likes, and nothing is known of its last data here.
    pub(crate) expected: Option<Expected>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Expected {
    /// At least one record in this time, such as `30s`.
    pub(crate) every: String,
    /// The same in words, such as `30 seconds`.
    pub(crate) words: String,
    pub(crate) now: Now,
    /// When data last came.
    pub(crate) last: Option<String>,
}

/// How an input does. Times are in words, such as `2 minutes 5 seconds`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Now {
    Arrives,
    /// For how long, when that is known.
    Stopped(Option<String>),
    /// Nothing came yet, and it is not late.
    Waits,
    /// Nothing ever came, in this time.
    NeverCame(String),
    /// Why it is not known.
    Unknown(String),
}

impl Input {
    /// Data should have come and did not.
    pub(crate) fn late(&self) -> bool {
        let now = self.expected.as_ref().map(|e| &e.now);
        matches!(now, Some(Now::Stopped(_) | Now::NeverCame(_)))
    }

    /// What to tell somebody, if it is late: what is wrong, and the rest.
    pub(crate) fn alert(&self, program: &str) -> Option<(String, String)> {
        let expected = self.expected.as_ref().filter(|_| self.late())?;
        let path = &self.path;
        let every = &expected.words;
        let (what, how) = match &expected.now {
            Now::Stopped(Some(ago)) => ("no longer gets", format!("Nothing came for {ago}.")),
            Now::NeverCame(waited) => (
                "gets no",
                format!("Nothing ever came, in the {waited} it was watched."),
            ),
            _ => (
                "no longer gets",
                "The last of it is so old that Felix let go of it.".to_string(),
            ),
        };
        Some((
            format!("{program} {what} data from {path}."),
            format!("{how} It is expected at least every {every}."),
        ))
    }
}

impl Now {
    /// In a table.
    pub(crate) fn said(&self) -> String {
        match self {
            Now::Arrives => "arriving".to_string(),
            Now::Stopped(Some(ago)) => format!("stopped, nothing for {ago}"),
            Now::Stopped(None) => "stopped".to_string(),
            Now::Waits => "nothing yet".to_string(),
            Now::NeverCame(waited) => format!("nothing ever came, in {waited}"),
            Now::Unknown(why) => format!("not known: {why}"),
        }
    }
}

/// A change of what is expected of an input.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Change {
    pub(crate) id: String,
    pub(crate) input: usize,
    /// As `30s`, or nothing any more.
    pub(crate) every: Option<String>,
}

impl Change {
    /// The command that asks for the same.
    pub(crate) fn command(&self) -> String {
        let every = self.every.as_deref().unwrap_or("nothing");
        let input = match self.input {
            1 => String::new(),
            n => format!(" --input {n}"),
        };
        format!("fx expect /proc/{} {every}{input}", self.id)
    }

    /// What to tell of `answer`: whether all is well, a title and the rest.
    /// `None` while it waits.
    pub(crate) fn said(&self, answer: &Halted) -> Option<(bool, String, String)> {
        let id = &self.id;
        let look = "Look for it under Activity before you try again.";
        Some(match answer {
            Halted::Asking => return None,
            Halted::Accepted { .. } => (
                true,
                match &self.every {
                    Some(every) => format!("Data is expected at least every {every} now."),
                    None => "It is no longer watched.".to_string(),
                },
                format!("{id} starts again from its last snapshot, in a moment."),
            ),
            Halted::Already => (
                true,
                "That is what is expected already.".to_string(),
                "Nothing was asked.".to_string(),
            ),
            Halted::Refused { reason, detail, .. } => {
                let reason = match reason.as_str() {
                    "not_owner" => "only its owner or an operator may change it",
                    other => other,
                };
                (
                    false,
                    format!("Admission refused to change {id}: {reason}."),
                    format!("{detail} It was not changed."),
                )
            }
            Halted::Kept(why) => (false, "Nothing was asked.".to_string(), why.clone()),
            Halted::Maybe(why) => (
                false,
                "The change may have been asked for.".to_string(),
                format!("{why} {look}"),
            ),
            Halted::Unsettled(why) => (
                false,
                "The change was asked for.".to_string(),
                format!("{why} {look}"),
            ),
        })
    }
}

/// The last change this window asked for, and what became of it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct LastChange {
    pub(crate) place: Place,
    pub(crate) change: Change,
    pub(crate) answer: Halted,
}

/// Sends one change at a time, and never one by itself. The app holds it, as
/// it does the [`crate::start::Stopper`].
#[derive(Clone, Copy)]
pub(crate) struct Changer {
    pub(crate) last: Signal<Option<LastChange>>,
    pub(crate) send: Callback<Change>,
}

impl Changer {
    pub(crate) fn asking(&self) -> bool {
        asking(self.last.read().as_ref())
    }
}

fn asking(last: Option<&LastChange>) -> bool {
    last.is_some_and(|l| l.answer == Halted::Asking)
}

/// A changer for the cluster `on` names when a request is sent. For the app
/// alone.
pub(crate) fn use_changer(on: Signal<Option<connect::Form>>) -> Changer {
    let mut last = use_signal(|| None::<LastChange>);
    let send = use_callback(move |change: Change| {
        let asking = asking(last.peek().as_ref());
        let Some(on) = on.peek().clone().filter(|_| !asking) else {
            return;
        };
        let asked = LastChange {
            place: on.place(),
            change: change.clone(),
            answer: Halted::Asking,
        };
        last.set(Some(asked.clone()));
        spawn(async move {
            let answer = expect(on, change).await;
            last.set(Some(LastChange { answer, ..asked }));
        });
    });
    Changer { last, send }
}

/// How data came on a stream lately.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Lately {
    /// When the last of it came.
    pub(crate) last: Option<String>,
    /// What it would keep to: a number, a unit of [`UNITS`], and in words.
    pub(crate) keeps: Option<(String, &'static str, String)>,
}

/// The units a time is given in, as `30s` has them and in words.
pub(crate) const UNITS: [(&str, &str); 4] = [
    ("s", "seconds"),
    ("m", "minutes"),
    ("h", "hours"),
    ("d", "days"),
];

/// `30s` as its number and unit.
pub(crate) fn parts(every: &str) -> Option<(String, &'static str)> {
    UNITS.iter().find_map(|(unit, _)| {
        let number = every.strip_suffix(unit)?;
        Some((number.to_string(), *unit))
    })
}

#[cfg(all(feature = "desktop", unix))]
pub(crate) use crate::starting::expect;
#[cfg(all(feature = "desktop", unix))]
pub(crate) use read::{allows, lately};

/// Never called: only the desktop build has a cluster.
#[cfg(not(all(feature = "desktop", unix)))]
async fn expect(_: connect::Form, _: Change) -> Halted {
    Halted::Kept("This build sends nothing.".to_string())
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) async fn lately(_: connect::Form, _: String) -> Result<Lately, String> {
    Err("This build reads no cluster.".to_string())
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) fn allows(_: &str) -> Result<String, String> {
    Err("This build reads no cluster.".to_string())
}

/// What the sample's program `name` reads, as far as it says.
pub(crate) fn sample(name: &str) -> Vec<Input> {
    let one = |path: &str, every: &str, words: &str, now, last: &str| {
        vec![Input {
            number: 1,
            path: path.to_string(),
            expected: Some(Expected {
                every: every.to_string(),
                words: words.to_string(),
                now,
                last: Some(last.to_string()),
            }),
        }]
    };
    match name {
        "ingest-sensors" => one(
            "/stream/sensors.raw",
            "1s",
            "1 second",
            Now::Arrives,
            "14:04:59",
        ),
        "orders-fold" => one(
            "/stream/orders",
            "2m",
            "2 minutes",
            Now::Stopped(Some("7 minutes 48 seconds".to_string())),
            "13:57:12",
        ),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(now: Now) -> Input {
        let mut all = sample("orders-fold");
        let mut input = all.remove(0);
        input.expected.as_mut().unwrap().now = now;
        input
    }

    #[test]
    fn only_late_data_is_told_of() {
        let ago = || "2 hours".to_string();
        for now in [Now::Arrives, Now::Waits, Now::Unknown(ago())] {
            assert_eq!(input(now).alert("orders-fold"), None);
        }
        let silent = Input {
            expected: None,
            ..input(Now::Waits)
        };
        assert!(!silent.late());
        let (what, rest) = input(Now::Stopped(Some(ago())))
            .alert("orders-fold")
            .unwrap();
        assert_eq!(what, "orders-fold no longer gets data from /stream/orders.");
        assert_eq!(
            rest,
            "Nothing came for 2 hours. It is expected at least every 2 minutes."
        );
        let (what, rest) = input(Now::NeverCame(ago())).alert("orders-fold").unwrap();
        assert_eq!(what, "orders-fold gets no data from /stream/orders.");
        assert!(rest.starts_with("Nothing ever came, in the 2 hours"));
        let (_, rest) = input(Now::Stopped(None)).alert("orders-fold").unwrap();
        assert!(rest.contains("Felix let go"), "{rest}");
    }

    #[test]
    fn a_change_is_the_command_that_asks_for_the_same() {
        let mut change = Change {
            id: "load".to_string(),
            input: 1,
            every: Some("5s".to_string()),
        };
        assert_eq!(change.command(), "fx expect /proc/load 5s");
        change.input = 2;
        change.every = None;
        assert_eq!(change.command(), "fx expect /proc/load nothing --input 2");
    }

    #[test]
    fn every_answer_says_what_became_of_the_change() {
        let change = Change {
            id: "load".to_string(),
            input: 1,
            every: Some("5s".to_string()),
        };
        let why = || "No answer.".to_string();
        let decision = || "/proc/admission@7".to_string();
        let said = |answer: Halted| change.said(&answer).unwrap();
        assert_eq!(change.said(&Halted::Asking), None);
        let (fine, title, rest) = said(Halted::Accepted {
            decision: decision(),
        });
        assert!(fine && title.contains("every 5s"), "{title}");
        assert!(rest.contains("last snapshot"), "{rest}");
        assert!(said(Halted::Already).0);
        let (fine, title, _) = said(Halted::Refused {
            reason: "not_owner".to_string(),
            detail: why(),
            decision: decision(),
        });
        assert!(!fine && title.contains("only its owner"), "{title}");
        for sent in [Halted::Maybe(why()), Halted::Unsettled(why())] {
            let (fine, _, rest) = said(sent);
            assert!(!fine && rest.contains("under Activity"), "{rest}");
        }
        assert_eq!(said(Halted::Kept(why())).2, why());
    }

    #[test]
    fn a_time_comes_apart_into_its_number_and_unit() {
        assert_eq!(parts("30s"), Some(("30".to_string(), "s")));
        assert_eq!(parts("2d"), Some(("2".to_string(), "d")));
        assert_eq!(parts("soon"), None);
    }
}
