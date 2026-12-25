//! Starting an entry of the library: what a look at the cluster found, and
//! what became of the request. The desktop build asks the cluster
//! (src/starting.rs). The web build sends nothing (I2), so there, and on the
//! sample, the form only shows what would be sent.

// Only the desktop build makes most of these; the pages show them all.
#![cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]

use dioxus::prelude::*;
use nl_library::Entry;

use crate::connect;
use crate::feed::Place;
use crate::library::form::Form;
use crate::library::module;

/// What a look at the cluster says about starting an entry now.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Look {
    Looking,
    /// What is missing, and what could not be checked. Nothing missing is
    /// ready to start.
    Found {
        missing: Vec<String>,
        unchecked: Vec<String>,
    },
    /// The cluster did not answer, and is asked again.
    Failed(String),
}

impl Look {
    pub(crate) fn ready(&self) -> bool {
        matches!(self, Look::Found { missing, .. } if missing.is_empty())
    }
}

/// What to start.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Ask {
    pub(crate) entry: Entry,
    pub(crate) form: Form,
}

/// A stream the new program reads.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Reads {
    pub(crate) stream: String,
    /// It was made with the program and is empty.
    pub(crate) new: bool,
}

/// What became of a request.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Sent {
    Asking,
    Accepted {
        id: String,
        reads: Vec<Reads>,
        output: String,
        /// Where admission's answer is, as a path.
        decision: String,
    },
    Refused {
        reason: String,
        detail: String,
    },
    /// The cluster was not ready after all. Nothing was sent.
    NotReady(Vec<String>),
    /// Nothing was sent, and why.
    Kept(String),
    /// It is not known whether the request arrived.
    Maybe(String),
    /// The request arrived, and was not answered as it should be.
    Unsettled(String),
}

/// The last request this window sent, and what became of it.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Last {
    /// The cluster it was sent to.
    pub(crate) place: Place,
    /// The entry's id.
    pub(crate) entry: String,
    pub(crate) app: String,
    pub(crate) sent: Sent,
}

/// Sends one request at a time. The app holds it, not the page or the console:
/// a person who goes elsewhere meanwhile still finds the answer.
#[derive(Clone, Copy)]
pub(crate) struct Starter {
    pub(crate) last: Signal<Option<Last>>,
    pub(crate) send: Callback<Ask>,
    /// The state the page check asked the sample for. Read once: the router
    /// writes the address anew without it.
    shown: Signal<Option<String>>,
}

impl Starter {
    pub(crate) fn asking(&self) -> bool {
        waits(self.last.read().as_ref())
    }
}

/// Whether the last request has no answer yet, so the next has to wait.
fn waits(last: Option<&Last>) -> bool {
    last.is_some_and(|l| l.sent == Sent::Asking)
}

/// A starter for the cluster `on` names when a request is sent. For the app
/// alone.
pub(crate) fn use_starter(on: Signal<Option<connect::Form>>) -> Starter {
    let shown = use_signal(sample::asked);
    let mut last = use_signal(|| shown.peek().as_deref().and_then(sample::sent));
    // A callback's tasks belong to the scope it was made in, the app's.
    let send = use_callback(move |ask: Ask| {
        let asking = waits(last.peek().as_ref());
        let Some(on) = on.peek().clone().filter(|_| !asking) else {
            return;
        };
        let now = |sent| Last {
            place: on.place(),
            entry: ask.entry.id.to_string(),
            app: ask.form.app.clone(),
            sent,
        };
        last.set(Some(now(Sent::Asking)));
        let answered = now(Sent::Asking);
        spawn(async move {
            let sent = send(on, ask).await;
            last.set(Some(Last { sent, ..answered }));
        });
    });
    Starter { last, send, shown }
}

/// What the cluster says about starting `entry` as `form` has it, looked at
/// again when that changes and every few seconds.
pub(crate) fn use_look(entry: &Entry, form: Signal<Form>) -> Signal<Look> {
    let on = use_context::<connect::First>().cluster;
    let shown = use_context::<Starter>().shown;
    let look = use_signal(|| match &*on.peek() {
        Some(_) => Look::Looking,
        None => sample::look(shown.peek().as_deref(), entry),
    });
    let entry = entry.clone();
    use_future(move || {
        let (on, entry) = (on.peek().clone(), entry.clone());
        async move {
            if let Some(on) = on {
                follow(on, entry, form, look).await;
            }
        }
    });
    look
}

#[cfg(all(feature = "desktop", unix))]
use crate::starting::{follow, send};

/// Never called: only the desktop build has a cluster.
#[cfg(not(all(feature = "desktop", unix)))]
async fn follow(_: connect::Form, _: Entry, _: Signal<Form>, _: Signal<Look>) {}

#[cfg(not(all(feature = "desktop", unix)))]
async fn send(_: connect::Form, _: Ask) -> Sent {
    Sent::Kept("This build sends nothing.".to_string())
}

/// The first entry's module is not published, in the words of the look.
pub(crate) fn unpublished(entry: &Entry) -> Option<String> {
    let all = entry.programs.iter().all(|p| module(p).is_some());
    (!all).then(|| "Its program is not published yet, so there is nothing to run.".to_string())
}

/// What the sample shows. The page check asks for each state by address
/// (`?state=start-refused`), so it can look at them without a cluster.
mod sample {
    use super::{Entry, Last, Look, Place, Reads, Sent, unpublished};

    /// The entry and the name every state below is of.
    const ENTRY: &str = "getfelix/threshold-alert";
    const APP: &str = "threshold-alert";

    pub(super) fn asked() -> Option<String> {
        let state = crate::page::asked_state()?;
        state.strip_prefix("start-").map(str::to_string)
    }

    pub(super) fn look(asked: Option<&str>, entry: &Entry) -> Look {
        let found = |missing: &[&str], unchecked: &[&str]| Look::Found {
            missing: missing.iter().map(|m| (*m).to_string()).collect(),
            unchecked: unchecked.iter().map(|m| (*m).to_string()).collect(),
        };
        match asked {
            Some("looking") => Look::Looking,
            Some("failed") => Look::Failed("No broker answered within 5 seconds.".to_string()),
            Some("missing") => found(
                &[
                    "The cluster already has a workload threshold-alert-alert. Changing one that was started is an update, which can't be done yet, so give another name.",
                    "No machine that is up can run it: it needs felixd's record level 12, and the newest reads up to 11.",
                ],
                &[
                    "Whether admission's module is new enough: it has decided nothing since it was last changed.",
                ],
            ),
            Some(_) => found(&[], &[]),
            None => Look::Found {
                missing: unpublished(entry).into_iter().collect(),
                unchecked: Vec::new(),
            },
        }
    }

    pub(super) fn sent(asked: &str) -> Option<Last> {
        let sent = match asked {
            "asking" => Sent::Asking,
            "accepted" => Sent::Accepted {
                id: format!("{APP}-alert"),
                reads: vec![Reads {
                    stream: format!("wl.{APP}-alert.in"),
                    new: true,
                }],
                output: format!("wl.{APP}-alert.out"),
                decision: "/proc/admission@4122".to_string(),
            },
            "refused" => Sent::Refused {
                reason: "quota".to_string(),
                detail: "The namespace may have 8 workloads, and has 8.".to_string(),
            },
            "maybe" => Sent::Maybe(
                "No answer within 5 seconds. The request may be at sys.intake:9402.".to_string(),
            ),
            _ => return None,
        };
        Some(Last {
            place: Place::Sample,
            entry: ENTRY.to_string(),
            app: APP.to_string(),
            sent,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_nothing_missing_is_ready() {
        let found = |missing: Vec<String>| Look::Found {
            missing,
            unchecked: vec!["Whether it is new enough.".to_string()],
        };
        assert!(found(Vec::new()).ready());
        assert!(!found(vec!["No machine is up.".to_string()]).ready());
        assert!(!Look::Looking.ready());
        assert!(!Look::Failed("No answer.".to_string()).ready());
    }

    #[test]
    fn an_entry_without_its_module_is_not_ready_on_the_sample() {
        for entry in crate::library::sample() {
            let published = entry.programs.iter().all(|p| module(p).is_some());
            assert_eq!(sample::look(None, &entry).ready(), published);
            assert!(sample::look(Some("ready"), &entry).ready());
        }
    }

    #[test]
    fn the_next_request_waits_for_the_last_ones_answer() {
        assert!(!waits(None));
        assert!(waits(sample::sent("asking").as_ref()));
        for answered in ["accepted", "refused", "maybe"] {
            assert!(!waits(sample::sent(answered).as_ref()), "{answered}");
        }
    }

    #[test]
    fn every_state_the_page_check_asks_for_is_there() {
        for state in ["asking", "accepted", "refused", "maybe"] {
            assert!(sample::sent(state).is_some(), "{state}");
        }
        assert_eq!(sample::sent("ready"), None);
    }
}
