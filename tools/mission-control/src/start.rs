//! Starting an entry of the library and stopping a program: what a look at the
//! cluster found, and what became of a request. The desktop build asks the
//! cluster (src/starting.rs). The web build sends nothing (I2), so there, and
//! on the sample, the pages only show what would be sent.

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
        /// The copies a program gets here when none are given.
        room: Option<u32>,
    },
    /// The cluster did not answer, and is asked again.
    Failed(String),
}

impl Look {
    pub(crate) fn ready(&self) -> bool {
        matches!(self, Look::Found { missing, .. } if missing.is_empty())
    }

    /// The copies a program gets here when none are given, once it is known.
    pub(crate) fn room(&self) -> Option<u32> {
        match self {
            Look::Found { room, .. } => *room,
            _ => None,
        }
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

/// What became of a stop, start-again, or remove.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Halted {
    Asking,
    Accepted {
        /// Where admission's answer is, as a path.
        decision: String,
    },
    /// Its spec already says the state asked for. Nothing was asked.
    Already,
    Refused {
        reason: String,
        detail: String,
        decision: String,
    },
    /// Nothing was sent, and why.
    Kept(String),
    /// It is not known whether the request arrived.
    Maybe(String),
    /// The request arrived, and was not answered as it should be.
    Unsettled(String),
}

/// Whether the person asked to stop, start again, or remove a program.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Action {
    Stop,
    Start,
    Remove,
}

impl Halted {
    /// What to tell of program `id` for `action`: whether all is well, a title
    /// and the rest. `None` while it waits.
    pub(crate) fn said(&self, action: Action, id: &str) -> Option<(bool, String, String)> {
        let (verb, doing, already, accepted, refused_tail) = match action {
            Action::Stop => (
                "stop",
                "stopping",
                "stopped",
                "Admission accepted it, and the machine that has it lets go of it in a moment.",
                "It was not stopped.",
            ),
            Action::Start => (
                "start",
                "starting",
                "running",
                "Admission accepted it, and a machine will take it up in a moment.",
                "It was not started.",
            ),
            Action::Remove => (
                "remove",
                "being removed",
                "removed",
                "Admission accepted it, and it will leave Programs in a moment. Its past streams and history stay in the log.",
                "It was not removed.",
            ),
        };
        Some(match self {
            Halted::Asking => return None,
            Halted::Accepted { .. } => (true, format!("{id} is {doing}."), accepted.to_string()),
            Halted::Already => (
                true,
                format!("{id} is {already} already."),
                "Nothing was asked.".to_string(),
            ),
            Halted::Refused { reason, detail, .. } => {
                let owner_msg = format!("only its owner or an operator may {verb} it");
                let reason = match reason.as_str() {
                    "not_owner" => owner_msg.as_str(),
                    other => other,
                };
                (
                    false,
                    format!("Admission refused to {verb} {id}: {reason}."),
                    format!("{detail} {refused_tail}"),
                )
            }
            Halted::Kept(why) => (false, format!("{id} was not asked to {verb}."), why.clone()),
            Halted::Maybe(why) => (
                false,
                format!("{id} may have been asked to {verb}."),
                format!("{why} Look for it under Activity before you try again."),
            ),
            Halted::Unsettled(why) => (
                false,
                format!("{id} was asked to {verb}."),
                format!("{why} Look for it under Activity before you try again."),
            ),
        })
    }

    /// Where admission's answer is, when it gave one.
    pub(crate) fn decision(&self) -> Option<&str> {
        match self {
            Halted::Accepted { decision } | Halted::Refused { decision, .. } => Some(decision),
            _ => None,
        }
    }
}

/// The last stop, start-again, or remove this window asked for, and what became of it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct LastStop {
    pub(crate) place: Place,
    /// The program's id.
    pub(crate) id: String,
    pub(crate) action: Action,
    pub(crate) halted: Halted,
}

impl LastStop {
    /// Whether it was of program `id` on the cluster `place`.
    pub(crate) fn is_of(&self, place: &Place, id: &str) -> bool {
        self.place == *place && self.id == id
    }
}

/// Sends one stop, start-again, or remove at a time, and never one by itself.
/// The app holds it, as it does the [`Starter`].
#[derive(Clone, Copy)]
pub(crate) struct Stopper {
    pub(crate) last: Signal<Option<LastStop>>,
    /// Takes the action and the program's id.
    pub(crate) send: Callback<(Action, String)>,
}

impl Stopper {
    pub(crate) fn asking(&self) -> bool {
        halting(self.last.read().as_ref())
    }
}

fn halting(last: Option<&LastStop>) -> bool {
    last.is_some_and(|l| l.halted == Halted::Asking)
}

/// A stopper for the cluster `on` names when a request is sent. For the app
/// alone.
pub(crate) fn use_stopper(on: Signal<Option<connect::Form>>) -> Stopper {
    let mut last = use_signal(|| None::<LastStop>);
    let send = use_callback(move |(action, id): (Action, String)| {
        let asking = halting(last.peek().as_ref());
        let Some(on) = on.peek().clone().filter(|_| !asking) else {
            return;
        };
        let asked = LastStop {
            place: on.place(),
            id: id.clone(),
            action,
            halted: Halted::Asking,
        };
        last.set(Some(asked.clone()));
        spawn(async move {
            let halted = halt(on, action, id).await;
            last.set(Some(LastStop { halted, ..asked }));
        });
    });
    Stopper { last, send }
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
use crate::starting::{follow, halt, send};

/// Never called: only the desktop build has a cluster.
#[cfg(not(all(feature = "desktop", unix)))]
async fn follow(_: connect::Form, _: Entry, _: Signal<Form>, _: Signal<Look>) {}

#[cfg(not(all(feature = "desktop", unix)))]
async fn send(_: connect::Form, _: Ask) -> Sent {
    Sent::Kept("This build sends nothing.".to_string())
}

#[cfg(not(all(feature = "desktop", unix)))]
async fn halt(_: connect::Form, _: Action, _: String) -> Halted {
    Halted::Kept("This build sends nothing.".to_string())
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
    const APP: &str = "threshold";

    pub(super) fn asked() -> Option<String> {
        let state = crate::page::asked_state()?;
        state.strip_prefix("start-").map(str::to_string)
    }

    pub(super) fn look(asked: Option<&str>, entry: &Entry) -> Look {
        let found = |missing: &[&str], unchecked: &[&str]| Look::Found {
            missing: missing.iter().map(|m| (*m).to_string()).collect(),
            unchecked: unchecked.iter().map(|m| (*m).to_string()).collect(),
            room: Some(3),
        };
        match asked {
            Some("looking") => Look::Looking,
            Some("failed") => Look::Failed("No broker answered within 5 seconds.".to_string()),
            Some("missing") => found(
                &[
                    "The cluster already has a workload threshold-alert. Changing one that was started is an update, which can't be done yet, so give another name.",
                    "No machine that is up can run it: it needs felixd's record level 12, and the newest reads up to 11.",
                    "It asks for 5 copies of its records, each on a storage machine of its own, and 3 storage machines can take one now, so it would never start. Ask for 3, or start it once there are more.",
                ],
                &[
                    "Whether admission's module is new enough: it has decided nothing since it was last changed.",
                ],
            ),
            Some(_) => found(&[], &[]),
            None => Look::Found {
                missing: unpublished(entry).into_iter().collect(),
                unchecked: Vec::new(),
                room: None,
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
            room: Some(1),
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

    fn stopped(halted: Halted) -> LastStop {
        LastStop {
            place: Place::Sample,
            id: "kiln-alert".to_string(),
            action: Action::Stop,
            halted,
        }
    }

    #[test]
    fn the_next_stop_waits_for_the_last_ones_answer() {
        assert!(!halting(None));
        assert!(halting(Some(&stopped(Halted::Asking))));
        for answered in [
            Halted::Already,
            Halted::Maybe(String::new()),
            Halted::Unsettled(String::new()),
            Halted::Kept(String::new()),
        ] {
            assert!(!halting(Some(&stopped(answered))));
        }
    }

    #[test]
    fn an_answer_is_of_one_program_on_one_cluster() {
        let last = stopped(Halted::Already);
        assert!(last.is_of(&Place::Sample, "kiln-alert"));
        assert!(!last.is_of(&Place::Sample, "boiler-alert"));
        let elsewhere = Place::Cluster {
            name: "brokers".to_string(),
            tenant: "dev".to_string(),
            namespace: "default".to_string(),
        };
        assert!(!last.is_of(&elsewhere, "kiln-alert"));
    }

    #[test]
    fn every_outcome_of_a_stop_is_said() {
        let decision = "/proc/admission@7".to_string();
        let refused = |reason: &str| Halted::Refused {
            reason: reason.to_string(),
            detail: "No.".to_string(),
            decision: decision.clone(),
        };
        let said = |action: Action, halted: Halted| halted.said(action, "kiln-alert").unwrap();
        assert_eq!(Halted::Asking.said(Action::Stop, "kiln-alert"), None);
        assert_eq!(Halted::Asking.said(Action::Start, "kiln-alert"), None);
        assert_eq!(Halted::Asking.said(Action::Remove, "kiln-alert"), None);

        let accepted = Halted::Accepted {
            decision: decision.clone(),
        };
        assert_eq!(accepted.decision(), Some(decision.as_str()));
        let (fine, title, rest) = said(Action::Stop, accepted.clone());
        assert!(fine);
        assert_eq!(title, "kiln-alert is stopping.");
        assert!(rest.contains("in a moment"));
        let (fine, title, rest) = said(Action::Start, accepted.clone());
        assert!(fine);
        assert_eq!(title, "kiln-alert is starting.");
        assert!(rest.contains("in a moment"));
        let (fine, title, rest) = said(Action::Remove, accepted);
        assert!(fine);
        assert_eq!(title, "kiln-alert is being removed.");
        assert!(rest.contains("leave Programs"));

        let (fine, title, _) = said(Action::Stop, Halted::Already);
        assert!(fine);
        assert_eq!(title, "kiln-alert is stopped already.");
        let (fine, title, _) = said(Action::Start, Halted::Already);
        assert!(fine);
        assert_eq!(title, "kiln-alert is running already.");
        let (fine, title, _) = said(Action::Remove, Halted::Already);
        assert!(fine);
        assert_eq!(title, "kiln-alert is removed already.");

        assert_eq!(refused("quota").decision(), Some(decision.as_str()));
        let (fine, title, rest) = said(Action::Stop, refused("quota"));
        assert!(!fine);
        assert_eq!(title, "Admission refused to stop kiln-alert: quota.");
        assert_eq!(rest, "No. It was not stopped.");
        let (_, title, _) = said(Action::Stop, refused("not_owner"));
        assert!(title.ends_with("only its owner or an operator may stop it."));
        let (fine, title, rest) = said(Action::Start, refused("not_owner"));
        assert!(!fine);
        assert!(title.ends_with("only its owner or an operator may start it."));
        assert_eq!(rest, "No. It was not started.");
        let (fine, title, rest) = said(Action::Remove, refused("not_owner"));
        assert!(!fine);
        assert!(title.contains("refused to remove kiln-alert"));
        assert!(title.contains("may remove it"));
        assert_eq!(rest, "No. It was not removed.");

        let why = "Why.".to_string();
        let (fine, title, rest) = said(Action::Stop, Halted::Kept(why.clone()));
        assert!(!fine);
        assert_eq!(title, "kiln-alert was not asked to stop.");
        assert_eq!(rest, why);
        let (fine, title, rest) = said(Action::Start, Halted::Kept(why.clone()));
        assert!(!fine);
        assert_eq!(title, "kiln-alert was not asked to start.");
        assert_eq!(rest, why);
        let (fine, title, rest) = said(Action::Stop, Halted::Maybe(why.clone()));
        assert!(!fine);
        assert_eq!(title, "kiln-alert may have been asked to stop.");
        assert!(rest.starts_with("Why. Look for it"));
        let (fine, title, _) = said(Action::Stop, Halted::Unsettled(why.clone()));
        assert!(!fine);
        assert_eq!(title, "kiln-alert was asked to stop.");
        let (fine, title, _) = said(Action::Start, Halted::Unsettled(why));
        assert!(!fine);
        assert_eq!(title, "kiln-alert was asked to start.");
    }

    #[test]
    fn every_state_the_page_check_asks_for_is_there() {
        for state in ["asking", "accepted", "refused", "maybe"] {
            assert!(sample::sent(state).is_some(), "{state}");
        }
        assert_eq!(sample::sent("ready"), None);
    }
}
