//! Why a program of a cluster doesn't run, and what a person can do about it.
//! In the desktop build only: the sample's programs say it themselves.

use std::collections::BTreeMap;

use ninelives_reader::cluster::{Node, Standing, Unread, Workload as Found};
use ninelives_reader::status::{Degraded, Failure, Parked, State, WorkloadSpec};
use ninelives_reader::waits::{For, waits_for};
use ninelives_reader::walk::ReadError;

use crate::data::Trouble;
use crate::follow::clean;

/// Of a stopped program that never started, whose state says only that.
pub(crate) const NEVER_STARTED: &str = "It never started.";

/// Why `found` doesn't run. `None` when it runs, is starting, or was stopped
/// after it had started.
pub(crate) fn of(found: &Found, nodes: Option<&BTreeMap<String, Node>>) -> Option<Trouble> {
    match &found.found {
        Ok(at) => standing(&found.id, at, nodes),
        Err(Unread::Short(held)) => Some(Trouble {
            why: format!(
                "{NEVER_STARTED} {}, and Felix opens none of its streams with fewer.",
                sentence(&held.short.to_string())
            ),
            next: format!(
                "Start it again under another name, with {} or with Copies left empty.",
                match held.short.up {
                    1 => "1 copy".to_string(),
                    up => format!("{up} copies"),
                }
            ),
        }),
        Err(Unread::Read(ReadError::NotReady(why))) => Some(Trouble {
            why: format!(
                "Whether it runs isn't known: no storage machine serves its records right now. \
                 Felix says: {}",
                clean(why)
            ),
            next: "This clears by itself when a storage machine that keeps them is back. If it \
                   doesn't, see whether all of them are up."
                .to_string(),
        }),
        Err(_) => None,
    }
}

fn standing(id: &str, at: &Standing, nodes: Option<&BTreeMap<String, Node>>) -> Option<Trouble> {
    match &at.state {
        State::Running | State::Claiming | State::Stopped | State::Removed => None,
        State::Waiting => waiting(&waits_for(id, &at.spec, nodes?)),
        State::Failed(failure) => Some(failed(failure)),
        State::NeedsOperator(parked) => Some(needs_you(parked)),
        State::Degraded(degraded) => Some(given_up(degraded)),
    }
}

fn waiting(waits: &For) -> Option<Trouble> {
    let (why, next) = match waits {
        For::AMoment => return None,
        For::AnyMachine => (
            "No machine is up to run it.".to_string(),
            "It starts by itself once one is.",
        ),
        For::ANewerFelixd { needs, reads } => (
            format!(
                "The machines' felixd is too old for it: it needs record level {needs}, and the \
                 newest reads up to {reads}."
            ),
            "It starts by itself once a machine is updated.",
        ),
        For::AMachineLike(labels) if labels.is_empty() => (
            "Every machine that is up is kept for other programs.".to_string(),
            "Add a machine that takes any program.",
        ),
        For::AMachineLike(labels) => (
            format!(
                "No machine that is up has the labels it asks for: {}.",
                clean(&labels.join(", "))
            ),
            "Give a machine those labels, or start it again without asking for them.",
        ),
        For::AnAbility => (
            "No machine that is up can do all that it asks for, such as calling out over HTTP."
                .to_string(),
            "Machines lists what each one can do.",
        ),
        For::Room => (
            "Every machine that could run it is full or being drained.".to_string(),
            "Stop another program, or end a drain. It then starts by itself.",
        ),
    };
    Some(Trouble {
        why,
        next: next.to_string(),
    })
}

fn failed(failure: &Failure) -> Trouble {
    Trouble {
        why: format!("Its own code failed: {}", sentence(&failure.detail)),
        next: "No machine runs it again as it is, since the same input would fail again. Start a \
               corrected module or other settings under another name."
            .to_string(),
    }
}

fn given_up(degraded: &Degraded) -> Trouble {
    let on = match degraded.node.as_str() {
        "" => "A machine".to_string(),
        node => clean(node),
    };
    Trouble {
        why: format!(
            "{on} gave it up after an error that kept coming back: {}",
            sentence(&degraded.detail)
        ),
        next: "Another machine takes it by itself. If each gives it up in turn, the cause is its \
               streams or its module and not a machine."
            .to_string(),
    }
}

/// What felixd's operating guide says of each reason it parks a program for.
fn needs_you(parked: &Parked) -> Trouble {
    let next = match parked.reason.as_str() {
        "module missing" => "Run the same module again under its name, which stores it anew.",
        "module refused" => {
            "Start it under another name with a module built for a newer workload contract."
        }
        "restart intensity exceeded" => {
            "Look in the machines' logs for why each lost it. Once that is put right, ask for it \
             again with the same module, inputs and settings."
        }
        "restore out of fuel" => "Ask for it again with the same module and inputs, and more fuel.",
        "spec conflicts with the output" => {
            "A program that has written keeps its module and inputs. Start the changed one under \
             another name."
        }
        "a record the workload needs was trimmed" | "input stream behind the workload" => {
            "What it still had to read is gone, so it can't go on. Start it again under another \
             name."
        }
        "a worker broke the protocol" => {
            "Treat its module as hostile until you know why, and look in the machine's log before \
             it runs again."
        }
        _ => "No machine takes it until that is put right and it is asked for again.",
    };
    Trouble {
        why: format!(
            "Every machine passes over it: {}",
            sentence(&parked.to_string())
        ),
        next: next.to_string(),
    }
}

/// `text` from the log as a sentence of its own.
fn sentence(text: &str) -> String {
    let text = clean(text.trim().trim_end_matches('.'));
    let mut chars = text.chars();
    match chars.next() {
        None => "it did not say why.".to_string(),
        Some(first) => format!("{}{}.", first.to_uppercase(), chars.as_str()),
    }
    .replace("..", ".")
}

/// What an unread program would run, when that is known.
pub(crate) fn spec(found: &Found) -> Option<&WorkloadSpec> {
    match &found.found {
        Ok(at) => Some(&at.spec),
        Err(Unread::Short(held)) => Some(&held.spec),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use ninelives_reader::cluster::TooFew;
    use ninelives_reader::copies::Short;
    use ninelives_reader::status::ErrorClass;

    use super::*;

    fn found(state: State) -> Found {
        let spec = WorkloadSpec::decode(
            br#"{"module":"aa","input":"in","output":"wl.x.out","state":"running"}"#,
        );
        Found {
            id: "x".to_string(),
            system: false,
            holder: Ok(None),
            found: Ok(Standing {
                state,
                spec: spec.unwrap(),
                outputs: 0,
                last_written: None,
                last_micros: None,
                behind: None,
                expected: Vec::new(),
                reads_output: BTreeMap::new(),
            }),
        }
    }

    #[test]
    fn one_with_too_many_copies_is_told_what_fits() {
        let mut w = found(State::Waiting);
        let spec = w.found.as_ref().unwrap().spec.clone();
        let short = Short { copies: 3, up: 1 };
        w.found = Err(Unread::Short(Box::new(TooFew { short, spec })));
        let said = of(&w, None).unwrap();
        assert!(
            said.why
                .starts_with("It never started. It asks for 3 copies"),
            "{said:?}"
        );
        assert!(said.next.contains("with 1 copy or"), "{said:?}");
    }

    #[test]
    fn what_runs_or_soon_will_has_no_trouble() {
        let none = BTreeMap::new();
        for state in [State::Running, State::Claiming, State::Stopped] {
            assert_eq!(of(&found(state), Some(&none)), None);
        }
        // Which machines are up is not known.
        assert_eq!(of(&found(State::Waiting), None), None);
        let said = of(&found(State::Waiting), Some(&none)).unwrap();
        assert_eq!(said.why, "No machine is up to run it.");
    }

    #[test]
    fn felixds_own_reasons_are_given_with_what_to_do() {
        let failed = State::Failed(Failure {
            class: ErrorClass::Poison,
            detail: "trap: \u{1b}unreachable.".to_string(),
        });
        let said = of(&found(failed), None).unwrap();
        assert_eq!(said.why, "Its own code failed: Trap: \u{fffd}unreachable.");
        let parked = |reason: &str| {
            let (reason, detail) = (reason.to_string(), String::new());
            of(
                &found(State::NeedsOperator(Parked { reason, detail })),
                None,
            )
            .unwrap()
        };
        let missing = parked("module missing");
        assert!(missing.why.ends_with(": Module missing."), "{missing:?}");
        assert!(
            missing.next.contains("the same module again"),
            "{missing:?}"
        );
        assert!(parked("something newer").next.contains("asked for again"));
        let given_up = State::Degraded(Degraded {
            class: "transient".to_string(),
            node: "core-1".to_string(),
            detail: String::new(),
        });
        let said = of(&found(given_up), None).unwrap();
        assert!(said.why.starts_with("core-1 gave it up"), "{said:?}");
    }

    #[test]
    fn records_nobody_serves_now_are_not_a_program_that_failed() {
        let mut w = found(State::Waiting);
        w.found = Err(Unread::Read(ReadError::NotReady("moving".to_string())));
        let said = of(&w, None).unwrap();
        assert!(
            said.why.contains("isn't known") && said.why.ends_with("moving"),
            "{said:?}"
        );
    }
}
