//! What a person is told of what they asked for: while it goes on, and once
//! it is over.

use super::form::Form;
use super::{Ask, Last, Noun, Sent, Step};

/// How something ended.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Said {
    pub(crate) fine: bool,
    pub(crate) title: String,
    pub(crate) detail: String,
    /// The answers, each with whose it is and its path.
    pub(crate) answers: Vec<(String, String)>,
    /// The machines that were passed over, and why.
    pub(crate) passed: Vec<(String, String)>,
}

/// Whether the thing was made.
pub(crate) fn made(last: &Last) -> bool {
    matches!(last.ask, Ask::Make(_))
        && last
            .steps
            .iter()
            .any(|(_, sent)| matches!(sent, Sent::Did { .. }))
}

/// What goes on now, for the thing that is not over.
pub(crate) fn going(last: &Last) -> Option<String> {
    if last.over {
        return None;
    }
    let Ask::Attach {
        volume,
        vm,
        restart: true,
        ..
    } = &last.ask
    else {
        return Some("Waiting for the answer…".to_string());
    };
    Some(match last.steps.last().map(|(step, _)| step) {
        None | Some(Step::Only) => format!("Looking at {vm} and {volume}. Nothing is sent yet."),
        Some(Step::Look) => format!("Step 1 of 3: asking {vm} to stop."),
        Some(Step::Stop) => format!(
            "Step 1 of 3: waiting until {vm} is off. Its machine ends it after two minutes if it does not power down."
        ),
        Some(Step::Off) => format!("Step 2 of 3: {vm} is off. Attaching {volume}."),
        Some(Step::Attach) => {
            format!("Step 2 of 3: waiting until {vm}'s machine has {volume} ready for it.")
        }
        Some(Step::Disk | Step::Start) => format!("Step 3 of 3: starting {vm}."),
    })
}

/// How it ended, once it did.
pub(crate) fn said(last: &Last) -> Option<Said> {
    let (step, sent) = last.steps.last().filter(|_| last.over)?;
    let mut said = match &last.ask {
        Ask::Attach {
            volume,
            vm,
            restart: true,
            ..
        } => halted(*step, sent, volume, vm),
        ask => only(ask, sent),
    };
    for (step, sent) in &last.steps {
        let of = match step {
            Step::Stop => " to the stop",
            Step::Attach => " to the attach",
            Step::Start => " to the start",
            Step::Only | Step::Look | Step::Off | Step::Disk => "",
        };
        let mut answer = |by: &str, at: &str| {
            let whose = format!("{}'s answer{of}", begins(by));
            said.answers.push((whose, at.to_string()));
        };
        match sent {
            Sent::Refused {
                by,
                decision,
                answer: its,
                passed,
                ..
            } => {
                answer("admission", decision);
                if let Some(at) = its {
                    answer(by, at);
                }
                said.passed.extend(passed.iter().cloned());
            }
            Sent::Did {
                by,
                decision,
                answer: at,
                passed,
                ..
            } => {
                answer("admission", decision);
                answer(by, at);
                said.passed.extend(passed.iter().cloned());
            }
            Sent::Unanswered { decision, .. } => answer("admission", decision),
            _ => {}
        }
    }
    Some(said)
}

/// `text` with a capital, so that it begins a sentence.
fn capital(text: &str) -> String {
    let mut chars = text.chars();
    let first = chars.next().map(|c| c.to_uppercase().to_string());
    format!("{}{}", first.unwrap_or_default(), chars.as_str())
}

/// A program's own name is not written with a capital.
fn begins(by: &str) -> String {
    match by {
        "vm-placement" => by.to_string(),
        by => capital(by),
    }
}

/// What was asked for, as in "refused to …".
fn words(ask: &Ask) -> String {
    match ask {
        Ask::Make(form) => format!("make the {} {}", form.noun.words(), form.name()),
        Ask::Start { vm } => format!("start {vm}"),
        Ask::Stop { vm } => format!("stop {vm}"),
        Ask::Attach { volume, vm, .. } => format!("attach {volume} to {vm}"),
        Ask::Detach { volume, vm } => format!("detach {volume} from {vm}"),
    }
}

/// Where to see whether it was done.
fn look(ask: &Ask) -> String {
    match ask {
        Ask::Make(form) => {
            let list = match form.noun {
                Noun::Vm => "virtual machines",
                Noun::Volume => "volumes",
                Noun::Network => "networks",
            };
            format!("Look for {} among the {list}", form.name())
        }
        Ask::Start { vm } | Ask::Stop { vm } | Ask::Attach { vm, .. } | Ask::Detach { vm, .. } => {
            format!("Look at {vm}'s page")
        }
    }
}

/// How the one request there was ended.
fn only(ask: &Ask, sent: &Sent) -> Said {
    let to = words(ask);
    let of_it = format!("The request to {to}");
    let look = look(ask);
    let bad = |title: String, detail: String| Said {
        title,
        detail,
        ..Said::default()
    };
    match sent {
        Sent::Did {
            by, outcome, host, ..
        } => did(ask, by, outcome, host.as_deref()),
        Sent::Refused {
            by, word, reason, ..
        } => bad(
            format!("{} refused to {to}: {word}.", begins(by)),
            match raced(sent) {
                true => format!(
                    "{reason} Nothing was changed. Open it again to ask for it on what is there now."
                ),
                false => format!("{reason} Nothing was changed."),
            },
        ),
        Sent::Unanswered { by, .. } => bad(
            format!("{of_it} was accepted and not answered yet."),
            format!(
                "Admission accepted it, and {by} said nothing in time. It may still be done. {look} before you ask again, and see whether {by} runs."
            ),
        ),
        Sent::Maybe(why) => bad(
            format!("{of_it} may have been sent."),
            format!("{why} {look} before you ask again. It is not sent again by itself."),
        ),
        Sent::Unsettled(why) => bad(
            format!("{of_it} was sent and not answered yet."),
            format!(
                "{why} It may still be done. {look} before you ask again. It is not sent again by itself."
            ),
        ),
        Sent::Kept(why) | Sent::Waited(why) => {
            bad(format!("{of_it} was not sent."), why.to_string())
        }
        Sent::Seen | Sent::Taken => bad(format!("{of_it} was not sent."), String::new()),
    }
}

/// What the controller's answer means for the person.
fn did(ask: &Ask, by: &str, outcome: &str, host: Option<&str>) -> Said {
    let (title, detail) = match (ask, outcome, host) {
        (Ask::Make(form), "placed", Some(host)) if form.noun == Noun::Vm => (
            format!("{} is on {host}.", form.name()),
            "Its new volumes are made there, and then it starts. Its page shows what its machine says of it, also when it cannot do it.".to_string(),
        ),
        (Ask::Make(form), "made", Some(host)) if form.noun == Noun::Volume => (
            format!("{} is made, on {host}.", form.name()),
            "Its page shows what that machine says of it, also when it cannot make the file.".to_string(),
        ),
        (Ask::Make(form), "made", None) if form.noun == Noun::Volume => (
            format!("{} is made.", form.name()),
            "It is on no machine yet: the first virtual machine that uses it decides.".to_string(),
        ),
        (Ask::Make(form), "made", _) => (format!("{} is made.", form.name()), String::new()),
        (Ask::Start { vm }, "changed", _) => (
            format!("{vm} is asked to start."),
            "Its machine starts it. Its page shows its state, also when the machine cannot.".to_string(),
        ),
        (Ask::Stop { vm }, "changed", _) => (
            format!("{vm} is asked to stop."),
            "Its machine powers it down, and ends it after two minutes if it does not go.".to_string(),
        ),
        (Ask::Attach { volume, vm, .. }, "changed", _) => (
            format!("{volume} is attached to {vm}."),
            format!(
                "{vm} sees it from its next start. If {vm} is off, {}.",
                once_handed(volume, vm)
            ),
        ),
        (Ask::Detach { volume, vm }, "changed", _) => (
            format!("{volume} is detached from {vm}."),
            format!(
                "If {vm} runs, it keeps {volume} open until it stops, and no other virtual machine can have it before."
            ),
        ),
        (ask, outcome, _) => (
            format!("{} answered: {outcome}.", begins(by)),
            format!("{} to see what came of it.", look(ask)),
        ),
    };
    let asks_for = match ask {
        Ask::Make(form) => fixed(form),
        _ => None,
    };
    Said {
        fine: true,
        title,
        detail: [Some(detail).filter(|d| !d.is_empty()), asks_for]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" "),
        ..Said::default()
    }
}

/// The answer does not wait for the address controller, which gives a card its
/// address or says why not.
fn fixed(form: &Form) -> Option<String> {
    let cards = form.words(super::form::NETWORKS);
    (form.noun == Noun::Vm && cards.iter().any(|c| c.contains('='))).then(|| {
        "Whether its cards have the addresses you gave shows under Network cards.".to_string()
    })
}

/// When a VM can be started so that it has `volume`, a disk of its. A start
/// before that is granted too, and leaves it out.
fn once_handed(volume: &str, vm: &str) -> String {
    format!(
        "press Start once Disks on {vm}'s page no longer says “not handed over yet” beside it. A start before that leaves {volume} out"
    )
}

/// How an attach with a restart ended: at which step, how the VM was seen last,
/// and what to press next. Nobody looked at the VM after a request that was
/// refused or not answered, so that it is off is not said of it then.
fn halted(step: Step, sent: &Sent, volume: &str, vm: &str) -> Said {
    // What went wrong with the request of `what`, and what is `not` so for it.
    let wrong = |what: &str, request: &str, not: &str| match sent {
        Sent::Refused { reason, .. } if raced(sent) => (
            format!("Somebody else asked for something about {vm} meanwhile, so {not}."),
            reason.clone(),
        ),
        Sent::Refused {
            by, word, reason, ..
        } => (
            format!("{} refused to {what}: {word}.", begins(by)),
            reason.clone(),
        ),
        Sent::Unanswered { by, .. } => (
            format!("The request to {what} was accepted and not answered."),
            format!("{} said nothing in time. It may still be done.", begins(by)),
        ),
        Sent::Maybe(why) => (
            format!("The request to {what} may have been sent."),
            why.clone(),
        ),
        Sent::Unsettled(why) => (
            format!("The request to {what} was sent and not answered."),
            format!("{why} It may still be done."),
        ),
        Sent::Kept(why) | Sent::Waited(why) => (format!("{request} was not sent."), why.clone()),
        Sent::Did { .. } | Sent::Seen | Sent::Taken => {
            (format!("{request} was not sent."), String::new())
        }
    };
    // It is not known whether the request counts.
    let open = matches!(
        sent,
        Sent::Unanswered { .. } | Sent::Maybe(_) | Sent::Unsettled(_)
    );
    let handed = once_handed(volume, vm);
    let look = format!("Look at {vm}'s state on its page.");
    let (title, why, left) = match step {
        Step::Only | Step::Look => {
            let (_, why) = wrong("", "", "");
            (
                format!("{vm} was not restarted."),
                why,
                format!("Nothing was sent. {vm} is as it was, and {volume} is not attached."),
            )
        }
        Step::Stop => {
            let (title, why) = wrong(&format!("stop {vm}"), "The stop", "it was not stopped");
            let left = if open {
                format!(
                    "This was step 1 of 3, and nothing more was sent: {volume} is not attached. {look} If it goes off, attach {volume}, and {handed}."
                )
            } else {
                format!(
                    "This was step 1 of 3. It changed nothing: {volume} is not attached. {look} If it runs, you can still attach {volume} for the next start."
                )
            };
            (title, why, left)
        }
        Step::Off => match sent {
            Sent::Taken => (
                format!("Somebody else started {vm}."),
                String::new(),
                format!(
                    "This was after step 1 of 3, the stop. {vm} runs or is starting, and {volume} is not attached. Nothing more was sent."
                ),
            ),
            _ => (
                format!("{vm} was asked to stop, and was not seen to be off."),
                wrong("", "", "").1,
                format!(
                    "This was after step 1 of 3, and nothing more was sent: {volume} is not attached. {look} Once it is off, attach {volume}, and {handed}."
                ),
            ),
        },
        Step::Attach => {
            let (title, why) = wrong(
                &format!("attach {volume} to {vm}"),
                "The attach",
                &format!("{volume} was not attached"),
            );
            let left = if open {
                format!(
                    "This was step 2 of 3. {vm} was off before it. {look} If {volume} is under Disks there, {handed}. If it does not come, attach it again."
                )
            } else {
                format!(
                    "This was step 2 of 3. {vm} was off before it, and {volume} is not attached. {look} If it is still off, press Start to run it without {volume}. Or attach {volume} again, and {handed}."
                )
            };
            (title, why, left)
        }
        Step::Disk => match sent {
            Sent::Taken => (
                format!("Somebody else started {vm} before it had {volume}."),
                String::new(),
                format!(
                    "This was after step 2 of 3. {volume} is attached, and {vm} sees it from its next start. Nothing more was sent."
                ),
            ),
            _ => (
                format!("{volume} is attached, and {vm} does not have it ready."),
                wrong("", "", "").1,
                format!(
                    "This was after step 2 of 3, and {vm} was last seen off. To run it with {volume}, {handed}."
                ),
            ),
        },
        Step::Start => match sent {
            Sent::Did { .. } => {
                return Said {
                    fine: true,
                    title: format!("{vm} is asked to start, with {volume}."),
                    detail:
                        "Its machine starts it. Its page shows its state, also when the machine cannot."
                            .to_string(),
                    ..Said::default()
                };
            }
            _ => {
                let (title, why) = wrong(&format!("start {vm}"), "The start", "it was not started");
                let left = if open {
                    format!(
                        "This was step 3 of 3. {volume} is attached. {look} If it stays off, press Start."
                    )
                } else {
                    format!(
                        "This was step 3 of 3. {vm} was off before it, with {volume} attached. {look} If it is off and is to run, press Start."
                    )
                };
                (title, why, left)
            }
        },
    };
    Said {
        title,
        detail: match why.is_empty() {
            true => left,
            false => format!("{why} {left}"),
        },
        ..Said::default()
    }
}

/// Admission refused it because somebody else asked for something about the
/// same thing after what it was made from.
fn raced(sent: &Sent) -> bool {
    matches!(sent, Sent::Refused { word, .. } if word == "changed_since")
}
