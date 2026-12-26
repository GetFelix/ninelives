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
    Some(match &last.ask {
        Ask::Attach {
            volume,
            vm,
            restart: true,
            ..
        } => match last.steps.is_empty() {
            true => format!("Step 1 of 2: attaching {volume} to {vm}."),
            false => format!("Step 2 of 2: {volume} is attached. Asking {vm} to restart."),
        },
        _ => "Waiting for the answer…".to_string(),
    })
}

/// How it ended, once it did.
pub(crate) fn said(last: &Last) -> Option<Said> {
    let (step, sent) = last.steps.last().filter(|_| last.over)?;
    let mut said = match (&last.ask, step) {
        (Ask::Attach { volume, vm, .. }, Step::Restart) => restarted(sent, volume, vm),
        (ask, _) => only(ask, sent),
    };
    if *step == Step::First
        && let Ask::Attach {
            volume,
            vm,
            restart: true,
            ..
        } = &last.ask
    {
        // The other half of what was asked for is not done.
        said.fine = false;
        said.detail
            .push_str(&format!(" {vm} was not asked to restart."));
        if open(sent) {
            said.detail.push_str(&format!(
                " If {volume} is under Disks there, press Restart to give it to {vm} now."
            ));
        }
    }
    for (step, sent) in &last.steps {
        let of = match step {
            Step::Restart => " to the restart",
            Step::First if last.ask.restarts_after() => " to the attach",
            Step::First => "",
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
        Ask::Restart { vm } => format!("restart {vm}"),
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
        Ask::Start { vm }
        | Ask::Stop { vm }
        | Ask::Restart { vm }
        | Ask::Attach { vm, .. }
        | Ask::Detach { vm, .. } => format!("Look at {vm}'s page"),
    }
}

/// It is not known whether the request counts.
fn open(sent: &Sent) -> bool {
    matches!(
        sent,
        Sent::Unanswered { .. } | Sent::Maybe(_) | Sent::Unsettled(_)
    )
}

/// How the first request ended, or the only one.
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
        Sent::Kept(why) => bad(format!("{of_it} was not sent."), why.to_string()),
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
        (Ask::Restart { vm }, "changed", _) => (
            format!("{vm} is asked to restart."),
            format!(
                "Its machine powers it down, ends it after two minutes if it does not go, and starts it again. If a disk of it is not handed over yet, it runs on until that is. Look at {vm}'s page for its state, also when the machine cannot."
            ),
        ),
        (Ask::Attach { volume, vm, .. }, "changed", _) => (
            format!("{volume} is attached to {vm}."),
            format!(
                "{} If {vm} is off, {}.",
                next_start(volume, vm),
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
        "press Start once Disks on {vm}'s page lists it without “not handed over yet”. A start before that leaves {volume} out"
    )
}

/// When a VM that runs has `volume`, a disk of its, if nobody restarts it.
/// Some machines give a disk to a VM as it runs.
fn next_start(volume: &str, vm: &str) -> String {
    format!(
        "{vm} has {volume} from its next start, or sooner if its machine can give it to a virtual machine that runs."
    )
}

/// How the restart after an attach ended. The attach was done. Nobody looked at
/// the VM since, so how it runs is not said.
fn restarted(sent: &Sent, volume: &str, vm: &str) -> Said {
    let left = next_start(volume, vm);
    let twice = format!(
        "The restart may still come. Look at {vm}'s state on its page first: Restart there would restart it once more."
    );
    let (and, detail) = match sent {
        Sent::Did { outcome, .. } if outcome == "changed" => {
            return Said {
                fine: true,
                title: format!("{volume} is attached to {vm}, and {vm} is asked to restart."),
                detail: format!(
                    "Once its machine has {volume} ready, it powers {vm} down, ends it after two minutes if it does not go, and starts it again with {volume}. Until then {vm} runs on. If the machine cannot get {volume} ready, its reason shows at the top of {vm}'s page, and the restart waits until it can or until you detach {volume}."
                ),
                ..Said::default()
            };
        }
        Sent::Did { by, outcome, .. } => (
            format!("{by} answered the restart: {outcome}"),
            format!("Look at {vm}'s page to see what came of it."),
        ),
        Sent::Refused { reason, .. } if raced(sent) => (
            format!(
                "the restart was refused: somebody else asked for something about {vm} meanwhile"
            ),
            format!(
                "{reason} The restart changed nothing. Look at {vm}'s page for what is wanted of it now."
            ),
        ),
        Sent::Refused {
            by, word, reason, ..
        } => (
            format!("{by} refused to restart it: {word}"),
            format!("{reason} The restart changed nothing. {left}"),
        ),
        Sent::Unanswered { by, .. } => (
            "the restart was accepted and not answered yet".to_string(),
            format!("{} said nothing in time. {twice}", begins(by)),
        ),
        Sent::Maybe(why) => (
            "the restart may have been sent".to_string(),
            format!("{why} {twice}"),
        ),
        Sent::Unsettled(why) => (
            "the restart was sent and not answered yet".to_string(),
            format!("{why} {twice}"),
        ),
        Sent::Kept(why) => (
            "the restart was not sent".to_string(),
            format!("{why} {left} To restart it now, press Restart on its page."),
        ),
    };
    Said {
        title: format!("{volume} is attached to {vm}, and {and}."),
        detail,
        ..Said::default()
    }
}

/// Admission refused it because somebody else asked for something about the
/// same thing after what it was made from.
fn raced(sent: &Sent) -> bool {
    matches!(sent, Sent::Refused { word, .. } if word == "changed_since")
}
