//! Starting, stopping and restarting a virtual machine, and attaching and detaching a
//! volume: what is opened from its page, and what came of the last request.
//! What is sent, and by whom, is in src/changes.rs.

use std::rc::Rc;

use dioxus::prelude::*;

use super::shared::Led;
use crate::changes::form::{SERIAL, VM, VOLUME};
use crate::changes::{self, Ask, Changer, Last, Look, Noun, said, use_plan};
use crate::feed::Place;
use crate::library::form;
use crate::pages::start::Input;

/// What is open on a page, and the button that opened it.
#[derive(Clone, Copy, PartialEq)]
pub(super) struct Opening {
    open: Signal<Option<Ask>>,
    opener: Signal<Option<Rc<MountedData>>>,
    /// How many times one was opened. A form that is opened again is a new
    /// one: what was typed into the old one is no part of its request.
    turn: Signal<u32>,
}

impl Opening {
    fn open(mut self, ask: Ask, by: Option<Rc<MountedData>>) {
        self.opener.set(by);
        let turn = self.turn.peek().wrapping_add(1);
        self.turn.set(turn);
        self.open.set(Some(ask));
    }

    /// Closes it, and gives the button the focus back.
    fn close(mut self) {
        self.open.set(None);
        if let Some(opener) = self.opener.peek().clone() {
            spawn(async move {
                // Failing to focus leaves the focus where it was.
                let _ = opener.set_focus(true).await;
            });
        }
    }

    pub(super) fn shown(&self) -> Option<Ask> {
        self.open.read().clone()
    }

    fn change(mut self, ask: Ask) {
        self.open.set(Some(ask));
    }
}

/// For the page of one thing.
pub(super) fn use_opening(noun: Noun, name: &str) -> Opening {
    let shown = use_context::<Changer>().shown;
    let open = use_signal(|| {
        let open = changes::opened(shown.peek().as_deref());
        open.filter(|ask| ask.is_of(noun, name))
    });
    Opening {
        open,
        opener: use_signal(|| None),
        turn: use_signal(|| 0),
    }
}

/// A button that opens `ask`.
#[component]
pub(super) fn Opens(opening: Opening, ask: Ask, label: String) -> Element {
    let mut at = use_signal(|| None::<Rc<MountedData>>);
    rsx! {
        button {
            class: "btn",
            r#type: "button",
            onmounted: move |e| at.set(Some(e.data())),
            onclick: move |_| opening.open(ask.clone(), at.peek().clone()),
            {label}
        }
    }
}

/// What the other end of an attach or a detach can be.
#[derive(Clone, PartialEq, Debug, Default)]
pub(super) struct Picks {
    pub(super) names: Vec<String>,
    /// These are all there are. If not, one that is not here can be typed.
    pub(super) whole: bool,
}

/// What is open, below the heading of a page. `running` are the virtual
/// machines that are wanted on, and `late` the volumes that the one of the page
/// has and is not handed yet.
#[component]
pub(super) fn Opened(
    opening: Opening,
    noun: Noun,
    picks: Picks,
    running: Vec<String>,
    #[props(default)] late: Vec<String>,
) -> Element {
    let open = opening.open.read().clone();
    rsx! {
        // At most one. A key counts only in a list, and what is asked for keeps
        // its fields while they change.
        for ask in open {
            Open {
                key: "{opening.turn}",
                opening,
                noun,
                picks: picks.clone(),
                running: running.clone(),
                late: late.clone(),
                ask,
            }
        }
    }
}

/// What to know before it is sent now: which disks a start would leave out or
/// a restart waits for, or that a restart may start a VM that is off. `running`
/// are those that are wanted on.
fn early(ask: &Ask, late: &[String], running: &[String]) -> Option<String> {
    let (vm, restart) = match ask {
        Ask::Start { vm } => (vm, false),
        Ask::Restart { vm }
        | Ask::Attach {
            vm, restart: true, ..
        } => (vm, true),
        _ => return None,
    };
    if ask.restarts_after() && !running.contains(vm) {
        return Some(format!(
            "{vm} is not known to run now. If it is off, the restart starts it."
        ));
    }
    let (are, them) = match late {
        [] => return None,
        [_] => ("is", "it"),
        _ => ("are", "them"),
    };
    let then = match restart {
        true => format!("If you restart it now, it runs on and restarts once it has {them}."),
        false => format!(
            "If you start it now, it runs without {them}. Wait until Disks below no longer says so."
        ),
    };
    Some(format!(
        "{} {are} not handed over to {vm} yet. {then}",
        late.join(", ")
    ))
}

/// What it is called, and what it does.
fn told(ask: &Ask) -> (String, String) {
    match ask {
        // Made on a page of its own.
        Ask::Make(form) => (format!("Make {}", form.name()), String::new()),
        Ask::Start { vm } => (
            format!("Start {vm}"),
            format!(
                "{vm}'s machine starts it, with the changes that were made to it since it last started. A disk that is not handed over yet is left out."
            ),
        ),
        Ask::Stop { vm } => (
            format!("Stop {vm}"),
            format!(
                "{vm} is asked to power down. Its machine ends it after two minutes if it does not go. Its volumes and addresses stay."
            ),
        ),
        Ask::Restart { vm } => (
            format!("Restart {vm}"),
            format!(
                "{vm}'s machine powers it down, ends it after two minutes if it does not go, and starts it again with the changes that were made to it. It is off for a short while. If it is off already, it is started."
            ),
        ),
        Ask::Attach {
            restart,
            volume,
            vm,
            ..
        } => {
            let title = match (volume.is_empty(), vm.is_empty()) {
                (true, _) => format!("Attach a volume to {vm}"),
                (_, true) => format!("Attach {volume}"),
                _ if *restart => format!("Attach {volume} and restart {vm}"),
                _ => format!("Attach {volume} to {vm}"),
            };
            (
                title,
                "A volume belongs to one virtual machine at a time, and both are on one machine."
                    .to_string(),
            )
        }
        Ask::Detach { volume, vm } => {
            let title = match volume.is_empty() {
                true => format!("Detach a volume from {vm}"),
                false => format!("Detach {volume} from {vm}"),
            };
            (
                title,
                format!(
                    "What is on the volume stays. If {vm} runs, it keeps the volume open until it stops, and no other virtual machine can have it before."
                ),
            )
        }
    }
}

/// What the button that sends it says.
fn button(ask: &Ask) -> String {
    match ask {
        Ask::Make(_) => "Make".to_string(),
        Ask::Start { vm } => format!("Start {vm}"),
        Ask::Stop { vm } => format!("Stop {vm}"),
        Ask::Restart { vm } => format!("Restart {vm}"),
        Ask::Attach { restart: true, .. } => "Attach and restart".to_string(),
        Ask::Attach { .. } => "Attach".to_string(),
        Ask::Detach { .. } => "Detach".to_string(),
    }
}

/// Why it cannot be sent now, if it cannot.
fn held(sample: bool, asking: bool, look: &Look) -> Option<&'static str> {
    if sample {
        return Some("This is sample data, so nothing is sent.");
    }
    if asking {
        return Some("Another request is waiting for its answer.");
    }
    match look {
        Look::Found(_) => None,
        Look::Looking => Some("Looking at the cluster…"),
        Look::Nothing => Some("Fill in what is needed first."),
        Look::Cannot(_) => Some("This cannot be asked for now."),
    }
}

#[component]
fn Open(
    opening: Opening,
    noun: Noun,
    picks: Picks,
    running: Vec<String>,
    late: Vec<String>,
    ask: Ask,
) -> Element {
    let changer = use_context::<Changer>();
    let sample = use_context::<Place>().sample();
    let (look, mut turn) = use_plan(opening.open.into());
    let why = held(sample, changer.asking(), &look);
    let (title, does) = told(&ask);
    let sends = button(&ask);
    let plan = match &look {
        Look::Found(plan) => Some(plan.clone()),
        _ => None,
    };
    rsx! {
        div {
            class: "callout calm start",
            style: "margin-bottom:var(--space-3);overflow-wrap:anywhere",
            role: "group",
            "aria-label": "{title}",
            tabindex: "-1",
            onmounted: move |e| async move {
                let _ = e.set_focus(true).await;
            },
            onkeydown: move |e| {
                if e.key() == Key::Escape {
                    opening.close();
                }
            },
            h2 { class: "panel-title", "{title}" }
            p { "{does}" }
            if let Some(why) = early(&ask, &late, &running) {
                div { class: "callout", role: "alert", "{why}" }
            }
            Fields { opening, noun, picks, running, ask: ask.clone() }
            match &look {
                Look::Nothing => rsx! {},
                Look::Looking => rsx! { p { class: "muted", "Looking at the cluster…" } },
                Look::Cannot(why) => rsx! {
                    div { class: "callout", role: "alert",
                        span { class: "strong", "Nothing was sent. " }
                        "{why}"
                    }
                },
                Look::Found(plan) => rsx! { Requests { plan: (**plan).clone() } },
            }
            div { class: "acts",
                button {
                    class: if why.is_some() { "btn off" } else { "btn primary" },
                    r#type: "button",
                    disabled: why.is_some(),
                    "aria-describedby": "change-said",
                    onclick: move |_| {
                        if let Some(plan) = plan.clone().filter(|_| !sample && !changer.asking()) {
                            changer.send.call(*plan);
                            opening.close();
                        }
                    },
                    "{sends}"
                }
                if ask.reads().is_some() && !sample {
                    button {
                        class: "btn",
                        r#type: "button",
                        onclick: move |_| {
                            let next = turn.peek().wrapping_add(1);
                            turn.set(next);
                        },
                        "Read again"
                    }
                }
                button { class: "btn", r#type: "button", onclick: move |_| opening.close(), "Cancel" }
                span { id: "change-said", class: "xs muted", role: "status", {why.unwrap_or_default()} }
            }
        }
    }
}

/// The command that sends the same, and the requests as they are sent. Those are
/// long, so they are closed at first and leave the button in sight, unless there
/// is no command to read.
#[component]
pub(super) fn Requests(plan: changes::Plan) -> Element {
    let several = plan.requests.len() > 1;
    let command = plan.ask.command();
    rsx! {
        p { class: "muted",
            match (&command, several) {
                (_, true) => "Two requests to admission, sent as you, each once: the attach, and the restart only once the attach is done. fx has this command for the first, and none for the restart:",
                (Some(_), _) => "One request to admission, sent as you. This command sends the same:",
                (None, _) => "One request to admission, sent as you. fx has no command for it.",
            }
        }
        if let Some(command) = &command {
            pre { class: "code", "{command}" }
        }
        details { open: command.is_none(),
            summary {
                if several { "The exact requests" } else { "The exact request" }
            }
            if several {
                p { class: "muted",
                    "The second also gets an “if” that names the first, once that is sent. So admission refuses the restart if somebody else asked for something about this virtual machine in between."
                }
            }
            for (i , request) in plan.requests.iter().enumerate() {
                pre { key: "{i}", class: "code", "{request}" }
            }
        }
    }
}

/// What is to be filled in of it, on the page of a `noun`.
#[component]
fn Fields(opening: Opening, noun: Noun, picks: Picks, running: Vec<String>, ask: Ask) -> Element {
    let faults = changes::faults(&ask);
    // An empty field is not wrong yet.
    let wrong = |place: &str, text: &str| faults.get(place).filter(|_| !text.is_empty()).cloned();
    match (ask.clone(), noun) {
        (
            Ask::Attach {
                volume,
                vm,
                serial,
                restart,
            },
            _,
        ) => {
            let (with_serial, with_restart) = (ask.clone(), ask.clone());
            // Also once it is off, so that a restart that was chosen can be
            // taken back.
            let on = running.contains(&vm) || restart;
            rsx! {
                if noun == Noun::Volume {
                    Pick {
                        place: VM,
                        label: "Virtual machine",
                        hint: "One on the machine that the volume is on, or any if it is on none yet.",
                        value: vm.clone(),
                        fault: wrong(VM, &vm),
                        picks,
                        onpick: move |vm: String| {
                            // Whether to restart was said of another one.
                            opening.change(Ask::Attach {
                                volume: volume.clone(),
                                vm,
                                serial: serial.clone(),
                                restart: false,
                            });
                        },
                    }
                } else {
                    Pick {
                        place: VOLUME,
                        label: "Volume",
                        hint: "One that no virtual machine has, on the same machine or on none yet.",
                        value: volume.clone(),
                        fault: wrong(VOLUME, &volume),
                        picks,
                        onpick: {
                            let (vm, serial) = (vm.clone(), serial.clone());
                            move |volume: String| {
                                opening.change(Ask::Attach {
                                    volume,
                                    vm: vm.clone(),
                                    serial: serial.clone(),
                                    restart,
                                });
                            }
                        },
                    }
                }
                Input {
                    place: SERIAL,
                    label: "Serial",
                    hint: "What the virtual machine sees the disk by. Left out, it is the volume's name if that is 1 to 20 characters.",
                    value: match &ask {
                        Ask::Attach { serial, .. } => serial.clone(),
                        _ => String::new(),
                    },
                    fault: faults.get(SERIAL).cloned(),
                    needed: false,
                    onchange: move |text: String| {
                        if let Ask::Attach { volume, vm, restart, .. } = with_serial.clone() {
                            opening.change(Ask::Attach { volume, vm, serial: text.trim().to_string(), restart });
                        }
                    },
                    onleave: move |(): ()| {},
                }
                if on {
                    When {
                        vm: vm.clone(),
                        restart,
                        onpick: move |now: bool| {
                            if let Ask::Attach { volume, vm, serial, .. } = with_restart.clone() {
                                opening.change(Ask::Attach { volume, vm, serial, restart: now });
                            }
                        },
                    }
                }
            }
        }
        (Ask::Detach { volume, vm }, Noun::Vm) => rsx! {
            Pick {
                place: VOLUME,
                label: "Volume",
                hint: "The one it boots from cannot be detached.",
                value: volume.clone(),
                fault: wrong(VOLUME, &volume),
                picks,
                onpick: move |volume: String| {
                    opening.change(Ask::Detach { volume, vm: vm.clone() });
                },
            }
        },
        _ => rsx! {},
    }
}

/// When a virtual machine that runs gets the volume.
#[component]
fn When(vm: String, restart: bool, onpick: EventHandler<bool>) -> Element {
    rsx! {
        fieldset { class: "choice",
            legend { "When does {vm} get the volume?" }
            label {
                input {
                    r#type: "radio",
                    name: "change-when",
                    checked: !restart,
                    onchange: move |_| onpick.call(false),
                }
                span {
                    "At its next start"
                    span { class: "hint", "{vm} runs on. It has the volume once somebody restarts it, or sooner if its machine can give it to a virtual machine that runs." }
                }
            }
            label {
                input {
                    r#type: "radio",
                    name: "change-when",
                    checked: restart,
                    onchange: move |_| onpick.call(true),
                }
                span {
                    "Attach and restart"
                    span { class: "hint",
                        "{vm} is given the volume and then restarted, so it is off for a short while. If the attach is refused, {vm} runs on as it is. The second request follows as soon as the first is answered. Closing this app after that changes nothing."
                    }
                }
            }
        }
    }
}

/// One of `picks`, or a name that is typed when those are not all.
#[component]
fn Pick(
    place: String,
    label: String,
    hint: String,
    value: String,
    #[props(!optional)] fault: Option<String>,
    picks: Picks,
    onpick: EventHandler<String>,
) -> Element {
    if !picks.whole {
        let known = match picks.names.is_empty() {
            true => String::new(),
            false => format!(" Of those that were read: {}.", picks.names.join(", ")),
        };
        return rsx! {
            Input {
                place,
                label,
                hint: "{hint}{known}",
                value,
                fault,
                needed: true,
                onchange: move |text: String| onpick.call(text.trim().to_string()),
                onleave: move |(): ()| {},
            }
        };
    }
    // One that was chosen stays, also when the list changes under it.
    let gone = !value.is_empty() && !picks.names.contains(&value);
    rsx! {
        div { class: "setting",
            label { r#for: "{place}", {label} }
            select {
                class: "input",
                id: "{place}",
                "aria-describedby": if fault.is_some() { "{place}-hint {place}-fault" } else { "{place}-hint" },
                "aria-invalid": if fault.is_some() { "true" } else { "false" },
                "aria-required": "true",
                onchange: move |e| onpick.call(e.value()),
                option { value: "", selected: value.is_empty(), "Choose one" }
                if gone {
                    option { value: "{value}", selected: true, "{value}" }
                }
                for name in picks.names.iter() {
                    option { key: "{name}", value: "{name}", selected: *name == value, "{name}" }
                }
            }
            span { class: "hint", id: "{place}-hint",
                {hint}
                if picks.names.is_empty() {
                    " There is none now."
                }
            }
            if let Some(why) = &fault {
                span { class: "fault", id: "{place}-fault", {form::fault(why)} }
            }
        }
    }
}

/// What came of the last request about this thing, or what it waits for.
#[component]
pub(super) fn Came(noun: Noun, name: String) -> Element {
    let place = use_context::<Place>();
    let last = use_context::<Changer>().last.read().clone();
    let last = last.filter(|l| l.place == place && l.ask.is_of(noun, &name));
    let going = last.as_ref().and_then(said::going);
    rsx! {
        // It is there before it says something, so that a screen reader does.
        p { class: "note", role: "status", {going.unwrap_or_default()} }
        if let Some(last) = last {
            Answered { last }
        }
    }
}

/// How a request ended, with the answers to it.
#[component]
pub(super) fn Answered(last: Last) -> Element {
    let place = use_context::<Place>();
    let Some(said) = said::said(&last) else {
        return rsx! {};
    };
    let elsewhere = (last.place != place).then(|| last.place.name().to_string());
    rsx! {
        div {
            class: if said.fine { "callout calm" } else { "callout" },
            style: "margin-bottom:var(--space-3);overflow-wrap:anywhere",
            role: "alert",
            if let Some(cluster) = &elsewhere {
                "On {cluster}: "
            }
            span { class: "strong", "{said.title}" }
            " {said.detail}"
            if !said.passed.is_empty() {
                p { "Machines that cannot take it:" }
                ul { class: "plain",
                    for (host , why) in said.passed.iter() {
                        li { key: "{host}", "{host}: {why}" }
                    }
                }
            }
            for (whose , at) in said.answers.iter() {
                p { key: "{whose}", style: "margin:0",
                    "{whose}: "
                    // Why reads the cluster that is open.
                    if elsewhere.is_none() {
                        Led { from: at.clone() }
                    } else {
                        span { class: "mono", "{at}" }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changes::form::Form;

    #[test]
    fn nothing_is_sent_from_the_sample_or_while_another_waits() {
        let plan = changes::Plan {
            ask: Ask::Make(Form::new(Noun::Volume)),
            requests: Vec::new(),
            ready: None,
        };
        let found = Look::Found(Box::new(plan));
        assert_eq!(held(false, false, &found), None);
        assert!(held(true, false, &found).unwrap().contains("sample"));
        assert!(held(false, true, &found).unwrap().contains("Another"));
        for look in [
            Look::Nothing,
            Look::Looking,
            Look::Cannot("No.".to_string()),
        ] {
            assert!(held(false, false, &look).is_some(), "{look:?}");
        }
    }

    #[test]
    fn a_start_says_which_disks_it_would_leave_out() {
        let start = Ask::Start {
            vm: "db".to_string(),
        };
        let names = |all: &[&str]| all.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert_eq!(early(&start, &[], &[]), None);
        let one = early(&start, &names(&["logs"]), &[]).unwrap();
        assert!(
            one.starts_with("logs is not handed over to db yet."),
            "{one}"
        );
        let two = early(&start, &names(&["logs", "mail"]), &[]).unwrap();
        assert!(two.starts_with("logs, mail are not"), "{two}");
        let stop = Ask::Stop {
            vm: "db".to_string(),
        };
        assert_eq!(early(&stop, &names(&["logs"]), &[]), None);
    }

    #[test]
    fn a_restart_says_what_it_waits_for_and_that_it_can_start_a_vm() {
        let names = |all: &[&str]| all.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let db = || "db".to_string();
        let attach = |restart| Ask::Attach {
            volume: "logs".to_string(),
            vm: db(),
            serial: String::new(),
            restart,
        };
        for ask in [Ask::Restart { vm: db() }, attach(true)] {
            assert_eq!(early(&ask, &[], &names(&["db"])), None);
            let waits = early(&ask, &names(&["mail"]), &names(&["db"])).unwrap();
            assert!(
                waits.ends_with("it runs on and restarts once it has it."),
                "{waits}"
            );
        }
        let off = early(&attach(true), &[], &names(&["web"])).unwrap();
        assert!(off.contains("the restart starts it"), "{off}");
        assert_eq!(early(&attach(false), &[], &[]), None);
    }

    #[test]
    fn what_is_open_names_what_it_is_about() {
        let attach = |volume: &str, vm: &str, restart| Ask::Attach {
            volume: volume.to_string(),
            vm: vm.to_string(),
            serial: String::new(),
            restart,
        };
        assert_eq!(told(&attach("", "db", false)).0, "Attach a volume to db");
        assert_eq!(told(&attach("logs", "", false)).0, "Attach logs");
        assert_eq!(told(&attach("logs", "db", false)).0, "Attach logs to db");
        let restart = attach("logs", "db", true);
        assert_eq!(told(&restart).0, "Attach logs and restart db");
        assert_eq!(button(&restart), "Attach and restart");
        let stop = Ask::Stop {
            vm: "db".to_string(),
        };
        assert!(told(&stop).1.contains("two minutes"));
        let restart = Ask::Restart {
            vm: "db".to_string(),
        };
        assert_eq!(told(&restart).0, "Restart db");
        assert_eq!(button(&restart), "Restart db");
        assert!(
            told(&restart)
                .1
                .contains("If it is off already, it is started")
        );
    }
}
