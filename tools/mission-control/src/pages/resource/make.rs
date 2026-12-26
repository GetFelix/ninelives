//! The forms that make a volume, a network or a virtual machine on a cluster:
//! what a person gives, beside the request as it is sent, and the answer.

use dioxus::prelude::*;

use super::change::{Answered, Requests};
use super::link;
use crate::Route;
use crate::changes::form::{self, Disk, Filling, Form, Part};
use crate::changes::{self, Ask, Changer, Faults, Last, Noun, Sent, begun, said};
use crate::feed::{Feed, Place};
use crate::library::form::fault;
use crate::pages::PageHead;
use crate::pages::start::Input;
use crate::ui::Panel;

/// The button that sends it, and what is said beside it.
fn standing(
    sample: bool,
    asking: bool,
    mine: bool,
    tried: bool,
    wrong: usize,
) -> (bool, &'static str) {
    if sample {
        return (true, "This is sample data, so nothing is sent.");
    }
    if mine {
        return (true, "Waiting for the answer…");
    }
    if asking {
        return (true, "Another request is waiting for its answer.");
    }
    match wrong {
        0 => (false, ""),
        1 if tried => (false, "1 field needs a look."),
        _ if tried => (false, "Some fields need a look."),
        _ => (false, ""),
    }
}

#[component]
pub(in crate::pages) fn Make(noun: Noun) -> Element {
    let place = use_context::<Place>();
    let sample = place.sample();
    let mut changer = use_context::<Changer>();
    let mut filling = use_signal(|| {
        let shown = changer.shown.peek().clone();
        let last = changer.last.peek().clone();
        let last = last.filter(|l| l.place == place);
        Filling::of(begun(noun, last.as_ref(), shown.as_deref()))
    });

    let last = changer.last.read().clone();
    let last = last.filter(|l| l.ask.makes(noun));
    if let Some(last) = last
        .as_ref()
        .filter(|l| l.place == place && l.over && said::made(l))
    {
        return rsx! {
            Made {
                noun,
                last: last.clone(),
                onagain: move |(): ()| {
                    changer.forget();
                    filling.set(Filling::of(Form::new(noun)));
                },
            }
        };
    }

    let ask = Ask::Make(filling.read().form.clone());
    let faults = changes::faults(&ask);
    let plan = changes::made(&ask);
    let asking = changer.asking();
    let mine = asking && last.is_some();
    let (off, said) = standing(sample, asking, mine, filling.read().tried, faults.len());
    let whole = filling.read().said(&faults, form::WHOLE);
    let words = noun.words();
    let list = Route::Resources {
        noun: noun.noun().to_string(),
    };
    let onsubmit = move |e: FormEvent| {
        e.prevent_default();
        if sample || changer.asking() {
            return;
        }
        filling.write().tried = true;
        let ask = Ask::Make(filling.peek().form.clone());
        if let Some(plan) = changes::made(&ask) {
            changer.send.call(plan);
        }
    };
    rsx! {
        PageHead {
            title: format!("Make a {words}"),
            lede: lede(noun).to_string(),
            actions: rsx! {
                Link { class: "btn", to: list, "See all" }
            },
        }
        form { class: "cols start", novalidate: true, onsubmit,
            div {
                match noun {
                    Noun::Volume => rsx! { Volume { filling, faults: faults.clone() } },
                    Noun::Network => rsx! { Network { filling, faults: faults.clone() } },
                    Noun::Vm => rsx! { Vm { filling, faults: faults.clone() } },
                }
            }
            div { class: "start-side",
                Panel { title: "What will be asked for",
                    if let Some(plan) = plan {
                        Requests { plan }
                    } else {
                        p { class: "muted", "The request shows here once what is needed is filled in." }
                    }
                    if let Some(beside) = filling.read().form.beside() {
                        p { class: "muted", "{beside}" }
                    }
                    if let Some(why) = whole {
                        p { class: "callout", role: "alert", {fault(&why)} }
                    }
                    if let Some(last) = last {
                        Answered { last }
                    }
                    div { class: "acts",
                        button {
                            class: if off { "btn off" } else { "btn primary" },
                            r#type: "submit",
                            disabled: off,
                            "aria-describedby": "make-said",
                            if mine { "Making…" } else { "Make" }
                        }
                        span { id: "make-said", class: "xs muted", role: "status", {said} }
                    }
                }
            }
        }
    }
}

fn lede(noun: Noun) -> &'static str {
    match noun {
        Noun::Volume => {
            "A disk with a name, which stays when the virtual machine that uses it is gone."
        }
        Noun::Network => "What virtual machines have cards on, and what gives them addresses.",
        Noun::Vm => {
            "It goes to a machine that has room for it and all its volumes, and starts there."
        }
    }
}

/// What the machine that has it says it cannot do for it, once it says so.
fn refused(feed: &Feed, noun: Noun, name: &str) -> Option<String> {
    match noun {
        Noun::Vm => {
            let read = feed.placed.read();
            let (_, record) = read.value()?.vms.iter().find(|(n, _)| n == name)?;
            let record = record.as_ref().ok()?;
            let why = record.refused.as_ref()?;
            Some(format!("{} says: {why}", record.host))
        }
        Noun::Volume => {
            let read = feed.volumes.read();
            let entry = read.value()?.volumes.iter().find(|e| e.name == name)?;
            let record = entry.record.as_ref().ok()?;
            let why = record.refused.as_ref()?;
            let host = record.host.as_deref().unwrap_or("Its machine");
            Some(format!("{host} says: {why}"))
        }
        Noun::Network => None,
    }
}

/// It was made, in place of the form.
#[component]
fn Made(noun: Noun, last: Last, onagain: EventHandler<()>) -> Element {
    let Ask::Make(form) = &last.ask else {
        return rsx! {};
    };
    let name = form.name().to_string();
    let words = noun.words();
    let refused = refused(&use_context::<Feed>(), noun, &name);
    let placed = last
        .steps
        .iter()
        .any(|(_, s)| matches!(s, Sent::Did { outcome, .. } if outcome == "placed"));
    rsx! {
        PageHead {
            title: if placed { format!("{name} has a machine") } else { format!("{name} is made") },
            lede: format!("What came of the request to make the {words}."),
            actions: rsx! {
                Link { class: "btn primary", to: link(noun.noun(), &name), "See {name}" }
                button { class: "btn", onclick: move |_| onagain.call(()), "Make another" }
            },
        }
        // The form is gone, and with it what had the focus.
        div {
            tabindex: "-1",
            onmounted: move |e| async move {
                let _ = e.set_focus(true).await;
            },
            Answered { last: last.clone() }
        }
        if let Some(why) = refused {
            div { class: "callout", role: "alert", style: "overflow-wrap:anywhere",
                span { class: "strong", "Its machine cannot do it now." }
                " {why}"
            }
        }
    }
}

/// One field of text of the form.
#[component]
fn Text(
    filling: Signal<Filling>,
    faults: Faults,
    place: String,
    label: String,
    hint: String,
    #[props(default)] needed: bool,
    #[props(default)] lines: bool,
) -> Element {
    let mut filling = filling;
    let now = filling.read();
    let (value, wrong) = (
        now.form.typed(&place).to_string(),
        now.said(&faults, &place),
    );
    let (at, left) = (place.clone(), place.clone());
    rsx! {
        Input {
            place,
            label,
            hint,
            value,
            fault: wrong,
            needed,
            lines,
            onchange: move |text: String| filling.write().form.set(&at, &text),
            onleave: move |(): ()| filling.write().see(&left),
        }
    }
}

#[component]
fn Volume(filling: Signal<Filling>, faults: Faults) -> Element {
    rsx! {
        Panel { title: "The volume",
            Text {
                filling,
                faults: faults.clone(),
                place: form::NAME,
                label: "Name",
                hint: "1 to 64 of a-z, 0-9 and -.",
                needed: true,
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::SIZE,
                label: "Size",
                hint: "In GiB, such as 100. A volume can grow later, and never shrinks.",
                needed: true,
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::IMAGE,
                label: "Image",
                hint: "What it is filled from, such as lib/debian-13. Left out, it is empty.",
            }
        }
        Panel { title: "Where it goes",
            p { class: "muted",
                "Left empty, the first virtual machine that uses it decides. A volume stays on the machine it goes to."
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::MACHINE,
                label: "Machine",
                hint: "The name of one to put it on now.",
            }
            Text {
                filling,
                faults,
                place: form::LABELS,
                label: "Labels",
                hint: "Put it now on a machine that carries all of these, with spaces between them.",
            }
        }
    }
}

#[component]
fn Network(filling: Signal<Filling>, faults: Faults) -> Element {
    let lan = filling.read().form.lan;
    let mut filling = filling;
    rsx! {
        Panel { title: "The network",
            Text {
                filling,
                faults: faults.clone(),
                place: form::NAME,
                label: "Name",
                hint: "1 to 32 of a-z, 0-9 and -, with no - at either end.",
                needed: true,
            }
            fieldset { class: "choice",
                legend { "Kind" }
                label {
                    input {
                        r#type: "radio",
                        name: "make-kind",
                        checked: !lan,
                        onchange: move |_| filling.write().form.lan = false,
                    }
                    span {
                        "Private"
                        span { class: "hint", "Between virtual machines, on whichever machines they are." }
                    }
                }
                label {
                    input {
                        r#type: "radio",
                        name: "make-kind",
                        checked: lan,
                        onchange: move |_| filling.write().form.lan = true,
                    }
                    span {
                        "LAN"
                        span { class: "hint",
                            "The machines' own network, with the laptops and printers there. Set its addresses aside in your router first."
                        }
                    }
                }
            }
        }
        Panel { title: "Addresses",
            Text {
                filling,
                faults: faults.clone(),
                place: form::SUBNET,
                label: "Range",
                hint: "Such as 10.20.0.0/24.",
                needed: true,
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::POOL,
                label: "Addresses it hands out",
                hint: "The first and the last, such as 10.20.0.100-10.20.0.199. The last is kept for what answers the machines.",
                needed: true,
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::GATEWAY,
                label: "Gateway",
                hint: "The address that leads out of it. Left out, there is none.",
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::DNS,
                label: "DNS servers",
                hint: "Up to 3 addresses, with spaces between them.",
            }
            if !lan {
                Text {
                    filling,
                    faults,
                    place: form::VLAN,
                    label: "VLAN",
                    hint: "1 to 4094. Naming one needs a grant of its own. Left out, the cluster chooses what carries it.",
                }
            }
        }
    }
}

#[component]
fn Vm(filling: Signal<Filling>, faults: Faults) -> Element {
    let mut filling = filling;
    let disks = filling.read().form.disks.clone();
    rsx! {
        Panel { title: "The virtual machine",
            Text {
                filling,
                faults: faults.clone(),
                place: form::NAME,
                label: "Name",
                hint: "1 to 64 of a-z, 0-9 and -.",
                needed: true,
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::VCPUS,
                label: "vCPUs",
                hint: "A whole number, such as 2.",
                needed: true,
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::MEMORY,
                label: "Memory",
                hint: "Such as 2GiB or 2048MiB.",
                needed: true,
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::NETWORKS,
                label: "Networks",
                hint: "One card for each, with spaces between them. Ask for an address with office=10.20.0.40.",
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::LABELS,
                label: "Labels",
                hint: "It goes to a machine that carries all of these.",
            }
        }
        Panel { title: "Disks",
            for (i , disk) in disks.iter().cloned().enumerate() {
                DiskFields {
                    key: "{disk.id}",
                    filling,
                    faults: faults.clone(),
                    disk,
                    first: i == 0,
                    number: i.saturating_add(1),
                }
            }
            if disks.len() < form::MOST_DISKS {
                div { class: "acts",
                    button {
                        class: "btn",
                        r#type: "button",
                        onclick: move |_| filling.write().form.add_disk(),
                        "Add a disk"
                    }
                }
            }
        }
        Panel { title: "First start",
            p { class: "muted",
                "Told to cloud-init, for an image that has it. Give no password or private key here: the request stays in the log."
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::USER,
                label: "User",
                hint: "The user it makes, such as ann.",
            }
            Text {
                filling,
                faults: faults.clone(),
                place: form::KEYS,
                label: "Public SSH keys",
                hint: "One a line, from a file that ends in .pub.",
                lines: true,
            }
            Text {
                filling,
                faults,
                place: form::HOST_NAME,
                label: "Host name",
                hint: "What the virtual machine calls itself.",
            }
        }
    }
}

#[component]
fn DiskFields(
    filling: Signal<Filling>,
    faults: Faults,
    disk: Disk,
    first: bool,
    number: usize,
) -> Element {
    let mut filling = filling;
    let id = disk.id;
    let mut there = move |there: bool| {
        let mut now = filling.write();
        for d in now.form.disks.iter_mut().filter(|d| d.id == id) {
            d.there = there;
        }
    };
    rsx! {
        fieldset { class: "choice",
            legend {
                if first {
                    "Disk {number}, which it boots from"
                } else {
                    "Disk {number}"
                }
            }
            label {
                input {
                    r#type: "radio",
                    name: "disk-{id}-from",
                    checked: !disk.there,
                    onchange: move |_| there(false),
                }
                span {
                    "A new volume"
                    span { class: "hint", "Made with it. When the virtual machine is deleted, you choose whether it goes too." }
                }
            }
            label {
                input {
                    r#type: "radio",
                    name: "disk-{id}-from",
                    checked: disk.there,
                    onchange: move |_| there(true),
                }
                span {
                    "A volume you have"
                    span { class: "hint", "One that no virtual machine has. This one then goes to its machine." }
                }
            }
            if disk.there {
                Text {
                    filling,
                    faults: faults.clone(),
                    place: disk.place(Part::Volume),
                    label: "Volume",
                    hint: "Its name.",
                    needed: true,
                }
            } else {
                Text {
                    filling,
                    faults: faults.clone(),
                    place: disk.place(Part::Size),
                    label: "Size",
                    hint: "In GiB, such as 20.",
                    needed: true,
                }
                Text {
                    filling,
                    faults: faults.clone(),
                    place: disk.place(Part::Image),
                    label: "Image",
                    hint: if first { "What it is filled from, such as lib/debian-13. Left out, there is nothing to boot." } else { "What it is filled from. Left out, it is empty." },
                }
                Text {
                    filling,
                    faults: faults.clone(),
                    place: disk.place(Part::Name),
                    label: "Volume name",
                    hint: "Left out, the cluster names it after the virtual machine.",
                }
            }
            if !first {
                div { class: "acts",
                    button {
                        class: "btn",
                        r#type: "button",
                        onclick: move |_| filling.write().form.drop_disk(id),
                        "Take disk {number} away"
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_button_is_off_only_when_nothing_can_be_sent() {
        let (off, said) = standing(true, false, false, false, 0);
        assert!(off && said.contains("sample"));
        assert!(standing(false, true, true, false, 0).0);
        let (off, said) = standing(false, true, false, false, 0);
        assert!(off && said.contains("Another"));
        // It is on while fields are wrong, so that a press says which.
        assert_eq!(standing(false, false, false, false, 3), (false, ""));
        assert!(!standing(false, false, false, true, 3).1.is_empty());
        assert_eq!(standing(false, false, false, true, 0), (false, ""));
    }
}
