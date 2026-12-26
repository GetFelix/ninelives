//! Run: on a cluster, the Library and a form that runs a module of one's own.
//! On the sample, a spec to fill in and plan.

use dioxus::prelude::*;

use super::PageHead;
use super::start::Input;
use crate::feed::{Feed, Place};
use crate::library::find::Find;
use crate::library::form as words;
use crate::run::{self, Filled, Last, Look, Runner, Sent, use_run_form};
use crate::ui::Panel;
use crate::{Route, data};

#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Spec {
    pub(crate) id: String,
    pub(crate) module: String,
    pub(crate) input: String,
    pub(crate) fuel: String,
    pub(crate) mem: String,
    pub(crate) snap: String,
    pub(crate) rep: String,
    pub(crate) effects: String,
}

fn preset(i: usize) -> Spec {
    let (id, module, input, fuel, mem, snap, effects) = match i {
        1 => (
            "scheduler",
            "./sched-test.wasm",
            "sys.specs",
            "50000000",
            "64 MiB",
            "1000",
            "",
        ),
        2 => (
            "refund-bot",
            "./refund.wasm",
            "wl.orders-fold.out",
            "50000000",
            "64 MiB",
            "1000",
            "payments:charge@1.0.0",
        ),
        _ => (
            "line-5-vision",
            "./vision.wasm",
            "/stream/cams.line-5",
            "80000000",
            "128 MiB",
            "500",
            "ninelives:inference/run@0.1.0",
        ),
    };
    Spec {
        id: id.into(),
        module: module.into(),
        input: input.into(),
        fuel: fuel.into(),
        mem: mem.into(),
        snap: snap.into(),
        rep: "3".into(),
        effects: effects.into(),
    }
}

const PRESETS: [&str; 3] = ["line-5-vision", "scheduler", "refund-bot"];

/// What admission would decide, by the sample's rules: system ids are
/// reserved, and payments effects are not on gabriel@getfelix's allow list.
pub(crate) fn verdict(s: &Spec) -> (String, String, bool) {
    if s.id == "scheduler" || s.id == "admission" {
        (
            "rejected: reserved_id".into(),
            format!(
                "The id {} belongs to a system program. Pick another id.",
                s.id
            ),
            false,
        )
    } else if s.effects.contains("payments:") {
        (
            "rejected: effect_not_allowed".into(),
            "Effect payments:charge is not on the allow list for gabriel@getfelix. An admin can add it, or the program can run without it.".into(),
            false,
        )
    } else {
        (
            "accepted".into(),
            "Admission would accept this and write a spec. A worker claims it at epoch 1.".into(),
            true,
        )
    }
}

/// The `fx run` command for the same request.
pub(crate) fn cli(s: &Spec) -> String {
    let fx = if s.effects.is_empty() {
        String::new()
    } else {
        format!(" \\\n  --effect {}", s.effects)
    };
    format!(
        "fx run {} \\\n  --id {} \\\n  --input {} \\\n  --fuel {} --memory \"{}\" \\\n  --snapshot-every {} --replicas {}{fx} \\\n  --plan",
        s.module, s.id, s.input, s.fuel, s.mem, s.snap, s.rep
    )
}

const STEPS: [&str; 5] = [
    "Module bytes stored",
    "Request written",
    "Admission accepted",
    "Spec written",
    "Claimed by a worker at epoch 1",
];

#[component]
pub(crate) fn Run() -> Element {
    // The page check's states of the form are asked of the sample (src/run.rs).
    let shown = use_context::<Runner>().shown.read().is_some();
    if use_context::<Feed>().whole && !shown {
        rsx! {
            Sample {}
        }
    } else {
        rsx! {
            OnCluster {}
        }
    }
}

/// How to start something on a cluster.
#[component]
fn OnCluster() -> Element {
    rsx! {
        PageHead {
            title: "Run",
            lede: "Start something new on this cluster.",
        }
        Panel { title: "From the Library",
            p { style: "margin-top:0",
                "Programs that need no code of yours, each started from a form."
            }
            div { class: "actions",
                Link {
                    class: "btn",
                    to: Route::Library { find: Find::default() },
                    "Open the Library"
                }
            }
        }
        Panel { title: "Virtual machines, volumes and networks",
            p { style: "margin-top:0", "Each is made from a form, which shows the request before it is sent." }
            div { class: "actions",
                for (noun , label) in [
                    ("vm", "Make a virtual machine"),
                    ("volume", "Make a volume"),
                    ("network", "Make a network"),
                ] {
                    Link { key: "{noun}", class: "btn", to: crate::Route::Create { noun: noun.to_string() }, "{label}" }
                }
            }
        }
        Own {}
        Asked {}
    }
}

/// The form that runs a module of one's own, as `fx run` does.
#[component]
fn Own() -> Element {
    let place = use_context::<Place>();
    let sample = place.sample();
    let mut runner = use_context::<Runner>();
    let (mut form, look) = use_run_form();

    let last = runner.last.read().clone();
    if let Some(last) = last.as_ref().filter(|l| l.place == place)
        && let Sent::Accepted {
            id,
            decision,
            unchecked,
        } = &last.sent
    {
        return rsx! {
            Accepted {
                name: last.name.clone(),
                id: id.clone(),
                decision: decision.clone(),
                unchecked: unchecked.clone(),
                onagain: move |(): ()| {
                    runner.last.set(None);
                    form.set(run::Form::default());
                },
            }
        };
    }

    let now = form.read().clone();
    let filled = &now.filled;
    let seen = look.read().clone();
    let asking = runner.asking();
    let mine = asking && last.as_ref().is_some_and(|l| l.place == place);
    let ready = seen.ready(filled) && filled.problems().is_empty();
    let off = sample || asking || !ready;
    let said = if sample {
        "This is sample data, so nothing is sent."
    } else if mine {
        "Waiting for admission's answer…"
    } else if asking {
        "Another request is waiting for its answer."
    } else if off {
        "Off until “Can it run?” says ready."
    } else {
        ""
    };
    let request = match &seen {
        Look::Found(found) if found.about == *filled => found.request.clone(),
        _ => None,
    };
    let chosen = filled.module.as_ref().map(|m| {
        let len = u64::try_from(m.bytes.len()).unwrap_or(u64::MAX);
        format!("Chosen: {}, {}.", m.file, run::size(len))
    });
    let chosen = chosen.unwrap_or_default();
    let most = run::size(run::MOST_BYTES);
    let fault = now.said(run::FILE);
    let about = if fault.is_some() {
        "run-file-hint run-file-fault"
    } else {
        "run-file-hint"
    };
    let onfile = move |e: FormEvent| {
        let Some(file) = e.files().into_iter().next() else {
            return;
        };
        let picked = form.write().pick();
        let name = file.name();
        // Said from the length alone, before any of it is read.
        if let Some(why) = run::unfit(file.size()) {
            form.write().read(picked, name, Err(why));
            return;
        }
        spawn(async move {
            let read = file.read_bytes().await;
            let read = read
                .map(|bytes| bytes.to_vec())
                .map_err(|why| format!("could not be read: {why}"));
            form.write().read(picked, name, read);
        });
    };
    let onsubmit = move |e: FormEvent| {
        e.prevent_default();
        let filled = form.peek().filled.clone();
        if !sample && !asking && look.peek().ready(&filled) && filled.problems().is_empty() {
            runner.send.call(filled);
        }
    };
    rsx! {
        form { class: "cols start", novalidate: true, onsubmit,
            div {
                Panel { title: "Your own module",
                    p { class: "muted", style: "margin-top:0",
                        "Runs a WebAssembly module of yours, as fx run does. The module is stored on the cluster under its sha256, and one request, sent as you, asks for it to run."
                    }
                    div { class: "setting",
                        label { r#for: run::FILE, "Module file" }
                        input {
                            class: "input",
                            id: run::FILE,
                            r#type: "file",
                            accept: ".wasm",
                            "aria-describedby": about,
                            "aria-invalid": if fault.is_some() { "true" } else { "false" },
                            "aria-required": "true",
                            onchange: onfile,
                        }
                        span { class: "hint", id: "run-file-hint",
                            "A .wasm component of at most {most}."
                        }
                        span { class: "hint", role: "status", {chosen} }
                        if let Some(why) = &fault {
                            span { class: "fault", id: "run-file-fault", role: "alert",
                                {words::fault(why)}
                            }
                        }
                    }
                    // A file suggests the name, and the field takes it only when
                    // made anew.
                    for n in [now.suggested] {
                        Input {
                            key: "{n}",
                            place: run::NAME,
                            label: "Name",
                            hint: "a-z, 0-9 and -. The program is listed under it.",
                            value: filled.name.clone(),
                            fault: now.said(run::NAME),
                            needed: true,
                            onchange: move |text: String| form.write().type_name(text),
                            onleave: move |(): ()| see(form, run::NAME),
                        }
                    }
                    Input {
                        place: run::INPUTS,
                        label: "Input streams",
                        hint: "One a line: a stream such as orders, or /proc/<name> for what a program writes.",
                        value: filled.inputs.clone(),
                        fault: now.said(run::INPUTS),
                        needed: true,
                        lines: true,
                        onchange: move |text: String| form.write().filled.inputs = text,
                        onleave: move |(): ()| see(form, run::INPUTS),
                    }
                    Input {
                        place: run::COPIES_AT,
                        label: "Copies",
                        hint: "How many machines keep what it writes. With 3, one can fail and nothing is lost.",
                        value: filled.copies.clone(),
                        fault: now.said(run::COPIES_AT),
                        needed: true,
                        onchange: move |text: String| form.write().filled.copies = text,
                        onleave: move |(): ()| see(form, run::COPIES_AT),
                    }
                    Input {
                        place: run::SETTINGS,
                        label: "Module settings",
                        hint: "One name=value a line, as fx run --set takes them. Anyone who may read the cluster's specs can read them, so put no secret here.",
                        value: filled.settings.clone(),
                        fault: now.said(run::SETTINGS),
                        needed: false,
                        lines: true,
                        onchange: move |text: String| form.write().filled.settings = text,
                        onleave: move |(): ()| see(form, run::SETTINGS),
                    }
                    details {
                        summary { "More" }
                        Input {
                            place: run::SNAPSHOT_AT,
                            label: "Snapshot every",
                            hint: "Records between saves of its state. Fewer means a quicker restart and more writing.",
                            value: filled.snapshot.clone(),
                            fault: now.said(run::SNAPSHOT_AT),
                            needed: true,
                            onchange: move |text: String| form.write().filled.snapshot = text,
                            onleave: move |(): ()| see(form, run::SNAPSHOT_AT),
                        }
                        Input {
                            place: run::FUEL_AT,
                            label: "Fuel for each call",
                            hint: "How much work one record may take before the program is stopped as failed.",
                            value: filled.fuel.clone(),
                            fault: now.said(run::FUEL_AT),
                            needed: true,
                            onchange: move |text: String| form.write().filled.fuel = text,
                            onleave: move |(): ()| see(form, run::FUEL_AT),
                        }
                        Input {
                            place: run::MEMORY_AT,
                            label: "Memory, in MiB",
                            hint: "The most memory it may grow to.",
                            value: filled.memory.clone(),
                            fault: now.said(run::MEMORY_AT),
                            needed: true,
                            onchange: move |text: String| form.write().filled.memory = text,
                            onleave: move |(): ()| see(form, run::MEMORY_AT),
                        }
                    }
                }
            }
            div { class: "start-side",
                Panel { title: "Can it run?",
                    div { role: "status", Looked { look: seen.clone(), filled: filled.clone() } }
                }
                Panel { title: "What will be asked for",
                    if let Some(request) = request {
                        p { class: "muted", "One request to admission, sent as you:" }
                        pre { class: "code", tabindex: "0", {request} }
                    }
                    p { class: "muted", "In a terminal, this asks the same:" }
                    pre { class: "code", {filled.command()} }
                    if let Some(note) = filled.beyond_fx() {
                        p { class: "muted", {note} }
                    }
                    p {
                        "The app does not try the module on this computer: the cluster runs it for the first time, and if it does not accept its settings the program shows as failed, with the reason."
                    }
                    if let Some(last) = last {
                        Answer { last, place }
                    }
                    div { class: "acts",
                        button {
                            class: if off { "btn off" } else { "btn primary" },
                            r#type: "submit",
                            disabled: off,
                            "aria-describedby": "run-said",
                            if mine { "Sending…" } else { "Run" }
                        }
                        span { id: "run-said", class: "xs muted", role: "status", {said} }
                    }
                }
            }
        }
    }
}

fn see(mut form: Signal<run::Form>, place: &'static str) {
    if !form.peek().seen.contains(place) {
        form.write().seen.insert(place);
    }
}

/// What the check of the module and of the cluster says.
#[component]
fn Looked(look: Look, filled: Filled) -> Element {
    match look {
        Look::Looking => rsx! { p { class: "muted", "Checking…" } },
        Look::Failed(why) => rsx! {
            div { class: "callout",
                span { class: "strong", "It could not be checked. " }
                "{why} Trying again."
            }
        },
        Look::Found(found) => rsx! {
            for line in found.module.iter() {
                p { key: "{line}", {line.clone()} }
            }
            if !found.missing.is_empty() {
                p {
                    span { class: "chip danger", "not yet" }
                    " This has to be put right first:"
                }
                ul { class: "plain",
                    for why in found.missing.iter() {
                        li { key: "{why}", {why.clone()} }
                    }
                }
            } else if found.about == filled && found.request.is_some() {
                p {
                    span { class: "chip ok", "ready" }
                    " The module passed, and so did what was checked on the cluster."
                }
                if let Some(note) = &found.note {
                    p { {note.clone()} }
                }
            } else {
                p { class: "muted", "Choose a module file, name it and say what it reads." }
            }
            if !found.unchecked.is_empty() {
                p { class: "muted", "Not checked:" }
                ul { class: "plain muted",
                    for what in found.unchecked.iter() {
                        li { key: "{what}", {what.clone()} }
                    }
                }
            }
        },
    }
}

/// What became of the last request: a person who left the page still has to be
/// told.
#[component]
fn Answer(last: Last, place: Place) -> Element {
    let name = if last.place == place {
        last.name.clone()
    } else {
        format!("{} on {}", last.name, last.place.name())
    };
    let Some((fine, title, rest)) = last.sent.said(&name) else {
        return rsx! {};
    };
    // Another cluster's records are not the ones this one's pages read.
    let more = match &last.sent {
        Sent::Refused { decision, .. } if last.place == place => Some((
            Route::Why {
                from: decision.clone(),
            },
            "Why it was refused",
        )),
        Sent::Maybe(_) | Sent::Unsettled(_) if last.place == place => {
            Some((Route::Activity {}, "Open Activity"))
        }
        _ => None,
    };
    rsx! {
        div { class: if fine { "callout calm" } else { "callout" }, role: "alert",
            span { class: "strong", {title} }
            " {rest}"
            if let Some((to, label)) = more {
                p {
                    Link { to, {label} }
                }
            }
        }
    }
}

#[component]
fn Accepted(
    name: String,
    id: String,
    decision: String,
    unchecked: Vec<String>,
    onagain: EventHandler<()>,
) -> Element {
    rsx! {
        Panel { title: "Your own module",
            // The form is gone, and with it what had the focus.
            p {
                class: "callout calm",
                style: "margin-top:0",
                tabindex: "-1",
                onmounted: move |e| async move {
                    let _ = e.set_focus(true).await;
                },
                span { class: "strong", "{name} was accepted." }
                " A machine that can run it takes it next. Whether it runs is on the program's page."
            }
            dl { class: "kv",
                dt { "Program" }
                dd {
                    Link { class: "mono", to: Route::names(&format!("/proc/{id}")), {id.clone()} }
                }
                dt { "Admission's answer" }
                dd {
                    Link { class: "mono", to: Route::Why { from: decision.clone() }, {decision.clone()} }
                }
            }
            if !unchecked.is_empty() {
                p { class: "muted", "Not checked before it was sent:" }
                ul { class: "plain muted",
                    for what in unchecked {
                        li { key: "{what}", "{what}" }
                    }
                }
            }
            div { class: "actions",
                button { class: "btn", onclick: move |_| onagain.call(()), "Run another" }
            }
        }
    }
}

/// The way to what was asked for before.
#[component]
fn Asked() -> Element {
    rsx! {
        p { class: "note",
            "What was asked for before, and what admission answered, is under "
            Link { to: Route::Activity {}, "Activity" }
            "."
        }
    }
}

#[component]
fn Sample() -> Element {
    let mut which = use_signal(|| 0usize);
    let mut spec = use_signal(|| preset(0));
    let mut planned = use_signal(|| false);
    let mut stale = use_signal(|| false);

    let s = spec.read().clone();
    let (head, body, ok) = verdict(&s);
    let fuel = s
        .fuel
        .trim()
        .parse::<u64>()
        .map_or_else(|_| s.fuel.clone(), data::thousands);
    let add = "color:var(--accent-2-ink)";
    let diff = [
        ("  /sys/specs@319 → @320".to_string(), "color:var(--subtle)"),
        (format!("+ id         {}", s.id), add),
        (
            format!("+ module     sha256:4b07…c11e  ({}, 3.1 MiB)", s.module),
            add,
        ),
        (format!("+ input      {}", s.input), add),
        (format!("+ fuel       {fuel} per record"), add),
        (
            format!("+ memory     {}   snapshot every {}", s.mem, s.snap),
            add,
        ),
        (format!("+ replicas   {}", s.rep), add),
        (
            format!(
                "+ effects    {}",
                if s.effects.is_empty() {
                    "none"
                } else {
                    s.effects.as_str()
                }
            ),
            if ok { add } else { "color:var(--danger)" },
        ),
    ];
    let hint = if !planned() {
        "Plan first."
    } else if !ok {
        "The plan says admission would reject this."
    } else if stale() {
        "The plan is out of date. Plan again to submit."
    } else {
        "Submitting is not wired up in this build; it would write one record to sys.intake."
    };

    // One text field of the form, bound to one field of the spec.
    let field =
        move |id: &'static str, label: &'static str, value: String, set: fn(&mut Spec, String)| {
            rsx! {
                label { class: "muted", r#for: id, {label} }
                input {
                    id,
                    class: "input",
                    spellcheck: "false",
                    value,
                    oninput: move |e| {
                        set(&mut spec.write(), e.value());
                        planned.set(false);
                    },
                }
            }
        };

    let creates: Vec<(String, String)> = crate::plugins::kinds(&crate::plugins::sample())
        .into_iter()
        .filter(|(_, k)| k.action("create").is_some())
        .map(|(_, k)| (k.noun.to_string(), k.plural.to_string()))
        .collect();

    rsx! {
        PageHead {
            title: "Run",
            lede: "Run new work. Plan first to see what admission would decide; nothing is written until you submit.",
            actions: rsx! {
                span { class: "label", style: "align-self:center", "Examples" }
                for (i , name) in PRESETS.iter().copied().enumerate() {
                    button {
                        key: "{name}",
                        class: if i == which() { "btn on" } else { "btn" },
                        onclick: move |_| {
                            which.set(i);
                            spec.set(preset(i));
                            planned.set(false);
                            stale.set(false);
                        },
                        {name}
                    }
                }
            },
        }
        if !creates.is_empty() {
            nav { class: "tabbar", "aria-label": "What to run",
                a { class: "on", href: "#", onclick: move |e| e.prevent_default(), "Program" }
                for (noun , plural) in creates {
                    Link { key: "{noun}", to: crate::Route::Create { noun: noun.clone() }, "{plural}" }
                }
            }
        }

        div { class: "cols-even",
            Panel {
                title: "Spec",
                meta: "step 1 · fill in, or start from an example".to_string(),
                div {
                    role: "form",
                    "aria-label": "Program spec",
                    style: "display:grid;grid-template-columns:130px minmax(0,1fr);gap:var(--space-2) var(--space-3);align-items:center",
                    {field("f-id", "Id", s.id.clone(), |s, v| s.id = v)}
                    {field("f-mod", "Module", s.module.clone(), |s, v| s.module = v)}
                    {field("f-in", "Input stream", s.input.clone(), |s, v| s.input = v)}
                    {field("f-fuel", "Fuel per record", s.fuel.clone(), |s, v| s.fuel = v)}
                    {field("f-mem", "Memory", s.mem.clone(), |s, v| s.mem = v)}
                    {field("f-snap", "Snapshot every", s.snap.clone(), |s, v| s.snap = v)}
                    {field("f-rep", "Replicas", s.rep.clone(), |s, v| s.rep = v)}
                    {field("f-fx", "Effects", s.effects.clone(), |s, v| s.effects = v)}
                }
                div { class: "actions", style: "margin-top:var(--space-4);align-items:center",
                    button {
                        class: "btn primary",
                        onclick: move |_| {
                            planned.set(true);
                            stale.set(false);
                        },
                        "Plan"
                    }
                    button { class: "btn off", disabled: true, "Submit" }
                    span { class: "muted xs", {hint} }
                }
            }

            Panel {
                title: "Plan",
                meta: "step 2 · what admission would decide".to_string(),
                if !planned() {
                    p { class: "muted", style: "margin:0",
                        "Press Plan. In this build it checks the spec against the sample's admission rules (reserved ids and the effect allow list); later it runs the admission module against the log as it stands. Nothing is written."
                    }
                } else {
                    div { class: "panel-head",
                        span { class: "panel-meta", "pinned to /sys/specs@319 · /proc/admission@413" }
                        button {
                            class: "btn",
                            onclick: move |_| {
                                let now = stale();
                                stale.set(!now);
                            },
                            if stale() {
                                "show fresh plan"
                            } else {
                                "show a stale plan"
                            }
                        }
                    }
                    if stale() {
                        div { class: "callout", style: "margin-bottom:var(--space-3)",
                            "sys.specs moved to @320 after this plan (orders-fold changed). "
                            button {
                                class: "btn",
                                style: "margin-left:var(--space-2)",
                                onclick: move |_| stale.set(false),
                                "Plan again"
                            }
                        }
                    }
                    div { class: if ok { "callout calm" } else { "callout" },
                        div { class: "strong", style: "font-weight:600", {head} }
                        div { style: "margin-top:var(--space-1)", {body} }
                    }
                    div { class: "label", style: "margin:var(--space-4) 0 var(--space-2)",
                        "Change to sys.specs"
                    }
                    pre { class: "code",
                        for (i , (text , style)) in diff.into_iter().enumerate() {
                            span { key: "{i}", style, "{text}\n" }
                        }
                    }
                    div { class: "label", style: "margin:var(--space-4) 0 var(--space-2)",
                        "Placement if accepted"
                    }
                    div { class: "mono xs",
                        if ok {
                            "worker-1 (2 of 8 slots used), then worker-3 (2 of 8). Replica copies on storage-1 and storage-2."
                        } else {
                            "None: the request would stop at admission."
                        }
                    }
                }
            }
        }

        div { class: "cols-even",
            Panel {
                title: "Submitted",
                meta: "step 3 · follow the request through the log".to_string(),
                p { class: "muted", style: "margin:0 0 var(--space-2)",
                    "Nothing sent. Once Submit is wired to sys.intake, each step shows here as it reaches the log."
                }
                for (i , label) in STEPS.iter().copied().enumerate() {
                    div {
                        key: "{i}",
                        style: "display:grid;grid-template-columns:22px minmax(0,1fr) auto;gap:var(--space-2);padding:6px 0;border-top:1px solid var(--line);align-items:baseline",
                        span { class: "mono", style: "color:var(--subtle)", "○" }
                        span { class: "muted", {label} }
                        span {}
                    }
                }
            }
            Panel { title: "From a terminal", meta: "the same request with fx".to_string(),
                pre { class: "code", {cli(&s)} }
            }
        }
        Asked {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_get_the_mockups_verdicts() {
        assert!(verdict(&preset(0)).2);
        assert_eq!(verdict(&preset(1)).0, "rejected: reserved_id");
        assert_eq!(verdict(&preset(2)).0, "rejected: effect_not_allowed");
    }

    #[test]
    fn cli_leaves_out_effects_when_there_are_none() {
        assert!(!cli(&preset(1)).contains("--effect"));
        assert!(cli(&preset(0)).contains("--effect ninelives:inference/run@0.1.0"));
    }
}
