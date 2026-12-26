//! Run: fill in a spec, plan it, and (once wired up) submit it. On a cluster,
//! for now, the other ways to start something.

use dioxus::prelude::*;

use super::PageHead;
use crate::feed::Feed;
use crate::library::find::Find;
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
    if use_context::<Feed>().whole {
        rsx! {
            Sample {}
        }
    } else {
        rsx! {
            OnCluster {}
        }
    }
}

/// How to start something on a cluster. The form is not wired up yet, so it is
/// shown on the sample only.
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
                    class: "btn primary",
                    to: Route::Library { find: Find::default() },
                    "Open the Library"
                }
            }
        }
        Panel { title: "Your own module",
            p { style: "margin-top:0",
                "Starting one from this page is not built yet. In a terminal, from the module, what it reads and the name to give it:"
            }
            pre { class: "code", "fx run stats.wasm --in /stream/orders --as /proc/stats" }
        }
        Asked {}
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
