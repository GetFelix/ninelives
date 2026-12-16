//! Why: follow a record back, step by step, to the input that caused it.

use dioxus::prelude::*;

use super::PageHead;
use crate::data;
use crate::ui::Panel;
use crate::{Moment, Route};

struct Hop {
    r#ref: &'static str,
    kind: &'static str,
    by: &'static str,
    time: &'static str,
    depth: u8,
    publisher: &'static str,
    holder: &'static str,
    /// Whether the publisher held the lease; `None` where there is no lease.
    ok: Option<bool>,
    body: &'static str,
}

struct Chain {
    label: &'static str,
    cmd: &'static str,
    foot: &'static str,
    hops: &'static [Hop],
}

const CHAINS: [Chain; 3] = [
    Chain {
        label: "wl.temp-alerts.out@9,412 · the alert",
        cmd: "wl.temp-alerts.out@9412",
        foot: "2 steps. The output depends on one input record and one effect response.",
        hops: &[
            Hop {
                r#ref: "wl.temp-alerts.out@9,412",
                kind: "output",
                by: "worker-3, epoch 2",
                time: "14:04:58",
                depth: 0,
                publisher: "worker-3",
                holder: "worker-3, epoch 2",
                ok: Some(true),
                body: "{\n  \"zone\": \"line-4/zone-2\",\n  \"temp_c\": 74.1,\n  \"level\": \"warn\",\n  \"vision_check\": \"ok\"\n}",
            },
            Hop {
                r#ref: "wl.temp-stats.out@20,511",
                kind: "input that ran it",
                by: "worker-3, epoch 5",
                time: "14:04:58",
                depth: 1,
                publisher: "worker-3",
                holder: "worker-3, epoch 5",
                ok: Some(true),
                body: "{\n  \"zone\": \"line-4/zone-2\",\n  \"mean_c\": 74.1,\n  \"window_s\": 60\n}",
            },
            Hop {
                r#ref: "wl.temp-alerts.resp@77",
                kind: "effect response it read",
                by: "gpu-1",
                time: "14:04:57",
                depth: 1,
                publisher: "gpu-1",
                holder: "gpu-1, executor",
                ok: Some(true),
                body: "{\n  \"request\": 9409,\n  \"status\": \"ok\",\n  \"ms\": 340,\n  \"label\": \"no-smoke\"\n}",
            },
        ],
    },
    Chain {
        label: "wl.temp-alerts.out@9,409 · the inference request",
        cmd: "wl.temp-alerts.out@9409",
        foot: "3 steps, ending at a device outside the cluster.",
        hops: &[
            Hop {
                r#ref: "wl.temp-alerts.out@9,409",
                kind: "effect request",
                by: "worker-3, epoch 2",
                time: "14:04:56",
                depth: 0,
                publisher: "worker-3",
                holder: "worker-3, epoch 2",
                ok: Some(true),
                body: "{\n  \"effect\": \"ninelives:inference/run@0.1.0\",\n  \"model\": \"smoke-v3\",\n  \"input\": \"frame line-4-cam-2 #88213\"\n}",
            },
            Hop {
                r#ref: "wl.temp-stats.out@20,509",
                kind: "input",
                by: "worker-3, epoch 5",
                time: "14:04:55",
                depth: 1,
                publisher: "worker-3",
                holder: "worker-3, epoch 5",
                ok: Some(true),
                body: "{\n  \"zone\": \"line-4/zone-2\",\n  \"mean_c\": 73.8,\n  \"window_s\": 60\n}",
            },
            Hop {
                r#ref: "/stream/sensors.temp@771,040",
                kind: "input to temp-stats",
                by: "device:line-4-gw",
                time: "14:04:55",
                depth: 2,
                publisher: "device:line-4-gw",
                holder: "no lease: device stream",
                ok: None,
                body: "{\n  \"sensor\": \"line-4/zone-2/t1\",\n  \"temp_c\": 73.9\n}",
            },
        ],
    },
    Chain {
        label: "wl.temp-alerts.out@8,120 · a claim",
        cmd: "wl.temp-alerts.out@8120",
        foot: "1 step. A claim has no input; it follows the lease record before it.",
        hops: &[Hop {
            r#ref: "wl.temp-alerts.out@8,120",
            kind: "claim, epoch 2",
            by: "worker-3",
            time: "13:21:44",
            depth: 0,
            publisher: "worker-3",
            holder: "worker-3 from this record; worker-1 drained 13:21:40",
            ok: Some(true),
            body: "{\n  \"claim\": \"temp-alerts\",\n  \"epoch\": 2,\n  \"node\": \"worker-3\",\n  \"after\": \"worker-1 drained\"\n}",
        }],
    },
];

/// The tree glyph for hop `i`: the start, a branch, or the last branch.
fn glyph(hops: &[Hop], i: usize) -> &'static str {
    let Some(h) = hops.get(i) else { return "" };
    if h.depth == 0 {
        return "●";
    }
    match hops.get(i.saturating_add(1)) {
        Some(next) if next.depth >= h.depth => "├─",
        _ => "└─",
    }
}

fn indent(depth: u8) -> String {
    let w = 24.0 + 24.0 * f64::from(depth);
    format!(
        "display:inline-block;flex:none;width:{w}px;text-align:right;padding-right:var(--space-2)"
    )
}

#[component]
pub(crate) fn Why() -> Element {
    let mut moment = use_context::<Moment>();
    let mut start = use_signal(|| 0usize);
    let mut hop = use_signal(|| 0usize);

    let Some(chain) = CHAINS.get(start()) else {
        return rsx! {};
    };
    let hi = hop().min(chain.hops.len().saturating_sub(1));
    let Some(h) = chain.hops.get(hi) else {
        return rsx! {};
    };
    let first = chain.hops.first().map_or("", |f| f.r#ref);
    let n = chain.hops.len();
    let chain_head = format!("{n} step{} from {first}", if n > 1 { "s" } else { "" });
    let (check, check_style) = match h.ok {
        None => (
            "not checked: no lease on a device stream",
            "color:var(--muted)",
        ),
        Some(true) => ("yes", "color:var(--text)"),
        Some(false) => ("no: publisher held no lease", "color:var(--danger)"),
    };
    let on_line = data::on_timeline(h.time);

    // Picking a step moves every page to that moment, when the sample's
    // timeline reaches it; the first step of the first chain is live.
    let mut go = move |c: usize, i: usize| {
        start.set(c);
        hop.set(i);
        let at = if c == 0 && i == 0 {
            Some(data::SPAN_S)
        } else {
            CHAINS
                .get(c)
                .and_then(|ch| ch.hops.get(i))
                .and_then(|h| data::on_timeline(h.time))
        };
        if let Some(at) = at {
            moment.at.set(at);
        }
    };

    rsx! {
        PageHead {
            title: "Why",
            lede: "Follow a record back, step by step, to the input that caused it. Pick a step to see the cluster at that moment.",
            actions: rsx! {
                span { class: "muted xs",
                    "Same as "
                    span { class: "mono", "fx why {chain.cmd}" }
                    " in a terminal"
                }
            },
        }

        Panel {
            title: "Start from",
            meta: "pick a record, or press Why on any record elsewhere".to_string(),
            div { class: "seg", style: "flex-wrap:wrap",
                for (c , ch) in CHAINS.iter().enumerate() {
                    button {
                        key: "{ch.cmd}",
                        class: if c == start() { "btn on" } else { "btn" },
                        onclick: move |_| go(c, 0),
                        {ch.label}
                    }
                }
            }
        }

        div { class: "cols-even",
            Panel {
                title: "Chain",
                meta: format!("{chain_head} · press a step to see it"),
                for (i , x) in chain.hops.iter().enumerate() {
                    button {
                        key: "{x.r#ref}",
                        class: if i == hi { "list-row sel" } else { "list-row" },
                        style: "align-items:flex-start;padding-left:0;min-height:44px",
                        onclick: move |_| go(start(), i),
                        span {
                            class: "mono dim",
                            style: indent(x.depth),
                            {glyph(chain.hops, i)}
                        }
                        span {
                            span { class: "mono strong", {x.r#ref} }
                            span { class: "muted", " · {x.kind}" }
                            span { class: "mono xs dim", style: "display:block", "{x.by} · {x.time}" }
                        }
                    }
                }
                p { class: "note", {chain.foot} }
            }

            section { class: "panel",
                div { class: "panel-head",
                    h2 { class: "panel-title mono", {h.r#ref} }
                    span { class: "panel-meta", {h.time} }
                }
                pre { class: "code", style: "margin-bottom:var(--space-3)", {h.body} }
                dl { class: "kv",
                    dt { "Publisher" }
                    dd { {h.publisher} }
                    dt { "Holder at that offset" }
                    dd { {h.holder} }
                    dt { "Publisher is the holder" }
                    dd { style: check_style, {check} }
                }
                p { class: "note",
                    "The broker records who published each record. Comparing it with the claim in force at that offset shows whether the record came from the machine that held the lease."
                }
                if on_line.is_none() {
                    p { class: "note",
                        "{h.time} is before the 25 minutes this sample's timeline covers, so the other pages stay where they were."
                    }
                }
                div { class: "actions", style: "margin-top:var(--space-3)",
                    Link { class: "btn", to: Route::Cluster {}, "Open Cluster at this step" }
                    Link {
                        class: "btn",
                        to: Route::Workloads {},
                        onclick: move |_| moment.workload.set(Some("temp-alerts".to_string())),
                        "Open in Workloads"
                    }
                }
            }
        }
    }
}
