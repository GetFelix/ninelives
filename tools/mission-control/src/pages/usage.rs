//! Stats' per-machine graphs and the alert rules (#339). The figures are the
//! collector's machine reports, whose read path is not built, so this build
//! draws the sample's.

use dioxus::prelude::*;

use crate::alerts;
use crate::chart::Lcg;
use crate::data::{self, Machine};
use crate::ui::{AreaChart, Panel, Scroll};

const HOUR_LABELS: [&str; 3] = ["13:05", "13:35", "14:05"];

/// Readings in the hour the charts show, one per 75 s.
const SLOTS: usize = 48;
/// worker-2's last report, 13:52:02, falls in slot 37.
const LOST_AFTER: usize = 37;

/// Made-up readings around `level`, the machine's current figure, in
/// `0.0..=100.0`, one for each slot. A machine that stopped reporting has
/// none after it did, so its series is shorter and its line ends there.
fn readings(m: &Machine, salt: u32, level: Option<u32>) -> Vec<f64> {
    let seed =
        m.id.bytes()
            .fold(salt, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(b)));
    let mut rng = Lcg::new(seed);
    let base = f64::from(level.unwrap_or(0));
    let count = if m.lost() { LOST_AFTER } else { SLOTS };
    let lvl = if m.lost() { 45.0 } else { base };
    (0..count)
        .map(|_| (lvl + (rng.sample() - 0.5) * 12.0).clamp(0.0, 100.0))
        .collect()
}

#[component]
pub(crate) fn Usage() -> Element {
    let machines = data::machines();
    let mut pick = use_signal(|| "worker-1".to_string());
    let m = machines
        .iter()
        .find(|m| m.id == *pick.read())
        .cloned()
        .or_else(|| machines.first().cloned());
    let Some(m) = m else {
        return rsx! {};
    };
    let net = m.net_in.zip(m.net_out).map_or_else(
        || "not reporting".to_string(),
        |(i, o)| format!("in {i} MB/s · out {o} MB/s"),
    );
    rsx! {
        Panel {
            title: "Machines".to_string(),
            meta: "last hour · the collector's reports".to_string(),
            div { class: "seg", role: "group", "aria-label": "Machine", style: "flex-wrap:wrap;margin-bottom:var(--space-3)",
                for x in machines.iter().map(|x| x.id) {
                    button {
                        key: "{x}",
                        class: if x == m.id { "btn on" } else { "btn" },
                        onclick: move |_| pick.set(x.to_string()),
                        "{x}"
                    }
                }
            }
            if m.lost() {
                p { class: "callout", role: "status",
                    "{m.id} stopped reporting at {m.last_report}; its lines end there."
                }
            }
            div { class: "cols-even",
                div {
                    p { class: "label", "CPU %" }
                    AreaChart { values: readings(&m, 1, m.cpu_pct), lo: 0.0, hi: 100.0, x_labels: HOUR_LABELS.to_vec(), slots: SLOTS, id: "u-cpu", peak_unit: "%" }
                }
                div {
                    p { class: "label", "Memory %" }
                    AreaChart { values: readings(&m, 2, m.mem_pct), lo: 0.0, hi: 100.0, x_labels: HOUR_LABELS.to_vec(), slots: SLOTS, id: "u-mem", color: "var(--series-2)", peak_unit: "%" }
                }
                div {
                    p { class: "label", "Disk %" }
                    AreaChart { values: readings(&m, 3, m.disk_pct), lo: 0.0, hi: 100.0, x_labels: HOUR_LABELS.to_vec(), slots: SLOTS, id: "u-disk", color: "var(--series-3)", peak_unit: "%" }
                }
                div {
                    p { class: "label", "Network" }
                    p { class: "mono", "{net}" }
                }
            }
            p { class: "note",
                "Per-VM graphs join these once the VM plugin's resources are in mission control; the plugin declares the series its charts use."
            }
        }
        Alerts {}
    }
}

#[component]
fn Alerts() -> Element {
    let rules = alerts::rules();
    let targets = alerts::targets();
    let subjects = alerts::subjects(&rules);
    let mut shown = use_signal(|| None::<String>);
    let record = shown
        .read()
        .as_ref()
        .and_then(|n| rules.iter().find(|r| r.name == *n))
        .map(alerts::Rule::record);
    rsx! {
        Panel { title: "Alert rules".to_string(), meta: "records on sys.alerts".to_string(),
            Scroll { label: "Alert rules",
                table { class: "table dense",
                    thead {
                        tr {
                            th { "Rule" }
                            th { "When" }
                            th { "Notifies" }
                            th { "Now" }
                        }
                    }
                    tbody {
                        for r in rules.iter().cloned() {
                            tr { key: "{r.name}",
                                td {
                                    button {
                                        class: "th-sort mono strong",
                                        onclick: {
                                            let n = r.name.clone();
                                            move |_| shown.set(Some(n.clone()))
                                        },
                                        "{r.name}"
                                    }
                                }
                                td { class: "xs",
                                    "{r.when()}"
                                }
                                td { class: "mono xs", "{r.target}" }
                                td {
                                    {
                                        let on = alerts::firing(&r, &subjects);
                                        if on.is_empty() {
                                            rsx! { span { class: "chip ok", "quiet" } }
                                        } else {
                                            rsx! {
                                                span { class: "chip danger", "firing" }
                                                span { class: "xs muted", " {on.join(\", \")}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(text) = record {
                pre { class: "code", {text} }
            }
            p { class: "note",
                "Whether a rule fires is decided by a workload over the collector's reports, so replay can check it; the mail or webhook is an effect, sent at most once per firing. Changing a rule is a request like any other, shown before it is sent."
            }
        }
        Panel { title: "Notification targets".to_string(),
            Scroll { label: "Notification targets",
                table { class: "table dense",
                    tbody {
                        for t in targets {
                            tr { key: "{t.name}",
                                td { class: "mono strong", "{t.name}" }
                                td { class: "mono xs", "{t.effect}" }
                                td { class: "mono xs", "{t.to}" }
                            }
                        }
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
    fn a_lost_machine_has_no_readings_after_it_stopped() {
        let machines = data::machines();
        let lost = machines.iter().find(|m| m.lost()).unwrap();
        let r = readings(lost, 1, lost.cpu_pct);
        assert_eq!(r.len(), LOST_AFTER);
        assert!(r.iter().all(|v| *v > 0.0));
        let up = machines.iter().find(|m| !m.lost()).unwrap();
        assert_eq!(readings(up, 1, up.cpu_pct).len(), SLOTS);
        assert!(
            readings(up, 1, up.cpu_pct)
                .iter()
                .all(|v| (0.0..=100.0).contains(v))
        );
    }
}
