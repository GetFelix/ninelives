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

/// Sample VM figure baselines (name, cpu %, mem %, disk KiB/s, net KiB/s).
const SAMPLE_VMS: [(&str, f64, f64, f64, f64); 3] = [
    ("pg-replica", 38.0, 66.0, 420.0, 185.0),
    ("api-edge", 24.0, 48.0, 95.0, 610.0),
    ("worker-batch", 72.0, 58.0, 310.0, 140.0),
];

fn vm_readings(name: &str, salt: u32, base: f64, max: f64) -> Vec<f64> {
    let seed = name
        .bytes()
        .fold(salt, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(b)));
    let mut rng = Lcg::new(seed);
    let swing = (base * 0.25).max(4.0);
    (0..SLOTS)
        .map(|_| (base + (rng.sample() - 0.5) * swing).clamp(0.0, max))
        .collect()
}

#[component]
pub(crate) fn Usage() -> Element {
    let machines = data::machines();
    let mut pick = use_signal(|| "worker-1".to_string());
    let mut pick_vm = use_signal(|| "pg-replica".to_string());
    let m = machines
        .iter()
        .find(|m| m.id == *pick.read())
        .cloned()
        .or_else(|| machines.first().cloned());
    let Some(m) = m else {
        return rsx! {};
    };
    let net_total = m.net_in.zip(m.net_out).map(|(i, o)| i + o);
    let net_vals = if m.lost() {
        vm_readings(m.id, 4, 24.0, 200.0)
            .into_iter()
            .take(LOST_AFTER)
            .collect()
    } else {
        vm_readings(m.id, 4, net_total.unwrap_or(0.0), 500.0)
    };
    let net = m.net_in.zip(m.net_out).map_or_else(
        || "not reporting".to_string(),
        |(i, o)| format!("in {i} MB/s · out {o} MB/s"),
    );
    let (vm_name, vm_cpu, vm_mem, vm_disk, vm_net) = SAMPLE_VMS
        .iter()
        .copied()
        .find(|(n, ..)| *n == *pick_vm.read())
        .or_else(|| SAMPLE_VMS.first().copied())
        .unwrap_or(("pg-replica", 38.0, 66.0, 420.0, 185.0));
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
                    p { class: "label", "Network ({net})" }
                    AreaChart { values: net_vals, lo: 0.0, hi: 200.0, x_labels: HOUR_LABELS.to_vec(), slots: SLOTS, id: "u-net", color: "var(--accent)", peak_unit: " MB/s" }
                }
            }
        }
        Panel {
            title: "Virtual machines".to_string(),
            meta: "last hour · per-VM collector reports (sample)".to_string(),
            div { class: "seg", role: "group", "aria-label": "Virtual machine", style: "flex-wrap:wrap;margin-bottom:var(--space-3)",
                for (name , ..) in SAMPLE_VMS {
                    button {
                        key: "{name}",
                        class: if name == vm_name { "btn on" } else { "btn" },
                        onclick: move |_| pick_vm.set(name.to_string()),
                        "{name}"
                    }
                }
            }
            div { class: "cols-even",
                div {
                    p { class: "label", "VM CPU %" }
                    AreaChart { values: vm_readings(vm_name, 11, vm_cpu, 100.0), lo: 0.0, hi: 100.0, x_labels: HOUR_LABELS.to_vec(), slots: SLOTS, id: "u-vm-cpu", peak_unit: "%" }
                }
                div {
                    p { class: "label", "VM Memory %" }
                    AreaChart { values: vm_readings(vm_name, 12, vm_mem, 100.0), lo: 0.0, hi: 100.0, x_labels: HOUR_LABELS.to_vec(), slots: SLOTS, id: "u-vm-mem", color: "var(--series-2)", peak_unit: "%" }
                }
                div {
                    p { class: "label", "VM Disk I/O (KiB/s)" }
                    AreaChart { values: vm_readings(vm_name, 13, vm_disk, 1000.0), lo: 0.0, hi: 1000.0, x_labels: HOUR_LABELS.to_vec(), slots: SLOTS, id: "u-vm-disk", color: "var(--series-3)", peak_unit: " KiB/s" }
                }
                div {
                    p { class: "label", "VM Network (KiB/s)" }
                    AreaChart { values: vm_readings(vm_name, 14, vm_net, 1000.0), lo: 0.0, hi: 1000.0, x_labels: HOUR_LABELS.to_vec(), slots: SLOTS, id: "u-vm-net", color: "var(--accent)", peak_unit: " KiB/s" }
                }
            }
            p { class: "note",
                "Connect to a live cluster to stream real 10s per-VM figures from figures/out and trigger alert webhooks."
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
                "Whether a rule fires is decided by a program over the collector's reports, so replay can check it; the mail or webhook is an effect, sent at most once per firing. Changing a rule is a request like any other, shown before it is sent."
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
