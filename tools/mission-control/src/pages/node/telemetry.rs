//! Live host and per-service Prometheus telemetry cards + SVG sparklines for
//! one machine (`/machines/:id`, #339).

use dioxus::prelude::*;

use crate::data::thousands;
use crate::telemetry::{
    BrokerSnapshot, ControlPlaneSnapshot, FelixdSnapshot, NodeTelemetryState, TelemetryChartCard,
    TelemetryKpiRow, avg_ms, fetch_node_telemetry, fmt_bytes, fmt_duration_s, fmt_ms, fmt_permille,
};
use crate::ui::Panel;
use crate::vm_ops::{MetricRange, fmt_rate};
use crate::{connect, feed::Place};

#[component]
pub(crate) fn NodeTelemetry(id: String) -> Element {
    let place = use_context::<Place>();
    let first = use_context::<connect::First>();
    let mut range = use_signal(|| MetricRange::Hour);
    let mut tick = use_signal(|| 0u32);
    let mut state = use_signal(|| NodeTelemetryState::Loading);

    let machine_id = id.clone();
    use_effect(move || {
        let on = first.cluster.read().clone();
        let cur_range = range();
        let _refresh = tick();
        let machine = machine_id.clone();
        if place.sample() {
            state.set(NodeTelemetryState::Unavailable(
                "Sample cluster mode does not scrape live Prometheus endpoints.".to_string(),
            ));
            return;
        }
        state.set(NodeTelemetryState::Loading);
        spawn(async move {
            let Some(on) = on else {
                state.set(NodeTelemetryState::Unavailable(
                    "Connect to a live cluster to read machine telemetry.".to_string(),
                ));
                return;
            };
            let res = fetch_node_telemetry(on, machine, cur_range).await;
            state.set(res);
        });
    });

    let cur = state.read().clone();
    rsx! {
        Panel {
            title: "Live Telemetry & Service Metrics".to_string(),
            meta: format!("figures/out/node/{id} · {}", range().label()),
            div { class: "actions", style: "margin-bottom:var(--space-3);justify-content:space-between;align-items:center",
                div { class: "seg", role: "group", "aria-label": "Machine telemetry range",
                    for r in MetricRange::ALL {
                        button {
                            key: "{r.label()}",
                            class: if range() == r { "btn on" } else { "btn" },
                            onclick: move |_| range.set(r),
                            "{r.label()}"
                        }
                    }
                }
                button {
                    class: "btn",
                    onclick: move |_| tick.set(tick().wrapping_add(1)),
                    "Refresh"
                }
            }
            match cur {
                NodeTelemetryState::Loading => rsx! {
                    p { class: "muted", style: "margin:0", "Reading node/{id}/now and rolled-up series…" }
                },
                NodeTelemetryState::Unavailable(why) => rsx! {
                    p { class: "note", style: "margin:0", "{why}" }
                },
                NodeTelemetryState::Ready { now: None, series } if !series.has_data() => rsx! {
                    p { class: "note", style: "margin:0",
                        "No telemetry samples in figures/out for {id} yet. Ensure `nl-figures` is reporting and the `figures` workload is running."
                    }
                },
                NodeTelemetryState::Ready { now, series } => {
                    let cpu_val = now.as_ref().map_or_else(|| "–".to_string(), |n| fmt_permille(n.cpu_permille));
                    let mem_val = now.as_ref().map_or_else(|| "–".to_string(), |n| fmt_permille(n.mem_permille));
                    let mem_sub = now.as_ref()
                        .and_then(|n| n.mem_kib)
                        .map_or_else(|| "host RAM".to_string(), |k| fmt_bytes(k.saturating_mul(1024)));
                    let data_val = now.as_ref().map_or_else(|| "–".to_string(), |n| fmt_permille(n.data_permille));
                    let disk_io = now.as_ref()
                        .and_then(|n| n.rd_bps.zip(n.wr_bps))
                        .map_or_else(|| "–".to_string(), |(r, w)| format!("{} / {}", fmt_rate(r), fmt_rate(w)));
                    let net_io = now.as_ref()
                        .and_then(|n| n.rx_bps.zip(n.tx_bps))
                        .map_or_else(|| "net –".to_string(), |(r, t)| format!("net {} / {}", fmt_rate(r), fmt_rate(t)));
                    let updated = now.as_ref()
                        .filter(|n| n.at_ms > 0)
                        .map(|n| format!("last report {}", crate::feed::clock_utc(n.at_ms)));

                    rsx! {
                        if let Some(ts) = updated {
                            p { class: "xs muted", style: "margin:0 0 var(--space-2) 0", "{ts}" }
                        }
                        TelemetryKpiRow {
                            cpu: cpu_val,
                            mem: mem_val,
                            mem_sub,
                            data: data_val,
                            io: disk_io,
                            io_sub: net_io,
                        }
                        if series.has_data() {
                            div { class: "vm-chart-grid", style: "margin-bottom:var(--space-3)",
                                TelemetryChartCard {
                                    title: "Host CPU %".to_string(),
                                    unit: "%".to_string(),
                                    values: series.cpu_pct.clone(),
                                    fixed_max: Some(100.0),
                                    stroke: "var(--accent)",
                                }
                                TelemetryChartCard {
                                    title: "Host Memory %".to_string(),
                                    unit: "%".to_string(),
                                    values: series.mem_pct.clone(),
                                    fixed_max: Some(100.0),
                                    stroke: "var(--ok)",
                                }
                                TelemetryChartCard {
                                    title: "Data Partition %".to_string(),
                                    unit: "%".to_string(),
                                    values: series.data_avg_pct.clone(),
                                    fixed_max: Some(100.0),
                                    stroke: "var(--warn)",
                                }
                                TelemetryChartCard {
                                    title: "Disk Write (KiB/s)".to_string(),
                                    unit: "KiB/s".to_string(),
                                    values: series.wr_kibs.clone(),
                                    fixed_max: None,
                                    stroke: "var(--warn)",
                                }
                                TelemetryChartCard {
                                    title: "Disk Read (KiB/s)".to_string(),
                                    unit: "KiB/s".to_string(),
                                    values: series.rd_kibs.clone(),
                                    fixed_max: None,
                                    stroke: "var(--accent)",
                                }
                                TelemetryChartCard {
                                    title: "Network RX (KiB/s)".to_string(),
                                    unit: "KiB/s".to_string(),
                                    values: series.rx_kibs.clone(),
                                    fixed_max: None,
                                    stroke: "var(--ok)",
                                }
                                TelemetryChartCard {
                                    title: "Network TX (KiB/s)".to_string(),
                                    unit: "KiB/s".to_string(),
                                    values: series.tx_kibs.clone(),
                                    fixed_max: None,
                                    stroke: "var(--accent)",
                                }
                            }
                        }
                        if let Some(n) = &now {
                            if n.broker.is_some() || n.controlplane.is_some() || n.felixd.is_some() || n.felixd_system.is_some() {
                                div { class: "cols-even",
                                    if let Some(b) = &n.broker {
                                        BrokerCard { b: b.clone() }
                                    }
                                    if let Some(cp) = &n.controlplane {
                                        ControlPlaneCard { cp: cp.clone() }
                                    }
                                    if let Some(f) = &n.felixd {
                                        FelixdCard { title: "felixd (:9103)".to_string(), f: f.clone() }
                                    }
                                    if let Some(fs) = &n.felixd_system {
                                        FelixdCard { title: "felixd-system (:9104)".to_string(), f: fs.clone() }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn opt_num(v: Option<u64>) -> String {
    v.map_or_else(|| "–".to_string(), thousands)
}

#[component]
fn BrokerCard(b: BrokerSnapshot) -> Element {
    let sync_avg = avg_ms(b.sync_ms_sum, b.sync_count);
    let errs = b
        .storage_errors
        .unwrap_or(0)
        .saturating_add(b.sync_failures.unwrap_or(0))
        .saturating_add(b.open_failed.unwrap_or(0));
    let pill = if !b.up {
        ("chip danger", "down")
    } else if b.storage_full.unwrap_or(0) > 0 {
        ("chip danger", "storage full")
    } else if errs > 0 || b.ready == Some(0) {
        ("chip warn", "degraded")
    } else {
        ("chip ok", "up & ready")
    };
    let cred = b
        .credential_s
        .map_or_else(|| "–".to_string(), fmt_duration_s);
    let cache_bytes = b
        .tail_cache_bytes
        .unwrap_or(0)
        .saturating_add(b.replay_ring_bytes.unwrap_or(0));

    rsx! {
        div { class: "tile",
            div { style: "display:flex;justify-content:space-between;align-items:center;gap:var(--space-2);margin-bottom:var(--space-2)",
                span { class: "strong", "Felix Broker (:9100)" }
                span { class: "{pill.0}", "{pill.1}" }
            }
            dl { class: "kv", style: "grid-template-columns:minmax(0,1fr) auto;font-size:var(--text-sm)",
                dt { "Shards led / off-placement / short" }
                dd { class: "mono num", "{opt_num(b.led)} / {opt_num(b.off_placement)} / {opt_num(b.short)}" }
                dt { "Publishes / Delivered" }
                dd { class: "mono num", "{opt_num(b.publish_requests)} / {opt_num(b.delivered_messages)}" }
                dt { "Bytes in / out" }
                dd { class: "mono num",
                    {format!(
                        "{} / {}",
                        b.publish_bytes.map_or_else(|| "–".to_string(), fmt_bytes),
                        b.delivered_bytes.map_or_else(|| "–".to_string(), fmt_bytes),
                    )}
                }
                dt { "Mean fsync / Syncs / Failures" }
                dd { class: "mono num", "{fmt_ms(sync_avg)} · {opt_num(b.syncs)} / {opt_num(b.sync_failures)}" }
                dt { "Connections / Subs / Inflight" }
                dd { class: "mono num", "{opt_num(b.sub_connections)} / {opt_num(b.subscribers)} / {opt_num(b.inflight)}" }
                dt { "Sub dropped / lagged" }
                dd { class: "mono num", "{opt_num(b.sub_dropped)} / {opt_num(b.sub_lagged)}" }
                dt { "Elections waiting / Stuck" }
                dd { class: "mono num", "{opt_num(b.elections_waiting)} / {opt_num(b.membership_stuck)}" }
                dt { "Storage errors / Open failed" }
                dd { class: if errs > 0 { "mono num bad" } else { "mono num" },
                    "{opt_num(b.storage_errors)} / {opt_num(b.open_failed)}"
                }
                dt { "Tail + Replay cache" }
                dd { class: "mono num", "{fmt_bytes(cache_bytes)}" }
                dt { "Credential TTL" }
                dd { class: if b.credential_s.is_some_and(|s| s < 86_400) { "mono num not-in-record" } else { "mono num" },
                    "{cred}"
                }
            }
        }
    }
}

#[component]
fn ControlPlaneCard(cp: ControlPlaneSnapshot) -> Element {
    let no_maj = cp.without_majority.unwrap_or(0);
    let under = cp.under_replicated.unwrap_or(0);
    let pill = if !cp.up {
        ("chip danger", "down")
    } else if no_maj > 0 || cp.unplaceable.unwrap_or(0) > 0 {
        ("chip danger", "quorum issue")
    } else if under > 0 || cp.ready == Some(0) {
        ("chip warn", "under-replicated")
    } else if cp.meta_leader == Some(1) {
        ("chip ok", "raft leader")
    } else {
        ("chip ok", "raft follower")
    };

    rsx! {
        div { class: "tile",
            div { style: "display:flex;justify-content:space-between;align-items:center;gap:var(--space-2);margin-bottom:var(--space-2)",
                span { class: "strong", "Felix Control Plane (:9101)" }
                span { class: "{pill.0}", "{pill.1}" }
            }
            dl { class: "kv", style: "grid-template-columns:minmax(0,1fr) auto;font-size:var(--text-sm)",
                dt { "Nodes / Streams / Caches" }
                dd { class: "mono num", "{opt_num(cp.nodes)} / {opt_num(cp.streams)} / {opt_num(cp.caches)}" }
                dt { "Under-replicated / No-majority" }
                dd { class: if no_maj > 0 { "mono num bad" } else if under > 0 { "mono num not-in-record" } else { "mono num" },
                    "{opt_num(cp.under_replicated)} / {opt_num(cp.without_majority)}"
                }
                dt { "Unplaceable / Missing replicas" }
                dd { class: "mono num", "{opt_num(cp.unplaceable)} / {opt_num(cp.replicas_missing)}" }
                dt { "Moves waiting / Reconcile errs" }
                dd { class: "mono num", "{opt_num(cp.moves_waiting)} / {opt_num(cp.reconcile_failures)}" }
                dt { "Raft term / Leader known" }
                dd { class: "mono num",
                    {format!(
                        "{} / {}",
                        opt_num(cp.meta_term),
                        match cp.meta_leader_known {
                            Some(1) => "yes",
                            Some(0) => "no",
                            _ => "–",
                        }
                    )}
                }
                dt { "Meta log / Applied index" }
                dd { class: "mono num", "{opt_num(cp.meta_log_index)} / {opt_num(cp.meta_applied_index)}" }
                dt { "Write timeouts / Auth rejected" }
                dd { class: "mono num", "{opt_num(cp.meta_write_timeouts)} / {opt_num(cp.auth_rejected)}" }
            }
        }
    }
}

#[component]
fn FelixdCard(title: String, f: FelixdSnapshot) -> Element {
    let step_avg = avg_ms(f.step_ms_sum, f.step_count);
    let snap_avg = avg_ms(f.snapshot_ms_sum, f.snapshot_count);
    let pill = if !f.up {
        ("chip danger", "down")
    } else if f.divergences.unwrap_or(0) > 0 {
        ("chip danger", "divergence")
    } else if f.degraded == Some(1)
        || f.failures.unwrap_or(0) > 0
        || f.needs_operator.unwrap_or(0) > 0
    {
        ("chip warn", "degraded")
    } else if f.draining == Some(1) {
        ("chip warn", "draining")
    } else {
        ("chip ok", "healthy")
    };
    let ttl = f.token_s.map_or_else(|| "–".to_string(), fmt_duration_s);

    rsx! {
        div { class: "tile",
            div { style: "display:flex;justify-content:space-between;align-items:center;gap:var(--space-2);margin-bottom:var(--space-2)",
                span { class: "strong", "{title}" }
                span { class: "{pill.0}", "{pill.1}" }
            }
            dl { class: "kv", style: "grid-template-columns:minmax(0,1fr) auto;font-size:var(--text-sm)",
                dt { "Held leases / Workers" }
                dd { class: "mono num", "{opt_num(f.held)} / {opt_num(f.workers)}" }
                dt { "Steps / Outputs / Refused" }
                dd { class: "mono num", "{opt_num(f.steps)} / {opt_num(f.output_records)} / {opt_num(f.output_refused)}" }
                dt { "Step avg / Snapshot avg" }
                dd { class: "mono num", "{fmt_ms(step_avg)} / {fmt_ms(snap_avg)}" }
                dt { "Snapshots / Restarts" }
                dd { class: "mono num", "{opt_num(f.snapshots)} / {opt_num(f.workload_restarts)}" }
                dt { "Input lag / Effects / Queue" }
                dd { class: "mono num", "{opt_num(f.input_lag)} / {opt_num(f.effects)} / {opt_num(f.effect_queue)}" }
                dt { "Failures / Divergences / Op" }
                dd { class: if f.failures.unwrap_or(0) > 0 || f.divergences.unwrap_or(0) > 0 { "mono num bad" } else { "mono num" },
                    "{opt_num(f.failures)} / {opt_num(f.divergences)} / {opt_num(f.needs_operator)}"
                }
                dt { "Token TTL" }
                dd { class: if f.token_s.is_some_and(|s| s < 86_400) { "mono num not-in-record" } else { "mono num" },
                    "{ttl}"
                }
            }
        }
    }
}
