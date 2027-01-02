//! Live Felix broker, Felix control-plane, `felixd`, `felixd-system`, and host
//! telemetry read from `figures/out` and `alerts/firing` in `system` (#339).
//!
//! Pure SVG/HTML visualizations (zero `document::eval`), gap-aware charts per
//! F3 (`None` gaps break the curve rather than drawing zero), and graceful
//! empty states when `figures` has not yet populated `views`.

use std::collections::BTreeMap;

use dioxus::prelude::*;

use crate::Route;
use crate::alerts::{self, LiveAlertSeverity};
use crate::chart;
use crate::connect;
use crate::data::thousands;
use crate::ui::{Bar, Kpi, Panel, Scroll};
use crate::vm_ops::{MetricRange, fmt_rate};

/// Snapshot of Felix broker Prometheus metrics scraped on loopback (`:9100`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BrokerSnapshot {
    pub(crate) up: bool,
    pub(crate) ready: Option<u64>,
    pub(crate) led: Option<u64>,
    pub(crate) off_placement: Option<u64>,
    pub(crate) short: Option<u64>,
    pub(crate) open_failed: Option<u64>,
    pub(crate) storage_errors: Option<u64>,
    pub(crate) credential_s: Option<u64>,
    pub(crate) elections_waiting: Option<u64>,
    pub(crate) membership_stuck: Option<u64>,
    pub(crate) publish_requests: Option<u64>,
    pub(crate) publish_bytes: Option<u64>,
    pub(crate) delivered_messages: Option<u64>,
    pub(crate) delivered_bytes: Option<u64>,
    pub(crate) sub_dropped: Option<u64>,
    pub(crate) sub_lagged: Option<u64>,
    pub(crate) sub_connections: Option<u64>,
    pub(crate) subscribers: Option<u64>,
    pub(crate) inflight: Option<u64>,
    pub(crate) syncs: Option<u64>,
    pub(crate) sync_failures: Option<u64>,
    pub(crate) storage_full: Option<u64>,
    pub(crate) sync_ms_sum: Option<u64>,
    pub(crate) sync_count: Option<u64>,
    pub(crate) tail_cache_bytes: Option<u64>,
    pub(crate) replay_ring_bytes: Option<u64>,
}

/// Snapshot of Felix control-plane / Raft Prometheus metrics (`:9101`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ControlPlaneSnapshot {
    pub(crate) up: bool,
    pub(crate) ready: Option<u64>,
    pub(crate) under_replicated: Option<u64>,
    pub(crate) without_majority: Option<u64>,
    pub(crate) unplaceable: Option<u64>,
    pub(crate) moves_waiting: Option<u64>,
    pub(crate) replicas_missing: Option<u64>,
    pub(crate) reconcile_failures: Option<u64>,
    pub(crate) nodes: Option<u64>,
    pub(crate) streams: Option<u64>,
    pub(crate) caches: Option<u64>,
    pub(crate) meta_leader: Option<u64>,
    pub(crate) meta_leader_known: Option<u64>,
    pub(crate) meta_term: Option<u64>,
    pub(crate) meta_log_index: Option<u64>,
    pub(crate) meta_applied_index: Option<u64>,
    pub(crate) meta_write_timeouts: Option<u64>,
    pub(crate) auth_rejected: Option<u64>,
}

/// Snapshot of `felixd` (`:9103`) or `felixd-system` (`:9104`) metrics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FelixdSnapshot {
    pub(crate) up: bool,
    pub(crate) held: Option<u64>,
    pub(crate) draining: Option<u64>,
    pub(crate) degraded: Option<u64>,
    pub(crate) workers: Option<u64>,
    pub(crate) needs_operator: Option<u64>,
    pub(crate) failures: Option<u64>,
    pub(crate) token_s: Option<u64>,
    pub(crate) steps: Option<u64>,
    pub(crate) step_ms_sum: Option<u64>,
    pub(crate) step_count: Option<u64>,
    pub(crate) output_records: Option<u64>,
    pub(crate) output_refused: Option<u64>,
    pub(crate) input_lag: Option<u64>,
    pub(crate) workload_restarts: Option<u64>,
    pub(crate) snapshots: Option<u64>,
    pub(crate) snapshot_ms_sum: Option<u64>,
    pub(crate) snapshot_count: Option<u64>,
    pub(crate) divergences: Option<u64>,
    pub(crate) effects: Option<u64>,
    pub(crate) effect_queue: Option<u64>,
}

/// Latest snapshot (`node/<machine>/now`) for one machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NodeTelemetryNow {
    pub(crate) at_ms: u64,
    pub(crate) cpu_permille: Option<u64>,
    pub(crate) mem_permille: Option<u64>,
    pub(crate) mem_kib: Option<u64>,
    pub(crate) data_permille: Option<u64>,
    pub(crate) rd_bps: Option<u64>,
    pub(crate) wr_bps: Option<u64>,
    pub(crate) rx_bps: Option<u64>,
    pub(crate) tx_bps: Option<u64>,
    pub(crate) broker: Option<BrokerSnapshot>,
    pub(crate) controlplane: Option<ControlPlaneSnapshot>,
    pub(crate) felixd: Option<FelixdSnapshot>,
    pub(crate) felixd_system: Option<FelixdSnapshot>,
}

/// Rolled-up host time series for one machine across a [`MetricRange`].
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct NodeTelemetrySeries {
    pub(crate) cpu_pct: Vec<Option<f64>>,
    pub(crate) mem_pct: Vec<Option<f64>>,
    pub(crate) data_avg_pct: Vec<Option<f64>>,
    pub(crate) data_high_pct: Vec<Option<f64>>,
    pub(crate) rd_kibs: Vec<Option<f64>>,
    pub(crate) wr_kibs: Vec<Option<f64>>,
    pub(crate) rx_kibs: Vec<Option<f64>>,
    pub(crate) tx_kibs: Vec<Option<f64>>,
}

impl NodeTelemetrySeries {
    pub(crate) fn has_data(&self) -> bool {
        self.cpu_pct.iter().any(Option::is_some)
            || self.mem_pct.iter().any(Option::is_some)
            || self.data_avg_pct.iter().any(Option::is_some)
            || self.rd_kibs.iter().any(Option::is_some)
            || self.wr_kibs.iter().any(Option::is_some)
            || self.rx_kibs.iter().any(Option::is_some)
            || self.tx_kibs.iter().any(Option::is_some)
    }

    pub(crate) fn latest_data_avg_pct(&self) -> Option<f64> {
        self.data_avg_pct.iter().rev().flatten().next().copied()
    }

    pub(crate) fn peak_data_high_pct(&self) -> Option<f64> {
        self.data_high_pct
            .iter()
            .flatten()
            .copied()
            .reduce(f64::max)
    }
}

/// Latest reading and time series for one cluster machine.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct MachineTelemetryView {
    pub(crate) now: NodeTelemetryNow,
    pub(crate) series: NodeTelemetrySeries,
}

/// Cluster-wide Felix broker and control-plane shard totals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ShardTotalsView {
    pub(crate) brokers_reporting: u64,
    pub(crate) brokers_ready: u64,
    pub(crate) led: u64,
    pub(crate) off_placement: u64,
    pub(crate) storage_errors: u64,
    pub(crate) publish_requests: u64,
    pub(crate) publish_bytes: u64,
    pub(crate) delivered_messages: u64,
    pub(crate) delivered_bytes: u64,
    pub(crate) syncs: u64,
    pub(crate) sync_failures: u64,
    pub(crate) storage_full: u64,
    pub(crate) controlplanes_reporting: u64,
    pub(crate) controlplanes_ready: u64,
    pub(crate) under_replicated: Option<u64>,
    pub(crate) without_majority: Option<u64>,
    pub(crate) unplaceable: Option<u64>,
    pub(crate) moves_waiting: Option<u64>,
    pub(crate) replicas_missing: Option<u64>,
    pub(crate) streams: Option<u64>,
    pub(crate) caches: Option<u64>,
    pub(crate) registered_nodes: Option<u64>,
}

/// Cluster-wide `felixd` and `felixd-system` totals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FelixdTotalsView {
    pub(crate) nodes_reporting: u64,
    pub(crate) system_nodes_reporting: u64,
    pub(crate) degraded_nodes: u64,
    pub(crate) draining_nodes: u64,
    pub(crate) leases_held: u64,
    pub(crate) system_leases_held: u64,
    pub(crate) workers: u64,
    pub(crate) needs_operator: u64,
    pub(crate) failures: u64,
    pub(crate) steps: u64,
    pub(crate) output_records: u64,
    pub(crate) input_lag: u64,
    pub(crate) divergences: u64,
    pub(crate) effect_queue: u64,
}

/// Latest reading and rolled-up history for one VM in `/stats` (#339).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct VmTelemetryView {
    pub(crate) name: String,
    pub(crate) owner: String,
    pub(crate) made: u64,
    pub(crate) now: crate::vm_ops::VmNow,
    pub(crate) series: crate::vm_ops::VmSeries,
}

/// Configured alert rule folded from admission's decisions (`wl.admission.out`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ConfiguredRuleView {
    pub(crate) name: String,
    pub(crate) scope: String,
    pub(crate) condition: String,
    pub(crate) duration_s: u64,
    pub(crate) target_id: String,
}

/// Configured webhook or mail notification target folded from `wl.admission.out`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ConfiguredTargetView {
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) destination: String,
    pub(crate) secret_ref: Option<String>,
}

/// Cluster-wide telemetry bundle returned from `figures/out` and `wl.admission.out`.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ClusterTelemetryView {
    pub(crate) machines: BTreeMap<String, MachineTelemetryView>,
    pub(crate) vms: Vec<VmTelemetryView>,
    pub(crate) rules: Vec<ConfiguredRuleView>,
    pub(crate) targets: Vec<ConfiguredTargetView>,
    pub(crate) shards: ShardTotalsView,
    pub(crate) felixd: FelixdTotalsView,
}

/// Active alert read from `alerts/firing/...` in `views`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FiringAlertView {
    pub(crate) rule: String,
    pub(crate) of: String,
    pub(crate) figure: String,
    pub(crate) threshold: Option<u64>,
    pub(crate) below: bool,
    pub(crate) value: Option<u64>,
    pub(crate) since_ms: u64,
}

/// Load state for cluster telemetry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ClusterTelemetryState {
    Loading,
    #[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
    Ready {
        cluster: Box<ClusterTelemetryView>,
        firing: Vec<FiringAlertView>,
    },
    Unavailable(String),
}

/// Load state for single-machine telemetry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum NodeTelemetryState {
    Loading,
    #[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
    Ready {
        now: Option<Box<NodeTelemetryNow>>,
        series: Box<NodeTelemetrySeries>,
    },
    Unavailable(String),
}

/// Weighted mean latency in milliseconds (`sum / count`), returning `None` when
/// missing or zero samples (F3).
pub(crate) fn avg_ms(sum: Option<u64>, count: Option<u64>) -> Option<f64> {
    let count = count.filter(|c| *c > 0)?;
    Some(sum.unwrap_or(0) as f64 / count as f64)
}

/// Cluster-wide weighted mean broker fsync latency across reporting brokers.
pub(crate) fn cluster_broker_sync_ms(
    machines: &BTreeMap<String, MachineTelemetryView>,
) -> Option<f64> {
    let (sum, count) = machines.values().fold((0u64, 0u64), |(s, c), m| {
        let Some(b) = m.now.broker.as_ref().filter(|b| b.up) else {
            return (s, c);
        };
        (
            s.saturating_add(b.sync_ms_sum.unwrap_or(0)),
            c.saturating_add(b.sync_count.unwrap_or(0)),
        )
    });
    (count > 0).then(|| sum as f64 / count as f64)
}

/// Cluster-wide broker active connections, subscribers, inflight requests, and
/// memory buffer usage summed across reporting brokers.
pub(crate) fn cluster_broker_runtime(
    machines: &BTreeMap<String, MachineTelemetryView>,
) -> (u64, u64, u64, u64) {
    machines.values().fold(
        (0u64, 0u64, 0u64, 0u64),
        |(conns, subs, inflight, buf), m| {
            let Some(b) = m.now.broker.as_ref().filter(|b| b.up) else {
                return (conns, subs, inflight, buf);
            };
            (
                conns.saturating_add(b.sub_connections.unwrap_or(0)),
                subs.saturating_add(b.subscribers.unwrap_or(0)),
                inflight.saturating_add(b.inflight.unwrap_or(0)),
                buf.saturating_add(b.tail_cache_bytes.unwrap_or(0))
                    .saturating_add(b.replay_ring_bytes.unwrap_or(0)),
            )
        },
    )
}

/// Cluster-wide weighted mean `felixd` step and snapshot latencies across both
/// `felixd` and `felixd-system`.
pub(crate) fn cluster_felixd_latencies(
    machines: &BTreeMap<String, MachineTelemetryView>,
) -> (Option<f64>, Option<f64>) {
    let (step_sum, step_cnt, snap_sum, snap_cnt) =
        machines.values().fold((0u64, 0u64, 0u64, 0u64), |acc, m| {
            let fold_one = |(ss, sc, ns, nc): (u64, u64, u64, u64), f: &FelixdSnapshot| {
                if !f.up {
                    return (ss, sc, ns, nc);
                }
                (
                    ss.saturating_add(f.step_ms_sum.unwrap_or(0)),
                    sc.saturating_add(f.step_count.unwrap_or(0)),
                    ns.saturating_add(f.snapshot_ms_sum.unwrap_or(0)),
                    nc.saturating_add(f.snapshot_count.unwrap_or(0)),
                )
            };
            let acc = m.now.felixd.as_ref().map_or(acc, |f| fold_one(acc, f));
            m.now
                .felixd_system
                .as_ref()
                .map_or(acc, |f| fold_one(acc, f))
        });
    (
        (step_cnt > 0).then(|| step_sum as f64 / step_cnt as f64),
        (snap_cnt > 0).then(|| snap_sum as f64 / snap_cnt as f64),
    )
}

/// Best Raft leader & highest observed metadata term across control-plane nodes.
pub(crate) fn cluster_raft_summary(
    machines: &BTreeMap<String, MachineTelemetryView>,
) -> (Option<String>, Option<u64>, bool) {
    let mut leader: Option<String> = None;
    let mut term: Option<u64> = None;
    let mut leader_known = false;
    for (id, m) in machines {
        let Some(cp) = m.now.controlplane.as_ref().filter(|c| c.up) else {
            continue;
        };
        if cp.meta_leader == Some(1) {
            leader = Some(id.clone());
            leader_known = true;
        } else if cp.meta_leader_known == Some(1) {
            leader_known = true;
        }
        if let Some(t) = cp.meta_term {
            term = Some(term.map_or(t, |cur| cur.max(t)));
        }
    }
    (leader, term, leader_known)
}

pub(crate) fn fmt_ms(ms: Option<f64>) -> String {
    match ms {
        Some(v) if v >= 100.0 => format!("{v:.0} ms"),
        Some(v) => format!("{v:.1} ms"),
        None => "–".to_string(),
    }
}

pub(crate) fn fmt_permille(permille: Option<u64>) -> String {
    match permille {
        Some(v) => format!("{:.1}%", v as f64 / 10.0),
        None => "–".to_string(),
    }
}

pub(crate) fn fmt_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub(crate) fn fmt_duration_s(secs: u64) -> String {
    if secs >= 86_400 {
        let d = secs / 86_400;
        let h = (secs % 86_400) / 3_600;
        format!("{d}d {h}h")
    } else if secs >= 3_600 {
        let h = secs / 3_600;
        let m = (secs % 3_600) / 60;
        format!("{h}h {m}m")
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Fetches live cluster telemetry and firing alerts from `system` views.
#[cfg(all(feature = "desktop", unix))]
pub(crate) async fn fetch_cluster_telemetry(
    on: connect::Form,
    range: MetricRange,
) -> ClusterTelemetryState {
    live_read::cluster_telemetry(on, range).await
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) async fn fetch_cluster_telemetry(
    _on: connect::Form,
    _range: MetricRange,
) -> ClusterTelemetryState {
    ClusterTelemetryState::Unavailable(
        "Live Prometheus telemetry is read directly from the cluster in the desktop app."
            .to_string(),
    )
}

/// Fetches live snapshot and rolled-up series for one machine from `system`.
#[cfg(all(feature = "desktop", unix))]
pub(crate) async fn fetch_node_telemetry(
    on: connect::Form,
    machine: String,
    range: MetricRange,
) -> NodeTelemetryState {
    live_read::node_telemetry(on, machine, range).await
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) async fn fetch_node_telemetry(
    _on: connect::Form,
    _machine: String,
    _range: MetricRange,
) -> NodeTelemetryState {
    NodeTelemetryState::Unavailable(
        "Live machine telemetry is read directly from the cluster in the desktop app.".to_string(),
    )
}

#[cfg(all(feature = "desktop", unix))]
mod live_read {
    use ninelives_reader::felix::Felix;
    use ninelives_reader::figures::{
        self, BrokerMetrics, ControlPlaneMetrics, FelixdMetrics, FiringAlert, NodeNow, NodeSeries,
        Range,
    };

    use super::*;

    fn to_range(range: MetricRange) -> Range {
        match range {
            MetricRange::Hour => Range::Hour,
            MetricRange::Day => Range::Day,
            MetricRange::Week => Range::Week,
        }
    }

    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    fn map_broker(b: BrokerMetrics) -> BrokerSnapshot {
        BrokerSnapshot {
            up: b.up,
            ready: b.ready,
            led: b.led,
            off_placement: b.off_placement,
            short: b.short,
            open_failed: b.open_failed,
            storage_errors: b.storage_errors,
            credential_s: b.credential_s,
            elections_waiting: b.elections_waiting,
            membership_stuck: b.membership_stuck,
            publish_requests: b.publish_requests,
            publish_bytes: b.publish_bytes,
            delivered_messages: b.delivered_messages,
            delivered_bytes: b.delivered_bytes,
            sub_dropped: b.sub_dropped,
            sub_lagged: b.sub_lagged,
            sub_connections: b.sub_connections,
            subscribers: b.subscribers,
            inflight: b.inflight,
            syncs: b.syncs,
            sync_failures: b.sync_failures,
            storage_full: b.storage_full,
            sync_ms_sum: b.sync_ms_sum,
            sync_count: b.sync_count,
            tail_cache_bytes: b.tail_cache_bytes,
            replay_ring_bytes: b.replay_ring_bytes,
        }
    }

    fn map_cp(c: ControlPlaneMetrics) -> ControlPlaneSnapshot {
        ControlPlaneSnapshot {
            up: c.up,
            ready: c.ready,
            under_replicated: c.under_replicated,
            without_majority: c.without_majority,
            unplaceable: c.unplaceable,
            moves_waiting: c.moves_waiting,
            replicas_missing: c.replicas_missing,
            reconcile_failures: c.reconcile_failures,
            nodes: c.nodes,
            streams: c.streams,
            caches: c.caches,
            meta_leader: c.meta_leader,
            meta_leader_known: c.meta_leader_known,
            meta_term: c.meta_term,
            meta_log_index: c.meta_log_index,
            meta_applied_index: c.meta_applied_index,
            meta_write_timeouts: c.meta_write_timeouts,
            auth_rejected: c.auth_rejected,
        }
    }

    fn map_felixd(f: FelixdMetrics) -> FelixdSnapshot {
        FelixdSnapshot {
            up: f.up,
            held: f.held,
            draining: f.draining,
            degraded: f.degraded,
            workers: f.workers,
            needs_operator: f.needs_operator,
            failures: f.failures,
            token_s: f.token_s,
            steps: f.steps,
            step_ms_sum: f.step_ms_sum,
            step_count: f.step_count,
            output_records: f.output_records,
            output_refused: f.output_refused,
            input_lag: f.input_lag,
            workload_restarts: f.workload_restarts,
            snapshots: f.snapshots,
            snapshot_ms_sum: f.snapshot_ms_sum,
            snapshot_count: f.snapshot_count,
            divergences: f.divergences,
            effects: f.effects,
            effect_queue: f.effect_queue,
        }
    }

    fn map_node_now(n: NodeNow) -> NodeTelemetryNow {
        NodeTelemetryNow {
            at_ms: n.at_ms,
            cpu_permille: n.cpu_permille,
            mem_permille: n.mem_permille,
            mem_kib: n.mem_kib,
            data_permille: n.data_permille,
            rd_bps: n.rd_bps,
            wr_bps: n.wr_bps,
            rx_bps: n.rx_bps,
            tx_bps: n.tx_bps,
            broker: n.broker.map(map_broker),
            controlplane: n.controlplane.map(map_cp),
            felixd: n.felixd.map(map_felixd),
            felixd_system: n.felixd_system.map(map_felixd),
        }
    }

    fn map_node_series(s: NodeSeries) -> NodeTelemetrySeries {
        let pct = |v: &[Option<u64>]| -> Vec<Option<f64>> {
            v.iter().map(|x| x.map(|n| n as f64 / 10.0)).collect()
        };
        let kibs = |v: &[Option<u64>]| -> Vec<Option<f64>> {
            v.iter().map(|x| x.map(|n| n as f64 / 1024.0)).collect()
        };
        NodeTelemetrySeries {
            cpu_pct: pct(&s.cpu_avg),
            mem_pct: pct(&s.mem_avg),
            data_avg_pct: pct(&s.data_avg),
            data_high_pct: pct(&s.data_high),
            rd_kibs: kibs(&s.rd_avg),
            wr_kibs: kibs(&s.wr_avg),
            rx_kibs: kibs(&s.rx_avg),
            tx_kibs: kibs(&s.tx_avg),
        }
    }

    fn map_firing(a: FiringAlert) -> FiringAlertView {
        FiringAlertView {
            rule: a.rule,
            of: a.of,
            figure: a.figure,
            threshold: a.threshold,
            below: a.below,
            value: a.value,
            since_ms: a.since_ms,
        }
    }

    pub(super) async fn cluster_telemetry(
        on: connect::Form,
        range: MetricRange,
    ) -> ClusterTelemetryState {
        let Ok(conn) = crate::live::conn(&on) else {
            return ClusterTelemetryState::Unavailable(
                "Connection settings are not complete.".to_string(),
            );
        };
        let reader = match Felix::connect(&conn).await {
            Ok(r) => r,
            Err(why) => return ClusterTelemetryState::Unavailable(format!("{why:#}")),
        };
        let control = reader.beside(ninelives_reader::resources::SYSTEM);
        let ts = now_ms();
        let r = to_range(range);
        let raw = match figures::read_cluster_telemetry(&control, r, ts).await {
            Ok(c) => c,
            Err(why) => return ClusterTelemetryState::Unavailable(format!("{why:?}")),
        };
        let firing = figures::read_firing_alerts(&control)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(map_firing)
            .collect();

        let pct = |v: &[Option<u64>]| -> Vec<Option<f64>> {
            v.iter().map(|x| x.map(|n| n as f64 / 10.0)).collect()
        };
        let kibs = |v: &[Option<u64>]| -> Vec<Option<f64>> {
            v.iter().map(|x| x.map(|n| n as f64 / 1024.0)).collect()
        };
        let vms = figures::read_all_vm_telemetry(&control, r, ts)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|vm| VmTelemetryView {
                name: vm.name,
                owner: vm.owner,
                made: vm.made,
                now: crate::vm_ops::VmNow {
                    at_ms: vm.now.at_ms,
                    cpu_pct: vm.now.cpu_permille as f64 / 10.0,
                    mem_pct: vm.now.mem_permille as f64 / 10.0,
                    mem_kib: vm.now.mem_kib,
                    rd_bps: vm.now.rd_bps,
                    wr_bps: vm.now.wr_bps,
                    rx_bps: vm.now.rx_bps,
                    tx_bps: vm.now.tx_bps,
                },
                series: crate::vm_ops::VmSeries {
                    cpu_pct: pct(&vm.series.cpu_avg),
                    mem_pct: pct(&vm.series.mem_avg),
                    rd_kibs: kibs(&vm.series.rd_avg),
                    wr_kibs: kibs(&vm.series.wr_avg),
                    rx_kibs: kibs(&vm.series.rx_avg),
                    tx_kibs: kibs(&vm.series.tx_avg),
                },
            })
            .collect();

        let alert_cfg = ninelives_reader::alerts::read_config(&control)
            .await
            .unwrap_or_default();
        let rules = alert_cfg
            .rules
            .into_values()
            .map(|stored| ConfiguredRuleView {
                name: stored.name,
                scope: stored.rule.scope.as_of(),
                condition: format!(
                    "{} {} {}",
                    stored.rule.metric,
                    stored.rule.comparison.name(),
                    stored.rule.threshold
                ),
                duration_s: stored.rule.duration_s,
                target_id: stored.rule.target_id,
            })
            .collect();
        let targets = alert_cfg
            .targets
            .into_values()
            .map(|stored| {
                let secret_ref = stored
                    .target
                    .to_body()
                    .get("secret_ref")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                ConfiguredTargetView {
                    name: stored.name,
                    kind: stored.target.kind_name().to_owned(),
                    destination: stored.target.destination_summary(),
                    secret_ref,
                }
            })
            .collect();

        let machines = raw
            .machines
            .into_iter()
            .map(|(id, m)| {
                (
                    id,
                    MachineTelemetryView {
                        now: map_node_now(m.now),
                        series: map_node_series(m.series),
                    },
                )
            })
            .collect();

        let cluster = ClusterTelemetryView {
            machines,
            vms,
            rules,
            targets,
            shards: ShardTotalsView {
                brokers_reporting: raw.shards.brokers_reporting,
                brokers_ready: raw.shards.brokers_ready,
                led: raw.shards.led,
                off_placement: raw.shards.off_placement,
                storage_errors: raw.shards.storage_errors,
                publish_requests: raw.shards.publish_requests,
                publish_bytes: raw.shards.publish_bytes,
                delivered_messages: raw.shards.delivered_messages,
                delivered_bytes: raw.shards.delivered_bytes,
                syncs: raw.shards.syncs,
                sync_failures: raw.shards.sync_failures,
                storage_full: raw.shards.storage_full,
                controlplanes_reporting: raw.shards.controlplanes_reporting,
                controlplanes_ready: raw.shards.controlplanes_ready,
                under_replicated: raw.shards.under_replicated,
                without_majority: raw.shards.without_majority,
                unplaceable: raw.shards.unplaceable,
                moves_waiting: raw.shards.moves_waiting,
                replicas_missing: raw.shards.replicas_missing,
                streams: raw.shards.streams,
                caches: raw.shards.caches,
                registered_nodes: raw.shards.registered_nodes,
            },
            felixd: FelixdTotalsView {
                nodes_reporting: raw.felixd.nodes_reporting,
                system_nodes_reporting: raw.felixd.system_nodes_reporting,
                degraded_nodes: raw.felixd.degraded_nodes,
                draining_nodes: raw.felixd.draining_nodes,
                leases_held: raw.felixd.leases_held,
                system_leases_held: raw.felixd.system_leases_held,
                workers: raw.felixd.workers,
                needs_operator: raw.felixd.needs_operator,
                failures: raw.felixd.failures,
                steps: raw.felixd.steps,
                output_records: raw.felixd.output_records,
                input_lag: raw.felixd.input_lag,
                divergences: raw.felixd.divergences,
                effect_queue: raw.felixd.effect_queue,
            },
        };
        ClusterTelemetryState::Ready {
            cluster: Box::new(cluster),
            firing,
        }
    }

    pub(super) async fn node_telemetry(
        on: connect::Form,
        machine: String,
        range: MetricRange,
    ) -> NodeTelemetryState {
        let Ok(conn) = crate::live::conn(&on) else {
            return NodeTelemetryState::Unavailable(
                "Connection settings are not complete.".to_string(),
            );
        };
        let reader = match Felix::connect(&conn).await {
            Ok(r) => r,
            Err(why) => return NodeTelemetryState::Unavailable(format!("{why:#}")),
        };
        let control = reader.beside(ninelives_reader::resources::SYSTEM);
        let now = match figures::read_node_now(&control, &machine).await {
            Ok(n) => n.map(|v| Box::new(map_node_now(v))),
            Err(why) => return NodeTelemetryState::Unavailable(format!("{why:?}")),
        };
        let series =
            match figures::read_node_series(&control, &machine, to_range(range), now_ms()).await {
                Ok(s) => map_node_series(s),
                Err(_) => NodeTelemetrySeries::default(),
            };
        NodeTelemetryState::Ready {
            now,
            series: Box::new(series),
        }
    }
}

/// Compact inline gap-aware SVG sparkline (F3: `None` breaks the stroke).
#[component]
pub(crate) fn InlineSparkline(
    values: Vec<Option<f64>>,
    fixed_max: Option<f64>,
    stroke: &'static str,
    label: String,
) -> Element {
    let max_seen = values.iter().flatten().copied().fold(0.0f64, f64::max);
    let hi = fixed_max.unwrap_or(if max_seen > 0.0 {
        max_seen * 1.15
    } else {
        10.0
    });
    let segs = chart::segments(&values, 120.0, 28.0, 0.0, hi);
    if segs.is_empty() {
        return rsx! { span { class: "mono xs dim", "–" } };
    }
    rsx! {
        svg {
            view_box: "0 0 120 28",
            preserve_aspect_ratio: "none",
            style: "width:96px;height:24px;display:block",
            role: "img",
            "aria-label": "{label}",
            for (i , (line_d , area_d)) in segs.iter().enumerate() {
                g { key: "{i}",
                    path { d: "{area_d}", fill: "{stroke}", fill_opacity: "0.14" }
                    path { d: "{line_d}", fill: "none", stroke: "{stroke}", stroke_width: "1.8", stroke_linecap: "round" }
                }
            }
        }
    }
}

/// Gap-aware SVG time-series card matching Mission Control's chart design tokens.
#[component]
pub(crate) fn TelemetryChartCard(
    title: String,
    unit: String,
    values: Vec<Option<f64>>,
    fixed_max: Option<f64>,
    stroke: &'static str,
) -> Element {
    let max_seen = values.iter().flatten().copied().fold(0.0f64, f64::max);
    let hi = fixed_max.unwrap_or(if max_seen > 0.0 {
        max_seen * 1.15
    } else {
        10.0
    });
    let last_val = values.iter().rev().flatten().next().copied();
    let segs = chart::segments(&values, 420.0, 120.0, 0.0, hi);
    rsx! {
        div { class: "vm-chart",
            div { class: "vm-chart-head",
                span { class: "strong", "{title}" }
                span { class: "mono xs muted",
                    match last_val {
                        Some(v) => format!("{v:.1} {unit} · peak {max_seen:.1} {unit}"),
                        None => "no samples".to_string(),
                    }
                }
            }
            svg {
                class: "vm-chart-svg",
                view_box: "0 0 420 120",
                preserve_aspect_ratio: "none",
                role: "img",
                "aria-label": "{title}",
                line { x1: "0", y1: "10", x2: "420", y2: "10", stroke: "var(--line)", stroke_width: "1", stroke_dasharray: "3 4" }
                line { x1: "0", y1: "60", x2: "420", y2: "60", stroke: "var(--line)", stroke_width: "1", stroke_dasharray: "3 4" }
                line { x1: "0", y1: "110", x2: "420", y2: "110", stroke: "var(--line)", stroke_width: "1" }
                for (i , (line_d , area_d)) in segs.iter().enumerate() {
                    g { key: "{i}",
                        path { d: "{area_d}", fill: "{stroke}", fill_opacity: "0.14" }
                        path { d: "{line_d}", fill: "none", stroke: "{stroke}", stroke_width: "2", stroke_linecap: "round" }
                    }
                }
            }
        }
    }
}

/// Live Felix broker, control-plane/Raft, `felixd`, host rollups, and active
/// shard/credential alerts section. Used in compact mode on `/cluster` and full
/// mode on `/stats`.
#[component]
pub(crate) fn ClusterTelemetrySection(compact: bool) -> Element {
    let first = use_context::<connect::First>();
    let mut range = use_signal(|| MetricRange::Hour);
    let mut tick = use_signal(|| 0u32);
    let mut state = use_signal(|| ClusterTelemetryState::Loading);
    let mut picked_machine = use_signal(|| None::<String>);
    let mut picked_vm = use_signal(|| None::<String>);

    use_effect(move || {
        let on = first.cluster.read().clone();
        let cur_range = range();
        let _refresh = tick();
        state.set(ClusterTelemetryState::Loading);
        spawn(async move {
            let Some(on) = on else {
                state.set(ClusterTelemetryState::Unavailable(
                    "Connect to a live cluster to read Felix and felixd Prometheus telemetry."
                        .to_string(),
                ));
                return;
            };
            let res = fetch_cluster_telemetry(on, cur_range).await;
            state.set(res);
        });
    });

    let cur = state.read().clone();
    rsx! {
        Panel {
            title: "Felix & felixd Telemetry".to_string(),
            meta: format!("figures/out · Prometheus scrape (:9100/:9101/:9103/:9104) · {}", range().label()),
            div { class: "actions", style: "margin-bottom:var(--space-3);justify-content:space-between;align-items:center",
                div { class: "seg", role: "group", "aria-label": "Telemetry range",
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
                ClusterTelemetryState::Loading => rsx! {
                    p { class: "muted", style: "margin:0", "Reading node/<machine>/now and rolled-up series from system views…" }
                },
                ClusterTelemetryState::Unavailable(why) => rsx! {
                    p { class: "note", style: "margin:0", "{why}" }
                },
                ClusterTelemetryState::Ready { cluster, firing }
                    if cluster.machines.is_empty()
                        && cluster.vms.is_empty()
                        && firing.is_empty()
                        && cluster.rules.is_empty()
                        && cluster.targets.is_empty() => rsx! {
                    div { class: "callout calm",
                        span { class: "strong", "No telemetry reports in figures/out yet. " }
                        "Ensure `nl-figures` is running on cluster machines and the `figures` & `alerts` system workloads are started (`fx cluster init --namespace system --programs ...`)."
                    }
                },
                ClusterTelemetryState::Ready { cluster, firing } => {
                    let sync_avg = cluster_broker_sync_ms(&cluster.machines);
                    let (conns, subs, inflight, buf_bytes) = cluster_broker_runtime(&cluster.machines);
                    let (step_avg, snap_avg) = cluster_felixd_latencies(&cluster.machines);
                    let (raft_leader, raft_term, leader_known) = cluster_raft_summary(&cluster.machines);
                    let live_alerts = alerts::evaluate_telemetry_alerts(&cluster, &firing);

                    let no_maj = cluster.shards.without_majority.unwrap_or(0);
                    let under_rep = cluster.shards.under_replicated.unwrap_or(0);
                    let unplace = cluster.shards.unplaceable.unwrap_or(0);
                    let shard_pill = if no_maj > 0 || unplace > 0 {
                        ("chip danger", format!("{no_maj} no-majority"))
                    } else if under_rep > 0 {
                        ("chip warn", format!("{under_rep} under-replicated"))
                    } else if cluster.shards.controlplanes_reporting > 0 {
                        ("chip ok", "quorum healthy".to_string())
                    } else {
                        ("chip", "no control-plane scrape".to_string())
                    };
                    let broker_err = cluster.shards.storage_errors
                        .saturating_add(cluster.shards.sync_failures)
                        .saturating_add(cluster.shards.storage_full);
                    let broker_pill = if cluster.shards.storage_full > 0 {
                        ("chip danger", "storage full".to_string())
                    } else if broker_err > 0 {
                        ("chip warn", format!("{broker_err} storage/sync errors"))
                    } else if cluster.shards.brokers_reporting > 0 {
                        ("chip ok", format!("{}/{} ready", cluster.shards.brokers_ready, cluster.shards.brokers_reporting))
                    } else {
                        ("chip", "no broker scrape".to_string())
                    };
                    let felixd_pill = if cluster.felixd.divergences > 0 {
                        ("chip danger", format!("{} divergences", cluster.felixd.divergences))
                    } else if cluster.felixd.failures > 0 || cluster.felixd.needs_operator > 0 || cluster.felixd.degraded_nodes > 0 {
                        ("chip warn", format!("{} failures · {} degraded", cluster.felixd.failures, cluster.felixd.degraded_nodes))
                    } else if cluster.felixd.draining_nodes > 0 {
                        ("chip warn", format!("{} draining", cluster.felixd.draining_nodes))
                    } else if cluster.felixd.nodes_reporting > 0 || cluster.felixd.system_nodes_reporting > 0 {
                        ("chip ok", felixd_health_label(cluster.felixd.nodes_reporting, cluster.felixd.system_nodes_reporting))
                    } else {
                        ("chip", "no felixd scrape".to_string())
                    };

                    rsx! {
                        div { class: "cols-3", style: "margin-bottom:var(--space-3)",
                            div { class: "tile",
                                div { style: "display:flex;justify-content:space-between;align-items:center;gap:var(--space-2);margin-bottom:var(--space-2)",
                                    span { class: "strong", "Felix Broker" }
                                    span { class: "{broker_pill.0}", "{broker_pill.1}" }
                                }
                                dl { class: "kv", style: "grid-template-columns:minmax(0,1fr) auto;font-size:var(--text-sm)",
                                    dt { "Publishes / Reads" }
                                    dd { class: "mono num", "{thousands(cluster.shards.publish_requests)} / {thousands(cluster.shards.delivered_messages)}" }
                                    dt { "Bytes in / out" }
                                    dd { class: "mono num", "{fmt_bytes(cluster.shards.publish_bytes)} / {fmt_bytes(cluster.shards.delivered_bytes)}" }
                                    dt { "Mean fsync latency" }
                                    dd { class: "mono num", {fmt_ms(sync_avg)} }
                                    dt { "Connections / Subs" }
                                    dd { class: "mono num", "{thousands(conns)} / {thousands(subs)}" }
                                    dt { "Inflight / Syncs" }
                                    dd { class: "mono num", "{thousands(inflight)} / {thousands(cluster.shards.syncs)}" }
                                    dt { "Tail + Replay cache" }
                                    dd { class: "mono num", "{fmt_bytes(buf_bytes)}" }
                                }
                            }

                            div { class: "tile",
                                div { style: "display:flex;justify-content:space-between;align-items:center;gap:var(--space-2);margin-bottom:var(--space-2)",
                                    span { class: "strong", "Control Plane & Raft" }
                                    span { class: "{shard_pill.0}", "{shard_pill.1}" }
                                }
                                dl { class: "kv", style: "grid-template-columns:minmax(0,1fr) auto;font-size:var(--text-sm)",
                                    dt { "Shards led / Streams / Caches" }
                                    dd { class: "mono num",
                                        {format!(
                                            "{} / {} / {}",
                                            thousands(cluster.shards.led),
                                            cluster.shards.streams.map_or_else(|| "–".to_string(), thousands),
                                            cluster.shards.caches.map_or_else(|| "–".to_string(), thousands),
                                        )}
                                    }
                                    dt { "Under-replicated" }
                                    dd { class: if under_rep > 0 { "mono num not-in-record" } else { "mono num" },
                                        {cluster.shards.under_replicated.map_or_else(|| "–".to_string(), thousands)}
                                    }
                                    dt { "No-majority shards" }
                                    dd { class: if no_maj > 0 { "mono num bad" } else { "mono num" },
                                        {cluster.shards.without_majority.map_or_else(|| "–".to_string(), thousands)}
                                    }
                                    dt { "Moves / Missing replicas" }
                                    dd { class: "mono num",
                                        {format!(
                                            "{} / {}",
                                            cluster.shards.moves_waiting.map_or_else(|| "–".to_string(), thousands),
                                            cluster.shards.replicas_missing.map_or_else(|| "–".to_string(), thousands),
                                        )}
                                    }
                                    dt { "Raft term / Leader" }
                                    dd { class: "mono num",
                                        {format!(
                                            "{} · {}",
                                            raft_term.map_or_else(|| "–".to_string(), |t| format!("T{t}")),
                                            raft_leader.as_deref().unwrap_or(if leader_known { "known" } else { "none" }),
                                        )}
                                    }
                                    dt { "Control planes / Nodes" }
                                    dd { class: "mono num",
                                        {format!(
                                            "{}/{} · {} reg",
                                            cluster.shards.controlplanes_ready,
                                            cluster.shards.controlplanes_reporting,
                                            cluster.shards.registered_nodes.map_or_else(|| "–".to_string(), thousands),
                                        )}
                                    }
                                }
                            }

                            div { class: "tile",
                                div { style: "display:flex;justify-content:space-between;align-items:center;gap:var(--space-2);margin-bottom:var(--space-2)",
                                    span { class: "strong", "felixd & felixd-system" }
                                    span { class: "{felixd_pill.0}", "{felixd_pill.1}" }
                                }
                                dl { class: "kv", style: "grid-template-columns:minmax(0,1fr) auto;font-size:var(--text-sm)",
                                    dt { "Active leases (app / sys)" }
                                    dd { class: "mono num", "{thousands(cluster.felixd.leases_held)} / {thousands(cluster.felixd.system_leases_held)}" }
                                    dt { "Steps / Outputs" }
                                    dd { class: "mono num", "{thousands(cluster.felixd.steps)} / {thousands(cluster.felixd.output_records)}" }
                                    dt { "Step / Snapshot avg" }
                                    dd { class: "mono num", "{fmt_ms(step_avg)} / {fmt_ms(snap_avg)}" }
                                    dt { "Input lag / Effect queue" }
                                    dd { class: "mono num", "{thousands(cluster.felixd.input_lag)} / {thousands(cluster.felixd.effect_queue)}" }
                                    dt { "Failures / Divergences" }
                                    dd { class: if cluster.felixd.failures > 0 || cluster.felixd.divergences > 0 { "mono num bad" } else { "mono num" },
                                        "{thousands(cluster.felixd.failures)} / {thousands(cluster.felixd.divergences)}"
                                    }
                                    dt { "Workers / Needs operator" }
                                    dd { class: "mono num", "{thousands(cluster.felixd.workers)} / {thousands(cluster.felixd.needs_operator)}" }
                                }
                            }
                        }

                        if !live_alerts.is_empty() {
                            div { style: "margin-bottom:var(--space-3)",
                                div { class: "label", style: "margin-bottom:var(--space-2)",
                                    "Active telemetry, shard & credential alerts ({live_alerts.len()})"
                                }
                                Scroll { label: "Live telemetry alerts",
                                    table { class: "table dense",
                                        thead {
                                            tr {
                                                th { "Severity" }
                                                th { "Alert" }
                                                th { "Subject" }
                                                th { "Source" }
                                                th { "Detail" }
                                            }
                                        }
                                        tbody {
                                            for a in live_alerts.iter() {
                                                tr { key: "{a.source}-{a.rule}-{a.subject}",
                                                    td {
                                                        span {
                                                            class: match a.severity {
                                                                LiveAlertSeverity::Danger => "chip danger",
                                                                LiveAlertSeverity::Warn => "chip warn",
                                                            },
                                                            "{a.severity.label()}"
                                                        }
                                                    }
                                                    td { class: "mono strong", "{a.rule}" }
                                                    td { class: "mono", "{a.subject}" }
                                                    td { class: "xs muted", "{a.source}" }
                                                    td { class: "xs", "{a.summary} · {a.detail}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else if !compact {
                            div { class: "callout calm", style: "margin-bottom:var(--space-3)",
                                span { class: "chip ok", "all clear" }
                                " No active shard quorum, broker fsync, felixd error, or expiring credential alerts."
                            }
                        }

                        if !compact && !cluster.machines.is_empty() {
                            div { class: "label", style: "margin-bottom:var(--space-2)",
                                "Host rollups ({cluster.machines.len()} reporting)"
                            }
                            Scroll { label: "Host telemetry rollups",
                                table { class: "table dense",
                                    thead {
                                        tr {
                                            th { "Machine" }
                                            th { class: "num", "CPU" }
                                            th { "CPU trend" }
                                            th { class: "num", "Memory" }
                                            th { class: "num", "Data avg / peak" }
                                            th { style: "width:14%" }
                                            th { class: "num", "Disk R / W" }
                                            th { class: "num", "Net RX / TX" }
                                            th { "Services" }
                                        }
                                    }
                                    tbody {
                                        for (id , m) in cluster.machines.iter() {
                                            {
                                                let cpu_now = fmt_permille(m.now.cpu_permille);
                                                let mem_now = fmt_permille(m.now.mem_permille);
                                                let data_avg = m.series.latest_data_avg_pct()
                                                    .or_else(|| m.now.data_permille.map(|d| d as f64 / 10.0));
                                                let data_peak = m.series.peak_data_high_pct()
                                                    .or(data_avg);
                                                let data_bar_pct = data_avg.unwrap_or(0.0).clamp(0.0, 100.0);
                                                let data_text = match (data_avg, data_peak) {
                                                    (Some(a), Some(p)) => format!("{a:.1}% / {p:.1}%"),
                                                    (Some(a), None) => format!("{a:.1}%"),
                                                    _ => "–".to_string(),
                                                };
                                                let disk_rw = match (m.now.rd_bps, m.now.wr_bps) {
                                                    (Some(r), Some(w)) => format!("{} / {}", fmt_rate(r), fmt_rate(w)),
                                                    _ => "–".to_string(),
                                                };
                                                let net_rt = match (m.now.rx_bps, m.now.tx_bps) {
                                                    (Some(r), Some(t)) => format!("{} / {}", fmt_rate(r), fmt_rate(t)),
                                                    _ => "–".to_string(),
                                                };
                                                let mut svcs: Vec<&str> = Vec::new();
                                                if m.now.broker.as_ref().is_some_and(|b| b.up) {
                                                    svcs.push("broker");
                                                }
                                                if m.now.controlplane.as_ref().is_some_and(|c| c.up) {
                                                    svcs.push("cp");
                                                }
                                                if m.now.felixd.as_ref().is_some_and(|f| f.up) {
                                                    svcs.push("felixd");
                                                }
                                                if m.now.felixd_system.as_ref().is_some_and(|f| f.up) {
                                                    svcs.push("sys");
                                                }
                                                rsx! {
                                                    tr { key: "{id}",
                                                        td {
                                                            Link { class: "mono strong", to: Route::Node { id: id.clone() }, "{id}" }
                                                        }
                                                        td { class: "num mono", "{cpu_now}" }
                                                        td {
                                                            InlineSparkline {
                                                                values: m.series.cpu_pct.clone(),
                                                                fixed_max: Some(100.0),
                                                                stroke: "var(--accent)",
                                                                label: format!("{id} CPU trend"),
                                                            }
                                                        }
                                                        td { class: "num mono", "{mem_now}" }
                                                        td { class: "num mono", "{data_text}" }
                                                        td {
                                                            Bar { pct: data_bar_pct }
                                                        }
                                                        td { class: "num mono xs", "{disk_rw}" }
                                                        td { class: "num mono xs", "{net_rt}" }
                                                        td { class: "mono xs muted",
                                                            if svcs.is_empty() { "–" } else { {svcs.join(", ")} }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            {
                                let machine_ids: Vec<String> = cluster.machines.keys().cloned().collect();
                                let active_machine = picked_machine()
                                    .filter(|id| cluster.machines.contains_key(id))
                                    .or_else(|| machine_ids.first().cloned());
                                if let Some(mid) = active_machine
                                    && let Some(m) = cluster.machines.get(&mid)
                                {
                                    rsx! {
                                        div { style: "margin-top:var(--space-4)",
                                            div { class: "label", style: "margin-bottom:var(--space-2)",
                                                "Per-machine CPU, memory, disk & network ({mid})"
                                            }
                                            div { class: "seg", role: "group", "aria-label": "Select machine graphs", style: "flex-wrap:wrap;margin-bottom:var(--space-3)",
                                                for id in machine_ids.iter() {
                                                    button {
                                                        key: "mgraph-{id}",
                                                        class: if *id == mid { "btn on" } else { "btn" },
                                                        onclick: {
                                                            let id = id.clone();
                                                            move |_| picked_machine.set(Some(id.clone()))
                                                        },
                                                        "{id}"
                                                    }
                                                }
                                            }
                                            div { class: "vm-chart-grid",
                                                TelemetryChartCard {
                                                    title: format!("{mid} · CPU %"),
                                                    unit: "%".to_string(),
                                                    values: m.series.cpu_pct.clone(),
                                                    fixed_max: Some(100.0),
                                                    stroke: "var(--accent)",
                                                }
                                                TelemetryChartCard {
                                                    title: format!("{mid} · Memory %"),
                                                    unit: "%".to_string(),
                                                    values: m.series.mem_pct.clone(),
                                                    fixed_max: Some(100.0),
                                                    stroke: "var(--ok)",
                                                }
                                                TelemetryChartCard {
                                                    title: format!("{mid} · Disk read (KiB/s)"),
                                                    unit: "KiB/s".to_string(),
                                                    values: m.series.rd_kibs.clone(),
                                                    fixed_max: None,
                                                    stroke: "var(--accent)",
                                                }
                                                TelemetryChartCard {
                                                    title: format!("{mid} · Disk write (KiB/s)"),
                                                    unit: "KiB/s".to_string(),
                                                    values: m.series.wr_kibs.clone(),
                                                    fixed_max: None,
                                                    stroke: "var(--warn)",
                                                }
                                                TelemetryChartCard {
                                                    title: format!("{mid} · Network RX (KiB/s)"),
                                                    unit: "KiB/s".to_string(),
                                                    values: m.series.rx_kibs.clone(),
                                                    fixed_max: None,
                                                    stroke: "var(--ok)",
                                                }
                                                TelemetryChartCard {
                                                    title: format!("{mid} · Network TX (KiB/s)"),
                                                    unit: "KiB/s".to_string(),
                                                    values: m.series.tx_kibs.clone(),
                                                    fixed_max: None,
                                                    stroke: "var(--accent)",
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    rsx! {}
                                }
                            }
                        } else if compact {
                            p { class: "note",
                                "Inspect per-machine & per-VM CPU/memory/disk/network graphs and alert rules on "
                                Link { to: Route::Stats {}, "Stats" }
                                ", or open any machine for per-service Prometheus cards."
                            }
                        }

                        if !compact {
                            div { style: "margin-top:var(--space-4)",
                                div { class: "label", style: "margin-bottom:var(--space-2)",
                                    "Per-VM CPU, memory, disk & network ({cluster.vms.len()} reporting)"
                                }
                                if cluster.vms.is_empty() {
                                    p { class: "note", style: "margin:0",
                                        "No per-VM figures in figures/out yet. Running VMs report CPU, memory, disk, and network samples every 10s."
                                    }
                                } else {
                                    {
                                        let vm_names: Vec<String> = cluster.vms.iter().map(|v| v.name.clone()).collect();
                                        let active_vm = picked_vm()
                                            .and_then(|n| cluster.vms.iter().find(|v| v.name == n))
                                            .or_else(|| cluster.vms.first());
                                        if let Some(vm) = active_vm {
                                            rsx! {
                                                div { class: "actions", style: "margin-bottom:var(--space-3);justify-content:space-between;align-items:center",
                                                    div { class: "seg", role: "group", "aria-label": "Select VM graphs", style: "flex-wrap:wrap",
                                                        for vn in vm_names.iter() {
                                                            button {
                                                                key: "vmgraph-{vn}",
                                                                class: if *vn == vm.name { "btn on" } else { "btn" },
                                                                onclick: {
                                                                    let vn = vn.clone();
                                                                    move |_| picked_vm.set(Some(vn.clone()))
                                                                },
                                                                "{vn}"
                                                            }
                                                        }
                                                    }
                                                    Link {
                                                        class: "btn",
                                                        to: Route::Resource {
                                                            noun: "vms".to_string(),
                                                            name: vm.name.clone(),
                                                        },
                                                        "Open VM Monitoring →"
                                                    }
                                                }
                                                div { class: "kpis", style: "margin-bottom:var(--space-3)",
                                                    Kpi {
                                                        label: "VM CPU".to_string(),
                                                        value: format!("{:.1}%", vm.now.cpu_pct),
                                                    }
                                                    Kpi {
                                                        label: "VM Memory".to_string(),
                                                        value: format!("{:.1}%", vm.now.mem_pct),
                                                    }
                                                    Kpi {
                                                        label: "VM Disk R / W".to_string(),
                                                        value: format!("{} / {}", fmt_rate(vm.now.rd_bps), fmt_rate(vm.now.wr_bps)),
                                                    }
                                                    Kpi {
                                                        label: "VM Net RX / TX".to_string(),
                                                        value: format!("{} / {}", fmt_rate(vm.now.rx_bps), fmt_rate(vm.now.tx_bps)),
                                                    }
                                                }
                                                div { class: "vm-chart-grid",
                                                    TelemetryChartCard {
                                                        title: format!("{} · CPU %", vm.name),
                                                        unit: "%".to_string(),
                                                        values: vm.series.cpu_pct.clone(),
                                                        fixed_max: Some(100.0),
                                                        stroke: "var(--accent)",
                                                    }
                                                    TelemetryChartCard {
                                                        title: format!("{} · Memory %", vm.name),
                                                        unit: "%".to_string(),
                                                        values: vm.series.mem_pct.clone(),
                                                        fixed_max: Some(100.0),
                                                        stroke: "var(--ok)",
                                                    }
                                                    TelemetryChartCard {
                                                        title: format!("{} · Disk read (KiB/s)", vm.name),
                                                        unit: "KiB/s".to_string(),
                                                        values: vm.series.rd_kibs.clone(),
                                                        fixed_max: None,
                                                        stroke: "var(--accent)",
                                                    }
                                                    TelemetryChartCard {
                                                        title: format!("{} · Disk write (KiB/s)", vm.name),
                                                        unit: "KiB/s".to_string(),
                                                        values: vm.series.wr_kibs.clone(),
                                                        fixed_max: None,
                                                        stroke: "var(--warn)",
                                                    }
                                                    TelemetryChartCard {
                                                        title: format!("{} · Network RX (KiB/s)", vm.name),
                                                        unit: "KiB/s".to_string(),
                                                        values: vm.series.rx_kibs.clone(),
                                                        fixed_max: None,
                                                        stroke: "var(--ok)",
                                                    }
                                                    TelemetryChartCard {
                                                        title: format!("{} · Network TX (KiB/s)", vm.name),
                                                        unit: "KiB/s".to_string(),
                                                        values: vm.series.tx_kibs.clone(),
                                                        fixed_max: None,
                                                        stroke: "var(--accent)",
                                                    }
                                                }
                                            }
                                        } else {
                                            rsx! {}
                                        }
                                    }
                                }
                            }

                            div { class: "cols", style: "margin-top:var(--space-4)",
                                div {
                                    div { class: "label", style: "margin-bottom:var(--space-2)",
                                        "Configured alert rules ({cluster.rules.len()})"
                                    }
                                    if cluster.rules.is_empty() {
                                        p { class: "note", style: "margin:0",
                                            "No alert rules recorded yet. Add one with `fx alert rule-set <name> --of vm/<vm> --metric cpu --above 850 --target <target>`."
                                        }
                                    } else {
                                        Scroll { label: "Configured alert rules",
                                            table { class: "table dense",
                                                thead {
                                                    tr {
                                                        th { "Rule" }
                                                        th { "Scope" }
                                                        th { "Condition" }
                                                        th { "Target" }
                                                        th { "Status" }
                                                    }
                                                }
                                                tbody {
                                                    for rule in cluster.rules.iter() {
                                                        {
                                                            let active_for: Vec<&str> = firing
                                                                .iter()
                                                                .filter(|f| f.rule == rule.name)
                                                                .map(|f| f.of.as_str())
                                                                .collect();
                                                            rsx! {
                                                                tr { key: "cfg-rule-{rule.name}",
                                                                    td { class: "mono strong", "{rule.name}" }
                                                                    td { class: "mono xs", "{rule.scope}" }
                                                                    td { class: "mono xs",
                                                                        if rule.duration_s > 0 {
                                                                            "{rule.condition} for {rule.duration_s}s"
                                                                        } else {
                                                                            "{rule.condition}"
                                                                        }
                                                                    }
                                                                    td { class: "mono xs", "{rule.target_id}" }
                                                                    td {
                                                                        if active_for.is_empty() {
                                                                            span { class: "chip ok", "quiet" }
                                                                        } else {
                                                                            span { class: "chip danger", "firing" }
                                                                            span { class: "xs muted", " {active_for.join(\", \")}" }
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
                                }

                                div {
                                    div { class: "label", style: "margin-bottom:var(--space-2)",
                                        "Notification targets ({cluster.targets.len()})"
                                    }
                                    if cluster.targets.is_empty() {
                                        p { class: "note", style: "margin:0",
                                            "No notification targets recorded yet. Add one with `fx alert target-set <name> --webhook https://...` or `--mail-host ...`."
                                        }
                                    } else {
                                        Scroll { label: "Notification targets",
                                            table { class: "table dense",
                                                thead {
                                                    tr {
                                                        th { "Target" }
                                                        th { "Kind" }
                                                        th { "Destination" }
                                                        th { "Secret" }
                                                    }
                                                }
                                                tbody {
                                                    for target in cluster.targets.iter() {
                                                        tr { key: "cfg-target-{target.name}",
                                                            td { class: "mono strong", "{target.name}" }
                                                            td {
                                                                span { class: "chip", "{target.kind}" }
                                                            }
                                                            td { class: "mono xs", "{target.destination}" }
                                                            td { class: "mono xs muted",
                                                                {target.secret_ref.as_deref().unwrap_or("–")}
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
                    }
                }
            }
        }
    }
}

/// Compact KPI helper row used on single-machine telemetry cards.
#[component]
pub(crate) fn TelemetryKpiRow(
    cpu: String,
    mem: String,
    mem_sub: String,
    data: String,
    io: String,
    io_sub: String,
) -> Element {
    rsx! {
        div { class: "kpis", style: "margin-bottom:var(--space-3)",
            Kpi { label: "Host CPU".to_string(), value: cpu }
            Kpi { label: "Host memory".to_string(), value: mem, "{mem_sub}" }
            Kpi { label: "Data partition".to_string(), value: data }
            Kpi { label: "Disk / Net I/O".to_string(), value: io, "{io_sub}" }
        }
    }
}

/// Formats the healthy `felixd` (app) and `felixd-system` (core) node counts
/// without a misleading `app/sys` fraction such as `6/3 nodes healthy`.
pub(crate) fn felixd_health_label(nodes_reporting: u64, system_nodes_reporting: u64) -> String {
    match (nodes_reporting, system_nodes_reporting) {
        (a, s) if a > 0 && s > 0 => format!("{a} app · {s} sys healthy"),
        (a, 0) if a > 0 => format!("{a} app healthy"),
        (0, s) if s > 0 => format!("{s} sys healthy"),
        _ => "no felixd scrape".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avg_ms_never_divides_by_zero_and_preserves_missing() {
        assert_eq!(avg_ms(None, None), None);
        assert_eq!(avg_ms(Some(500), Some(0)), None);
        assert_eq!(avg_ms(Some(250), Some(10)), Some(25.0));
    }

    #[test]
    fn format_helpers_handle_bytes_durations_and_permille() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(2048), "2.0 KiB");
        assert_eq!(fmt_bytes(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(fmt_duration_s(45), "45s");
        assert_eq!(fmt_duration_s(1800), "30m");
        assert_eq!(fmt_duration_s(7260), "2h 1m");
        assert_eq!(fmt_duration_s(90_000), "1d 1h");
        assert_eq!(fmt_permille(Some(425)), "42.5%");
        assert_eq!(fmt_permille(None), "–");
    }

    #[test]
    fn cluster_rollups_weight_latencies_and_find_raft_leader() {
        let mut machines = BTreeMap::new();
        machines.insert(
            "core-1".to_string(),
            MachineTelemetryView {
                now: NodeTelemetryNow {
                    broker: Some(BrokerSnapshot {
                        up: true,
                        sync_ms_sum: Some(100),
                        sync_count: Some(10),
                        sub_connections: Some(4),
                        subscribers: Some(12),
                        inflight: Some(2),
                        tail_cache_bytes: Some(1024),
                        replay_ring_bytes: Some(2048),
                        ..Default::default()
                    }),
                    controlplane: Some(ControlPlaneSnapshot {
                        up: true,
                        meta_leader: Some(1),
                        meta_term: Some(9),
                        ..Default::default()
                    }),
                    felixd: Some(FelixdSnapshot {
                        up: true,
                        step_ms_sum: Some(400),
                        step_count: Some(20),
                        snapshot_ms_sum: Some(90),
                        snapshot_count: Some(3),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                series: NodeTelemetrySeries::default(),
            },
        );
        machines.insert(
            "storage-1".to_string(),
            MachineTelemetryView {
                now: NodeTelemetryNow {
                    broker: Some(BrokerSnapshot {
                        up: true,
                        sync_ms_sum: Some(300),
                        sync_count: Some(10),
                        sub_connections: Some(2),
                        subscribers: Some(6),
                        inflight: Some(1),
                        tail_cache_bytes: Some(4096),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                series: NodeTelemetrySeries::default(),
            },
        );
        assert_eq!(cluster_broker_sync_ms(&machines), Some(20.0));
        assert_eq!(cluster_broker_runtime(&machines), (6, 18, 3, 7168));
        assert_eq!(
            cluster_felixd_latencies(&machines),
            (Some(20.0), Some(30.0))
        );
        assert_eq!(
            cluster_raft_summary(&machines),
            (Some("core-1".to_string()), Some(9), true)
        );
    }

    #[test]
    fn felixd_health_label_never_formats_app_over_system_fraction() {
        assert_eq!(felixd_health_label(6, 3), "6 app · 3 sys healthy");
        assert_eq!(felixd_health_label(4, 0), "4 app healthy");
        assert_eq!(felixd_health_label(0, 3), "3 sys healthy");
        assert_eq!(felixd_health_label(0, 0), "no felixd scrape");
    }
}
