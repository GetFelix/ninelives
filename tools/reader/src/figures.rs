//! Live and rolled-up VM, machine, and service figures from the `figures`
//! workload's `out` view in namespace `system` (docs/components/figures.md).
//!
//! `nl-figures` writes per-VM current readings at
//! `figures/out/vm/<segment(owner)>/<name>/<made>/now`, per-machine current
//! readings (including Felix broker, Felix control plane, and `felixd`
//! service metrics) at `figures/out/node/<machine>/now`, and time-series
//! rollups at `.../m/YYYY-MM-DDTHH` (60 one-minute slots), `.../h/YYYY-MM-DD`
//! (24 one-hour slots), and `.../d/YYYY-MM` (one-day slots). Missing readings
//! are JSON `null` (`None`), never zero (F3).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use felixd_core::names;
use felixd_core::output::{self, Record as OutRecord};
use felixd_core::views::{self, Entry as ViewEntry, Value as ViewValue};
use serde_json::Value;

use crate::cluster::Caches;
use crate::path::StreamRef;
use crate::walk::{self, Log, ReadError};

/// Workload and output name `nl-figures` writes under in `views`.
const WORKLOAD: &str = "figures";
const OUTPUT: &str = "out";

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 86_400_000;

/// Time range shown in metric charts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Range {
    /// Last 60 minutes (1-minute slots).
    Hour,
    /// Last 24 hours (1-hour slots).
    Day,
    /// Last 7 days (1-day slots).
    Week,
}

/// Latest reading of a VM (`.../now`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// Wall-clock timestamp in Unix milliseconds.
    pub at_ms: u64,
    /// CPU usage in thousandths of allocated vCPUs (`0..=1000`, so 420 = 42.0%).
    pub cpu_permille: u64,
    /// Memory usage in thousandths of allocated RAM (`0..=1000`).
    pub mem_permille: u64,
    /// Resident memory in KiB.
    pub mem_kib: u64,
    /// Disk read rate in bytes/sec.
    pub rd_bps: u64,
    /// Disk write rate in bytes/sec.
    pub wr_bps: u64,
    /// Network receive rate in bytes/sec.
    pub rx_bps: u64,
    /// Network transmit rate in bytes/sec.
    pub tx_bps: u64,
}

/// Rolled-up time series for one VM across a [`Range`].
/// Every vector has the same length; `None` marks a gap (F3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Series {
    pub start_ms: u64,
    pub step_ms: u64,
    pub cpu_avg: Vec<Option<u64>>,
    pub cpu_high: Vec<Option<u64>>,
    pub mem_avg: Vec<Option<u64>>,
    pub mem_high: Vec<Option<u64>>,
    pub mem_kib_avg: Vec<Option<u64>>,
    pub rd_avg: Vec<Option<u64>>,
    pub wr_avg: Vec<Option<u64>>,
    pub rx_avg: Vec<Option<u64>>,
    pub tx_avg: Vec<Option<u64>>,
}

impl Series {
    /// Whether any slot holds at least one real sample.
    pub fn has_data(&self) -> bool {
        self.cpu_avg.iter().any(Option::is_some)
            || self.mem_avg.iter().any(Option::is_some)
            || self.rd_avg.iter().any(Option::is_some)
            || self.wr_avg.iter().any(Option::is_some)
            || self.rx_avg.iter().any(Option::is_some)
            || self.tx_avg.iter().any(Option::is_some)
    }
}

/// Felix broker metrics scraped on loopback by `nl-figures`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrokerMetrics {
    pub up: bool,
    pub ready: Option<u64>,
    pub led: Option<u64>,
    pub off_placement: Option<u64>,
    pub led_off_placement: Option<u64>,
    pub short: Option<u64>,
    pub open_failed: Option<u64>,
    pub storage_errors: Option<u64>,
    pub credential_s: Option<u64>,
    pub elections_waiting: Option<u64>,
    pub membership_stuck: Option<u64>,
    pub root_held: Option<u64>,
    pub publish_requests: Option<u64>,
    pub publish_bytes: Option<u64>,
    pub delivered_messages: Option<u64>,
    pub delivered_bytes: Option<u64>,
    pub sub_dropped: Option<u64>,
    pub sub_lagged: Option<u64>,
    pub sub_connections: Option<u64>,
    pub subscribers: Option<u64>,
    pub inflight: Option<u64>,
    pub append_records: Option<u64>,
    pub append_bytes: Option<u64>,
    pub syncs: Option<u64>,
    pub sync_failures: Option<u64>,
    pub storage_full: Option<u64>,
    pub sync_ms_sum: Option<u64>,
    pub sync_count: Option<u64>,
    pub tail_cache_bytes: Option<u64>,
    pub replay_ring_bytes: Option<u64>,
}

/// Felix control-plane metrics scraped on loopback by `nl-figures`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlPlaneMetrics {
    pub up: bool,
    pub ready: Option<u64>,
    pub under_replicated: Option<u64>,
    pub without_majority: Option<u64>,
    pub unplaceable: Option<u64>,
    pub moves_waiting: Option<u64>,
    pub replicas_missing: Option<u64>,
    pub zone_unspread: Option<u64>,
    pub on_internal: Option<u64>,
    pub reconcile_failures: Option<u64>,
    pub nodes: Option<u64>,
    pub streams: Option<u64>,
    pub caches: Option<u64>,
    pub meta_leader: Option<u64>,
    pub meta_leader_known: Option<u64>,
    pub meta_floor_blocked: Option<u64>,
    pub meta_term: Option<u64>,
    pub meta_log_index: Option<u64>,
    pub meta_applied_index: Option<u64>,
    pub meta_write_timeouts: Option<u64>,
    pub auth_rejected: Option<u64>,
}

/// `felixd` (or `felixd-system`) metrics scraped on loopback by `nl-figures`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FelixdMetrics {
    pub up: bool,
    pub held: Option<u64>,
    pub draining: Option<u64>,
    pub degraded: Option<u64>,
    pub workers: Option<u64>,
    pub needs_operator: Option<u64>,
    pub failures: Option<u64>,
    pub token_s: Option<u64>,
    pub steps: Option<u64>,
    pub step_ms_sum: Option<u64>,
    pub step_count: Option<u64>,
    pub output_records: Option<u64>,
    pub output_refused: Option<u64>,
    pub input_lag: Option<u64>,
    pub workload_restarts: Option<u64>,
    pub snapshots: Option<u64>,
    pub snapshot_ms_sum: Option<u64>,
    pub snapshot_count: Option<u64>,
    pub replayed_steps: Option<u64>,
    pub lease_claims: Option<u64>,
    pub lease_handoffs: Option<u64>,
    pub divergences: Option<u64>,
    pub degraded_total: Option<u64>,
    pub node_degraded_total: Option<u64>,
    pub worker_restarts: Option<u64>,
    pub effects: Option<u64>,
    pub effect_queue: Option<u64>,
    pub revocations_followed: Option<u64>,
}

/// Latest reading of a cluster machine (`node/<machine>/now`).
/// Missing readings stay `None`, never 0 (F3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeNow {
    /// Wall-clock timestamp in Unix milliseconds.
    pub at_ms: u64,
    /// Host CPU usage in thousandths (`0..=1000`).
    pub cpu_permille: Option<u64>,
    /// Host memory usage in thousandths (`0..=1000`).
    pub mem_permille: Option<u64>,
    /// Host memory in use in KiB.
    pub mem_kib: Option<u64>,
    /// Data partition usage in thousandths (`0..=1000`).
    pub data_permille: Option<u64>,
    /// Disk read rate in bytes/sec.
    pub rd_bps: Option<u64>,
    /// Disk write rate in bytes/sec.
    pub wr_bps: Option<u64>,
    /// Network receive rate in bytes/sec.
    pub rx_bps: Option<u64>,
    /// Network transmit rate in bytes/sec.
    pub tx_bps: Option<u64>,
    /// Parsed Felix broker metrics, if `broker` was reported by this machine.
    pub broker: Option<BrokerMetrics>,
    /// Parsed Felix control-plane metrics, if `controlplane` was reported.
    pub controlplane: Option<ControlPlaneMetrics>,
    /// Parsed `felixd` (default namespace) metrics, if reported.
    pub felixd: Option<FelixdMetrics>,
    /// Parsed `felixd-system` (system namespace) metrics, if reported.
    pub felixd_system: Option<FelixdMetrics>,
    /// Raw service maps as reported by `nl-figures`, preserving any extra keys.
    pub services: BTreeMap<String, BTreeMap<String, u64>>,
}

/// Rolled-up time series for one machine across a [`Range`].
/// Every vector has the same length; `None` marks a gap (F3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeSeries {
    pub start_ms: u64,
    pub step_ms: u64,
    pub cpu_avg: Vec<Option<u64>>,
    pub cpu_high: Vec<Option<u64>>,
    pub mem_avg: Vec<Option<u64>>,
    pub mem_high: Vec<Option<u64>>,
    pub mem_kib_avg: Vec<Option<u64>>,
    pub data_avg: Vec<Option<u64>>,
    pub data_high: Vec<Option<u64>>,
    pub rd_avg: Vec<Option<u64>>,
    pub wr_avg: Vec<Option<u64>>,
    pub rx_avg: Vec<Option<u64>>,
    pub tx_avg: Vec<Option<u64>>,
}

impl NodeSeries {
    /// Whether any slot holds at least one real sample.
    pub fn has_data(&self) -> bool {
        self.cpu_avg.iter().any(Option::is_some)
            || self.mem_avg.iter().any(Option::is_some)
            || self.data_avg.iter().any(Option::is_some)
            || self.rd_avg.iter().any(Option::is_some)
            || self.wr_avg.iter().any(Option::is_some)
            || self.rx_avg.iter().any(Option::is_some)
            || self.tx_avg.iter().any(Option::is_some)
    }
}

/// Latest snapshot and rolled-up history for one machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MachineTelemetry {
    pub now: NodeNow,
    pub series: NodeSeries,
}

/// Cluster-wide Felix broker and control-plane shard health totals.
///
/// Broker counters are summed across every reporting broker. Control-plane
/// placement gauges are taken from the metadata Raft leader when present (so a
/// 3-node control plane is not triple-counted), or the maximum across up
/// control-plane instances otherwise; they stay `None` when no control plane
/// reported them (F3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShardHealthTotals {
    pub brokers_reporting: u64,
    pub brokers_ready: u64,
    pub led: u64,
    pub off_placement: u64,
    pub led_off_placement: u64,
    pub short: u64,
    pub open_failed: u64,
    pub storage_errors: u64,
    pub elections_waiting: u64,
    pub membership_stuck: u64,
    pub root_held: u64,
    pub publish_requests: u64,
    pub publish_bytes: u64,
    pub delivered_messages: u64,
    pub delivered_bytes: u64,
    pub sub_dropped: u64,
    pub sub_lagged: u64,
    pub append_records: u64,
    pub append_bytes: u64,
    pub syncs: u64,
    pub sync_failures: u64,
    pub storage_full: u64,
    pub controlplanes_reporting: u64,
    pub controlplanes_ready: u64,
    pub under_replicated: Option<u64>,
    pub without_majority: Option<u64>,
    pub unplaceable: Option<u64>,
    pub moves_waiting: Option<u64>,
    pub replicas_missing: Option<u64>,
    pub zone_unspread: Option<u64>,
    pub on_internal: Option<u64>,
    pub streams: Option<u64>,
    pub caches: Option<u64>,
    pub registered_nodes: Option<u64>,
}

/// Cluster-wide `felixd` and `felixd-system` totals summed across machines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FelixdClusterTotals {
    pub nodes_reporting: u64,
    pub system_nodes_reporting: u64,
    pub degraded_nodes: u64,
    pub draining_nodes: u64,
    pub leases_held: u64,
    pub system_leases_held: u64,
    pub workers: u64,
    pub needs_operator: u64,
    pub failures: u64,
    pub steps: u64,
    pub output_records: u64,
    pub input_lag: u64,
    pub divergences: u64,
    pub effect_queue: u64,
}

/// Workload and output name `alerts` writes active firings under in `views`.
const ALERTS_WORKLOAD: &str = "alerts";
const ALERTS_FIRING: &str = "firing";

/// One active alert read from `alerts/firing/...` in the `views` cache.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FiringAlert {
    /// View key (`<owner>/<rule>/<of>`).
    pub key: String,
    /// Rule name.
    pub rule: String,
    /// Subject (`node/<machine>` or `vm/<name>`).
    pub of: String,
    /// Metric or service figure name (`cpu`, `quiet`, `controlplane.without_majority`, etc.).
    pub figure: String,
    /// Configured threshold (`above` or `below`).
    pub threshold: Option<u64>,
    /// True when the rule triggers below `threshold` (e.g., expiring credentials).
    pub below: bool,
    /// Latest reading that triggered the alert, if present.
    pub value: Option<u64>,
    /// Unix milliseconds when the condition started.
    pub since_ms: u64,
    /// Unix milliseconds when the alert record was emitted.
    pub at_ms: u64,
}

/// Live telemetry, rolled-up series, and cluster-wide service health totals
/// across all machines reporting to `figures`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterTelemetry {
    pub machines: BTreeMap<String, MachineTelemetry>,
    pub shards: ShardHealthTotals,
    pub felixd: FelixdClusterTotals,
}

/// Encodes a principal as one figures key segment (matching
/// `nl_figures::place::segment`).
pub fn segment(principal: &str) -> String {
    let mut out = String::with_capacity(principal.len());
    for b in principal.bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.' {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "_{b:02x}");
        }
    }
    out
}

/// Key prefix inside `figures/out/` for a VM.
pub fn vm_prefix(owner: &str, name: &str, made: u64) -> String {
    format!("vm/{}/{name}/{made}", segment(owner))
}

/// Key prefix inside `figures/out/` for a cluster machine.
pub fn node_prefix(machine: &str) -> String {
    format!("node/{machine}")
}

/// Reads the current snapshot (`.../now`) for one VM from `control` (`system`).
pub async fn read_now<C: Log>(
    control: &C,
    owner: &str,
    name: &str,
    made: u64,
) -> Result<Option<Now>, ReadError> {
    let key = format!("{}/now", vm_prefix(owner, name, made));
    let Some(bytes) = get_view(control, &key).await? else {
        return Ok(None);
    };
    Ok(decode_now(&bytes))
}

/// Reads a rolled-up [`Series`] ending at `now_ms` for one VM from `control`
/// (`system`). Returns an empty-slots series (all `None`) if no buckets exist.
pub async fn read_series<C: Log>(
    control: &C,
    owner: &str,
    name: &str,
    made: u64,
    range: Range,
    now_ms: u64,
) -> Result<Series, ReadError> {
    let prefix = vm_prefix(owner, name, made);
    let (step_ms, slots, keys) = bucket_plan(&prefix, range, now_ms);
    let end_slot = now_ms.checked_div(step_ms).unwrap_or(0);
    let start_slot = end_slot.saturating_sub(u64::try_from(slots.saturating_sub(1)).unwrap_or(0));
    let start_ms = start_slot.saturating_mul(step_ms);

    let mut out = Series {
        start_ms,
        step_ms,
        cpu_avg: vec![None; slots],
        cpu_high: vec![None; slots],
        mem_avg: vec![None; slots],
        mem_high: vec![None; slots],
        mem_kib_avg: vec![None; slots],
        rd_avg: vec![None; slots],
        wr_avg: vec![None; slots],
        rx_avg: vec![None; slots],
        tx_avg: vec![None; slots],
    };

    for key in keys {
        let Some(bytes) = get_view(control, &key).await? else {
            continue;
        };
        let Some(bucket) = decode_bucket(&bytes) else {
            continue;
        };
        if bucket.step_ms != step_ms {
            continue;
        }
        merge_bucket(&mut out, &bucket);
    }

    Ok(out)
}

/// Reads the latest snapshot (`node/<machine>/now`) for one machine from
/// `control` (`system`), including host figures and Felix/`felixd` service
/// metrics.
pub async fn read_node_now<C: Log>(
    control: &C,
    machine: &str,
) -> Result<Option<NodeNow>, ReadError> {
    let key = format!("{}/now", node_prefix(machine));
    let Some(bytes) = get_view(control, &key).await? else {
        return Ok(None);
    };
    Ok(decode_node_now(&bytes))
}

/// Reads a rolled-up [`NodeSeries`] ending at `now_ms` for one machine from
/// `control` (`system`). Returns an empty-slots series (all `None`) if no
/// buckets exist.
pub async fn read_node_series<C: Log>(
    control: &C,
    machine: &str,
    range: Range,
    now_ms: u64,
) -> Result<NodeSeries, ReadError> {
    let prefix = node_prefix(machine);
    let (step_ms, slots, keys) = bucket_plan(&prefix, range, now_ms);
    let mut out = empty_node_series(step_ms, slots, now_ms);

    for key in keys {
        let Some(bytes) = get_view(control, &key).await? else {
            continue;
        };
        let Some(bucket) = decode_node_bucket(&bytes) else {
            continue;
        };
        if bucket.step_ms != step_ms {
            continue;
        }
        merge_node_bucket(&mut out, &bucket);
    }

    Ok(out)
}

/// Reads live telemetry (`node/<machine>/now`) and rolled-up series for
/// `range` ending at `now_ms` across every machine reporting to `figures` in
/// `control` (`system`), along with cluster-wide shard and `felixd` health
/// totals.
pub async fn read_cluster_telemetry<C: Log + Caches>(
    control: &C,
    range: Range,
    now_ms: u64,
) -> Result<ClusterTelemetry, ReadError> {
    let entries = control.entries(names::VIEWS).await?;
    let node_key_prefix = views::entry_key(WORKLOAD, OUTPUT, "node/");

    let mut discovered: Vec<(String, String, Vec<u8>)> = Vec::new();
    for (cache_key, raw) in &entries {
        let Some(rest) = cache_key.strip_prefix(&node_key_prefix) else {
            continue;
        };
        let Some(machine) = rest.strip_suffix("/now") else {
            continue;
        };
        if machine.is_empty() || machine.contains('/') {
            continue;
        }
        discovered.push((
            machine.to_owned(),
            format!("node/{machine}/now"),
            raw.clone(),
        ));
    }

    let mut machines = BTreeMap::new();
    for (machine, view_key, raw) in discovered {
        let Some(payload) = decode_view_entry(control, &view_key, &raw).await? else {
            continue;
        };
        let Some(now) = decode_node_now(&payload) else {
            continue;
        };

        let prefix = node_prefix(&machine);
        let (step_ms, slots, keys) = bucket_plan(&prefix, range, now_ms);
        let mut series = empty_node_series(step_ms, slots, now_ms);
        for key in keys {
            let bucket_cache_key = views::entry_key(WORKLOAD, OUTPUT, &key);
            let Some(raw_bucket) = entries.get(&bucket_cache_key) else {
                continue;
            };
            let Some(bytes) = decode_view_entry(control, &key, raw_bucket).await? else {
                continue;
            };
            let Some(bucket) = decode_node_bucket(&bytes) else {
                continue;
            };
            if bucket.step_ms != step_ms {
                continue;
            }
            merge_node_bucket(&mut series, &bucket);
        }

        machines.insert(machine, MachineTelemetry { now, series });
    }

    let (shards, felixd) = summarize_cluster(&machines);
    Ok(ClusterTelemetry {
        machines,
        shards,
        felixd,
    })
}

/// Latest reading and rolled-up history for one VM discovered from `figures/out`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmTelemetry {
    pub owner: String,
    pub name: String,
    pub made: u64,
    pub now: Now,
    pub series: Series,
}

/// Reads live telemetry (`vm/<owner>/<name>/<made>/now`) and rolled-up series
/// for `range` ending at `now_ms` across every VM visible in `figures/out` in
/// `control` (`system`).
pub async fn read_all_vm_telemetry<C: Log + Caches>(
    control: &C,
    range: Range,
    now_ms: u64,
) -> Result<Vec<VmTelemetry>, ReadError> {
    let entries = control.entries(names::VIEWS).await?;
    let vm_key_prefix = views::entry_key(WORKLOAD, OUTPUT, "vm/");

    let mut discovered: Vec<(String, String, u64, String, Vec<u8>)> = Vec::new();
    for (cache_key, raw) in &entries {
        let Some(rest) = cache_key.strip_prefix(&vm_key_prefix) else {
            continue;
        };
        let Some(stem) = rest.strip_suffix("/now") else {
            continue;
        };
        let mut parts = stem.split('/');
        let (Some(owner), Some(name), Some(made_str), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(made) = made_str.parse::<u64>() else {
            continue;
        };
        if owner.is_empty() || name.is_empty() {
            continue;
        }
        discovered.push((
            owner.to_owned(),
            name.to_owned(),
            made,
            format!("vm/{owner}/{name}/{made}/now"),
            raw.clone(),
        ));
    }

    let mut out = Vec::new();
    for (owner, name, made, view_key, raw) in discovered {
        let Some(payload) = decode_view_entry(control, &view_key, &raw).await? else {
            continue;
        };
        let Some(now) = decode_now(&payload) else {
            continue;
        };
        let prefix = format!("vm/{owner}/{name}/{made}");
        let (step_ms, slots, keys) = bucket_plan(&prefix, range, now_ms);
        let end_slot = now_ms.checked_div(step_ms).unwrap_or(0);
        let start_slot =
            end_slot.saturating_sub(u64::try_from(slots.saturating_sub(1)).unwrap_or(0));
        let start_ms = start_slot.saturating_mul(step_ms);
        let mut series = Series {
            start_ms,
            step_ms,
            cpu_avg: vec![None; slots],
            cpu_high: vec![None; slots],
            mem_avg: vec![None; slots],
            mem_high: vec![None; slots],
            mem_kib_avg: vec![None; slots],
            rd_avg: vec![None; slots],
            wr_avg: vec![None; slots],
            rx_avg: vec![None; slots],
            tx_avg: vec![None; slots],
        };
        for key in keys {
            let bucket_cache_key = views::entry_key(WORKLOAD, OUTPUT, &key);
            let Some(raw_bucket) = entries.get(&bucket_cache_key) else {
                continue;
            };
            let Some(bytes) = decode_view_entry(control, &key, raw_bucket).await? else {
                continue;
            };
            let Some(bucket) = decode_bucket(&bytes) else {
                continue;
            };
            if bucket.step_ms != step_ms {
                continue;
            }
            merge_bucket(&mut series, &bucket);
        }
        out.push(VmTelemetry {
            owner,
            name,
            made,
            now,
            series,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| b.made.cmp(&a.made)));
    Ok(out)
}

/// Reads all currently firing alerts from the `alerts` workload's `firing` view
/// in `control` (`system`). Returns an empty list if `alerts` has not written
/// any firing entries yet.
pub async fn read_firing_alerts<C: Log + Caches>(
    control: &C,
) -> Result<Vec<FiringAlert>, ReadError> {
    let entries = control.entries(names::VIEWS).await?;
    let prefix = views::entry_key(ALERTS_WORKLOAD, ALERTS_FIRING, "");
    let mut out = Vec::new();
    for (cache_key, raw) in &entries {
        let Some(view_key) = cache_key.strip_prefix(&prefix) else {
            continue;
        };
        if view_key.is_empty() {
            continue;
        }
        let Some(payload) =
            decode_view_entry_for(control, ALERTS_WORKLOAD, ALERTS_FIRING, view_key, raw).await?
        else {
            continue;
        };
        if let Some(alert) = decode_firing_alert(view_key, &payload) {
            out.push(alert);
        }
    }
    out.sort_by(|a, b| {
        b.since_ms
            .cmp(&a.since_ms)
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.of.cmp(&b.of))
    });
    Ok(out)
}

fn decode_firing_alert(view_key: &str, bytes: &[u8]) -> Option<FiringAlert> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    if v.get("format").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let num = |k: &str| v.get(k).and_then(Value::as_u64);
    let (threshold, below) = match (num("below"), num("above")) {
        (Some(b), _) => (Some(b), true),
        (None, a) => (a, false),
    };
    Some(FiringAlert {
        key: view_key.to_owned(),
        rule: text("rule")?,
        of: text("of")?,
        figure: text("figure").unwrap_or_default(),
        threshold,
        below,
        value: num("value"),
        since_ms: num("since").unwrap_or(0),
        at_ms: num("at").unwrap_or(0),
    })
}

fn empty_node_series(step_ms: u64, slots: usize, now_ms: u64) -> NodeSeries {
    let end_slot = now_ms.checked_div(step_ms).unwrap_or(0);
    let start_slot = end_slot.saturating_sub(u64::try_from(slots.saturating_sub(1)).unwrap_or(0));
    let start_ms = start_slot.saturating_mul(step_ms);
    NodeSeries {
        start_ms,
        step_ms,
        cpu_avg: vec![None; slots],
        cpu_high: vec![None; slots],
        mem_avg: vec![None; slots],
        mem_high: vec![None; slots],
        mem_kib_avg: vec![None; slots],
        data_avg: vec![None; slots],
        data_high: vec![None; slots],
        rd_avg: vec![None; slots],
        wr_avg: vec![None; slots],
        rx_avg: vec![None; slots],
        tx_avg: vec![None; slots],
    }
}

async fn get_view<C: Log>(control: &C, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
    let cache_key = views::entry_key(WORKLOAD, OUTPUT, key);
    let Some(bytes) = control.cache_get(names::VIEWS, &cache_key).await? else {
        return Ok(None);
    };
    decode_view_entry(control, key, &bytes).await
}

async fn decode_view_entry<C: Log>(
    control: &C,
    key: &str,
    bytes: &[u8],
) -> Result<Option<Vec<u8>>, ReadError> {
    decode_view_entry_for(control, WORKLOAD, OUTPUT, key, bytes).await
}

async fn decode_view_entry_for<C: Log>(
    control: &C,
    workload: &str,
    output_name: &str,
    key: &str,
    bytes: &[u8],
) -> Result<Option<Vec<u8>>, ReadError> {
    let Ok(entry) = ViewEntry::decode(bytes) else {
        return Ok(None);
    };
    match entry.value {
        ViewValue::Payload(v) if !v.is_empty() => Ok(Some(v)),
        ViewValue::Payload(_) | ViewValue::Deleted => Ok(None),
        ViewValue::Elsewhere => {
            let stream = StreamRef::named(&names::output_stream(workload));
            let records =
                match walk::read(control, &stream, entry.at, entry.at.saturating_add(1)).await {
                    Ok(records) => records,
                    Err(ReadError::Trimmed { .. } | ReadError::NotWritten) => return Ok(None),
                    Err(e) => return Err(e),
                };
            let found = records.iter().find_map(|rec| {
                let OutRecord::Output(_, addressed) = output::decode(&rec.payload).ok()? else {
                    return None;
                };
                (addressed.name == output_name && addressed.key == Some(key.as_bytes()))
                    .then(|| addressed.payload.to_vec())
            });
            Ok(found)
        }
    }
}

fn decode_now(bytes: &[u8]) -> Option<Now> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    if v.get("format").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let num = |k: &str| v.get(k).and_then(Value::as_u64);
    Some(Now {
        at_ms: num("at")?,
        cpu_permille: num("cpu").unwrap_or(0),
        mem_permille: num("mem").unwrap_or(0),
        mem_kib: num("mem_kib").unwrap_or(0),
        rd_bps: num("rd").unwrap_or(0),
        wr_bps: num("wr").unwrap_or(0),
        rx_bps: num("rx").unwrap_or(0),
        tx_bps: num("tx").unwrap_or(0),
    })
}

fn decode_node_now(bytes: &[u8]) -> Option<NodeNow> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    if v.get("format").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let num = |k: &str| v.get(k).and_then(Value::as_u64);
    let mut services = BTreeMap::new();
    if let Some(obj) = v.get("services").and_then(Value::as_object) {
        for (service, val) in obj {
            let Some(metrics) = val.as_object() else {
                continue;
            };
            let parsed: BTreeMap<String, u64> = metrics
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_u64()?)))
                .collect();
            services.insert(service.clone(), parsed);
        }
    }
    let broker = services.get("broker").map(parse_broker);
    let controlplane = services.get("controlplane").map(parse_controlplane);
    let felixd = services.get("felixd").map(parse_felixd);
    let felixd_system = services.get("felixd-system").map(parse_felixd);
    Some(NodeNow {
        at_ms: num("at")?,
        cpu_permille: num("cpu"),
        mem_permille: num("mem"),
        mem_kib: num("mem_kib"),
        data_permille: num("data"),
        rd_bps: num("rd"),
        wr_bps: num("wr"),
        rx_bps: num("rx"),
        tx_bps: num("tx"),
        broker,
        controlplane,
        felixd,
        felixd_system,
        services,
    })
}

fn parse_broker(map: &BTreeMap<String, u64>) -> BrokerMetrics {
    let get = |k: &str| map.get(k).copied();
    BrokerMetrics {
        up: get("up").unwrap_or(0) > 0,
        ready: get("ready"),
        led: get("led"),
        off_placement: get("off_placement"),
        led_off_placement: get("led_off_placement"),
        short: get("short"),
        open_failed: get("open_failed"),
        storage_errors: get("storage_errors"),
        credential_s: get("credential_s"),
        elections_waiting: get("elections_waiting"),
        membership_stuck: get("membership_stuck"),
        root_held: get("root_held"),
        publish_requests: get("publish_requests"),
        publish_bytes: get("publish_bytes"),
        delivered_messages: get("delivered_messages"),
        delivered_bytes: get("delivered_bytes"),
        sub_dropped: get("sub_dropped"),
        sub_lagged: get("sub_lagged"),
        sub_connections: get("sub_connections"),
        subscribers: get("subscribers"),
        inflight: get("inflight"),
        append_records: get("append_records"),
        append_bytes: get("append_bytes"),
        syncs: get("syncs"),
        sync_failures: get("sync_failures"),
        storage_full: get("storage_full"),
        sync_ms_sum: get("sync_ms_sum"),
        sync_count: get("sync_count"),
        tail_cache_bytes: get("tail_cache_bytes"),
        replay_ring_bytes: get("replay_ring_bytes"),
    }
}

fn parse_controlplane(map: &BTreeMap<String, u64>) -> ControlPlaneMetrics {
    let get = |k: &str| map.get(k).copied();
    ControlPlaneMetrics {
        up: get("up").unwrap_or(0) > 0,
        ready: get("ready"),
        under_replicated: get("under_replicated"),
        without_majority: get("without_majority"),
        unplaceable: get("unplaceable"),
        moves_waiting: get("moves_waiting"),
        replicas_missing: get("replicas_missing"),
        zone_unspread: get("zone_unspread"),
        on_internal: get("on_internal"),
        reconcile_failures: get("reconcile_failures"),
        nodes: get("nodes"),
        streams: get("streams"),
        caches: get("caches"),
        meta_leader: get("meta_leader"),
        meta_leader_known: get("meta_leader_known"),
        meta_floor_blocked: get("meta_floor_blocked"),
        meta_term: get("meta_term"),
        meta_log_index: get("meta_log_index"),
        meta_applied_index: get("meta_applied_index"),
        meta_write_timeouts: get("meta_write_timeouts"),
        auth_rejected: get("auth_rejected"),
    }
}

fn parse_felixd(map: &BTreeMap<String, u64>) -> FelixdMetrics {
    let get = |k: &str| map.get(k).copied();
    FelixdMetrics {
        up: get("up").unwrap_or(0) > 0,
        held: get("held"),
        draining: get("draining"),
        degraded: get("degraded"),
        workers: get("workers"),
        needs_operator: get("needs_operator"),
        failures: get("failures"),
        token_s: get("token_s"),
        steps: get("steps"),
        step_ms_sum: get("step_ms_sum"),
        step_count: get("step_count"),
        output_records: get("output_records"),
        output_refused: get("output_refused"),
        input_lag: get("input_lag"),
        workload_restarts: get("workload_restarts"),
        snapshots: get("snapshots"),
        snapshot_ms_sum: get("snapshot_ms_sum"),
        snapshot_count: get("snapshot_count"),
        replayed_steps: get("replayed_steps"),
        lease_claims: get("lease_claims"),
        lease_handoffs: get("lease_handoffs"),
        divergences: get("divergences"),
        degraded_total: get("degraded_total"),
        node_degraded_total: get("node_degraded_total"),
        worker_restarts: get("worker_restarts"),
        effects: get("effects"),
        effect_queue: get("effect_queue"),
        revocations_followed: get("revocations_followed"),
    }
}

fn summarize_cluster(
    machines: &BTreeMap<String, MachineTelemetry>,
) -> (ShardHealthTotals, FelixdClusterTotals) {
    let mut shards = ShardHealthTotals::default();
    let mut felixd = FelixdClusterTotals::default();
    let mut cps: Vec<&ControlPlaneMetrics> = Vec::new();

    for m in machines.values() {
        if let Some(b) = &m.now.broker {
            if b.up {
                shards.brokers_reporting = shards.brokers_reporting.saturating_add(1);
                if b.ready == Some(1) {
                    shards.brokers_ready = shards.brokers_ready.saturating_add(1);
                }
            }
            shards.led = shards.led.saturating_add(b.led.unwrap_or(0));
            shards.off_placement = shards
                .off_placement
                .saturating_add(b.off_placement.unwrap_or(0));
            shards.led_off_placement = shards
                .led_off_placement
                .saturating_add(b.led_off_placement.unwrap_or(0));
            shards.short = shards.short.saturating_add(b.short.unwrap_or(0));
            shards.open_failed = shards
                .open_failed
                .saturating_add(b.open_failed.unwrap_or(0));
            shards.storage_errors = shards
                .storage_errors
                .saturating_add(b.storage_errors.unwrap_or(0));
            shards.elections_waiting = shards
                .elections_waiting
                .saturating_add(b.elections_waiting.unwrap_or(0));
            shards.membership_stuck = shards
                .membership_stuck
                .saturating_add(b.membership_stuck.unwrap_or(0));
            shards.root_held = shards.root_held.saturating_add(b.root_held.unwrap_or(0));
            shards.publish_requests = shards
                .publish_requests
                .saturating_add(b.publish_requests.unwrap_or(0));
            shards.publish_bytes = shards
                .publish_bytes
                .saturating_add(b.publish_bytes.unwrap_or(0));
            shards.delivered_messages = shards
                .delivered_messages
                .saturating_add(b.delivered_messages.unwrap_or(0));
            shards.delivered_bytes = shards
                .delivered_bytes
                .saturating_add(b.delivered_bytes.unwrap_or(0));
            shards.sub_dropped = shards
                .sub_dropped
                .saturating_add(b.sub_dropped.unwrap_or(0));
            shards.sub_lagged = shards.sub_lagged.saturating_add(b.sub_lagged.unwrap_or(0));
            shards.append_records = shards
                .append_records
                .saturating_add(b.append_records.unwrap_or(0));
            shards.append_bytes = shards
                .append_bytes
                .saturating_add(b.append_bytes.unwrap_or(0));
            shards.syncs = shards.syncs.saturating_add(b.syncs.unwrap_or(0));
            shards.sync_failures = shards
                .sync_failures
                .saturating_add(b.sync_failures.unwrap_or(0));
            shards.storage_full = shards
                .storage_full
                .saturating_add(b.storage_full.unwrap_or(0));
        }

        if let Some(cp) = &m.now.controlplane
            && cp.up
        {
            shards.controlplanes_reporting = shards.controlplanes_reporting.saturating_add(1);
            if cp.ready == Some(1) {
                shards.controlplanes_ready = shards.controlplanes_ready.saturating_add(1);
            }
            cps.push(cp);
        }

        let mut node_degraded = false;
        let mut node_draining = false;
        if let Some(f) = &m.now.felixd {
            if f.up {
                felixd.nodes_reporting = felixd.nodes_reporting.saturating_add(1);
            }
            if f.degraded == Some(1) {
                node_degraded = true;
            }
            if f.draining == Some(1) {
                node_draining = true;
            }
            felixd.leases_held = felixd.leases_held.saturating_add(f.held.unwrap_or(0));
            add_felixd_common(&mut felixd, f);
        }
        if let Some(fs) = &m.now.felixd_system {
            if fs.up {
                felixd.system_nodes_reporting = felixd.system_nodes_reporting.saturating_add(1);
            }
            if fs.degraded == Some(1) {
                node_degraded = true;
            }
            if fs.draining == Some(1) {
                node_draining = true;
            }
            felixd.system_leases_held = felixd
                .system_leases_held
                .saturating_add(fs.held.unwrap_or(0));
            add_felixd_common(&mut felixd, fs);
        }
        if node_degraded {
            felixd.degraded_nodes = felixd.degraded_nodes.saturating_add(1);
        }
        if node_draining {
            felixd.draining_nodes = felixd.draining_nodes.saturating_add(1);
        }
    }

    // Prefer the metadata Raft leader for cluster-wide control-plane gauges;
    // fall back to the max across up control planes if no leader flag was set.
    let leader = cps.iter().copied().find(|cp| cp.meta_leader == Some(1));
    let pick = |f: fn(&ControlPlaneMetrics) -> Option<u64>| -> Option<u64> {
        if let Some(l) = leader
            && let Some(v) = f(l)
        {
            return Some(v);
        }
        cps.iter().filter_map(|cp| f(cp)).max()
    };
    shards.under_replicated = pick(|cp| cp.under_replicated);
    shards.without_majority = pick(|cp| cp.without_majority);
    shards.unplaceable = pick(|cp| cp.unplaceable);
    shards.moves_waiting = pick(|cp| cp.moves_waiting);
    shards.replicas_missing = pick(|cp| cp.replicas_missing);
    shards.zone_unspread = pick(|cp| cp.zone_unspread);
    shards.on_internal = pick(|cp| cp.on_internal);
    shards.streams = pick(|cp| cp.streams);
    shards.caches = pick(|cp| cp.caches);
    shards.registered_nodes = pick(|cp| cp.nodes);

    (shards, felixd)
}

fn add_felixd_common(totals: &mut FelixdClusterTotals, f: &FelixdMetrics) {
    totals.workers = totals.workers.saturating_add(f.workers.unwrap_or(0));
    totals.needs_operator = totals
        .needs_operator
        .saturating_add(f.needs_operator.unwrap_or(0));
    totals.failures = totals.failures.saturating_add(f.failures.unwrap_or(0));
    totals.steps = totals.steps.saturating_add(f.steps.unwrap_or(0));
    totals.output_records = totals
        .output_records
        .saturating_add(f.output_records.unwrap_or(0));
    totals.input_lag = totals.input_lag.saturating_add(f.input_lag.unwrap_or(0));
    totals.divergences = totals
        .divergences
        .saturating_add(f.divergences.unwrap_or(0));
    totals.effect_queue = totals
        .effect_queue
        .saturating_add(f.effect_queue.unwrap_or(0));
}

fn decode_bucket(bytes: &[u8]) -> Option<Series> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    if v.get("format").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let start_ms = v.get("start").and_then(Value::as_u64)?;
    let step_ms = v.get("step_ms").and_then(Value::as_u64)?;
    if step_ms == 0 {
        return None;
    }
    let arr = |field: &str, kind: &str| -> Vec<Option<u64>> {
        v.get(field)
            .and_then(|f| f.get(kind))
            .and_then(Value::as_array)
            .map(|a| a.iter().map(Value::as_u64).collect())
            .unwrap_or_default()
    };
    Some(Series {
        start_ms,
        step_ms,
        cpu_avg: arr("cpu", "avg"),
        cpu_high: arr("cpu", "high"),
        mem_avg: arr("mem", "avg"),
        mem_high: arr("mem", "high"),
        mem_kib_avg: arr("mem_kib", "avg"),
        rd_avg: arr("rd", "avg"),
        wr_avg: arr("wr", "avg"),
        rx_avg: arr("rx", "avg"),
        tx_avg: arr("tx", "avg"),
    })
}

fn decode_node_bucket(bytes: &[u8]) -> Option<NodeSeries> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    if v.get("format").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let start_ms = v.get("start").and_then(Value::as_u64)?;
    let step_ms = v.get("step_ms").and_then(Value::as_u64)?;
    if step_ms == 0 {
        return None;
    }
    let arr = |field: &str, kind: &str| -> Vec<Option<u64>> {
        v.get(field)
            .and_then(|f| f.get(kind))
            .and_then(Value::as_array)
            .map(|a| a.iter().map(Value::as_u64).collect())
            .unwrap_or_default()
    };
    Some(NodeSeries {
        start_ms,
        step_ms,
        cpu_avg: arr("cpu", "avg"),
        cpu_high: arr("cpu", "high"),
        mem_avg: arr("mem", "avg"),
        mem_high: arr("mem", "high"),
        mem_kib_avg: arr("mem_kib", "avg"),
        data_avg: arr("data", "avg"),
        data_high: arr("data", "high"),
        rd_avg: arr("rd", "avg"),
        wr_avg: arr("wr", "avg"),
        rx_avg: arr("rx", "avg"),
        tx_avg: arr("tx", "avg"),
    })
}

fn merge_bucket(dst: &mut Series, src: &Series) {
    let len = src
        .cpu_avg
        .len()
        .max(src.mem_avg.len())
        .max(src.mem_kib_avg.len())
        .max(src.rd_avg.len())
        .max(src.wr_avg.len())
        .max(src.rx_avg.len())
        .max(src.tx_avg.len());
    for i in 0..len {
        let Some(j) = slot_index(dst.start_ms, dst.step_ms, src.start_ms, src.step_ms, i) else {
            continue;
        };
        copy_slot(&mut dst.cpu_avg, j, src.cpu_avg.get(i).copied().flatten());
        copy_slot(&mut dst.cpu_high, j, src.cpu_high.get(i).copied().flatten());
        copy_slot(&mut dst.mem_avg, j, src.mem_avg.get(i).copied().flatten());
        copy_slot(&mut dst.mem_high, j, src.mem_high.get(i).copied().flatten());
        copy_slot(
            &mut dst.mem_kib_avg,
            j,
            src.mem_kib_avg.get(i).copied().flatten(),
        );
        copy_slot(&mut dst.rd_avg, j, src.rd_avg.get(i).copied().flatten());
        copy_slot(&mut dst.wr_avg, j, src.wr_avg.get(i).copied().flatten());
        copy_slot(&mut dst.rx_avg, j, src.rx_avg.get(i).copied().flatten());
        copy_slot(&mut dst.tx_avg, j, src.tx_avg.get(i).copied().flatten());
    }
}

fn merge_node_bucket(dst: &mut NodeSeries, src: &NodeSeries) {
    let len = src
        .cpu_avg
        .len()
        .max(src.mem_avg.len())
        .max(src.mem_kib_avg.len())
        .max(src.data_avg.len())
        .max(src.rd_avg.len())
        .max(src.wr_avg.len())
        .max(src.rx_avg.len())
        .max(src.tx_avg.len());
    for i in 0..len {
        let Some(j) = slot_index(dst.start_ms, dst.step_ms, src.start_ms, src.step_ms, i) else {
            continue;
        };
        copy_slot(&mut dst.cpu_avg, j, src.cpu_avg.get(i).copied().flatten());
        copy_slot(&mut dst.cpu_high, j, src.cpu_high.get(i).copied().flatten());
        copy_slot(&mut dst.mem_avg, j, src.mem_avg.get(i).copied().flatten());
        copy_slot(&mut dst.mem_high, j, src.mem_high.get(i).copied().flatten());
        copy_slot(
            &mut dst.mem_kib_avg,
            j,
            src.mem_kib_avg.get(i).copied().flatten(),
        );
        copy_slot(&mut dst.data_avg, j, src.data_avg.get(i).copied().flatten());
        copy_slot(
            &mut dst.data_high,
            j,
            src.data_high.get(i).copied().flatten(),
        );
        copy_slot(&mut dst.rd_avg, j, src.rd_avg.get(i).copied().flatten());
        copy_slot(&mut dst.wr_avg, j, src.wr_avg.get(i).copied().flatten());
        copy_slot(&mut dst.rx_avg, j, src.rx_avg.get(i).copied().flatten());
        copy_slot(&mut dst.tx_avg, j, src.tx_avg.get(i).copied().flatten());
    }
}

fn slot_index(
    dst_start_ms: u64,
    dst_step_ms: u64,
    src_start_ms: u64,
    src_step_ms: u64,
    i: usize,
) -> Option<usize> {
    let slot_ms = src_start_ms.checked_add((i as u64).saturating_mul(src_step_ms))?;
    if slot_ms < dst_start_ms {
        return None;
    }
    let delta = slot_ms.saturating_sub(dst_start_ms);
    let idx = delta.checked_div(dst_step_ms)?;
    usize::try_from(idx).ok()
}

fn copy_slot(dst: &mut [Option<u64>], index: usize, value: Option<u64>) {
    if let (Some(slot), Some(val)) = (dst.get_mut(index), value) {
        *slot = Some(val);
    }
}

fn bucket_plan(prefix: &str, range: Range, now_ms: u64) -> (u64, usize, Vec<String>) {
    match range {
        Range::Hour => {
            let prev = now_ms.saturating_sub(HOUR_MS);
            let mut keys = Vec::new();
            let k1 = format!("{prefix}/m/{}", fmt_hour(prev));
            let k2 = format!("{prefix}/m/{}", fmt_hour(now_ms));
            keys.push(k1);
            if keys.first().map(String::as_str) != Some(k2.as_str()) {
                keys.push(k2);
            }
            (MINUTE_MS, 60, keys)
        }
        Range::Day => {
            let prev = now_ms.saturating_sub(DAY_MS);
            let mut keys = Vec::new();
            let k1 = format!("{prefix}/h/{}", fmt_day(prev));
            let k2 = format!("{prefix}/h/{}", fmt_day(now_ms));
            keys.push(k1);
            if keys.first().map(String::as_str) != Some(k2.as_str()) {
                keys.push(k2);
            }
            (HOUR_MS, 24, keys)
        }
        Range::Week => {
            let prev = now_ms.saturating_sub(DAY_MS.saturating_mul(7));
            let mut keys = Vec::new();
            let k1 = format!("{prefix}/d/{}", fmt_month(prev));
            let k2 = format!("{prefix}/d/{}", fmt_month(now_ms));
            keys.push(k1);
            if keys.first().map(String::as_str) != Some(k2.as_str()) {
                keys.push(k2);
            }
            (DAY_MS, 7, keys)
        }
    }
}

/// Converts Unix milliseconds to UTC `(year, month, day, hour)` using Howard
/// Hinnant's civil-from-days algorithm.
fn utc_parts(ms: u64) -> (i64, u32, u32, u32) {
    let secs = ms / 1_000;
    let days = (secs / 86_400) as i64;
    let hour = ((secs % 86_400) / 3_600) as u32;
    let z = days.saturating_add(719_468);
    let era = if z >= 0 {
        z / 146_097
    } else {
        (z.saturating_sub(146_096)) / 146_097
    };
    let doe = z.saturating_sub(era.saturating_mul(146_097)) as u64;
    let yoe = (doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096))
        / 365;
    let y = (yoe as i64).saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = (doy.saturating_mul(5).saturating_add(2)) / 153;
    let d = doy
        .saturating_sub((mp.saturating_mul(153).saturating_add(2)) / 5)
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if m <= 2 { y.saturating_add(1) } else { y };
    (year, m as u32, d as u32, hour)
}

fn fmt_hour(ms: u64) -> String {
    let (y, m, d, h) = utc_parts(ms);
    format!("{y:04}-{m:02}-{d:02}T{h:02}")
}

fn fmt_day(ms: u64) -> String {
    let (y, m, d, _) = utc_parts(ms);
    format!("{y:04}-{m:02}-{d:02}")
}

fn fmt_month(ms: u64) -> String {
    let (y, m, _, _) = utc_parts(ms);
    format!("{y:04}-{m:02}")
}

#[cfg(test)]
mod tests {
    use felixd_core::output::{Addressed, OutputHeader, encode_addressed};
    use felixd_core::views::{Entry, Value as ViewValue};
    use serde_json::json;

    use super::*;
    use crate::testing::{MemLog, run};

    fn put_view(log: &mut MemLog, key: &str, at: u64, payload: Value) {
        let entry = Entry {
            at,
            value: ViewValue::Payload(payload.to_string().into_bytes()),
        };
        log.caches.insert(
            (
                names::VIEWS.to_owned(),
                views::entry_key(WORKLOAD, OUTPUT, key),
            ),
            entry.encode(),
        );
    }

    #[test]
    fn segment_escapes_non_key_bytes() {
        assert_eq!(segment("ops-1.a"), "ops-1.a");
        assert_eq!(segment("p:dev/Admin"), "p_3adev_2f_41dmin");
    }

    #[test]
    fn utc_formatting_matches_known_epochs() {
        // 2026-12-30T18:15:00Z
        let ms = 1_798_654_500_000u64;
        assert_eq!(fmt_hour(ms), "2026-12-30T18");
        assert_eq!(fmt_day(ms), "2026-12-30");
        assert_eq!(fmt_month(ms), "2026-12");
    }

    #[test]
    fn reads_now_and_hour_series_preserving_gaps() {
        let mut log = MemLog::default();
        let owner = "p:dev";
        let prefix = vm_prefix(owner, "demo-vm", 47);

        put_view(
            &mut log,
            &format!("{prefix}/now"),
            10,
            json!({
                "format": 1,
                "at": 1_798_654_500_000u64,
                "cpu": 420,
                "mem": 615,
                "mem_kib": 524_288,
                "rd": 1024,
                "wr": 2048,
                "rx": 4096,
                "tx": 8192
            }),
        );

        // Hour bucket for 2026-12-30T18:00:00Z (1_798_653_600_000 ms)
        let bucket_start = 1_798_653_600_000u64;
        put_view(
            &mut log,
            &format!("{prefix}/m/2026-12-30T18"),
            11,
            json!({
                "format": 1,
                "start": bucket_start,
                "step_ms": 60_000u64,
                "cpu": {"avg": [100, null, 350], "high": [150, null, 500]},
                "mem": {"avg": [500, null, 520], "high": [510, null, 530]},
                "mem_kib": {"avg": [500_000, null, 520_000]},
                "rd": {"avg": [100, null, 200]},
                "wr": {"avg": [50, null, 75]},
                "rx": {"avg": [10, null, 20]},
                "tx": {"avg": [5, null, 15]}
            }),
        );

        run(async {
            let now = read_now(&log, owner, "demo-vm", 47).await.unwrap().unwrap();
            assert_eq!(now.cpu_permille, 420);
            assert_eq!(now.mem_kib, 524_288);
            assert_eq!(now.tx_bps, 8192);

            let series = read_series(
                &log,
                owner,
                "demo-vm",
                47,
                Range::Hour,
                bucket_start + 120_000,
            )
            .await
            .unwrap();
            assert_eq!(series.cpu_avg.len(), 60);
            assert!(series.has_data());
            // Last 3 slots correspond to offsets 0, 1, 2 of the bucket.
            assert_eq!(series.cpu_avg[57], Some(100));
            assert_eq!(series.cpu_avg[58], None);
            assert_eq!(series.cpu_avg[59], Some(350));
        });
    }

    #[test]
    fn reads_node_now_with_services_and_missing_fields() {
        let mut log = MemLog::default();
        put_view(
            &mut log,
            "node/core-1/now",
            20,
            json!({
                "format": 1,
                "at": 1_798_654_500_000u64,
                "cpu": 312,
                "mem": 640,
                "mem_kib": 65_536_000,
                "data": 410,
                "rd": 1_200_000,
                "wr": 5_200_000,
                "services": {
                    "broker": {
                        "up": 1,
                        "ready": 1,
                        "led": 41,
                        "publish_requests": 9_001,
                        "sync_ms_sum": 425,
                        "sync_count": 80
                    },
                    "controlplane": {
                        "up": 1,
                        "ready": 1,
                        "under_replicated": 1,
                        "meta_leader": 1,
                        "streams": 24
                    },
                    "felixd": {
                        "up": 1,
                        "held": 5,
                        "workers": 3,
                        "steps": 1_500,
                        "step_ms_sum": 42,
                        "input_lag": 9
                    },
                    "felixd-system": {
                        "up": 1,
                        "held": 7,
                        "revocations_followed": 1
                    }
                }
            }),
        );

        run(async {
            let now = read_node_now(&log, "core-1").await.unwrap().unwrap();
            assert_eq!(now.at_ms, 1_798_654_500_000);
            assert_eq!(now.cpu_permille, Some(312));
            assert_eq!(now.data_permille, Some(410));
            // Missing rx/tx stay None, never 0 (F3).
            assert_eq!(now.rx_bps, None);
            assert_eq!(now.tx_bps, None);

            let broker = now.broker.as_ref().unwrap();
            assert!(broker.up);
            assert_eq!(broker.led, Some(41));
            assert_eq!(broker.publish_requests, Some(9_001));
            assert_eq!(broker.sync_ms_sum, Some(425));
            assert_eq!(broker.storage_errors, None);

            let cp = now.controlplane.as_ref().unwrap();
            assert!(cp.up);
            assert_eq!(cp.meta_leader, Some(1));
            assert_eq!(cp.under_replicated, Some(1));
            assert_eq!(cp.streams, Some(24));

            let f = now.felixd.as_ref().unwrap();
            assert!(f.up);
            assert_eq!(f.held, Some(5));
            assert_eq!(f.steps, Some(1_500));
            assert_eq!(f.step_ms_sum, Some(42));
            assert_eq!(f.input_lag, Some(9));

            let fs = now.felixd_system.as_ref().unwrap();
            assert_eq!(fs.held, Some(7));
            assert_eq!(fs.revocations_followed, Some(1));

            assert_eq!(read_node_now(&log, "absent").await.unwrap(), None);
        });
    }

    #[test]
    fn reads_node_series_for_hour_day_and_week_preserving_data_and_gaps() {
        let mut log = MemLog::default();
        // 2026-12-30T18:00:00Z
        let hour_start = 1_798_653_600_000u64;
        // 2026-12-30T00:00:00Z
        let day_start = 1_798_588_800_000u64;
        // 2026-12-01T00:00:00Z
        let month_start = 1_796_083_200_000u64;

        put_view(
            &mut log,
            "node/storage-1/m/2026-12-30T18",
            1,
            json!({
                "format": 1,
                "start": hour_start,
                "step_ms": MINUTE_MS,
                "cpu": {"avg": [200, null, 450], "high": [250, null, 600]},
                "data": {"avg": [510, null, 512], "high": [510, null, 512]}
            }),
        );
        put_view(
            &mut log,
            "node/storage-1/h/2026-12-30",
            2,
            json!({
                "format": 1,
                "start": day_start,
                "step_ms": HOUR_MS,
                "data": {"avg": [null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, 490, 512],
                         "high": [null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, 495, 515]}
            }),
        );
        // Day index 29 is 2026-12-30 (0-based from Dec 1).
        let mut dec_avg = vec![Value::Null; 30];
        let mut dec_high = vec![Value::Null; 30];
        dec_avg[28] = json!(480);
        dec_high[28] = json!(490);
        dec_avg[29] = json!(512);
        dec_high[29] = json!(520);
        put_view(
            &mut log,
            "node/storage-1/d/2026-12",
            3,
            json!({
                "format": 1,
                "start": month_start,
                "step_ms": DAY_MS,
                "data": {"avg": dec_avg, "high": dec_high}
            }),
        );

        run(async {
            let hour = read_node_series(&log, "storage-1", Range::Hour, hour_start + 2 * MINUTE_MS)
                .await
                .unwrap();
            assert!(hour.has_data());
            assert_eq!(hour.cpu_avg.len(), 60);
            assert_eq!(hour.cpu_avg[57], Some(200));
            assert_eq!(hour.cpu_avg[58], None);
            assert_eq!(hour.cpu_avg[59], Some(450));
            assert_eq!(hour.data_avg[59], Some(512));

            let day = read_node_series(&log, "storage-1", Range::Day, hour_start)
                .await
                .unwrap();
            assert!(day.has_data());
            assert_eq!(day.data_avg.len(), 24);
            assert_eq!(day.data_avg[22], Some(490));
            assert_eq!(day.data_avg[23], Some(512));

            let week = read_node_series(&log, "storage-1", Range::Week, hour_start)
                .await
                .unwrap();
            assert!(week.has_data());
            assert_eq!(week.data_avg.len(), 7);
            assert_eq!(week.data_avg[5], Some(480));
            assert_eq!(week.data_avg[6], Some(512));
        });
    }

    #[test]
    fn reads_cluster_telemetry_across_core_storage_and_worker_nodes() {
        let mut log = MemLog::default();
        let hour_start = 1_798_653_600_000u64;

        // core-1: controlplane leader + internal broker + felixd + felixd-system
        put_view(
            &mut log,
            "node/core-1/now",
            1,
            json!({
                "format": 1,
                "at": hour_start + 60_000,
                "cpu": 180,
                "services": {
                    "broker": {
                        "up": 1,
                        "ready": 1,
                        "led": 0,
                        "publish_requests": 100
                    },
                    "controlplane": {
                        "up": 1,
                        "ready": 1,
                        "meta_leader": 1,
                        "under_replicated": 2,
                        "without_majority": 1,
                        "unplaceable": 0,
                        "moves_waiting": 3,
                        "streams": 15,
                        "caches": 5,
                        "nodes": 3
                    },
                    "felixd": {"up": 1, "held": 2, "workers": 1, "steps": 50},
                    "felixd-system": {"up": 1, "held": 6, "workers": 2, "steps": 200, "output_records": 180}
                }
            }),
        );
        // core-2: controlplane follower with stale gauge values (leader must win!)
        put_view(
            &mut log,
            "node/core-2/now",
            2,
            json!({
                "format": 1,
                "at": hour_start + 60_000,
                "cpu": 120,
                "services": {
                    "controlplane": {
                        "up": 1,
                        "ready": 1,
                        "meta_leader": 0,
                        "under_replicated": 99,
                        "without_majority": 0,
                        "streams": 15
                    },
                    "felixd": {"up": 1, "held": 1, "draining": 1, "workers": 1}
                }
            }),
        );
        // storage-1: serving broker + felixd
        put_view(
            &mut log,
            "node/storage-1/now",
            3,
            json!({
                "format": 1,
                "at": hour_start + 60_000,
                "cpu": 400,
                "data": 620,
                "services": {
                    "broker": {
                        "up": 1,
                        "ready": 1,
                        "led": 32,
                        "off_placement": 1,
                        "short": 0,
                        "open_failed": 0,
                        "storage_errors": 1,
                        "publish_requests": 400,
                        "publish_bytes": 100_000,
                        "append_records": 400,
                        "syncs": 50,
                        "sync_failures": 0
                    },
                    "felixd": {
                        "up": 1,
                        "held": 3,
                        "degraded": 1,
                        "workers": 2,
                        "needs_operator": 1,
                        "failures": 2,
                        "steps": 300,
                        "output_records": 250,
                        "input_lag": 14,
                        "effect_queue": 4
                    }
                }
            }),
        );
        // worker-1 stored via ViewValue::Elsewhere to verify stream fallback
        let worker_now = json!({
            "format": 1,
            "at": hour_start + 60_000,
            "cpu": 550,
            "services": {
                "felixd": {"up": 1, "held": 4, "workers": 3, "steps": 100}
            }
        })
        .to_string()
        .into_bytes();
        let out_rec = encode_addressed(
            OutputHeader {
                input_offset: 1,
                index: 0,
            },
            1,
            Addressed {
                name: OUTPUT,
                key: Some(b"node/worker-1/now"),
                payload: &worker_now,
            },
        )
        .unwrap();
        log.put(&names::output_stream(WORKLOAD), 0, out_rec);
        log.caches.insert(
            (
                names::VIEWS.to_owned(),
                views::entry_key(WORKLOAD, OUTPUT, "node/worker-1/now"),
            ),
            Entry {
                at: 0,
                value: ViewValue::Elsewhere,
            }
            .encode(),
        );
        // Unrelated VM entry in views must be ignored by node discovery.
        put_view(
            &mut log,
            "vm/p_3adev/shop/1/now",
            4,
            json!({"format": 1, "at": hour_start + 60_000, "cpu": 999}),
        );
        // Hour bucket for storage-1
        put_view(
            &mut log,
            "node/storage-1/m/2026-12-30T18",
            5,
            json!({
                "format": 1,
                "start": hour_start,
                "step_ms": MINUTE_MS,
                "cpu": {"avg": [380, 400], "high": [410, 420]},
                "data": {"avg": [619, 620], "high": [620, 620]}
            }),
        );

        run(async {
            let cluster = read_cluster_telemetry(&log, Range::Hour, hour_start + MINUTE_MS)
                .await
                .unwrap();

            let names: Vec<&str> = cluster.machines.keys().map(String::as_str).collect();
            assert_eq!(names, ["core-1", "core-2", "storage-1", "worker-1"]);

            // Storage-1 series loaded from the single views cache pass
            let s1 = &cluster.machines["storage-1"];
            assert_eq!(s1.series.cpu_avg[58], Some(380));
            assert_eq!(s1.series.cpu_avg[59], Some(400));
            assert_eq!(s1.series.data_avg[59], Some(620));

            // Worker-1 resolved through ViewValue::Elsewhere
            assert_eq!(cluster.machines["worker-1"].now.cpu_permille, Some(550));

            // Broker sums across core-1 + storage-1
            assert_eq!(cluster.shards.brokers_reporting, 2);
            assert_eq!(cluster.shards.brokers_ready, 2);
            assert_eq!(cluster.shards.led, 32);
            assert_eq!(cluster.shards.off_placement, 1);
            assert_eq!(cluster.shards.storage_errors, 1);
            assert_eq!(cluster.shards.publish_requests, 500);
            assert_eq!(cluster.shards.publish_bytes, 100_000);
            assert_eq!(cluster.shards.append_records, 400);
            assert_eq!(cluster.shards.syncs, 50);

            // Control-plane gauges come from leader (core-1), not summed with core-2
            assert_eq!(cluster.shards.controlplanes_reporting, 2);
            assert_eq!(cluster.shards.controlplanes_ready, 2);
            assert_eq!(cluster.shards.under_replicated, Some(2));
            assert_eq!(cluster.shards.without_majority, Some(1));
            assert_eq!(cluster.shards.moves_waiting, Some(3));
            assert_eq!(cluster.shards.streams, Some(15));
            assert_eq!(cluster.shards.caches, Some(5));
            assert_eq!(cluster.shards.registered_nodes, Some(3));

            // Felixd + felixd-system cluster totals
            assert_eq!(cluster.felixd.nodes_reporting, 4);
            assert_eq!(cluster.felixd.system_nodes_reporting, 1);
            assert_eq!(cluster.felixd.degraded_nodes, 1);
            assert_eq!(cluster.felixd.draining_nodes, 1);
            assert_eq!(cluster.felixd.leases_held, 10);
            assert_eq!(cluster.felixd.system_leases_held, 6);
            assert_eq!(cluster.felixd.workers, 9);
            assert_eq!(cluster.felixd.needs_operator, 1);
            assert_eq!(cluster.felixd.failures, 2);
            assert_eq!(cluster.felixd.steps, 650);
            assert_eq!(cluster.felixd.output_records, 430);
            assert_eq!(cluster.felixd.input_lag, 14);
            assert_eq!(cluster.felixd.effect_queue, 4);
        });
    }

    #[test]
    fn read_firing_alerts_decodes_above_below_and_ignores_deleted() {
        let mut log = MemLog::default();
        let k1 = views::entry_key(ALERTS_WORKLOAD, ALERTS_FIRING, "op/no-majority/node/core-1");
        let k2 = views::entry_key(
            ALERTS_WORKLOAD,
            ALERTS_FIRING,
            "op/cert-expiring/node/core-2",
        );
        let k3 = views::entry_key(ALERTS_WORKLOAD, ALERTS_FIRING, "op/cleared/node/core-3");
        log.caches.insert(
            (names::VIEWS.to_owned(), k1),
            ViewEntry {
                at: 10,
                value: ViewValue::Payload(
                    br#"{"format":1,"event":"start","rule":"no-majority","of":"node/core-1","figure":"controlplane.without_majority","above":0,"value":2,"since":1000,"at":1000}"#
                        .to_vec(),
                ),
            }
            .encode(),
        );
        log.caches.insert(
            (names::VIEWS.to_owned(), k2),
            ViewEntry {
                at: 11,
                value: ViewValue::Payload(
                    br#"{"format":1,"event":"start","rule":"cert-expiring","of":"node/core-2","figure":"broker.credential_s","below":86400,"value":1800,"since":2000,"at":2000}"#
                        .to_vec(),
                ),
            }
            .encode(),
        );
        log.caches.insert(
            (names::VIEWS.to_owned(), k3),
            ViewEntry {
                at: 12,
                value: ViewValue::Deleted,
            }
            .encode(),
        );

        run(async {
            let alerts = read_firing_alerts(&log).await.unwrap();
            assert_eq!(alerts.len(), 2);
            // Sorted newest `since_ms` first
            assert_eq!(alerts[0].rule, "cert-expiring");
            assert_eq!(alerts[0].of, "node/core-2");
            assert!(alerts[0].below);
            assert_eq!(alerts[0].threshold, Some(86_400));
            assert_eq!(alerts[0].value, Some(1_800));

            assert_eq!(alerts[1].rule, "no-majority");
            assert_eq!(alerts[1].of, "node/core-1");
            assert!(!alerts[1].below);
            assert_eq!(alerts[1].threshold, Some(0));
            assert_eq!(alerts[1].value, Some(2));
        });
    }
}
