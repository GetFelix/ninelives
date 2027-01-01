//! What is read from each service's metrics port. The list is fixed: a service
//! that is broken into can't add to a report, only write false numbers.

use std::collections::BTreeMap;

use nl_figures::read;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Service {
    Broker,
    ControlPlane,
    Felixd,
    FelixdSystem,
    VmDriver,
}

/// Verified `felixd` Prometheus metrics (from `felixd` `crates/agent/src/metrics/render.rs`),
/// shared by both the `default` namespace `felixd` and the `system` namespace `felixd-system`.
const FELIXD_WHOLE: &[(&str, &str)] = &[
    ("held", "felixd_leases_held"),
    ("draining", "felixd_node_draining"),
    ("degraded", "felixd_node_degraded"),
    ("workers", "felixd_workers"),
    ("needs_operator", "felixd_needs_operator_total"),
    ("failures", "felixd_workload_failures_total"),
    ("token_s", "felixd_token_expiry_seconds"),
    ("steps", "felixd_steps_total"),
    ("step_count", "felixd_step_duration_seconds_count"),
    ("output_records", "felixd_output_records_total"),
    ("output_refused", "felixd_output_refused_total"),
    ("input_lag", "felixd_input_lag_records"),
    ("workload_restarts", "felixd_workload_restarts_total"),
    ("snapshots", "felixd_snapshots_total"),
    ("snapshot_count", "felixd_snapshot_duration_seconds_count"),
    ("replayed_steps", "felixd_replayed_steps_total"),
    ("lease_claims", "felixd_lease_claims_total"),
    ("lease_handoffs", "felixd_lease_handoffs_total"),
    ("divergences", "felixd_divergences_total"),
    ("degraded_total", "felixd_degraded_total"),
    ("node_degraded_total", "felixd_node_degraded_total"),
    ("worker_restarts", "felixd_worker_restarts_total"),
    ("effects", "felixd_effects_total"),
    ("effect_queue", "felixd_effect_queue_records"),
    ("revocations_followed", "felixd_revocations_followed"),
];

const FELIXD_MILLIS: &[(&str, &str)] = &[
    ("step_ms_sum", "felixd_step_duration_seconds_sum"),
    ("snapshot_ms_sum", "felixd_snapshot_duration_seconds_sum"),
];

impl Service {
    pub const ALL: [Service; 5] = [
        Service::Broker,
        Service::ControlPlane,
        Service::Felixd,
        Service::FelixdSystem,
        Service::VmDriver,
    ];

    /// Its name in a report and in `--port`.
    pub fn name(self) -> &'static str {
        match self {
            Service::Broker => "broker",
            Service::ControlPlane => "controlplane",
            Service::Felixd => "felixd",
            Service::FelixdSystem => "felixd-system",
            Service::VmDriver => "vm-driver",
        }
    }

    pub fn named(name: &str) -> Option<Service> {
        Service::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The report's names, and the whole-number metrics' names at the port.
    fn figures(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Service::Broker => &[
                ("ready", "felix_ready_state"),
                ("led", "felix_broker_raft_shards_led"),
                ("off_placement", "felix_broker_raft_shards_off_placement"),
                (
                    "led_off_placement",
                    "felix_broker_raft_shards_led_off_placement",
                ),
                ("short", "felix_broker_raft_shards_short_placement"),
                ("open_failed", "felix_broker_raft_shards_open_failed"),
                (
                    "storage_errors",
                    "felix_broker_raft_shards_stopped_on_storage_error",
                ),
                ("credential_s", "felix_broker_credential_expires_in_seconds"),
                ("elections_waiting", "felix_broker_raft_elections_waiting"),
                ("membership_stuck", "felix_broker_raft_membership_stuck"),
                ("root_held", "felix_broker_raft_root_held"),
                ("publish_requests", "felix_publish_requests_total"),
                ("publish_bytes", "felix_publish_bytes_total"),
                (
                    "delivered_messages",
                    "felix_tenant_delivered_messages_total",
                ),
                ("delivered_bytes", "felix_tenant_delivered_bytes_total"),
                ("sub_dropped", "felix_sub_queue_dropped_total"),
                ("sub_lagged", "felix_subscription_lagged_total"),
                ("sub_connections", "felix_sub_active_connections"),
                ("subscribers", "felix_sub_connection_subscribers"),
                ("inflight", "felix_inflight_requests"),
                ("append_records", "felix_storage_append_records_total"),
                ("append_bytes", "felix_storage_append_bytes_total"),
                ("syncs", "felix_storage_sync_total"),
                ("sync_failures", "felix_storage_sync_failures_total"),
                ("storage_full", "felix_storage_full_total"),
                ("sync_count", "felix_storage_sync_duration_seconds_count"),
                ("tail_cache_bytes", "felix_broker_raft_tail_cache_bytes"),
                ("replay_ring_bytes", "felix_replay_ring_bytes"),
            ],
            Service::ControlPlane => &[
                ("ready", "felix_ready_state"),
                ("under_replicated", "felix_shards_under_replicated"),
                ("without_majority", "felix_shards_without_majority"),
                ("unplaceable", "felix_shards_unplaceable"),
                ("moves_waiting", "felix_shard_moves_waiting"),
                ("replicas_missing", "felix_shard_replicas_missing"),
                ("zone_unspread", "felix_shards_zone_unspread"),
                ("on_internal", "felix_shards_on_internal_nodes"),
                ("reconcile_failures", "felix_shard_reconcile_failures_total"),
                ("nodes", "felix_node_count"),
                ("streams", "felix_streams_total"),
                ("caches", "felix_caches_total"),
                ("meta_leader", "felix_meta_raft_is_leader"),
                ("meta_leader_known", "felix_meta_raft_leader_known"),
                ("meta_floor_blocked", "felix_meta_raft_floor_blocked"),
                ("meta_term", "felix_meta_raft_term"),
                ("meta_log_index", "felix_meta_raft_last_log_index"),
                ("meta_applied_index", "felix_meta_raft_last_applied_index"),
                (
                    "meta_write_timeouts",
                    "felix_meta_raft_write_timeouts_total",
                ),
                ("auth_rejected", "felix_controlplane_auth_rejected_total"),
            ],
            Service::Felixd | Service::FelixdSystem => FELIXD_WHOLE,
            Service::VmDriver => &[],
        }
    }

    /// Seconds-valued metrics at the port, recorded in reports as whole
    /// milliseconds so sub-second histogram sums are not truncated to zero.
    fn millis_figures(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Service::Broker => &[("sync_ms_sum", "felix_storage_sync_duration_seconds_sum")],
            Service::Felixd | Service::FelixdSystem => FELIXD_MILLIS,
            Service::ControlPlane | Service::VmDriver => &[],
        }
    }

    /// What its port says, or `up: 0` for a port that didn't answer.
    pub fn says(self, port: Option<&str>) -> BTreeMap<String, u64> {
        let mut says = BTreeMap::from([("up".to_owned(), u64::from(port.is_some()))]);
        for (name, metric) in self.figures() {
            if let Some(value) = port.and_then(|port| read::metric(port, metric)) {
                says.insert((*name).to_owned(), value);
            }
        }
        for (name, metric) in self.millis_figures() {
            if let Some(value) = port.and_then(|port| read::metric_ms(port, metric)) {
                says.insert((*name).to_owned(), value);
            }
        }
        says
    }
}

#[cfg(test)]
mod tests;
