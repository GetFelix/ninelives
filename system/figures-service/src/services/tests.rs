use super::*;

/// The figures of each service's port, from a real one of Felix 0.8.1.
const BROKER: &str = "\
# TYPE felix_broker_raft_shards_led gauge
felix_broker_raft_shards_led 41

# TYPE felix_broker_raft_shards_stopped_on_storage_error gauge
felix_broker_raft_shards_stopped_on_storage_error 0

# TYPE felix_ready_state gauge
felix_ready_state 1

# TYPE felix_broker_credential_expires_in_seconds gauge
felix_broker_credential_expires_in_seconds 86123.41
";

fn says(service: Service, port: Option<&str>) -> Vec<(String, u64)> {
    service.says(port).into_iter().collect()
}

#[test]
fn what_a_port_says() {
    let want = [
        ("credential_s", 86_123),
        ("led", 41),
        ("ready", 1),
        ("storage_errors", 0),
        ("up", 1),
    ];
    let want = want.map(|(name, value)| (name.to_owned(), value));
    assert_eq!(says(Service::Broker, Some(BROKER)), want);
}

/// A figure that a port doesn't have is left out (F3). That the port didn't
/// answer is a figure of its own.
#[test]
fn a_port_that_says_nothing() {
    for service in Service::ALL {
        assert_eq!(says(service, Some("")), [("up".to_owned(), 1)]);
        assert_eq!(says(service, None), [("up".to_owned(), 0)]);
        assert_eq!(Service::named(service.name()), Some(service));
    }
}

/// A count over reasons is their sum.
#[test]
fn counts_are_summed() {
    let port = "felixd_needs_operator_total{reason=\"module_missing\"} 2\n\
                felixd_needs_operator_total{reason=\"module_refused\"} 1\n";
    let says = Service::Felixd.says(Some(port));
    assert_eq!(says.get("needs_operator"), Some(&3));
}

#[test]
fn expanded_broker_and_controlplane_metrics_are_scraped() {
    let broker_port = "\
felix_ready_state 1
felix_broker_raft_shards_led 12
felix_broker_raft_shards_led_off_placement 1
felix_publish_requests_total{result=\"ok\"} 100
felix_publish_requests_total{result=\"accepted\"} 25
felix_publish_bytes_total 65536
felix_tenant_delivered_messages_total{tenant=\"default\"} 90
felix_tenant_delivered_bytes_total{tenant=\"default\"} 45000
felix_sub_queue_dropped_total 2
felix_subscription_lagged_total 1
felix_sub_active_connections 4
felix_sub_connection_subscribers 9
felix_inflight_requests 3
felix_storage_append_records_total 500
felix_storage_append_bytes_total 262144
felix_storage_sync_total 80
felix_storage_sync_failures_total 0
felix_storage_sync_duration_seconds_sum 0.425
felix_storage_sync_duration_seconds_count 80
felix_broker_raft_elections_waiting 0
felix_broker_raft_membership_stuck 0
felix_broker_raft_root_held 0
felix_broker_raft_tail_cache_bytes 1048576
felix_replay_ring_bytes 524288
";
    let got = Service::Broker.says(Some(broker_port));
    assert_eq!(got.get("publish_requests"), Some(&125));
    assert_eq!(got.get("publish_bytes"), Some(&65_536));
    assert_eq!(got.get("delivered_messages"), Some(&90));
    assert_eq!(got.get("sub_dropped"), Some(&2));
    assert_eq!(got.get("append_records"), Some(&500));
    assert_eq!(got.get("syncs"), Some(&80));
    assert_eq!(got.get("sync_ms_sum"), Some(&425));
    assert_eq!(got.get("sync_count"), Some(&80));
    assert_eq!(got.get("led_off_placement"), Some(&1));

    let cp_port = "\
felix_ready_state 1
felix_shards_under_replicated 2
felix_shards_without_majority 1
felix_shards_unplaceable 0
felix_shard_moves_waiting 3
felix_shard_replicas_missing 4
felix_streams_total 18
felix_caches_total 6
felix_node_count{lifecycle=\"live\",region=\"default\"} 3
felix_meta_raft_is_leader 1
felix_meta_raft_leader_known 1
felix_meta_raft_term 7
felix_meta_raft_last_log_index 200
felix_meta_raft_last_applied_index 199
felix_meta_raft_write_timeouts_total 0
felix_controlplane_auth_rejected_total{reason=\"expired\"} 5
";
    let cp = Service::ControlPlane.says(Some(cp_port));
    assert_eq!(cp.get("under_replicated"), Some(&2));
    assert_eq!(cp.get("replicas_missing"), Some(&4));
    assert_eq!(cp.get("streams"), Some(&18));
    assert_eq!(cp.get("caches"), Some(&6));
    assert_eq!(cp.get("nodes"), Some(&3));
    assert_eq!(cp.get("meta_leader"), Some(&1));
    assert_eq!(cp.get("meta_term"), Some(&7));
    assert_eq!(cp.get("auth_rejected"), Some(&5));
}

#[test]
fn expanded_felixd_and_felixd_system_metrics_are_scraped() {
    let port = "\
felixd_leases_held 4
felixd_node_draining 0
felixd_node_degraded 0
felixd_workers 2
felixd_steps_total{workload=\"a\"} 100
felixd_steps_total{workload=\"b\"} 50
felixd_step_duration_seconds_sum{workload=\"a\"} 0.012
felixd_step_duration_seconds_sum{workload=\"b\"} 0.008
felixd_step_duration_seconds_count{workload=\"a\"} 100
felixd_step_duration_seconds_count{workload=\"b\"} 50
felixd_output_records_total{workload=\"a\"} 95
felixd_output_refused_total{workload=\"a\",result=\"reconciled\"} 1
felixd_input_lag_records{workload=\"a\",input=\"in\"} 7
felixd_snapshots_total{result=\"written\"} 3
felixd_snapshots_total{result=\"skipped\"} 1
felixd_snapshot_duration_seconds_sum 0.150
felixd_snapshot_duration_seconds_count 3
felixd_lease_claims_total{result=\"won\"} 5
felixd_lease_handoffs_total{reason=\"drained\"} 2
felixd_replayed_steps_total 11
felixd_divergences_total 0
felixd_effects_total{kind=\"clock\",outcome=\"ok\"} 14
felixd_effect_queue_records{workload=\"a\"} 3
felixd_revocations_followed 1
";
    for svc in [Service::Felixd, Service::FelixdSystem] {
        let got = svc.says(Some(port));
        assert_eq!(got.get("up"), Some(&1));
        assert_eq!(got.get("held"), Some(&4));
        assert_eq!(got.get("steps"), Some(&150));
        assert_eq!(got.get("step_ms_sum"), Some(&20));
        assert_eq!(got.get("step_count"), Some(&150));
        assert_eq!(got.get("output_records"), Some(&95));
        assert_eq!(got.get("output_refused"), Some(&1));
        assert_eq!(got.get("input_lag"), Some(&7));
        assert_eq!(got.get("snapshots"), Some(&4));
        assert_eq!(got.get("snapshot_ms_sum"), Some(&150));
        assert_eq!(got.get("snapshot_count"), Some(&3));
        assert_eq!(got.get("lease_claims"), Some(&5));
        assert_eq!(got.get("lease_handoffs"), Some(&2));
        assert_eq!(got.get("replayed_steps"), Some(&11));
        assert_eq!(got.get("effects"), Some(&14));
        assert_eq!(got.get("effect_queue"), Some(&3));
        assert_eq!(got.get("revocations_followed"), Some(&1));
    }
}
