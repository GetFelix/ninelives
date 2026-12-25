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
