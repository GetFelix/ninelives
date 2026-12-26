//! What is read from each service's metrics port. The list is fixed: a service
//! that is broken into can't add to a report, only write false numbers.

use std::collections::BTreeMap;

use nl_figures::read;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Service {
    Broker,
    ControlPlane,
    Felixd,
    VmDriver,
}

impl Service {
    pub const ALL: [Service; 4] = [
        Service::Broker,
        Service::ControlPlane,
        Service::Felixd,
        Service::VmDriver,
    ];

    /// Its name in a report and in `--port`.
    pub fn name(self) -> &'static str {
        match self {
            Service::Broker => "broker",
            Service::ControlPlane => "controlplane",
            Service::Felixd => "felixd",
            Service::VmDriver => "vm-driver",
        }
    }

    pub fn named(name: &str) -> Option<Service> {
        Service::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The report's names, and the metrics' names at the port.
    fn figures(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Service::Broker => &[
                ("ready", "felix_ready_state"),
                ("led", "felix_broker_raft_shards_led"),
                ("off_placement", "felix_broker_raft_shards_off_placement"),
                ("short", "felix_broker_raft_shards_short_placement"),
                ("open_failed", "felix_broker_raft_shards_open_failed"),
                (
                    "storage_errors",
                    "felix_broker_raft_shards_stopped_on_storage_error",
                ),
                ("credential_s", "felix_broker_credential_expires_in_seconds"),
            ],
            Service::ControlPlane => &[
                ("ready", "felix_ready_state"),
                ("under_replicated", "felix_shards_under_replicated"),
                ("without_majority", "felix_shards_without_majority"),
                ("unplaceable", "felix_shards_unplaceable"),
                ("moves_waiting", "felix_shard_moves_waiting"),
            ],
            Service::Felixd => &[
                ("held", "felixd_leases_held"),
                ("draining", "felixd_node_draining"),
                ("degraded", "felixd_node_degraded"),
                ("workers", "felixd_workers"),
                ("needs_operator", "felixd_needs_operator_total"),
                ("failures", "felixd_workload_failures_total"),
                ("token_s", "felixd_token_expiry_seconds"),
            ],
            Service::VmDriver => &[],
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
        says
    }
}

#[cfg(test)]
mod tests;
