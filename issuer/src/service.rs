//! The services that hold certificates, and which kinds each holds
//! (issuer.md, "Renewal": a service's certificates renew together).

use ninelives_join::wire::Kind;

/// A Felix-facing service on a machine, as the join design's
/// "Certificates per role" table names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Service {
    /// felixd, on every role.
    Felixd,
    /// The broker, on core and storage machines.
    Broker,
    /// The control plane, on core machines.
    ControlPlane,
    /// The link between a VM disk's two copies, on worker machines (0029).
    StorageReplicated,
}

impl Service {
    /// Every service.
    pub const ALL: [Service; 4] = [
        Service::Felixd,
        Service::Broker,
        Service::ControlPlane,
        Service::StorageReplicated,
    ];

    /// The kinds this service holds, in wire order.
    #[must_use]
    pub fn kinds(self) -> &'static [Kind] {
        match self {
            Service::Felixd => &[Kind::FelixdClient],
            Service::Broker => &[
                Kind::BrokerTls,
                Kind::BrokerInternal,
                Kind::BrokerControlPlaneClient,
            ],
            Service::ControlPlane => &[Kind::ControlPlaneApi, Kind::ControlPlaneRaft],
            Service::StorageReplicated => &[Kind::StoragePeer],
        }
    }

    /// The service that holds `kind`.
    #[must_use]
    pub fn of(kind: Kind) -> Service {
        match kind {
            Kind::FelixdClient => Service::Felixd,
            Kind::BrokerTls | Kind::BrokerInternal | Kind::BrokerControlPlaneClient => {
                Service::Broker
            }
            Kind::ControlPlaneApi | Kind::ControlPlaneRaft => Service::ControlPlane,
            Kind::StoragePeer => Service::StorageReplicated,
        }
    }

    /// The name in a principal's subject, `nl/<node>/<incarnation>/<service>`
    /// (0009), and in the init's `[[service]]` names.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Service::Felixd => "felixd",
            Service::Broker => "broker",
            Service::ControlPlane => "control-plane",
            Service::StorageReplicated => "storage-replicated",
        }
    }
}

#[cfg(test)]
mod tests;
