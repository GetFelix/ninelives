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
    /// What keeps passwords and keys, on core machines (0034).
    Credentials,
    /// What reports a machine's figures, on every machine.
    Figures,
    /// What keeps the machines' tunnel, on worker machines.
    Tunnel,
}

impl Service {
    /// Every service.
    pub const ALL: [Service; 7] = [
        Service::Felixd,
        Service::Broker,
        Service::ControlPlane,
        Service::StorageReplicated,
        Service::Credentials,
        Service::Figures,
        Service::Tunnel,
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
            Service::Credentials => &[Kind::Credentials, Kind::CredentialsClient],
            Service::Figures => &[Kind::FiguresClient],
            Service::Tunnel => &[Kind::TunnelClient],
        }
    }

    /// The service whose Felix principal `kind` names, if it names one (0009):
    /// the kinds that carry one URI, and that get an assertion.
    #[must_use]
    pub fn principal(kind: Kind) -> Option<Service> {
        match kind {
            Kind::FelixdClient
            | Kind::BrokerControlPlaneClient
            | Kind::CredentialsClient
            | Kind::FiguresClient
            | Kind::TunnelClient => Some(Service::of(kind)),
            Kind::BrokerTls
            | Kind::BrokerInternal
            | Kind::ControlPlaneApi
            | Kind::ControlPlaneRaft
            | Kind::StoragePeer
            | Kind::Credentials => None,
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
            Kind::Credentials | Kind::CredentialsClient => Service::Credentials,
            Kind::FiguresClient => Service::Figures,
            Kind::TunnelClient => Service::Tunnel,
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
            Service::Credentials => "credentials",
            Service::Figures => "figures",
            Service::Tunnel => "tunnel",
        }
    }
}

#[cfg(test)]
mod tests;
