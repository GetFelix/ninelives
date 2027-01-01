//! The services that hold certificates, and which kinds each holds
//! (issuer.md, "Renewal": a service's certificates renew together).

use ninelives_join::wire::Kind;

/// The group whose members are the nodes of the system programs' namespaces
/// (0019): core machines' [`Service::FelixdSystem`] and nothing else.
pub const FELIXD_CORE_GROUP: &str = "felixd-core";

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
    /// What keeps a VM disk's two copies, on worker machines (0029).
    StorageReplicated,
    /// What keeps passwords and keys, on core machines (0034).
    Credentials,
    /// What reports a machine's figures, on every machine.
    Figures,
    /// What keeps the machines' tunnel, on worker machines.
    Tunnel,
    /// The driver of a machine's VMs, on worker machines.
    VmQemu,
    /// The driver of a machine's disks for VMs, on worker machines.
    StorageLocal,
    /// What answers the DHCP of a machine's VMs, on worker machines.
    GuestDhcp,
    /// felixd for the system programs, on core machines (0019).
    FelixdSystem,
    /// What hands VMs' consoles over, on worker machines.
    VmConsole,
    /// What signs links to the images' bucket, on storage machines.
    Links,
    /// What does the steps of an app's update, on core machines (0025).
    Apps,
    /// What opens volumes on storage boxes, on worker machines.
    StorageBox,
    /// What owns app VMs' guest channels, on worker machines (app-runner.md).
    VmGuest,
}

impl Service {
    /// Every service.
    pub const ALL: [Service; 16] = [
        Service::Felixd,
        Service::Broker,
        Service::ControlPlane,
        Service::StorageReplicated,
        Service::Credentials,
        Service::Figures,
        Service::Tunnel,
        Service::VmQemu,
        Service::StorageLocal,
        Service::GuestDhcp,
        Service::FelixdSystem,
        Service::VmConsole,
        Service::Links,
        Service::Apps,
        Service::StorageBox,
        Service::VmGuest,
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
            Service::StorageReplicated => &[Kind::StoragePeer, Kind::StorageReplicatedClient],
            Service::Credentials => &[Kind::Credentials, Kind::CredentialsClient],
            Service::Figures => &[Kind::FiguresClient],
            Service::Tunnel => &[Kind::TunnelClient],
            Service::VmQemu => &[Kind::VmQemuClient],
            Service::StorageLocal => &[Kind::StorageLocalClient],
            Service::GuestDhcp => &[Kind::GuestDhcpClient],
            Service::FelixdSystem => &[Kind::FelixdSystemClient],
            Service::VmConsole => &[Kind::VmConsoleClient],
            Service::Links => &[Kind::LinksClient],
            Service::Apps => &[Kind::AppsClient],
            Service::StorageBox => &[Kind::StorageBoxClient],
            Service::VmGuest => &[Kind::VmGuestClient],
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
            | Kind::TunnelClient
            | Kind::VmQemuClient
            | Kind::StorageLocalClient
            | Kind::GuestDhcpClient
            | Kind::FelixdSystemClient
            | Kind::VmConsoleClient
            | Kind::LinksClient
            | Kind::AppsClient
            | Kind::StorageReplicatedClient
            | Kind::StorageBoxClient
            | Kind::VmGuestClient => Some(Service::of(kind)),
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
            Kind::StoragePeer | Kind::StorageReplicatedClient => Service::StorageReplicated,
            Kind::Credentials | Kind::CredentialsClient => Service::Credentials,
            Kind::FiguresClient => Service::Figures,
            Kind::TunnelClient => Service::Tunnel,
            Kind::VmQemuClient => Service::VmQemu,
            Kind::StorageLocalClient => Service::StorageLocal,
            Kind::GuestDhcpClient => Service::GuestDhcp,
            Kind::FelixdSystemClient => Service::FelixdSystem,
            Kind::VmConsoleClient => Service::VmConsole,
            Kind::LinksClient => Service::Links,
            Kind::AppsClient => Service::Apps,
            Kind::StorageBoxClient => Service::StorageBox,
            Kind::VmGuestClient => Service::VmGuest,
        }
    }

    /// The group that only this service of the machine `node` is in, for a
    /// right over what is that machine's alone: a broker over its node, a
    /// driver over its claim on its machine, `vm-console` over the consoles of
    /// its VMs. Only a broker's begins with `node-`, so no machine's name turns
    /// another service's group into another machine's broker's.
    #[must_use]
    pub fn node_group(self, node: &str) -> Option<String> {
        match self {
            Service::Broker => Some(format!("node-{node}")),
            Service::VmQemu
            | Service::StorageLocal
            | Service::StorageReplicated
            | Service::StorageBox
            | Service::VmConsole => Some(format!("{}-node-{node}", self.name())),
            Service::Felixd
            | Service::ControlPlane
            | Service::Credentials
            | Service::Figures
            | Service::Tunnel
            | Service::GuestDhcp
            | Service::FelixdSystem
            | Service::Links
            | Service::Apps
            | Service::VmGuest => None,
        }
    }

    /// The groups its assertions carry on the machine `node`: its own, the
    /// one of [`Service::node_group`], and for felixd's system half the group
    /// of the nodes that may run system programs (0019).
    #[must_use]
    pub fn groups(self, node: &str) -> Vec<String> {
        let mut groups = vec![self.name().to_owned()];
        groups.extend(self.node_group(node));
        if self == Service::FelixdSystem {
            groups.push(FELIXD_CORE_GROUP.to_owned());
        }
        groups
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
            Service::VmQemu => "vm-qemu",
            Service::StorageLocal => "storage-local",
            Service::GuestDhcp => "guest-dhcp",
            Service::FelixdSystem => "felixd-system",
            Service::VmConsole => "vm-console",
            Service::Links => "links",
            Service::Apps => "apps",
            Service::StorageBox => "storage-box",
            Service::VmGuest => "vm-guest",
        }
    }
}

#[cfg(test)]
mod tests;
