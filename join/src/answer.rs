//! Step 8: the checks on the issuer's Issued answer before anything is
//! written (join.md, "What the join checks in the answer"). Every failure is
//! permanent: an issuer that answers wrongly is not retried.
//!
//! - The issuer's time is within a minute of the local clock.
//! - The node id, role and env values are well formed, the role is one the
//!   image knows and needs exactly the kinds that were proven, every env
//!   name is one the image's `join_env` lists, `FELIXD_NODE_ID` is the
//!   node id, as `FELIX_NODE_ID` is where the role runs a broker, and
//!   `NINELIVES_BOOTSTRAP_LISTENER`, where it comes, is `on` or `off`.
//! - On a core machine, the Raft values (formation.md) come all
//!   together or not at all: a member number, a peer list in number order
//!   that names it, `new` or `existing`, and the cluster id they name. A
//!   founding member (`new`) gets the bootstrap seed, and no other machine
//!   does.
//! - The broker's advertised addresses (formation.md, "A broker's own
//!   address"): `FELIX_NODE_ADVERTISE_ADDR` only where the role runs a
//!   broker, at the internal port; `FELIX_CLIENT_ADVERTISE_ADDR` only on a
//!   storage machine, beside it and at the same address; each an address a
//!   connection can go to, written the one way the issuer writes it; on a
//!   Raft member, the address the peer list gives it.
//! - Each root's SubjectPublicKeyInfo hashes to the fingerprint the config
//!   pins, and the root is a P-256 CA that signed itself and is valid now.
//!   The People root comes exactly when the config pins it (join.md, J5).
//! - Each leaf holds the public key the join made for its kind, has exactly
//!   that kind's extended key usages, lives at most 24 hours and 5 minutes,
//!   and chains, valid now, through its intermediate to the root that kind
//!   needs. rustls-webpki checks the chain, with ECDSA P-256 and SHA-256 as
//!   the only signature algorithm, since every CA key is P-256 (0008).
//! - With the Raft values, the Raft certificate names this member and no
//!   other (`felix:principal:raft-member:<cluster id>:<number>`) and, like
//!   the control-plane API certificate, carries the address the peer list
//!   gives this member.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use sha2::{Digest, Sha256};
use webpki::{EndEntityCert, KeyUsage, VerifiedPath};

use crate::clock;
use crate::config::{self, Roots};
use crate::der::{self, Cert, ECDSA_WITH_SHA256, EKU_CLIENT, EKU_SERVER, San};
use crate::keys::{KeySet, SPKI_LEN, SPKI_PREFIX};
use crate::state::{Reason, Role, Stop};
use crate::wire::{self, Issued, Kind};

/// The longest a machine certificate may live: 24 hours, and the issuer's
/// 5 minutes of back-dating (0008).
pub const MAX_LEAF_LIFETIME: u64 = 24 * 3600 + 5 * 60;
/// The most `join/env` may hold, as the init reads it.
pub const ENV_FILE_MAX: usize = 4096;
/// The env name that must equal the node id.
pub const NODE_ID_ENV: &str = "FELIXD_NODE_ID";

/// The config's issuer addresses, comma-separated in the config's order,
/// which the join writes to `join/env` for the renewal helpers (renew.md).
pub const ISSUERS_ENV: &str = "NINELIVES_ISSUERS";
/// The name on the issuer's server certificate, from the config.
pub const ISSUER_NAME_ENV: &str = "NINELIVES_ISSUER_NAME";

/// `1` if the machine joined with attestation, else `0`: whether its
/// renewals carry the cluster key's signature (renew.md).
pub const ATTESTED_ENV: &str = "NINELIVES_ATTESTED";

/// This join's incarnation, 32 lowercase hex digits: which joining of the
/// cluster the machine is by. Its services' subjects have it (0009), and what
/// they report says it.
pub const INCARNATION_ENV: &str = "NINELIVES_INCARNATION";

/// The control plane's bootstrap token on a core machine: 32 random bytes
/// in lowercase hex, made by the join and never sent anywhere
/// (formation.md, "The cluster tenant").
pub const BOOTSTRAP_TOKEN_ENV: &str = "FELIX_BOOTSTRAP_TOKEN";

/// The `join/env` names the join itself fills, never the issuer.
pub const JOIN_OWN_ENV: [&str; 5] = [
    ISSUERS_ENV,
    ISSUER_NAME_ENV,
    ATTESTED_ENV,
    INCARNATION_ENV,
    BOOTSTRAP_TOKEN_ENV,
];

/// Whether a core machine's control plane keeps its bootstrap listener
/// once the cluster is formed (formation.md, "The bootstrap listener after
/// formation"): [`BOOTSTRAP_LISTENER_ON`], the default, or
/// [`BOOTSTRAP_LISTENER_OFF`]. It comes from the cluster's `config` env,
/// chosen at provisioning, like any value every machine gets. Where the
/// answer has none, from a config without one or an issuer older than the
/// choice, the join writes `on` itself, where the image lists the name
/// ([`crate::exchange::issuer_lines`]): `nl-form` lists it in its
/// `join_env`, and the init refuses a join env without a value a service
/// lists.
pub const BOOTSTRAP_LISTENER_ENV: &str = "NINELIVES_BOOTSTRAP_LISTENER";
/// The listener stays on after formation, on loopback.
pub const BOOTSTRAP_LISTENER_ON: &str = "on";
/// `nl-form` records that it may go once the cluster is formed, and the
/// control plane starts without it from its next start on a later boot.
pub const BOOTSTRAP_LISTENER_OFF: &str = "off";

/// Whether `value` is one [`BOOTSTRAP_LISTENER_ENV`] takes: exactly `on`
/// or `off`.
#[must_use]
pub fn valid_bootstrap_listener(value: &str) -> bool {
    value == BOOTSTRAP_LISTENER_ON || value == BOOTSTRAP_LISTENER_OFF
}

/// The storage brokers' seed list.
pub const BROKERS_ENV: &str = "FELIX_BROKERS";
/// The broker's node id, on every role that runs a broker.
pub const BROKER_NODE_ID_ENV: &str = "FELIX_NODE_ID";
/// A core machine's Raft member number.
pub const RAFT_NODE_ID_ENV: &str = "FELIX_RAFT_NODE_ID";
/// Every Raft member as `<number>=<address>:9444`, in number order.
pub const RAFT_PEERS_ENV: &str = "FELIX_RAFT_PEERS";
/// `new` for a founding member, `existing` for any other.
pub const RAFT_STATE_ENV: &str = "FELIX_RAFT_INITIAL_CLUSTER_STATE";
/// The Raft group's name, from the cluster's `config` env: the issuer's
/// policy sends it to every machine.
pub const RAFT_CLUSTER_ID_ENV: &str = "FELIX_RAFT_CLUSTER_ID";

/// The address and internal port a broker's peers reach it on, on every
/// role that runs a broker (formation.md, "A broker's own address").
pub const NODE_ADVERTISE_ENV: &str = "FELIX_NODE_ADVERTISE_ADDR";
/// The address and client port clients reach a storage broker on.
pub const CLIENT_ADVERTISE_ENV: &str = "FELIX_CLIENT_ADVERTISE_ADDR";

/// Whether a core machine's tenant felixd agent claims system workloads only
/// or user workloads too (0018, #72): [`FELIXD_CLAIMS_SYSTEM`] (under
/// `core_workloads = deny`, the default) or [`FELIXD_CLAIMS_ALL`] (under
/// `core_workloads = allow`). Set by the issuer for core machines only.
pub const FELIXD_CLAIMS_ENV: &str = "FELIXD_CLAIMS";
/// Core tenant felixd claims system workloads only (`core_workloads = deny`).
pub const FELIXD_CLAIMS_SYSTEM: &str = "system";
/// Core tenant felixd claims all workloads (`core_workloads = allow`).
pub const FELIXD_CLAIMS_ALL: &str = "all";

/// Whether `value` is one [`FELIXD_CLAIMS_ENV`] takes from the issuer:
/// exactly `system` or `all`.
#[must_use]
pub fn valid_felixd_claims(value: &str) -> bool {
    value == FELIXD_CLAIMS_SYSTEM || value == FELIXD_CLAIMS_ALL
}

/// The names the issuer sets per machine, which the cluster's `config` env
/// may not carry.
pub const ISSUER_OWN_ENV: [&str; 9] = [
    NODE_ID_ENV,
    FELIXD_CLAIMS_ENV,
    BROKERS_ENV,
    BROKER_NODE_ID_ENV,
    RAFT_NODE_ID_ENV,
    RAFT_PEERS_ENV,
    RAFT_STATE_ENV,
    NODE_ADVERTISE_ENV,
    CLIENT_ADVERTISE_ENV,
];

/// The broker's internal (peer) port, which the image binds
/// (`FELIX_INTERNAL_BIND`) and [`NODE_ADVERTISE_ENV`] names.
pub const BROKER_INTERNAL_PORT: u16 = 5001;

/// The control plane's Raft peer port, which every peer list names.
pub const RAFT_PORT: u16 = 9444;
/// The prefix of the URI SAN that names a Raft member (felix#2802).
pub const RAFT_MEMBER_URI_PREFIX: &str = "felix:principal:raft-member:";
/// [`RAFT_STATE_ENV`] for a founding member.
pub const RAFT_NEW: &str = "new";
/// [`RAFT_STATE_ENV`] for any other member.
pub const RAFT_EXISTING: &str = "existing";
/// The longest cluster id the issuer takes.
pub const MAX_CLUSTER_ID: usize = 63;

/// Whether `id` can name the Raft group in a certificate's URI: 1 to 63
/// letters, digits, `-`, `.` or `_`.
#[must_use]
pub fn valid_cluster_id(id: &str) -> bool {
    (1..=MAX_CLUSTER_ID).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// The URI SAN naming member `member` of group `cluster`.
#[must_use]
pub fn raft_member_uri(cluster: &str, member: u64) -> String {
    format!("{RAFT_MEMBER_URI_PREFIX}{cluster}:{member}")
}

/// One peer as [`RAFT_PEERS_ENV`] lists it: `<number>=<address>:9444`,
/// an IPv6 address in brackets.
#[must_use]
pub fn raft_peer(member: u64, address: IpAddr) -> String {
    match address {
        IpAddr::V4(a) => format!("{member}={a}:{RAFT_PORT}"),
        IpAddr::V6(a) => format!("{member}=[{a}]:{RAFT_PORT}"),
    }
}

/// `address:port` as Felix reads a socket address, an IPv6 address in
/// brackets: the one spelling of [`NODE_ADVERTISE_ENV`] and
/// [`CLIENT_ADVERTISE_ENV`].
#[must_use]
pub fn socket_address(address: IpAddr, port: u16) -> String {
    SocketAddr::new(address, port).to_string()
}

/// A member number as the issuer writes it: decimal, 1 or more, no
/// leading zero.
fn member_number(text: &str) -> Option<u64> {
    if text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|n| *n >= 1)
}

/// Reads [`RAFT_PEERS_ENV`] as [`raft_peer`] writes it: one or more peers,
/// numbers strictly increasing, no address twice, every port 9444.
#[must_use]
pub fn parse_raft_peers(value: &str) -> Option<Vec<(u64, IpAddr)>> {
    let mut out: Vec<(u64, IpAddr)> = Vec::new();
    for item in value.split(',') {
        let (number, rest) = item.split_once('=')?;
        let member = member_number(number)?;
        let (host, port) = rest.rsplit_once(':')?;
        if port != RAFT_PORT.to_string() {
            return None;
        }
        let address = match host.strip_prefix('[') {
            Some(v6) => IpAddr::V6(v6.strip_suffix(']')?.parse().ok()?),
            None => IpAddr::V4(host.parse().ok()?),
        };
        // Written back exactly, so there is one spelling of each list.
        if raft_peer(member, address) != item
            || out.last().is_some_and(|(n, _)| *n >= member)
            || out.iter().any(|(_, a)| *a == address)
        {
            return None;
        }
        out.push((member, address));
    }
    Some(out)
}

/// What the Raft values say about this member, for the certificate checks.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Member {
    cluster: String,
    number: u64,
    address: IpAddr,
}

static ALGS: &[&dyn SignatureVerificationAlgorithm] = &[webpki::ring::ECDSA_P256_SHA256];

/// What the answer is checked against.
#[derive(Debug)]
pub struct Expected<'a> {
    /// The root fingerprints the config pins.
    pub roots: &'a Roots,
    /// The keys the Proof proved.
    pub keys: &'a KeySet,
    /// Every name the image's services list in `join_env`.
    pub join_env: &'a [&'a str],
    /// The bytes of the join's own env lines, which share `join/env`.
    pub own_env: usize,
    /// The local clock, since the epoch.
    pub now: Duration,
}

/// The kinds a role needs (join.md, "Certificates per role").
#[must_use]
pub fn kinds_for(role: Role) -> &'static [Kind] {
    match role {
        // Core machines run no VMs, so they hold no storage peer (0029).
        Role::Core => &[
            Kind::FelixdClient,
            Kind::BrokerTls,
            Kind::BrokerInternal,
            Kind::BrokerControlPlaneClient,
            Kind::ControlPlaneApi,
            Kind::ControlPlaneRaft,
            // Credentials are kept here alone (0034).
            Kind::Credentials,
            Kind::CredentialsClient,
            Kind::FiguresClient,
            // The system programs run here alone (0019), and what they call.
            Kind::FelixdSystemClient,
            Kind::AppsClient,
        ],
        Role::Storage => &[
            Kind::FelixdClient,
            Kind::BrokerTls,
            Kind::BrokerInternal,
            Kind::BrokerControlPlaneClient,
            Kind::FiguresClient,
            // The images' bucket is reached with links from here (vm-images.md).
            Kind::LinksClient,
        ],
        // A worker keeps VM disks' copies (0029): every worker image
        // carries the storage-replicated plugin, so the role decides. The
        // tunnel joins VMs' networks, so it is between workers too, and
        // the drivers run VMs and their disks, and the VMs' DHCP is answered
        // and their consoles are handed over where they run.
        Role::Worker => &[
            Kind::FelixdClient,
            Kind::StoragePeer,
            Kind::FiguresClient,
            Kind::TunnelClient,
            Kind::VmQemuClient,
            Kind::StorageLocalClient,
            Kind::GuestDhcpClient,
            Kind::VmConsoleClient,
            Kind::StorageReplicatedClient,
            Kind::StorageBoxClient,
            Kind::VmGuestClient,
        ],
    }
}

/// The extended key usages a kind's leaf has, no more and no fewer.
#[must_use]
pub fn ekus_for(kind: Kind) -> &'static [&'static [u8]] {
    match kind {
        Kind::FelixdClient
        | Kind::BrokerControlPlaneClient
        | Kind::Credentials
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
        | Kind::VmGuestClient => &[EKU_CLIENT],
        Kind::BrokerTls | Kind::ControlPlaneApi => &[EKU_SERVER],
        Kind::BrokerInternal | Kind::ControlPlaneRaft | Kind::StoragePeer => {
            &[EKU_SERVER, EKU_CLIENT]
        }
    }
}

/// Which of the six roots a kind chains to (0008, 0029, 0034).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ca {
    /// The cluster CA.
    Cluster,
    /// The internal CA.
    Internal,
    /// The Raft CA.
    Raft,
    /// The storage CA (0029).
    Storage,
    /// The credentials CA (0034).
    Credentials,
}

/// The CA a kind's leaf chains to.
#[must_use]
pub fn ca_for(kind: Kind) -> Ca {
    match kind {
        Kind::BrokerInternal => Ca::Internal,
        Kind::ControlPlaneRaft => Ca::Raft,
        Kind::StoragePeer => Ca::Storage,
        Kind::Credentials => Ca::Credentials,
        Kind::FelixdClient
        | Kind::BrokerTls
        | Kind::BrokerControlPlaneClient
        | Kind::ControlPlaneApi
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
        | Kind::VmGuestClient => Ca::Cluster,
    }
}

/// Runs every check, in the order the module lists them.
///
/// # Errors
///
/// [`Stop::Permanent`] with [`Reason::IssuerClock`], [`Reason::Values`],
/// [`Reason::Roots`] or [`Reason::Certificates`]; never a retry.
pub fn check(issued: &Issued, expected: &Expected<'_>) -> Result<(), Stop> {
    let fail = |r| Stop::Permanent(r);
    clock::cross_check(expected.now, issued.time).map_err(|_| fail(Reason::IssuerClock))?;
    let member = check_values(issued, expected).map_err(|()| fail(Reason::Values))?;

    let cluster = check_root(&issued.cluster_root, &expected.roots.cluster, expected.now)?;
    let internal = check_root(
        &issued.internal_root,
        &expected.roots.internal,
        expected.now,
    )?;
    let raft = check_root(&issued.raft_root, &expected.roots.raft, expected.now)?;
    let storage = check_root(&issued.storage_root, &expected.roots.storage, expected.now)?;
    let credentials = check_root(
        &issued.credentials_root,
        &expected.roots.credentials,
        expected.now,
    )?;
    // The People root comes exactly when the config pins it: an issuer
    // provisioned before it sends none and makes configs without the pin,
    // and an unpinned root is never installed.
    match (&issued.people_root, &expected.roots.people) {
        (Some(der), Some(pin)) => {
            check_root(der, pin, expected.now)?;
        }
        (None, None) => {}
        _ => return Err(fail(Reason::Roots)),
    }

    let kinds: Vec<Kind> = issued.certs.iter().map(|c| c.kind).collect();
    if kinds != expected.keys.kinds() {
        return Err(fail(Reason::Certificates));
    }
    let now = UnixTime::since_unix_epoch(expected.now);
    for (cert, key) in issued.certs.iter().zip(expected.keys.keys()) {
        let anchor = match ca_for(cert.kind) {
            Ca::Cluster => &cluster,
            Ca::Internal => &internal,
            Ca::Raft => &raft,
            Ca::Storage => &storage,
            Ca::Credentials => &credentials,
        };
        check_leaf(cert, &key.spki(), anchor, now).map_err(|()| fail(Reason::Certificates))?;
        if let Some(m) = &member {
            check_member_names(cert, m).map_err(|()| fail(Reason::Certificates))?;
        }
    }
    Ok(())
}

/// With the Raft values: the Raft certificate names exactly this member,
/// and it and the API certificate carry this member's address.
fn check_member_names(cert: &wire::IssuedCert, member: &Member) -> Result<(), ()> {
    if !matches!(cert.kind, Kind::ControlPlaneRaft | Kind::ControlPlaneApi) {
        return Ok(());
    }
    let leaf = der::parse(&cert.leaf).map_err(|_| ())?;
    let names = der::sans(&leaf).map_err(|_| ())?;
    if !names.contains(&San::Ip(member.address)) {
        return Err(());
    }
    if cert.kind == Kind::ControlPlaneRaft {
        let uri = raft_member_uri(&member.cluster, member.number);
        let members: Vec<&[u8]> = names
            .iter()
            .filter_map(|n| match n {
                San::Uri(u) if u.starts_with(RAFT_MEMBER_URI_PREFIX.as_bytes()) => Some(*u),
                _ => None,
            })
            .collect();
        if members != [uri.as_bytes()] {
            return Err(());
        }
    }
    Ok(())
}

/// The Raft values, which come all together on a core machine or not at
/// all (an issuer from before formation.md); the seed with `new` only.
fn check_raft(issued: &Issued) -> Result<Option<Member>, ()> {
    let get = |name: &str| {
        issued
            .env
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    let values = (
        get(RAFT_NODE_ID_ENV),
        get(RAFT_PEERS_ENV),
        get(RAFT_STATE_ENV),
    );
    let (number, peers, state) = match values {
        (None, None, None) => {
            return if issued.seed.is_none() {
                Ok(None)
            } else {
                Err(())
            };
        }
        (Some(n), Some(p), Some(s)) if issued.role == Role::Core => (n, p, s),
        _ => return Err(()),
    };
    let number = member_number(number).ok_or(())?;
    let peers = parse_raft_peers(peers).ok_or(())?;
    let (_, address) = peers.iter().find(|(n, _)| *n == number).ok_or(())?;
    let founding = match state {
        RAFT_NEW => true,
        RAFT_EXISTING => false,
        _ => return Err(()),
    };
    if founding != issued.seed.is_some() {
        return Err(());
    }
    let cluster = get(RAFT_CLUSTER_ID_ENV)
        .filter(|c| valid_cluster_id(c))
        .ok_or(())?;
    Ok(Some(Member {
        cluster: cluster.to_owned(),
        number,
        address: *address,
    }))
}

fn check_values(issued: &Issued, expected: &Expected<'_>) -> Result<Option<Member>, ()> {
    if !wire::valid_node_id(&issued.node_id) {
        return Err(());
    }
    if kinds_for(issued.role) != expected.keys.kinds() {
        return Err(());
    }
    let mut size = expected.own_env;
    let mut node_id = None;
    let mut felixd_claims = false;
    for (name, value) in &issued.env {
        if !wire::valid_env_name(name)
            || !wire::valid_env_value(value)
            || !expected.join_env.contains(&name.as_str())
            || JOIN_OWN_ENV.contains(&name.as_str())
            || name.starts_with("LD_")
            || name == "GLIBC_TUNABLES"
        {
            return Err(());
        }
        if name == NODE_ID_ENV {
            node_id = Some(value);
        }
        if name == FELIXD_CLAIMS_ENV {
            if issued.role != Role::Core || !valid_felixd_claims(value) {
                return Err(());
            }
            felixd_claims = true;
        }
        if name == BOOTSTRAP_LISTENER_ENV && !valid_bootstrap_listener(value) {
            return Err(());
        }
        // The broker's node id, where there is a broker.
        if name == BROKER_NODE_ID_ENV
            && (value != &issued.node_id || !kinds_for(issued.role).contains(&Kind::BrokerTls))
        {
            return Err(());
        }
        // NAME=value and a newline.
        size = size
            .checked_add(name.len())
            .and_then(|s| s.checked_add(value.len()))
            .and_then(|s| s.checked_add(2))
            .ok_or(())?;
    }
    if issued
        .env
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.0 >= b.0))
    {
        return Err(());
    }
    if size > ENV_FILE_MAX
        || node_id != Some(&issued.node_id)
        || (issued.role == Role::Core
            && expected.join_env.contains(&FELIXD_CLAIMS_ENV)
            && !felixd_claims)
    {
        return Err(());
    }
    if issued.seed.as_deref().is_some_and(|s| !wire::valid_seed(s)) {
        return Err(());
    }
    // The lease keys come with a broker and only with one.
    if issued.lease_keys.is_some() != kinds_for(issued.role).contains(&Kind::BrokerTls) {
        return Err(());
    }
    let member = check_raft(issued)?;
    let node = check_advertised(issued)?;
    // A Raft member's broker is at the address its peers know it by.
    if let (Some(m), Some(at)) = (&member, node)
        && m.address != at
    {
        return Err(());
    }
    Ok(member)
}

/// The broker's advertised addresses (formation.md, "A broker's own
/// address"): the peer address only where the role runs a broker, at
/// [`BROKER_INTERNAL_PORT`]; the client address only on a storage machine,
/// beside the peer address and at the same IP address. Each must be one a
/// connection can go to, spelled as the issuer writes it. Returns the
/// peer address's IP address, if the answer gives one.
fn check_advertised(issued: &Issued) -> Result<Option<IpAddr>, ()> {
    let get = |name: &str| {
        issued
            .env
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_bytes())
    };
    let node = match get(NODE_ADVERTISE_ENV) {
        None => None,
        Some(value) => {
            let at = config::parse_address(value).ok_or(())?;
            if at.port() != BROKER_INTERNAL_PORT
                || !kinds_for(issued.role).contains(&Kind::BrokerInternal)
            {
                return Err(());
            }
            Some(at.ip())
        }
    };
    if let Some(value) = get(CLIENT_ADVERTISE_ENV) {
        let at = config::parse_address(value).ok_or(())?;
        if issued.role != Role::Storage || node != Some(at.ip()) {
            return Err(());
        }
    }
    Ok(node)
}

/// A root that passed: its DER, kept for webpki to anchor on.
pub(crate) struct Anchor<'a> {
    der: CertificateDer<'a>,
}

fn check_root<'a>(der_bytes: &'a [u8], pin: &[u8; 32], now: Duration) -> Result<Anchor<'a>, Stop> {
    let fail = Stop::Permanent(Reason::Roots);
    let cert = der::parse(der_bytes).map_err(|_| fail)?;
    let fingerprint: [u8; 32] = Sha256::digest(cert.spki).into();
    // Not secret: the fingerprints are in the config and the roots are public.
    if &fingerprint != pin {
        return Err(fail);
    }
    if !self_signed_p256_ca(&cert) || !valid_at(&cert, now) {
        return Err(fail);
    }
    let der = CertificateDer::from(der_bytes);
    // webpki must read it too, or the chain checks would fail later anyway.
    webpki::anchor_from_trusted_cert(&der).map_err(|_| fail)?;
    Ok(Anchor { der })
}

pub(crate) fn self_signed_p256_ca(cert: &Cert<'_>) -> bool {
    let Some(point) = p256_point(cert.spki) else {
        return false;
    };
    cert.ca == Some(true)
        && cert.issuer == cert.subject
        && cert.signature_alg == ECDSA_WITH_SHA256
        && UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(cert.tbs, cert.signature)
            .is_ok()
}

pub(crate) fn p256_point(spki: &[u8]) -> Option<&[u8]> {
    if spki.len() != SPKI_LEN {
        return None;
    }
    spki.strip_prefix(&SPKI_PREFIX)
}

pub(crate) fn valid_at(cert: &Cert<'_>, now: Duration) -> bool {
    let now = now.as_secs();
    cert.not_before <= now && now <= cert.not_after
}

/// A root already installed on the machine, as an anchor: a self-signed
/// P-256 CA that webpki reads. No pin: it is the machine's own trust.
pub(crate) fn installed_anchor(der_bytes: &[u8]) -> Option<Anchor<'_>> {
    let cert = der::parse(der_bytes).ok()?;
    if !self_signed_p256_ca(&cert) {
        return None;
    }
    let der = CertificateDer::from(der_bytes);
    webpki::anchor_from_trusted_cert(&der).ok()?;
    Some(Anchor { der })
}

pub(crate) fn check_leaf(
    cert: &wire::IssuedCert,
    spki: &[u8; SPKI_LEN],
    anchor: &Anchor<'_>,
    now: UnixTime,
) -> Result<(), ()> {
    let leaf = der::parse(&cert.leaf).map_err(|_| ())?;
    if leaf.spki != spki.as_slice() || leaf.ca == Some(true) {
        return Err(());
    }
    if leaf.ekus.as_deref() != Some(ekus_for(cert.kind)) {
        return Err(());
    }
    let lifetime = leaf.not_after.checked_sub(leaf.not_before).ok_or(())?;
    if lifetime > MAX_LEAF_LIFETIME {
        return Err(());
    }
    let anchors = [webpki::anchor_from_trusted_cert(&anchor.der).map_err(|_| ())?];
    let leaf_der = CertificateDer::from(cert.leaf.as_slice());
    let ee = EndEntityCert::try_from(&leaf_der).map_err(|_| ())?;
    let intermediates = [CertificateDer::from(cert.intermediate.as_slice())];
    let through_intermediate = |path: &VerifiedPath<'_>| {
        if path.intermediate_certificates().count() == 1 {
            Ok(())
        } else {
            Err(webpki::Error::UnknownIssuer)
        }
    };
    // Our own check above already holds the leaf to exactly its kind's
    // EKUs. webpki applies the usage to every certificate on the path, so
    // `required` would refuse CAs that carry no EKU at all: required if
    // present is what rustls itself passes, and still refuses an
    // intermediate restricted to other purposes.
    for &eku in ekus_for(cert.kind) {
        ee.verify_for_usage(
            ALGS,
            &anchors,
            &intermediates,
            now,
            KeyUsage::required_if_present(eku),
            None,
            Some(&through_intermediate),
        )
        .map_err(|_| ())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
