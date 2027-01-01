//! The controller over records: what it reads from admission and from
//! vm-placement, and what it writes for the VM side, the responders and the
//! people who asked (guest-leases.md, "Interfaces").
//!
//! [`alloc`](crate::alloc) decides. Here is only which record is what, so the
//! felixd workload around it (`system/controllers`) has nothing to decide
//! either.

use std::collections::BTreeMap;
use std::fmt;

use nl_quota::{Quotas, Used, What};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::alloc::{
    Cause, Input, Ipam, MAX_NETWORKS, NetworkRefusal, NetworkRequest, NicAsk, Outcome, Record,
    Refusal,
};
use crate::probe::ProbeState;
pub use crate::probe::{HEARD, PROBES};
use crate::{Kind, Network, Range, body};

/// Admission's decisions.
pub const DECISIONS: &str = "wl.admission.out";
/// What vm-placement writes for other workloads.
pub const PLACEMENT: &str = "wl.vm-placement.out";
/// What vm-ha writes: a VM's port to move to another machine, `port/<vm>`.
pub const HA: &str = "wl.vm-ha.out";

/// The key of a VM's NICs on [`PLACEMENT`].
pub const NICS: &str = "nics/";
/// The key there of how far an app's copy is, before its name.
const COPY: &str = "copy/";

/// The largest record read. A network's body and four NICs are far below it.
const MAX_RECORD: usize = 64 * 1024;

/// What the workload is told about its cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The lease time that the responders give, which init's firewall has too
    /// (guest-network.md).
    pub lease_ms: u64,
    /// The ranges set aside for guests on the machines' own network, which the
    /// firewall of every machine has too (`[lan]`). None is no LAN.
    pub lan: Vec<Range>,
}

impl Settings {
    /// `lease-seconds`, which has to be given, and `lan-guests`.
    pub fn read<'a>(set: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Self, String> {
        let mut lease_ms = None;
        let mut lan = Vec::new();
        for (name, value) in set {
            match name {
                "lease-seconds" => {
                    let seconds: u64 = value
                        .parse()
                        .ok()
                        .filter(|s| (60..=86_400).contains(s))
                        .ok_or("lease-seconds is not 60 to 86400")?;
                    lease_ms = Some(seconds.saturating_mul(1000));
                }
                "lan-guests" => {
                    let ranges: Option<Vec<Range>> = value.split(',').map(Range::read).collect();
                    lan = ranges.ok_or("lan-guests is not a list such as 192.168.1.192/26")?;
                }
                _ => return Err(format!("no setting is called {name}")),
            }
        }
        Ok(Self {
            lease_ms: lease_ms.ok_or("lease-seconds is not set")?,
            lan,
        })
    }

    /// A pin that a guest port still holds is gone after one lease time, and
    /// this is twice it.
    fn quarantine_ms(&self) -> u64 {
        self.lease_ms.saturating_mul(2)
    }
}

/// Where a record goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To {
    /// The default output, which other workloads can read and felixd keeps as
    /// a view: the latest record of each key.
    Out,
    /// The answer to each request, for who asked.
    Answers,
}

/// A record to write. Without a value its key is taken out of the view.
#[derive(Debug, Clone, PartialEq)]
pub struct Written {
    pub to: To,
    pub key: String,
    pub value: Option<Value>,
}

/// Why a record isn't taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTaken {
    /// It is passed over, and the log says why.
    Unreadable(&'static str),
    /// The workload's spec has an input that the controller doesn't know.
    Input(String),
}

/// One record that is read.
#[derive(Debug, Clone, Copy)]
pub struct Read<'a> {
    pub stream: &'a str,
    pub offset: u64,
    /// When it was appended.
    pub at_ms: u64,
    pub key: &'a [u8],
    pub payload: &'a [u8],
}

/// The controller's state, as a snapshot has it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Controller {
    ipam: Ipam,
    /// Whose each network is: who asked for it. A VM and its volumes are counted
    /// by vm-placement, and networks here (volumes-and-networks.md, "Who may do
    /// what").
    owners: BTreeMap<String, String>,
    used: BTreeMap<String, Used>,
    quotas: Quotas,
    copies: Copies,
    /// Correlated inter-compute VLAN reachability probes (`heard/<network>`).
    #[serde(default)]
    probes: ProbeState,
}

/// The networks of apps' copies, which go when their copy is over. The requests
/// for them come on one stream and the end of the copy on another, so the end can
/// be read first, of a copy that `vm-placement` refused.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Copies {
    /// The request that each network of a copy is of.
    networks: BTreeMap<String, u64>,
    /// The last request of each name whose copy is over, until a later request
    /// than that was decided.
    over: BTreeMap<String, u64>,
}

/// One network, as it counts for its owner.
const ONE: Used = Used {
    vms: 0,
    vcpus: 0,
    memory_mib: 0,
    volumes: 0,
    volumes_gib: 0,
    networks: 1,
};

impl Default for Controller {
    fn default() -> Self {
        // Each step sets what the settings say.
        Self {
            ipam: Ipam::new(0),
            owners: BTreeMap::new(),
            used: BTreeMap::new(),
            quotas: Quotas::default(),
            copies: Copies::default(),
            probes: ProbeState::default(),
        }
    }
}

#[derive(Deserialize)]
struct Decision {
    format: u32,
    request: u64,
    outcome: String,
    #[serde(rename = "type")]
    kind: Option<String>,
    key: Option<String>,
    requester: Option<String>,
    #[serde(default)]
    body: Value,
}

/// How far a copy is. There are more fields, and they are for others.
#[derive(Deserialize)]
struct CopyWire {
    format: u32,
    request: u64,
    state: String,
}

/// A VM's NICs. A field this build doesn't know may be one that changes what
/// it should do, so it isn't passed over.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NicsWire {
    format: u32,
    nics: Vec<NicWire>,
    #[serde(default)]
    copy: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NicWire {
    nic: u8,
    mac: String,
    network: String,
    #[serde(default)]
    address: Option<std::net::Ipv4Addr>,
}

impl Controller {
    /// The controller itself, for `undo` and for tests.
    pub fn ipam(&self) -> &Ipam {
        &self.ipam
    }

    /// Takes one record, and gives what it causes, in order.
    pub fn step(&mut self, settings: &Settings, read: Read) -> Result<Vec<Written>, NotTaken> {
        self.ipam.set_quarantine(settings.quarantine_ms());
        self.ipam.set_lan(&settings.lan);
        if read.payload.len() > MAX_RECORD {
            return Err(NotTaken::Unreadable("it is over 64 KiB"));
        }
        match read.stream {
            DECISIONS => self.decided(read),
            PLACEMENT => self.placed(read),
            HA => moved(read),
            PROBES => self.probes.record(read, self.ipam.networks()),
            other => Err(NotTaken::Input(other.to_owned())),
        }
    }

    /// A decision of admission's. Only an accepted request about a network is
    /// for this controller.
    fn decided(&mut self, read: Read) -> Result<Vec<Written>, NotTaken> {
        let decision: Decision = serde_json::from_slice(read.payload)
            .ok()
            .filter(|d: &Decision| d.format == 1)
            .ok_or(NotTaken::Unreadable("it isn't a decision"))?;
        // Admission decides in order, so nothing more of that copy comes.
        self.copies.over.retain(|_, of| *of >= decision.request);
        if decision.outcome != "granted" {
            return Ok(Vec::new());
        }
        let ask = match decision.kind.as_deref() {
            Some("ninelives:network/create@1") => {
                body::create(&decision.body).map(|(kind, ask)| NetworkRequest::Create(kind, ask))
            }
            Some("ninelives:network/change@1") => {
                body::change(&decision.body).map(NetworkRequest::Change)
            }
            // Only as a part of an app's copy, which admission asks for.
            Some("ninelives:network/copy@1") => {
                body::copy(&decision.body).map(|(of, copy)| NetworkRequest::Copy { of, copy })
            }
            Some("ninelives:network/delete@1") => Ok(NetworkRequest::Delete),
            Some(kind) => {
                // vm-placement writes the record of a quota.
                let key = decision.key.as_deref().unwrap_or_default();
                self.quotas.take(kind, key, &decision.body);
                return Ok(Vec::new());
            }
            None => return Ok(Vec::new()),
        };
        let name = decision
            .key
            .ok_or(NotTaken::Unreadable("a request without a key"))?;
        let answer = |outcome: &str, why: Option<(&str, String)>| {
            let mut said = Map::new();
            said.insert("format".to_owned(), 1.into());
            said.insert("request".to_owned(), decision.request.into());
            said.insert("network".to_owned(), name.as_str().into());
            said.insert("outcome".to_owned(), outcome.into());
            if let Some((word, reason)) = why {
                said.insert("word".to_owned(), word.into());
                said.insert("reason".to_owned(), reason.into());
            }
            Written {
                to: To::Answers,
                key: read.offset.to_string(),
                value: Some(said.into()),
            }
        };
        let ask = match ask {
            Ok(ask) => ask,
            // Admission reads bodies the same way, so this is for one that
            // didn't. Nothing later could make it read.
            Err(no) => return Ok(vec![answer("refused", Some(("body", no.to_string())))]),
        };
        let by = decision
            .requester
            .ok_or(NotTaken::Unreadable("a request without who asked"))?;
        let makes = matches!(
            ask,
            NetworkRequest::Create(..) | NetworkRequest::Copy { .. }
        );
        // One that is there already is refused for that.
        if makes && !self.owners.contains_key(&name) {
            let used = self.used.get(&by).copied().unwrap_or_default();
            let quota = self.quotas.of(&by);
            if let Err(over) = quota.allows(&used, &Used::default(), &ONE) {
                let why = ("over_quota", over.to_string());
                return Ok(vec![answer("refused", Some(why))]);
            }
        }
        let of_copy = match &ask {
            NetworkRequest::Copy { copy, .. } => {
                let over = self.copies.over.get(copy);
                if over.is_some_and(|over| *over >= decision.request) {
                    let why = "the copy it is for is over".to_owned();
                    return Ok(vec![answer("refused", Some(("over", why)))]);
                }
                true
            }
            _ => false,
        };
        let input = Input::Request {
            name: name.clone(),
            ask,
        };
        let done = self.ipam.step(&record(read, input));
        for o in &done {
            match o {
                Outcome::NetworkEntry {
                    network: Some(_), ..
                } if of_copy => {
                    self.copies.networks.insert(name.clone(), decision.request);
                }
                Outcome::NetworkEntry { network: None, .. } => {
                    self.copies.networks.remove(&name);
                }
                _ => {}
            }
        }
        let counted = self.count(&done, by);
        let heard = self.probes.sync(self.ipam.networks());
        let first = done.iter().find_map(|o| match o {
            Outcome::NetworkEntry { network, .. } => Some(match network {
                Some(_) => answer("written", None),
                None => answer("deleted", None),
            }),
            Outcome::NetworkRefused { reason, .. } => {
                Some(answer("refused", Some((reason.word(), reason.to_string()))))
            }
            _ => None,
        });
        let written = first.into_iter().chain(Self::written(done));
        Ok(written.chain(counted).chain(heard).collect())
    }

    /// Counts the networks that are there or gone since a request of `by`, and
    /// writes how many their owner has.
    fn count(&mut self, done: &[Outcome], by: String) -> Option<Written> {
        let (name, there) = done.iter().find_map(|o| match o {
            Outcome::NetworkEntry { name, network, .. } => Some((name, network.is_some())),
            _ => None,
        })?;
        let owner = if !there {
            self.owners.remove(name)?
        } else if self.owners.contains_key(name) {
            return None;
        } else {
            self.owners.insert(name.clone(), by.clone());
            by
        };
        let had = self.used.remove(&owner).unwrap_or_default();
        let has = if there {
            had.plus(&ONE)
        } else {
            had.minus(&ONE)
        };
        let used = (!has.is_none()).then(|| has.record(&[What::Networks]));
        let key = format!("used/{owner}");
        if used.is_some() {
            self.used.insert(owner, has);
        }
        Some(kept(key, used))
    }

    /// Deletes the networks of the copy `copy` once it is over.
    fn copy(&mut self, copy: &str, read: Read) -> Result<Vec<Written>, NotTaken> {
        let wire: CopyWire = serde_json::from_slice(read.payload)
            .ok()
            .filter(|w: &CopyWire| w.format == 1)
            .ok_or(NotTaken::Unreadable("it doesn't say how far a copy is"))?;
        if wire.state != "over" {
            return Ok(Vec::new());
        }
        self.copies.over.insert(copy.to_owned(), wire.request);
        let is_its = |name: &String| {
            let network = self.ipam.network(name);
            network.is_some_and(|n| n.copy.as_deref() == Some(copy))
        };
        let its = self.copies.networks.iter();
        let its = its.filter(|(name, of)| **of <= wire.request && is_its(name));
        let its: Vec<String> = its.map(|(name, _)| name.clone()).collect();
        let mut out = Vec::new();
        for name in its {
            let ask = NetworkRequest::Delete;
            let input = Input::Request {
                name: name.clone(),
                ask,
            };
            let done = self.ipam.step(&record(read, input));
            self.copies.networks.remove(&name);
            // Whose it was is known by its name.
            let counted = self.count(&done, String::new());
            out.extend(Self::written(done));
            out.extend(counted);
        }
        Ok(out)
    }

    /// What vm-placement writes: a VM's NICs, under `nics/<vm>`, and how far an
    /// app's copy is, under `copy/<name>`. Where a VM is (`vm/<name>`) is for
    /// others.
    fn placed(&mut self, read: Read) -> Result<Vec<Written>, NotTaken> {
        let key = std::str::from_utf8(read.key).map_err(|_| NotTaken::Unreadable("its key"))?;
        if let Some(copy) = key.strip_prefix(COPY) {
            return self.copy(copy, read);
        }
        let Some(vm) = key.strip_prefix(NICS) else {
            return Ok(Vec::new());
        };
        // It is a part of the lease's key.
        if vm.is_empty() || vm.contains('/') {
            return Err(NotTaken::Unreadable("its key isn't a VM's"));
        }
        let (nics, copy) = match read.payload {
            [] => (None, None),
            bytes => {
                let wire: NicsWire = serde_json::from_slice(bytes)
                    .ok()
                    .filter(|w: &NicsWire| w.format == 1)
                    .ok_or(NotTaken::Unreadable("it isn't a VM's NICs"))?;
                let nics: Option<Vec<NicAsk>> = wire.nics.into_iter().map(nic).collect();
                let nics = nics.ok_or(NotTaken::Unreadable("a NIC's MAC address"))?;
                (Some(nics), wire.copy)
            }
        };
        let before = self.ipam.nics(vm);
        let input = Input::Vm {
            vm: vm.to_owned(),
            nics,
            copy,
        };
        let done = self.ipam.step(&record(read, input));
        let mut out = Self::written(done);
        // A NIC that waited and is gone had no lease to release. Its refusal
        // would stay in the view.
        let now = self.ipam.nics(vm);
        for gone in before.into_iter().filter(|nic| !now.contains(nic)) {
            let key = lease_key(vm, gone);
            if !out.iter().any(|w| w.key == key) {
                out.push(kept(key, None));
            }
        }
        Ok(out)
    }

    fn written(done: Vec<Outcome>) -> Vec<Written> {
        let mut out: Vec<Written> = Vec::with_capacity(done.len());
        // The keys whose old lease went in this step: a few, of one VM.
        let mut released: Vec<String> = Vec::new();
        for o in done {
            let (key, value) = match o {
                Outcome::NetworkEntry {
                    name,
                    network,
                    cause,
                } => (
                    format!("network/{name}"),
                    network.map(|n| network_value(&n, &cause)),
                ),
                Outcome::NetworkRefused { .. } => continue,
                Outcome::Leased {
                    vm,
                    nic,
                    network,
                    mac,
                    address,
                    cause,
                } => {
                    let value = json!({
                        "format": 1, "network": network, "mac": mac_text(mac),
                        "address": address, "cause": cause_value(&cause),
                    });
                    (lease_key(&vm, nic), Some(value))
                }
                Outcome::Refused {
                    vm,
                    nic,
                    network,
                    reason,
                    cause,
                } => {
                    let value = json!({
                        "format": 1, "network": network,
                        "refused": {"word": reason.word(), "reason": reason.to_string()},
                        "cause": cause_value(&cause),
                    });
                    (lease_key(&vm, nic), Some(value))
                }
                Outcome::Released { vm, nic, .. } => {
                    let key = lease_key(&vm, nic);
                    released.push(key.clone());
                    (key, None)
                }
                Outcome::Vacant { vm, nic } => (lease_key(&vm, nic), None),
            };
            // What a NIC gets in the step that takes its old lease is all that
            // the view needs.
            if value.is_some() && released.contains(&key) {
                released.retain(|k| *k != key);
                out.retain(|w| w.key != key);
            }
            out.push(kept(key, value));
        }
        out
    }

    /// The state for a person: how much of each thing there is.
    pub fn inspect(&self) -> Value {
        let [networks, leases, quarantined, waiting] = self.ipam.counts();
        json!({"format": 1, "networks": networks, "leases": leases,
            "quarantined": quarantined, "waiting": waiting})
    }
}

fn record(read: Read, input: Input) -> Record {
    Record {
        at_ms: read.at_ms,
        cause: Cause {
            stream: read.stream.to_owned(),
            offset: read.offset,
        },
        input,
    }
}

#[derive(Deserialize)]
struct PortWire {
    format: u32,
    to: String,
}

/// vm-ha's move of a VM's port to the machine it restarts the VM on
/// (vm-ha.md): the port is said to be there, `port/<vm>` `{"format": 1,
/// "machine"}`, which vm-ha waits for before the VM's new start. Its leases
/// stay: they are the VM's, not a machine's, and the responder of the
/// machine that vm-placement then lists the VM on serves them
/// (guest-leases.md). Taken out once vm-ha takes its own out.
fn moved(read: Read) -> Result<Vec<Written>, NotTaken> {
    let key = std::str::from_utf8(read.key).map_err(|_| NotTaken::Unreadable("its key"))?;
    let Some(vm) = key.strip_prefix("port/") else {
        return Ok(Vec::new());
    };
    if vm.is_empty() || vm.contains('/') {
        return Err(NotTaken::Unreadable("its key isn't a VM's"));
    }
    let value = match read.payload {
        [] => None,
        bytes => {
            let wire = serde_json::from_slice(bytes)
                .ok()
                .filter(|p: &PortWire| p.format == 1 && !p.to.is_empty())
                .ok_or(NotTaken::Unreadable("it isn't a port's move"))?;
            Some(json!({"format": 1, "machine": wire.to}))
        }
    };
    Ok(vec![kept(key.to_owned(), value)])
}

fn kept(key: String, value: Option<Value>) -> Written {
    Written {
        to: To::Out,
        key,
        value,
    }
}

/// The key of a NIC's lease, or of why it has none.
pub fn lease_key(vm: &str, nic: u8) -> String {
    format!("lease/{vm}/{nic}")
}

fn cause_value(cause: &Cause) -> Value {
    json!({"stream": cause.stream, "offset": cause.offset})
}

fn network_value(n: &Network, cause: &Cause) -> Value {
    let mut value = json!({
        "format": 1,
        "kind": match n.kind { Kind::Private => "private", Kind::Lan => "lan" },
        "vlan": n.vlan,
        "subnet": format!("{}/{}", n.subnet, n.prefix),
        "gateway": n.gateway,
        "dns": n.dns,
        "pool": [n.pool.0, n.pool.1],
        "responder": n.responder,
        "cause": cause_value(cause),
    });
    if let (Some(copy), Some(fields)) = (&n.copy, value.as_object_mut()) {
        fields.insert("copy".to_owned(), copy.as_str().into());
    }
    value
}

fn mac_text(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

/// One spelling, the one [`mac_text`] writes.
fn mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.split(':');
    for byte in &mut out {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    (mac_text(out) == text).then_some(out)
}

fn nic(wire: NicWire) -> Option<NicAsk> {
    Some(NicAsk {
        nic: wire.nic,
        mac: mac(&wire.mac)?,
        network: wire.network,
        address: wire.address,
    })
}

impl NetworkRefusal {
    /// What a program compares.
    pub fn word(&self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Check(_) => "body",
            Self::Exists => "exists",
            Self::LanVlan => "lan_vlan",
            Self::VlanTaken { .. } => "vlan_taken",
            Self::NoTunnel => "no_tunnel",
            Self::Full => "too_many_networks",
            Self::NotCopied => "not_copied",
            Self::IsCopy => "is_copy",
            Self::Overlap { .. } => "overlap",
            Self::NoLan => "no_lan",
            Self::LanRange { .. } => "lan_range",
            Self::LanTaken { .. } => "lan_taken",
            Self::InUse { .. } => "in_use",
            Self::NoNetwork => "no_network",
            Self::HasVlan => "has_vlan",
        }
    }
}

impl fmt::Display for NetworkRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name => f.write_str(
                "a network's name is 1 to 32 of a-z, 0-9 and -, with no - at either end",
            ),
            Self::Check(e) => body::BodyError::Network(*e).fmt(f),
            Self::Exists => f.write_str("a network of that name exists"),
            Self::LanVlan => f.write_str("a network of kind lan has no vlan"),
            Self::VlanTaken { network } => write!(f, "{network} has that VLAN"),
            Self::NoTunnel => f.write_str("no number for a tunnel is free"),
            Self::Full => write!(f, "the cluster has {MAX_NETWORKS} networks already"),
            Self::NotCopied => f.write_str("only an app's own private network is copied"),
            Self::IsCopy => f.write_str("it is the network of an app's copy, which isn't changed"),
            Self::Overlap { network } => write!(f, "its range overlaps {network}'s"),
            Self::NoLan => f.write_str(
                "this cluster's machines take no guests on their own network: no range is set aside for them",
            ),
            Self::LanRange { ranges } => {
                f.write_str("pool isn't in the range set aside for guests")?;
                for (i, range) in ranges.iter().enumerate() {
                    write!(f, "{}{range}", if i == 0 { ", " } else { " or " })?;
                }
                Ok(())
            }
            Self::LanTaken { network } => write!(f, "the cluster has a LAN already, {network}"),
            Self::InUse { vm, nic } => write!(f, "card {nic} of {vm} is on it"),
            Self::NoNetwork => f.write_str("no such network"),
            Self::HasVlan => f.write_str(
                "it has a VLAN now, and goes through the tunnel again only if it is deleted and made anew",
            ),
        }
    }
}

impl Refusal {
    /// What a program compares.
    pub fn word(&self) -> &'static str {
        match self {
            Self::NoNetwork => "no_network",
            Self::NotInSubnet => "not_in_subnet",
            Self::NotInPool => "not_in_pool",
            Self::Infrastructure => "infrastructure",
            Self::Taken { .. } => "taken",
            Self::Quarantined => "quarantined",
            Self::MacTaken { .. } => "mac_taken",
            Self::PoolFull => "pool_full",
            Self::OtherCopy => "other_copy",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoNetwork => f.write_str("there is no such network"),
            Self::NotInSubnet => f.write_str("the address isn't in the network's range"),
            Self::NotInPool => {
                f.write_str("the address isn't in the pool, and on the LAN it has to be")
            }
            Self::Infrastructure => {
                f.write_str("the address is the gateway's or NineLives' own on this network")
            }
            Self::Taken { vm, nic } => write!(f, "card {nic} of {vm} has the address"),
            Self::Quarantined => {
                f.write_str("the address was another card's a moment ago, and isn't free yet")
            }
            Self::MacTaken { vm, nic } => write!(f, "card {nic} of {vm} has the MAC address"),
            Self::PoolFull => f.write_str("the network has no free address"),
            Self::OtherCopy => {
                f.write_str("a card of an app's copy and one that isn't can't share a network")
            }
        }
    }
}

#[cfg(test)]
mod tests;
