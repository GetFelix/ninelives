//! The controller over records: what it reads from admission, from ipam and
//! from the drivers, and what it writes for them, for other workloads and for
//! the people who asked (vm-placement.md, "Inputs" and "Outputs").
//!
//! [`placement`](crate::placement) decides. Here is only which record is what,
//! and whether a driver's event is from the machine it speaks for, so the
//! felixd workload around it (`system/controllers`) has nothing to decide
//! either.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

use nl_vm_qemu::Board;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use crate::body::vm_name_ok;
use crate::pick::Machine;
use crate::placement::{
    Action, Answer, COUNTED, Cause, Copied, FORGET, Image, Input, NetAddr, NicOut, Of, Outcome,
    Output, Placement, record, where_key,
};
use crate::read::{self, Facts};

/// Admission's decisions.
pub const DECISIONS: &str = "wl.admission.out";
/// What ipam writes for other workloads: the networks and their VLANs.
pub const NETWORKS: &str = "wl.ipam.out";
/// The drivers' events, and whose they are. The stream is every machine's,
/// since a controller's inputs can't grow when a machine joins.
pub const OBSERVED: [(&str, &str); 3] = [
    ("obs.vm-qemu", "vm-qemu"),
    ("obs.storage-local", "storage-local"),
    ("obs.storage-box", "storage-box"),
];

/// What the image library writes for other workloads.
pub const IMAGES: &str = "wl.images.out";
/// volume-copies' output: each volume of two copies, `volume/<id>`.
pub const COPIES: &str = "wl.volume-copies.out";
/// vm-ha's output: a VM started on another machine, `moved/<vm>`.
pub const HA: &str = "wl.vm-ha.out";
/// The key of an image on [`IMAGES`]. Its entry, `entry/`, is for the machines.
const IMAGE: &str = "image/";

/// The key of a network on [`NETWORKS`].
const NETWORK: &str = "network/";

/// The largest record read. A VM's description is far below it.
const MAX_RECORD: usize = 64 * 1024;

/// What the workload is told about its cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The name of the cluster's issuer, as its assertions have it. It is a part
    /// of the principal of each machine's drivers.
    pub issuer: String,
    /// `live_snapshots`: a volume's snapshot is taken while its VM runs, with
    /// the VM standing still for it (0033). Off until it is measured on real
    /// disks (docs/experiments/live-snapshots).
    pub live_snapshots: bool,
}

impl Settings {
    /// `issuer`, which has to be given.
    pub fn read<'a>(set: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Self, String> {
        let mut issuer = None;
        let mut live_snapshots = false;
        for (name, value) in set {
            match name {
                "issuer" if value.is_empty() => return Err("issuer is empty".to_owned()),
                "issuer" => issuer = Some(value.to_owned()),
                "live_snapshots" => {
                    live_snapshots = match value {
                        "true" => true,
                        "false" => false,
                        _ => return Err("live_snapshots is true or false".to_owned()),
                    }
                }
                _ => return Err(format!("no setting is called {name}")),
            }
        }
        Ok(Self {
            issuer: issuer.ok_or("issuer is not set")?,
            live_snapshots,
        })
    }
}

/// Where a record goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To {
    /// What the drivers do, which felixd keeps as the workload's view.
    Desired,
    /// The default output, the one that other workloads can read.
    Out,
    /// The answer to each request, for who asked.
    Answers,
}

/// A record to write. Without a value its key is taken out of the view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub to: To,
    pub key: String,
    pub value: Option<Vec<u8>>,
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
    pub key: &'a [u8],
    pub payload: &'a [u8],
    /// The principal that the broker took the record from.
    pub publisher: Option<&'a str>,
    /// When the broker appended it, in milliseconds.
    pub at_ms: u64,
}

/// A plugin's driver on a machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Driver {
    /// Who it is to the broker. Only their events count for this machine.
    principal: String,
    /// The epoch of its claim on the machine.
    epoch: u64,
    /// When it last said what the machine has, by its stream's clock.
    heard_ms: u64,
    /// Until when the machine counts as about to stop, for this driver: one that
    /// has claimed the machine again since is back. 0 if it wasn't asked to.
    stops_ms: u64,
    facts: Facts,
}

/// The controller's state, as a snapshot has it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Controller {
    placement: Placement,
    /// The drivers that said what their machine has, by machine and plugin.
    drivers: BTreeMap<String, BTreeMap<String, Driver>>,
    /// The drivers of machines that are gone for good. Nothing they say counts
    /// again: a machine that comes back under its name is another one, with
    /// another incarnation and so other drivers.
    #[serde(default)]
    forgotten: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Decision {
    format: u32,
    request: u64,
    outcome: String,
    requester: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    key: Option<String>,
    #[serde(default)]
    body: Value,
}

#[derive(Deserialize)]
struct CopiesWire {
    format: u32,
    #[serde(default)]
    hosts: BTreeSet<String>,
    record: CopiesRecord,
}

#[derive(Deserialize)]
struct CopiesRecord {
    #[serde(default)]
    placed: BTreeSet<String>,
}

#[derive(Deserialize)]
struct MovedWire {
    format: u32,
    number: u64,
    machine: String,
}

#[derive(Deserialize)]
struct NetworkWire {
    format: u32,
    vlan: u16,
    /// The app's copy that it is of.
    #[serde(default)]
    copy: Option<String>,
    /// `a.b.c.d/n`, and what a guest sets beside its address.
    #[serde(default)]
    subnet: Option<String>,
    #[serde(default)]
    gateway: Option<Ipv4Addr>,
    #[serde(default)]
    dns: Vec<Ipv4Addr>,
}

/// A NIC's lease as ipam writes it; one it refused has no address.
#[derive(Deserialize)]
struct LeaseWire {
    format: u32,
    #[serde(default)]
    mac: Option<String>,
    #[serde(default)]
    address: Option<Ipv4Addr>,
}

/// `lease/<vm>/<nic>` in ipam's output.
const LEASE: &str = "lease/";

#[derive(Deserialize)]
struct ImageWire {
    format: u32,
    id: String,
    kind: String,
    length: u64,
    state: String,
}

impl Controller {
    /// The controller itself, for `undo` and for tests.
    pub fn placement(&self) -> &Placement {
        &self.placement
    }

    /// Takes one record, and gives what it causes, in order.
    pub fn step(&mut self, settings: &Settings, read: Read) -> Result<Vec<Written>, NotTaken> {
        if read.payload.len() > MAX_RECORD {
            return Err(NotTaken::Unreadable("it is over 64 KiB"));
        }
        let done = match read.stream {
            DECISIONS => self.decided(settings, read)?,
            NETWORKS => self.network(read)?,
            IMAGES => self.image(read)?,
            COPIES => self.copies(read)?,
            HA => self.moved(read)?,
            stream => match OBSERVED.iter().find(|(s, _)| *s == stream) {
                Some((_, plugin)) => self.observed(settings, plugin, read)?,
                None => return Err(NotTaken::Input(stream.to_owned())),
            },
        };
        Ok(done.into_iter().map(written).collect())
    }

    /// A decision of admission's. Only an accepted request about a VM or a
    /// volume is for this controller.
    fn decided(&mut self, settings: &Settings, read: Read) -> Result<Vec<Output>, NotTaken> {
        let decision: Decision = serde_json::from_slice(read.payload)
            .ok()
            .filter(|d: &Decision| d.format == 1)
            .ok_or(NotTaken::Unreadable("it isn't a decision"))?;
        if decision.outcome != "granted" {
            return Ok(Vec::new());
        }
        self.placement.decided(read.at_ms);
        let kind = decision.kind.unwrap_or_default();
        if STOPS.contains(&kind.as_str()) {
            let deadline = decision.body.get("deadline").and_then(Value::as_u64);
            let (Some(host), Some(deadline)) = (decision.key, deadline) else {
                return Err(NotTaken::Unreadable("a stop without a machine or deadline"));
            };
            return Ok(self.stops(&host, deadline, read.at_ms));
        }
        let cause = Cause {
            stream: read.stream.to_owned(),
            offset: read.offset,
            request: decision.request,
        };
        if let Some(key) = &decision.key
            && let Some(out) = self
                .placement
                .quota(cause.clone(), &kind, key, &decision.body)
        {
            return Ok(out);
        }
        let Some(mut action) = crate::placement::action(&kind, &decision.body) else {
            return Ok(Vec::new());
        };
        if let Ok(Action::StorageAdd(_, files)) = &mut action {
            *files = short(&settings.issuer);
        }
        if let Ok(Action::Snapshot(_, live) | Action::VmSnapshot(_, live)) = &mut action {
            *live = settings.live_snapshots;
        }
        let (Some(name), Some(by)) = (decision.key, decision.requester) else {
            return Err(NotTaken::Unreadable("a request without a key or who asked"));
        };
        if kind == FORGET {
            let host = name.clone();
            let out = self.placement.step(Input::Decision {
                cause: Cause {
                    stream: read.stream.to_owned(),
                    offset: read.offset,
                    request: decision.request,
                },
                by,
                of: Of::Machine,
                name,
                action,
            });
            let forgotten = out.iter().any(|o| {
                matches!(o, Output::Answer(a) if matches!(a.outcome, Outcome::Forgotten { .. }))
            });
            if forgotten && let Some(drivers) = self.drivers.remove(&host) {
                self.forgotten
                    .extend(drivers.into_values().map(|d| d.principal));
            }
            return Ok(out);
        }
        Ok(self.placement.step(Input::Decision {
            cause,
            by,
            of: Of::kind(&kind),
            name,
            action,
        }))
    }

    /// `host` is to reboot or power off by `deadline`, in Unix seconds. It isn't
    /// stopped after that, and one that did stop is quiet soon.
    fn stops(&mut self, host: &str, deadline: u64, at_ms: u64) -> Vec<Output> {
        let last = at_ms.saturating_add(MAX_AHEAD_MS);
        let until = deadline.saturating_mul(1000).min(last);
        let drivers = self.drivers.get_mut(host);
        for driver in drivers.into_iter().flat_map(BTreeMap::values_mut) {
            driver.stops_ms = until.saturating_add(crate::pick::QUIET_MS);
        }
        self.tell(host)
    }

    /// What ipam writes of a network. Its leases are for others.
    fn network(&mut self, read: Read) -> Result<Vec<Output>, NotTaken> {
        let key = std::str::from_utf8(read.key).map_err(|_| NotTaken::Unreadable("its key"))?;
        if let Some(of) = key.strip_prefix(LEASE) {
            return self.lease(of, read.payload);
        }
        let Some(name) = key.strip_prefix(NETWORK) else {
            return Ok(Vec::new());
        };
        let (vlan, copy, addr) = match read.payload {
            [] => (None, None, None),
            bytes => {
                let wire = serde_json::from_slice(bytes)
                    .ok()
                    .filter(|n: &NetworkWire| n.format == 1)
                    .ok_or(NotTaken::Unreadable("it isn't a network"))?;
                // A subnet that doesn't read leaves its guests on DHCP.
                let prefix = wire
                    .subnet
                    .as_deref()
                    .and_then(|s| s.split_once('/'))
                    .and_then(|(_, p)| p.parse::<u8>().ok())
                    .filter(|p| (1..=30).contains(p));
                let addr = prefix.map(|prefix| NetAddr {
                    prefix,
                    gateway: wire.gateway,
                    dns: wire.dns,
                });
                (Some(wire.vlan), wire.copy, addr)
            }
        };
        Ok(self.placement.step(Input::Network {
            name: name.to_owned(),
            vlan,
            copy,
            addr,
        }))
    }

    /// A card's lease, `<vm>/<nic>` in its key: with its MAC and address, or
    /// none. A record that doesn't read is no lease, so the card keeps DHCP.
    fn lease(&mut self, of: &str, payload: &[u8]) -> Result<Vec<Output>, NotTaken> {
        let (vm, nic) = of
            .rsplit_once('/')
            .and_then(|(vm, nic)| Some((vm, nic.parse::<u8>().ok()?)))
            .ok_or(NotTaken::Unreadable("its key"))?;
        let lease = serde_json::from_slice::<LeaseWire>(payload)
            .ok()
            .filter(|l| l.format == 1)
            .and_then(|l| Some((mac_bytes(l.mac.as_deref()?)?, l.address?)));
        Ok(self.placement.step(Input::Lease {
            vm: vm.to_owned(),
            nic,
            lease,
        }))
    }

    /// An image, and whether a volume can be filled from it.
    fn image(&mut self, read: Read) -> Result<Vec<Output>, NotTaken> {
        let key = std::str::from_utf8(read.key).map_err(|_| NotTaken::Unreadable("its key"))?;
        let Some(name) = key.strip_prefix(IMAGE) else {
            return Ok(Vec::new());
        };
        let image = match read.payload {
            [] => None,
            bytes => {
                let wire = serde_json::from_slice(bytes)
                    .ok()
                    .filter(|i: &ImageWire| i.format == 1)
                    .ok_or(NotTaken::Unreadable("it isn't an image"))?;
                Some(Image {
                    id: wire.id,
                    length: wire.length,
                    ready: wire.state == "uploaded",
                    disk: wire.kind == "disk",
                })
            }
        };
        Ok(self.placement.step(Input::Image {
            name: name.to_owned(),
            image,
        }))
    }

    /// volume-copies' record of a volume of two copies: its machines, and
    /// those with a current copy.
    fn copies(&mut self, read: Read) -> Result<Vec<Output>, NotTaken> {
        let key = std::str::from_utf8(read.key).map_err(|_| NotTaken::Unreadable("its key"))?;
        let Some(id) = key.strip_prefix("volume/") else {
            return Ok(Vec::new());
        };
        let copies = match read.payload {
            [] => None,
            bytes => {
                let wire = serde_json::from_slice(bytes)
                    .ok()
                    .filter(|c: &CopiesWire| c.format == 1)
                    .ok_or(NotTaken::Unreadable("it isn't a volume of two copies"))?;
                Some(Copied {
                    placed: wire.record.placed,
                    hosts: wire.hosts,
                })
            }
        };
        Ok(self.placement.step(Input::Copies {
            id: id.to_owned(),
            copies,
        }))
    }

    /// vm-ha's start of a VM on another machine. A deleted one's is nothing.
    fn moved(&mut self, read: Read) -> Result<Vec<Output>, NotTaken> {
        let key = std::str::from_utf8(read.key).map_err(|_| NotTaken::Unreadable("its key"))?;
        let Some(vm) = key.strip_prefix("moved/") else {
            return Ok(Vec::new());
        };
        if read.payload.is_empty() {
            return Ok(Vec::new());
        }
        let wire = serde_json::from_slice(read.payload)
            .ok()
            .filter(|m: &MovedWire| m.format == 1)
            .ok_or(NotTaken::Unreadable("it isn't a VM's new start"))?;
        Ok(self.placement.step(Input::Moved {
            vm: vm.to_owned(),
            number: wire.number,
            machine: wire.machine,
        }))
    }

    /// A driver's event. It counts only from the driver of the machine it
    /// speaks for, which is known by what that driver said of its machine.
    fn observed(
        &mut self,
        settings: &Settings,
        plugin: &str,
        read: Read,
    ) -> Result<Vec<Output>, NotTaken> {
        let event = read::event(read.payload)
            .map_err(|_| NotTaken::Unreadable("it isn't a driver's event"))?;
        let publisher = read
            .publisher
            .ok_or(NotTaken::Unreadable("nobody knows who published it"))?;
        if self.forgotten.contains(publisher) {
            return Err(NotTaken::Unreadable("its machine is gone for good"));
        }
        let known = |c: &Self| {
            let driver = c.drivers.get(&event.host).and_then(|d| d.get(plugin));
            driver.is_some_and(|d| d.principal == publisher)
        };
        if let Some(said) = read::host(plugin, &event) {
            let said = said.map_err(NotTaken::Unreadable)?;
            let who = principal(&settings.issuer, &event.host, &said.incarnation, plugin);
            if who.as_deref() != Some(publisher) {
                return Err(NotTaken::Unreadable(ANOTHER));
            }
            if !known(self) {
                // Another machine than the one that had this name: its claims
                // are what counts from here on.
                self.placement.forget_epochs(&event.host, plugin);
            }
            let heard_ms = self.placement.spoke(plugin, read.at_ms);
            return Ok(self.machine(&event, plugin, publisher, said.facts, heard_ms));
        }
        if !known(self) {
            return Err(NotTaken::Unreadable(ANOTHER));
        }
        // One stream is one plugin's.
        let own = event.resource.strip_prefix(plugin);
        if !own.is_some_and(|r| r.starts_with('.')) {
            return Err(NotTaken::Unreadable("it is about another plugin's"));
        }
        Ok(self.placement.observed(&event))
    }

    /// What a machine has, and that it was heard from, once one of its drivers
    /// says so.
    fn machine(
        &mut self,
        event: &read::Event,
        plugin: &str,
        publisher: &str,
        facts: Facts,
        heard_ms: u64,
    ) -> Vec<Output> {
        let drivers = self.drivers.entry(event.host.clone()).or_default();
        if drivers
            .get(plugin)
            .is_some_and(|d| d.principal == publisher && event.epoch < d.epoch)
        {
            return Vec::new();
        }
        let same = |d: &&Driver| d.principal == publisher && d.epoch == event.epoch;
        let driver = Driver {
            principal: publisher.to_owned(),
            epoch: event.epoch,
            heard_ms,
            stops_ms: drivers.get(plugin).filter(same).map_or(0, |d| d.stops_ms),
            facts,
        };
        drivers.insert(plugin.to_owned(), driver);
        self.tell(&event.host)
    }

    /// Gives the placement what the drivers of `host` said of it.
    fn tell(&mut self, host: &str) -> Vec<Output> {
        let Some(drivers) = self.drivers.get(host) else {
            return Vec::new();
        };
        let of = |plugin| drivers.get(plugin).map(|d| &d.facts);
        let machine = Machine {
            vcpus: of("vm-qemu").map_or(0, |f| f.vcpus),
            memory_mib: of("vm-qemu").map_or(0, |f| f.memory_mib),
            pool_bytes: of("storage-local").map_or(0, |f| f.pool_bytes),
            labels: of("vm-qemu").map_or_else(BTreeSet::new, |f| f.labels.clone()),
            plugins: drivers.keys().cloned().collect(),
            arm: of("vm-qemu").and_then(Facts::board) == Some(Board::Virt),
            stops_ms: drivers.values().map(|d| d.stops_ms).max().unwrap_or(0),
            heard: (drivers.iter().map(|(p, d)| (p.clone(), d.heard_ms))).collect(),
            migrate_addr: of("vm-qemu").and_then(|f| f.migrate_addr.clone()),
        };
        self.placement.step(Input::Machine {
            host: host.to_owned(),
            facts: Some(machine),
        })
    }

    /// The state for a person: how much of each thing there is.
    pub fn inspect(&self) -> Value {
        let [machines, networks, vms, volumes] = self.placement.counts();
        json!({"format": 1, "machines": machines, "networks": networks,
            "vms": vms, "volumes": volumes})
    }
}

/// The requests that stop a machine (nl-ops.md).
const STOPS: [&str; 2] = ["ninelives:node/reboot@1", "ninelives:node/poweroff@1"];
/// The furthest ahead that such a request's deadline may be (nl-ops.md, O3).
const MAX_AHEAD_MS: u64 = 900 * 1000;

const ANOTHER: &str = "it isn't from that machine's driver";

/// Felix's name for a plugin's driver on a machine: the SHA-256 in hex of the
/// issuer's name, `|` and the service's subject (0009), where the service is the
/// plugin. Nothing for a machine or an incarnation that isn't written as one,
/// since a `/` in either would name something else.
pub fn principal(issuer: &str, host: &str, incarnation: &str, plugin: &str) -> Option<String> {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if !vm_name_ok(host) || incarnation.len() != 32 || !incarnation.bytes().all(hex) {
        return None;
    }
    let subject = format!("{issuer}|nl/{host}/{incarnation}/{plugin}");
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(subject.as_bytes()) {
        // Writing to a String can't fail.
        let _ = write!(out, "{b:02x}");
    }
    Some(out)
}

/// What the cluster's files on a storage box start with: another cluster may
/// use the same share, and has another issuer.
fn short(issuer: &str) -> String {
    let mut out = String::with_capacity(8);
    for b in Sha256::digest(issuer.as_bytes()).iter().take(4) {
        // Writing to a String can't fail.
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn written(output: Output) -> Written {
    let (to, key, value) = match output {
        Output::Desired { key, value } => (To::Desired, key, value),
        Output::Answer(a) => (To::Answers, a.cause.offset.to_string(), Some(answer(&a))),
        Output::Nics { vm, nics, copy } => {
            let cards = nics.map(|n| cards(&n, copy.as_deref()));
            (To::Out, format!("nics/{vm}"), cards)
        }
        Output::Where { vm, at } => (To::Out, where_key(&vm), at.map(|at| at.write())),
        Output::Quota { key, quota } => {
            let quota = quota.map(|q| bytes(&q.record()));
            (To::Out, format!("quota/{key}"), quota)
        }
        Output::Used { person, used } => {
            let used = used.map(|u| bytes(&u.record(&COUNTED)));
            (To::Out, format!("used/{person}"), used)
        }
        Output::Volume { name, volume } => {
            (To::Out, format!("volume/{name}"), volume.map(|v| v.write()))
        }
        Output::Copy {
            name,
            request,
            state,
        } => {
            let value = json!({"format": 1, "request": request, "state": state});
            (To::Out, format!("copy/{name}"), Some(bytes(&value)))
        }
        Output::Copies { id, make } => {
            let value = make.map(|(length, labels, name)| {
                bytes(&json!({"format": 1, "length": length, "labels": labels, "name": name}))
            });
            (To::Out, format!("copies/{id}"), value)
        }
        Output::Start {
            id,
            number,
            machine,
        } => {
            let value = json!({"format": 1, "number": number, "machine": machine});
            (To::Out, format!("start/{id}"), Some(bytes(&value)))
        }
        Output::Storage { name, shown } => (To::Out, format!("storage/{name}"), record(shown)),
        Output::BoxVolume { id, hosts } => {
            let value = hosts.map(|hosts| bytes(&json!({"format": 1, "hosts": hosts})));
            (To::Out, format!("box-volume/{id}"), value)
        }
        Output::Ha { vm, ha } => (To::Out, format!("ha/{vm}"), ha.map(|h| h.write())),
        Output::Labels { host, labels } => {
            let value = labels.map(|l| l.write());
            (To::Out, crate::placement::labels_key(&host), value)
        }
    };
    Written { to, key, value }
}

/// A VM's cards in the form that ipam reads.
fn cards(nics: &[NicOut], copy: Option<&str>) -> Vec<u8> {
    let nics: Vec<Value> = nics
        .iter()
        .map(|n| {
            let [a, b, c, d, e, f] = n.mac;
            let mac = format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}");
            let mut card = json!({"nic": n.nic, "mac": mac, "network": n.network});
            if let Some((address, card)) = n.address.zip(card.as_object_mut()) {
                card.insert("address".to_owned(), json!(address));
            }
            card
        })
        .collect();
    let mut cards = json!({"format": 1, "nics": nics});
    if let Some((copy, cards)) = copy.zip(cards.as_object_mut()) {
        cards.insert("copy".to_owned(), copy.into());
    }
    bytes(&cards)
}

fn answer(a: &Answer) -> Vec<u8> {
    let mut said = Map::new();
    said.insert("format".to_owned(), 1.into());
    said.insert("request".to_owned(), a.cause.request.into());
    let of = match a.of {
        Of::Vm => "vm",
        Of::Volume => "volume",
        Of::Copy => "copy",
        Of::Quota => "quota",
        Of::Machine => "machine",
        Of::Storage => "storage",
    };
    said.insert(of.to_owned(), a.name.as_str().into());
    let mut on = |host: &str| said.insert("host".to_owned(), host.into());
    let outcome = match &a.outcome {
        Outcome::Placed { host } => {
            on(host);
            "placed"
        }
        Outcome::Migrating { from, to } => {
            on(to);
            said.insert("from".to_owned(), from.as_str().into());
            "migrating"
        }
        Outcome::Made { host } => {
            if let Some(host) = host {
                on(host);
            }
            "made"
        }
        Outcome::Changed => "changed",
        Outcome::Labelled { labels } => {
            said.insert("labels".to_owned(), json!(labels));
            "changed"
        }
        Outcome::Copying { hosts } => {
            said.insert("hosts".to_owned(), json!(hosts));
            "copying"
        }
        Outcome::Copied { still_ms } => {
            said.insert("still_ms".to_owned(), json!(still_ms));
            "copied"
        }
        Outcome::Deleting => "deleting",
        Outcome::Deleted => "deleted",
        Outcome::Taking => "taking",
        Outcome::Taken => "taken",
        Outcome::Restoring => "restoring",
        Outcome::Restored => "restored",
        Outcome::Forgotten { vms, volumes } => {
            said.insert("vms".to_owned(), json!(vms));
            said.insert("volumes".to_owned(), json!(volumes));
            "forgotten"
        }
        Outcome::Refused(why) => {
            said.insert("word".to_owned(), why.word().into());
            said.insert("reason".to_owned(), why.to_string().into());
            "refused"
        }
    };
    said.insert("outcome".to_owned(), outcome.into());
    if !a.passed.is_empty() {
        let passed = a
            .passed
            .iter()
            .map(|(host, why)| json!({"host": host, "reason": why.to_string()}))
            .collect();
        said.insert("passed".to_owned(), Value::Array(passed));
    }
    bytes(&said.into())
}

fn bytes(value: &Value) -> Vec<u8> {
    value.to_string().into_bytes()
}

/// `aa:bb:cc:dd:ee:ff`'s bytes.
fn mac_bytes(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.split(':');
    for b in &mut out {
        let part = parts.next().filter(|p| p.len() == 2)?;
        *b = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

#[cfg(test)]
mod tests;
