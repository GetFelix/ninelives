//! `fx volume`, `fx network` and `fx vm`'s requests: volumes and networks
//! made by name, given to VMs and taken back (volumes-and-networks.md,
//! decision 0032), and VMs made, started, stopped, changed and deleted
//! (vm-placement.md).
//!
//! Each sends one typed request through `ninelives-start`, on `sys.intake`
//! of `system`, where admission and the controllers that carry the requests
//! out run (0019, 0031), and waits for admission's decision and the
//! controller's answer: `vm-placement`'s for volumes and VMs, the address
//! controller's for networks. A refusal comes back as the word a program
//! compares and the reason a person reads, from whichever said no.
//!
//! There is no request to attach. `attach` and `detach` read the VM's
//! description as admission last granted it, and `vm-placement`'s records of
//! the volumes its disks are, and send the description whole with one disk
//! or card more or less, as `ninelives:vm/reconfigure@1`, naming the latest
//! granted request about the VM as `if`. So does `fx vm reconfigure`, with
//! another size or a description given whole, and `fx network change` sends
//! the network whole, from the address controller's record of it, with the
//! latest granted request about the network as `if`.

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::anyhow;
use serde_json::{Map, Value, json};

use ninelives_reader::conn::Conn;
use ninelives_reader::felix::Felix;
use ninelives_reader::networks::{self, Networks};
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::vms;
use ninelives_reader::volumes::Volumes;
use ninelives_reader::walk::Log;
use ninelives_start::given::{self, address, cidr, network_name, request, vm_name, volume_name};
pub(crate) use ninelives_start::typed::CONTROL;
use ninelives_start::typed::{self as sent, Request, Sent, Settled};
use ninelives_start::vm;
pub(crate) use ninelives_start::vm::Change;
use ninelives_start::writes::Requests;

pub(crate) use ninelives_start::Stopped;

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped};

/// What `fx volume` or `fx network` was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    VolumeCreate {
        name: String,
        size_gib: u32,
        /// `namespace/id`.
        image: Option<String>,
        /// The machine it goes to now, in place of the first VM that uses it.
        machine: Option<String>,
        /// Labels that machine carries.
        labels: Vec<String>,
    },
    VolumeGrow {
        name: String,
        size_gib: u32,
    },
    VolumeDelete {
        name: String,
    },
    NetworkCreate {
        name: String,
        body: Value,
    },
    NetworkDelete {
        name: String,
    },
    /// The network made otherwise: what is given, and the rest as its
    /// record says.
    NetworkChange {
        name: String,
        change: NetworkChange,
    },
    /// A change of VM `vm`'s description.
    Vm {
        vm: String,
        change: Change,
    },
    /// `ninelives:vm/create@1` of VM `name`, with its description.
    VmCreate {
        name: String,
        body: Value,
    },
    /// The description of VM `vm` given whole, sent as a reconfigure with
    /// `if` set to `seen`, or to the latest granted request about it.
    VmWhole {
        vm: String,
        body: Value,
        seen: Option<u64>,
    },
    VmStart {
        name: String,
    },
    /// A clean stop, the only one admission takes.
    VmStop {
        name: String,
    },
    VmDelete {
        name: String,
        /// Whether its volumes go too.
        volumes: AfterDelete,
    },
}

/// What happens to a deleted VM's volumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AfterDelete {
    Keep,
    Delete,
}

/// What `fx network change` gives. What is `None` is kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NetworkChange {
    /// Such as `10.20.0.0/24`.
    pub(crate) subnet: Option<String>,
    /// The first and last address, the last the DHCP responder's.
    pub(crate) pool: Option<(Ipv4Addr, Ipv4Addr)>,
    /// `Some(None)` takes the gateway away.
    pub(crate) gateway: Option<Option<Ipv4Addr>>,
    /// `Some` of an empty list takes the DNS servers away.
    pub(crate) dns: Option<Vec<Ipv4Addr>>,
    pub(crate) vlan: Option<u16>,
}

/// A request to send, as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Given {
    pub(crate) ask: Ask,
    pub(crate) wait: Duration,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

impl Ask {
    /// The command, for messages: `volume create`, `network attach`.
    pub(crate) fn command(&self) -> &'static str {
        match self {
            Ask::VolumeCreate { .. } => "volume create",
            Ask::VolumeGrow { .. } => "volume grow",
            Ask::VolumeDelete { .. } => "volume delete",
            Ask::NetworkCreate { .. } => "network create",
            Ask::NetworkDelete { .. } => "network delete",
            Ask::NetworkChange { .. } => "network change",
            Ask::Vm { change, .. } => match change {
                Change::AttachVolume { .. } => "volume attach",
                Change::DetachVolume(_) => "volume detach",
                Change::AttachNetwork { .. } => "network attach",
                Change::DetachNetwork(_) => "network detach",
                Change::Size { .. } => "vm reconfigure",
            },
            Ask::VmCreate { .. } => "vm create",
            Ask::VmWhole { .. } => "vm reconfigure",
            Ask::VmStart { .. } => "vm start",
            Ask::VmStop { .. } => "vm stop",
            Ask::VmDelete { .. } => "vm delete",
        }
    }

    /// The request, for all but a change of a VM or a network, which needs
    /// what is there first.
    pub(crate) fn request(&self) -> Option<Request> {
        Some(match self {
            Ask::VolumeCreate {
                name,
                size_gib,
                image,
                machine,
                labels,
            } => given::volume_create(
                name,
                *size_gib,
                image.as_deref(),
                machine.as_deref(),
                labels,
            ),
            Ask::VolumeGrow { name, size_gib } => {
                request("volume/grow", name, json!({"size_gib": size_gib}))
            }
            Ask::VolumeDelete { name } => request("volume/delete", name, json!({})),
            Ask::NetworkCreate { name, body } => request("network/create", name, body.clone()),
            Ask::NetworkDelete { name } => request("network/delete", name, json!({})),
            Ask::VmCreate { name, body } => request("vm/create", name, body.clone()),
            Ask::VmStart { name } => given::vm_start(name),
            Ask::VmStop { name } => given::vm_stop(name),
            Ask::VmDelete { name, volumes } => {
                let volumes = match volumes {
                    AfterDelete::Keep => "keep",
                    AfterDelete::Delete => "delete",
                };
                request("vm/delete", name, json!({"volumes": volumes}))
            }
            Ask::Vm { .. } | Ask::VmWhole { .. } | Ask::NetworkChange { .. } => return None,
        })
    }
}

/// A reader of the namespace the requests are decided and answered in, over
/// the same connection.
pub(crate) fn control(felix: &Felix) -> Felix {
    felix.beside(CONTROL)
}

/// What was sent, and what came of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Done {
    pub(crate) command: &'static str,
    pub(crate) request: Request,
    pub(crate) sent: Sent,
    pub(crate) wait: Duration,
}

impl Done {
    /// 0 when the controller did it, 1 when admission or the controller
    /// refused it, or the controller said nothing within the wait.
    pub(crate) fn code(&self) -> u8 {
        match &self.sent.settled {
            Settled::Granted {
                answer: Some(answer),
                ..
            } if answer.outcome != "refused" => 0,
            _ => 1,
        }
    }
}

/// Sends what `ask` asks for, through `intake`, reading `control`, the
/// namespace admission and the controllers run in, and waits up to `wait`.
pub(crate) async fn send<L: Log, R: Requests>(
    control: &L,
    intake: &R,
    ask: &Ask,
    wait: Duration,
) -> Result<Done, Stopped> {
    let unsent = |why| Stopped::Unasked(anyhow!("{why}; nothing was sent"));
    let request = match (ask, ask.request()) {
        (_, Some(request)) => request,
        (Ask::Vm { vm, change }, None) => vm::changed(control, vm, change).await.map_err(unsent)?,
        (Ask::VmWhole { vm, body, seen }, None) => {
            whole(control, vm, body, *seen).await.map_err(unsent)?
        }
        (Ask::NetworkChange { name, change }, None) => network_changed(control, name, change)
            .await
            .map_err(unsent)?,
        (_, None) => return Err(Stopped::Unasked(anyhow!("nothing to send"))),
    };
    let sent = sent::send(control, intake, &request, wait).await?;
    Ok(Done {
        command: ask.command(),
        request,
        sent,
        wait,
    })
}

/// The `reconfigure` of VM `vm` to `body`, given whole, naming `seen` as
/// `if`, or the latest granted request about the VM, which is read.
async fn whole<L: Log>(
    control: &L,
    vm: &str,
    body: &Value,
    seen: Option<u64>,
) -> Result<Request, String> {
    let seen = match seen {
        Some(seen) => seen,
        None => vm::description(control, vm).await?.seen,
    };
    Ok(Request {
        kind: vms::RECONFIGURE.to_owned(),
        key: vm.to_owned(),
        seen: Some(seen),
        body: body.clone(),
    })
}

/// VM `vm`'s description with its disks named by their volumes, as
/// `fx vm reconfigure -f` takes it, and the `if` to send it back with.
pub(crate) async fn describe<L: Log>(control: &L, vm: &str) -> Result<(Value, u64, u64), String> {
    let described = vm::description(control, vm).await?;
    let volumes = Volumes::read(control).await.map_err(vm::read)?;
    let disks = vms::disks(&described, &volumes)?;
    let body = vm::by_volume(&described, &disks)?;
    Ok((body, described.decision, described.seen))
}

/// The `network/change@1` of network `name` that makes `change`: the
/// network whole, from the address controller's record of it, with what
/// `change` gives in place. Its VLAN is named only when given, since naming
/// one takes a grant of its own, and the controller keeps the one it has.
async fn network_changed<L: Log>(
    control: &L,
    name: &str,
    change: &NetworkChange,
) -> Result<Request, String> {
    let all = Networks::read(control).await.map_err(vm::read)?;
    let stream = networks::stream();
    let Some(found) = all.networks.get(name) else {
        return Err(match all.whole {
            true => format!("the address controller in {CONTROL} has no network {name}"),
            false => format!(
                "no record of network {name} on {stream} in {CONTROL} from offset {} on, and \
                 what is before was not read",
                all.from
            ),
        });
    };
    let at = found.at;
    let now = found
        .value
        .as_ref()
        .map_err(|why| format!("the record of {name} at {stream}:{at} does not read: {why}"))?;
    if let Some(copy) = &now.copy {
        return Err(format!(
            "{name} is the network of {copy}, an app's copy, and changes with it"
        ));
    }
    if now.kind == "lan" && change.vlan.is_some() {
        return Err(format!(
            "{name} is the LAN, which has no VLAN: it is the machines' own network"
        ));
    }
    let pool = match (change.pool, now.responder) {
        (Some(pool), _) => pool,
        (None, Some(responder)) => (now.pool.0, responder),
        (None, None) => {
            return Err(format!(
                "the record of {name} at {stream}:{at} has no responder, so its pool can't be \
                 sent back as it is; give it with --pool"
            ));
        }
    };
    let subnet = change.subnet.clone().unwrap_or_else(|| now.subnet.clone());
    let gateway = change.gateway.unwrap_or(now.gateway);
    let dns = change.dns.clone().unwrap_or_else(|| now.dns.clone());
    let unchanged = subnet == now.subnet
        && Some(pool.1) == now.responder
        && pool.0 == now.pool.0
        && gateway == now.gateway
        && dns == now.dns
        && change.vlan.is_none_or(|v| u64::from(v) == now.vlan);
    if unchanged {
        return Err(format!(
            "{name} is so already, by its record at {stream}:{at}"
        ));
    }
    let mut body = Map::new();
    body.insert("subnet".to_owned(), subnet.into());
    body.insert(
        "pool".to_owned(),
        json!([pool.0.to_string(), pool.1.to_string()]),
    );
    if let Some(gateway) = gateway {
        body.insert("gateway".to_owned(), gateway.to_string().into());
    }
    if !dns.is_empty() {
        let dns: Vec<Value> = dns.iter().map(|a| a.to_string().into()).collect();
        body.insert("dns".to_owned(), Value::Array(dns));
    }
    if let Some(vlan) = change.vlan {
        body.insert("vlan".to_owned(), vlan.into());
    }
    let seen = vms::seen(control, "network", name)
        .await
        .map_err(vm::read)?;
    Ok(Request {
        kind: "ninelives:network/change@1".to_owned(),
        key: name.to_owned(),
        seen,
        body: Value::Object(body),
    })
}

/// What came of it, for people.
pub(crate) fn text(done: &Done) -> String {
    let mut out = String::new();
    let r = &done.request;
    let _ = write!(out, "{} {}: {}", done.command, e(&r.key), r.kind);
    if let Some(seen) = r.seen {
        let _ = write!(out, " if {seen}");
    }
    out.push('\n');
    let _ = writeln!(out, "request sys.intake:{} in {CONTROL}", done.sent.request);
    let controller = done.sent.controller;
    let stream = format!("wl.{controller}.out");
    match &done.sent.settled {
        Settled::Refused {
            decision,
            reason,
            word,
            detail,
        } => {
            let why = word.as_deref().unwrap_or(reason);
            let _ = writeln!(
                out,
                "refused by wl.admission.out:{decision}: {}: {}",
                e(why),
                e(detail)
            );
        }
        Settled::Granted {
            decision,
            answer: None,
        } => {
            let _ = writeln!(out, "granted by wl.admission.out:{decision}");
            let _ = writeln!(
                out,
                "{controller} has not answered on {stream} within {} seconds: is it running?",
                done.wait.as_secs()
            );
        }
        Settled::Granted {
            decision,
            answer: Some(answer),
        } => {
            let _ = writeln!(out, "granted by wl.admission.out:{decision}");
            let at = answer.at;
            if answer.outcome == "refused" {
                let _ = writeln!(
                    out,
                    "refused by {controller} ({stream}:{at}): {}: {}",
                    e(answer.word.as_deref().unwrap_or("")),
                    e(answer.reason.as_deref().unwrap_or(""))
                );
            } else {
                let _ = writeln!(
                    out,
                    "{controller} ({stream}:{at}): {}{}",
                    e(&answer.outcome),
                    meaning(done, &answer.json)
                );
                for (network, address) in fixed(&r.body) {
                    let _ = writeln!(
                        out,
                        "  {address} on {network} is the address controller's to give: fx ls \
                         /net/{network}/leases says whether the card has it, or why not"
                    );
                }
            }
            for passed in answer
                .json
                .get("passed")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let field = |f| passed.get(f).and_then(Value::as_str).unwrap_or("");
                let _ = writeln!(
                    out,
                    "  passed over {}: {}",
                    e(field("host")),
                    e(field("reason"))
                );
            }
        }
    }
    out
}

/// What an answer that isn't a refusal means here, after its outcome.
fn meaning(done: &Done, answer: &Value) -> String {
    let host = answer.get("host").and_then(Value::as_str);
    let key = escape(done.request.key.as_bytes());
    let kind = done.request.kind.as_str();
    match (answer.get("outcome").and_then(Value::as_str), host) {
        (Some("placed"), Some(host)) => format!(
            ", on {}: its new volumes are made there, and then it starts",
            escape(host.as_bytes())
        ),
        (Some("made"), Some(host)) => format!(", on {}", escape(host.as_bytes())),
        (Some("made"), None) => ", on no machine yet: the first VM that uses it decides".to_owned(),
        (Some("changed"), _) if kind == vms::RECONFIGURE => {
            format!(", from {key}'s next start")
        }
        (Some("changed"), _) if kind == "ninelives:vm/start@1" => {
            ", its machine starts it".to_owned()
        }
        (Some("changed"), _) if kind == "ninelives:vm/stop@1" => {
            ", its machine powers it down, and ends it if it doesn't go".to_owned()
        }
        (Some("changed"), _) => ", seen by its VM from that VM's next start".to_owned(),
        (Some("deleting"), _) => ", gone once its machine says so".to_owned(),
        _ => String::new(),
    }
}

/// The cards of a VM's description that ask for a fixed address: the
/// answer doesn't wait for the address controller, whose lease says whether
/// each got it (guest-leases.md). Each is printed escaped.
fn fixed(body: &Value) -> Vec<(String, String)> {
    let nics = body.get("nics").and_then(Value::as_array);
    nics.into_iter()
        .flatten()
        .filter_map(|nic| {
            let network = nic.get("network")?.as_str()?;
            let address = nic.get("address")?.as_str()?;
            Some((e(network), e(address)))
        })
        .collect()
}

/// [`text`] as one JSON object.
pub(crate) fn json(done: &Done) -> String {
    let mut value = json!({
        "command": done.command,
        "request": sent::json_of(&done.request),
        "intake": done.sent.request,
        "namespace": CONTROL,
        "controller": done.sent.controller,
        "complete": true,
    });
    let more = match &done.sent.settled {
        Settled::Refused {
            decision,
            reason,
            word,
            detail,
        } => json!({"outcome": "refused", "by": "admission", "decision": decision,
            "reason": reason, "word": word, "detail": detail}),
        Settled::Granted {
            decision,
            answer: None,
        } => json!({"outcome": "granted", "decision": decision, "answer": null}),
        Settled::Granted {
            decision,
            answer: Some(answer),
        } if answer.outcome == "refused" => json!({"outcome": "refused",
            "by": done.sent.controller, "decision": decision, "answered_at": answer.at,
            "word": answer.word, "reason": answer.reason, "answer": answer.json}),
        Settled::Granted {
            decision,
            answer: Some(answer),
        } => json!({"outcome": answer.outcome, "decision": decision,
            "answered_at": answer.at, "answer": answer.json}),
    };
    if let (Value::Object(map), Value::Object(more)) = (&mut value, more) {
        map.extend(more);
    }
    // What came from the log is made safe to print, as everywhere in fx.
    escaped(value).to_string()
}

/// `text` made safe to print.
fn e(text: &str) -> String {
    escape(text.as_bytes())
}

/// `fx volume` or `fx network`'s words and flags, after the word itself.
pub(crate) fn parse(
    of: &str,
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut lan = false;
    let mut private = false;
    let mut no_gateway = false;
    let mut no_dns = false;
    let mut once: Map<String, Value> = Map::new();
    let mut labels: Vec<String> = Vec::new();
    let mut dns: Vec<String> = Vec::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = |what: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs {what}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--lan" if of == "network" => lan = true,
            "--private" if of == "network" => private = true,
            "--no-gateway" if of == "network" => no_gateway = true,
            "--no-dns" if of == "network" => no_dns = true,
            "--label" if of == "volume" => labels.push(value("a label")?),
            "--dns" if of == "network" => dns.push(value("an address")?),
            flag @ ("--size" | "--image" | "--machine" | "--serial" | "--wait-secs")
                if of == "volume" || flag == "--wait-secs" =>
            {
                let value = value("a value")?;
                if once.insert(flag.to_owned(), value.into()).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            flag @ ("--subnet" | "--pool" | "--gateway" | "--vlan" | "--address")
                if of == "network" =>
            {
                let value = value("a value")?;
                if once.insert(flag.to_owned(), value.into()).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx {of}",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value("a value")?));
            }
            word => words.push(word),
        }
    }
    let mut take = |flag: &str| {
        once.remove(flag)
            .and_then(|v| v.as_str().map(str::to_owned))
    };
    let wait = match take("--wait-secs") {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    let ask = if of == "volume" {
        volume(&words, &mut take, labels)?
    } else {
        if lan && private {
            return Err("a network is --private or --lan, not both".to_owned());
        }
        let given = Addresses {
            dns: &dns,
            no_gateway,
            no_dns,
        };
        network(&words, &mut take, lan, &given)?
    };
    // A flag that the words do not take is said, not passed over.
    if let Some(flag) = once.keys().next() {
        return Err(format!("{flag} is not for fx {}", ask.command()));
    }
    if !matches!(ask, Ask::NetworkCreate { .. }) && (lan || private) {
        return Err(format!(
            "--lan and --private are for fx network create, not fx {}",
            ask.command()
        ));
    }
    let changes = matches!(ask, Ask::NetworkChange { .. });
    if !changes && (no_gateway || no_dns) {
        return Err(format!(
            "--no-gateway and --no-dns are for fx network change, not fx {}",
            ask.command()
        ));
    }
    if !changes && !matches!(ask, Ask::NetworkCreate { .. }) && !dns.is_empty() {
        return Err(format!(
            "--dns is for fx network create and change, not fx {}",
            ask.command()
        ));
    }
    Ok(Command::Typed(Box::new(Given {
        ask,
        wait: Duration::from_secs(wait),
        json,
        conn: conn(&given, env)?,
    })))
}

fn volume(
    words: &[&str],
    take: &mut dyn FnMut(&str) -> Option<String>,
    labels: Vec<String>,
) -> Result<Ask, String> {
    let usage = "give fx volume create|grow|delete <name> or fx volume attach|detach <volume> <vm>";
    if !labels.is_empty() && words.first() != Some(&"create") {
        return Err("--label is for fx volume create".to_owned());
    }
    Ok(match words {
        ["create", name] => {
            let size = take("--size").ok_or("give its size with --size <GiB>, such as 100GiB")?;
            let image = take("--image");
            if let Some(image) = &image {
                given::image("--image", image)?;
            }
            let machine = take("--machine");
            for name in machine.iter().chain(&labels) {
                given::machine_or_label(name)?;
            }
            Ask::VolumeCreate {
                name: volume_name(name)?,
                size_gib: given::gib("--size", &size)?,
                image,
                machine,
                labels,
            }
        }
        ["grow", name] => Ask::VolumeGrow {
            name: volume_name(name)?,
            size_gib: given::gib(
                "--size",
                &take("--size").ok_or("give the new size with --size <GiB>")?,
            )?,
        },
        ["delete", name] => Ask::VolumeDelete {
            name: volume_name(name)?,
        },
        ["attach", volume, vm] => {
            let serial = take("--serial");
            if let Some(serial) = &serial {
                given::serial("--serial", serial)?;
            }
            Ask::Vm {
                vm: vm_name(vm)?,
                change: Change::AttachVolume {
                    volume: volume_name(volume)?,
                    serial,
                },
            }
        }
        ["detach", volume, vm] => Ask::Vm {
            vm: vm_name(vm)?,
            change: Change::DetachVolume(volume_name(volume)?),
        },
        _ => return Err(usage.to_owned()),
    })
}

/// The DNS servers and what is taken away, as given to `fx network`.
struct Addresses<'a> {
    dns: &'a [String],
    no_gateway: bool,
    no_dns: bool,
}

fn network(
    words: &[&str],
    take: &mut dyn FnMut(&str) -> Option<String>,
    lan: bool,
    given: &Addresses<'_>,
) -> Result<Ask, String> {
    let usage = "give fx network create|change|delete <name> or fx network attach|detach \
                 <network> <vm>";
    Ok(match words {
        ["create", name] => {
            let name = network_name(name)?;
            let subnet =
                take("--subnet").ok_or("give its range with --subnet, such as 10.20.0.0/24")?;
            let subnet = cidr("--subnet", &subnet)?;
            let pool = take("--pool").ok_or(
                "give the addresses it hands out with --pool <first>-<last>, such as \
                 10.20.0.100-10.20.0.199",
            )?;
            let pool = given::pool("--pool", &pool)?;
            let gateway = take("--gateway")
                .map(|g| address("--gateway", &g))
                .transpose()?;
            let dns = given::dns("--dns", given.dns)?;
            let vlan = take("--vlan");
            if lan && vlan.is_some() {
                return Err("a LAN has no VLAN: it is the machines' own network".to_owned());
            }
            let network = given::Network {
                lan,
                subnet,
                pool,
                gateway,
                dns,
                vlan: vlan.map(|v| given::vlan("--vlan", &v)).transpose()?,
            };
            Ask::NetworkCreate {
                name,
                body: network.body()?,
            }
        }
        ["change", name] => {
            let gateway = take("--gateway");
            if gateway.is_some() && given.no_gateway {
                return Err("give --gateway or --no-gateway, not both".to_owned());
            }
            if !given.dns.is_empty() && given.no_dns {
                return Err("give --dns or --no-dns, not both".to_owned());
            }
            let change = NetworkChange {
                subnet: take("--subnet").map(|s| cidr("--subnet", &s)).transpose()?,
                pool: take("--pool")
                    .map(|p| given::pool("--pool", &p))
                    .transpose()?,
                gateway: match (gateway, given.no_gateway) {
                    (Some(gateway), _) => Some(Some(address("--gateway", &gateway)?)),
                    (None, true) => Some(None),
                    (None, false) => None,
                },
                dns: match (given.dns, given.no_dns) {
                    (_, true) => Some(Vec::new()),
                    ([], false) => None,
                    (dns, false) => Some(given::dns("--dns", dns)?),
                },
                vlan: take("--vlan")
                    .map(|v| given::vlan("--vlan", &v))
                    .transpose()?,
            };
            if change == NetworkChange::default() {
                return Err(
                    "say what changes: --subnet, --pool, --gateway, --no-gateway, --dns, \
                     --no-dns or --vlan"
                        .to_owned(),
                );
            }
            Ask::NetworkChange {
                name: network_name(name)?,
                change,
            }
        }
        ["delete", name] => Ask::NetworkDelete {
            name: network_name(name)?,
        },
        ["attach", network, vm] => Ask::Vm {
            vm: vm_name(vm)?,
            change: Change::AttachNetwork {
                network: network_name(network)?,
                address: take("--address")
                    .map(|a| address("--address", &a))
                    .transpose()?,
            },
        },
        ["detach", network, vm] => Ask::Vm {
            vm: vm_name(vm)?,
            change: Change::DetachNetwork(network_name(network)?),
        },
        _ => return Err(usage.to_owned()),
    })
}

#[cfg(test)]
mod tests;
