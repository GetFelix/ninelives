//! `fx volume` and `fx network`: volumes and networks made by name, given to
//! VMs and taken back (volumes-and-networks.md, decision 0032).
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
//! granted request about the VM as `if`.

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::anyhow;
use serde_json::{Map, Value, json};

use ninelives_reader::conn::Conn;
use ninelives_reader::felix::Felix;
use ninelives_reader::path::valid_id;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::vms::{self, Found};
use ninelives_reader::volumes::Volumes;
use ninelives_reader::walk::Log;
use ninelives_start::typed::{self as sent, CONTROL, Request, Sent, Settled};
use ninelives_start::vm::{self, Change};
use ninelives_start::writes::Requests;

pub(crate) use ninelives_start::Stopped;

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped};

/// The largest volume, in GiB, as `vm-placement` takes it.
const MAX_GIB: u32 = 65_536;

/// Longest volume name: `<vm>-disk<n>` fits for every VM name.
const MAX_VOLUME_NAME: usize = 80;

/// Longest network name.
const MAX_NETWORK_NAME: usize = 32;

/// Most DNS servers a network gives its guests.
const MAX_DNS: usize = 3;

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
    /// A change of VM `vm`'s description.
    Vm {
        vm: String,
        change: Change,
    },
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
            Ask::Vm { change, .. } => match change {
                Change::AttachVolume { .. } => "volume attach",
                Change::DetachVolume(_) => "volume detach",
                Change::AttachNetwork(_) => "network attach",
                Change::DetachNetwork(_) => "network detach",
            },
        }
    }

    /// The request, for all but a change of a VM, which needs its
    /// description first.
    fn request(&self) -> Option<Request> {
        let request = |kind: &str, key: &str, body: Value| Request {
            kind: format!("ninelives:{kind}@1"),
            key: key.to_owned(),
            seen: None,
            body,
        };
        Some(match self {
            Ask::VolumeCreate {
                name,
                size_gib,
                image,
                machine,
                labels,
            } => {
                let mut body = Map::new();
                body.insert("size_gib".to_owned(), (*size_gib).into());
                if let Some(image) = image {
                    body.insert("image".to_owned(), image.as_str().into());
                }
                if machine.is_some() || !labels.is_empty() {
                    let mut on = Map::new();
                    if let Some(machine) = machine {
                        on.insert("machine".to_owned(), machine.as_str().into());
                    }
                    if !labels.is_empty() {
                        on.insert("labels".to_owned(), json!(labels));
                    }
                    body.insert("on".to_owned(), Value::Object(on));
                }
                request("volume/create", name, Value::Object(body))
            }
            Ask::VolumeGrow { name, size_gib } => {
                request("volume/grow", name, json!({"size_gib": size_gib}))
            }
            Ask::VolumeDelete { name } => request("volume/delete", name, json!({})),
            Ask::NetworkCreate { name, body } => request("network/create", name, body.clone()),
            Ask::NetworkDelete { name } => request("network/delete", name, json!({})),
            Ask::Vm { .. } => return None,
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
    let request = match (ask, ask.request()) {
        (_, Some(request)) => request,
        (Ask::Vm { vm, change }, None) => changed(control, vm, change)
            .await
            .map_err(|why| Stopped::Unasked(anyhow!("{why}; nothing was sent")))?,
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

/// The `reconfigure` of VM `vm` that makes `change`.
async fn changed<L: Log>(control: &L, vm: &str, change: &Change) -> Result<Request, String> {
    let read = |e| format!("read in {CONTROL}: {:#}", ninelives_reader::error::said(e));
    let described = match vms::described(control, vm).await.map_err(read)? {
        Found::There(described) => described,
        Found::Deleted { decision } => {
            return Err(format!(
                "VM {vm} was deleted by the decision at wl.admission.out:{decision} in {CONTROL}"
            ));
        }
        Found::Never => {
            return Err(format!("admission in {CONTROL} has granted no VM {vm}"));
        }
        Found::Unread { from } => {
            return Err(format!(
                "no description of VM {vm} in wl.admission.out in {CONTROL} from offset {from} \
                 on, and what is before was not read"
            ));
        }
        Found::Unanswered { decision } => {
            return Err(format!(
                "vm-placement in {CONTROL} has not answered the decision about VM {vm} at \
                 wl.admission.out:{decision} yet, so what {vm} has is not known; try again once \
                 it has"
            ));
        }
        Found::AnswerUnread { decision } => {
            return Err(format!(
                "vm-placement's answer to the decision about VM {vm} at \
                 wl.admission.out:{decision} is further back in wl.vm-placement.out in {CONTROL} \
                 than was read, so what {vm} has is not known"
            ));
        }
    };
    let volumes = Volumes::read(control).await.map_err(read)?;
    let disks = vms::disks(&described, &volumes)?;
    vm::reconfigure(vm, &described, &disks, change)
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
    match (answer.get("outcome").and_then(Value::as_str), host) {
        (Some("made"), Some(host)) => format!(", on {}", escape(host.as_bytes())),
        (Some("made"), None) => ", on no machine yet: the first VM that uses it decides".to_owned(),
        (Some("changed"), _) if done.request.kind == vms::RECONFIGURE => {
            format!(", from {key}'s next start")
        }
        (Some("changed"), _) => ", seen by its VM from that VM's next start".to_owned(),
        (Some("deleting"), _) => ", gone once its machine says so".to_owned(),
        _ => String::new(),
    }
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
            flag @ ("--subnet" | "--pool" | "--gateway" | "--vlan") if of == "network" => {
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
        network(&words, &mut take, lan, &dns)?
    };
    // A flag that the words do not take is said, not passed over.
    if let Some(flag) = once.keys().next() {
        return Err(format!("{flag} is not for fx {}", ask.command()));
    }
    if !matches!(ask, Ask::NetworkCreate { .. }) && (lan || private || !dns.is_empty()) {
        return Err(format!(
            "--lan, --private and --dns are for fx network create, not fx {}",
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
            if image.as_deref().is_some_and(|i| !image_ok(i)) {
                return Err("--image is <namespace>/<id>, such as lib/debian-13".to_owned());
            }
            let machine = take("--machine");
            for name in machine.iter().chain(&labels) {
                if !valid_id(name) {
                    return Err(format!(
                        "{} is not a machine's name or a label: 1 to 64 of a-z, 0-9 and '-'",
                        escape(name.as_bytes())
                    ));
                }
            }
            Ask::VolumeCreate {
                name: volume_name(name)?,
                size_gib: gib(&size)?,
                image,
                machine,
                labels,
            }
        }
        ["grow", name] => Ask::VolumeGrow {
            name: volume_name(name)?,
            size_gib: gib(&take("--size").ok_or("give the new size with --size <GiB>")?)?,
        },
        ["delete", name] => Ask::VolumeDelete {
            name: volume_name(name)?,
        },
        ["attach", volume, vm] => {
            let serial = take("--serial");
            if serial.as_deref().is_some_and(|s| !serial_ok(s)) {
                return Err("--serial is 1 to 20 of A-Z, a-z, 0-9 and '-'".to_owned());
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

fn network(
    words: &[&str],
    take: &mut dyn FnMut(&str) -> Option<String>,
    lan: bool,
    dns: &[String],
) -> Result<Ask, String> {
    let usage = "give fx network create|delete <name> or fx network attach|detach <network> <vm>";
    Ok(match words {
        ["create", name] => {
            let name = network_name(name)?;
            let subnet =
                take("--subnet").ok_or("give its range with --subnet, such as 10.20.0.0/24")?;
            let subnet = cidr(&subnet)?;
            let pool = take("--pool").ok_or(
                "give the addresses it hands out with --pool <first>-<last>, such as \
                 10.20.0.100-10.20.0.199",
            )?;
            let (first, last) = pool
                .split_once('-')
                .and_then(|(a, b)| Some((a.parse::<Ipv4Addr>().ok()?, b.parse::<Ipv4Addr>().ok()?)))
                .ok_or("--pool is two addresses, <first>-<last>")?;
            let mut body = Map::new();
            body.insert(
                "kind".to_owned(),
                if lan { "lan" } else { "private" }.into(),
            );
            body.insert("subnet".to_owned(), subnet.into());
            body.insert(
                "pool".to_owned(),
                json!([first.to_string(), last.to_string()]),
            );
            if let Some(gateway) = take("--gateway") {
                let gateway: Ipv4Addr = gateway
                    .parse()
                    .map_err(|_| "--gateway is an IPv4 address".to_owned())?;
                body.insert("gateway".to_owned(), gateway.to_string().into());
            }
            if dns.len() > MAX_DNS {
                return Err(format!("--dns is given {MAX_DNS} times at most"));
            }
            if !dns.is_empty() {
                let mut servers = Vec::with_capacity(dns.len());
                for server in dns {
                    let server: Ipv4Addr = server
                        .parse()
                        .map_err(|_| "--dns is an IPv4 address".to_owned())?;
                    servers.push(Value::from(server.to_string()));
                }
                body.insert("dns".to_owned(), Value::Array(servers));
            }
            if let Some(vlan) = take("--vlan") {
                if lan {
                    return Err("a LAN has no VLAN: it is the machines' own network".to_owned());
                }
                let vlan = vlan
                    .parse::<u16>()
                    .ok()
                    .filter(|v| (1..=4094).contains(v))
                    .ok_or("--vlan is 1 to 4094")?;
                body.insert("vlan".to_owned(), vlan.into());
            }
            Ask::NetworkCreate {
                name,
                body: Value::Object(body),
            }
        }
        ["delete", name] => Ask::NetworkDelete {
            name: network_name(name)?,
        },
        ["attach", network, vm] => Ask::Vm {
            vm: vm_name(vm)?,
            change: Change::AttachNetwork(network_name(network)?),
        },
        ["detach", network, vm] => Ask::Vm {
            vm: vm_name(vm)?,
            change: Change::DetachNetwork(network_name(network)?),
        },
        _ => return Err(usage.to_owned()),
    })
}

/// `100`, `100G` or `100GiB`, 1 to 65536.
fn gib(text: &str) -> Result<u32, String> {
    let number = text
        .strip_suffix("GiB")
        .or_else(|| text.strip_suffix('G'))
        .unwrap_or(text);
    number
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=MAX_GIB).contains(n) && n.to_string() == number)
        .ok_or_else(|| {
            format!(
                "--size {} is not 1 to {MAX_GIB} GiB, such as 100GiB",
                escape(text.as_bytes())
            )
        })
}

fn volume_name(name: &str) -> Result<String, String> {
    let ok = !name.is_empty()
        && name.len() <= MAX_VOLUME_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    match ok {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a volume's name: 1 to {MAX_VOLUME_NAME} of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

fn network_name(name: &str) -> Result<String, String> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NETWORK_NAME
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    match ok {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a network's name: 1 to {MAX_NETWORK_NAME} of a-z, 0-9 and '-', with no \
             '-' at either end",
            escape(name.as_bytes())
        )),
    }
}

fn vm_name(name: &str) -> Result<String, String> {
    match valid_id(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a VM's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

fn image_ok(image: &str) -> bool {
    image
        .split_once('/')
        .is_some_and(|(namespace, id)| valid_id(namespace) && valid_id(id))
}

fn serial_ok(serial: &str) -> bool {
    !serial.is_empty()
        && serial.len() <= 20
        && serial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// `10.20.0.0/24`, spelled one way.
fn cidr(text: &str) -> Result<String, String> {
    let parsed = text.split_once('/').and_then(|(at, prefix)| {
        let prefix = prefix
            .parse::<u8>()
            .ok()
            .filter(|p| p.to_string() == prefix)?;
        Some((at.parse::<Ipv4Addr>().ok()?, prefix))
    });
    match parsed {
        Some((at, prefix)) if (8..=30).contains(&prefix) => Ok(format!("{at}/{prefix}")),
        _ => Err(format!(
            "--subnet {} is not a range of /8 to /30, such as 10.20.0.0/24",
            escape(text.as_bytes())
        )),
    }
}

#[cfg(test)]
mod tests;
