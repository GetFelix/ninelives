//! `fx storage add`, `fx storage remove` and `fx storage list`: the storage
//! boxes that volumes can be on (storage-box.md).
//!
//! `add` and `remove` each send one typed request, as `fx volume` does
//! ([`crate::typed`]). `list` reads what `vm-placement` keeps.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use nl_vm_placement::body;
use serde_json::{Map, Value, json};

use ninelives_reader::conn::Conn;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::storage::Boxes;

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped};
use crate::typed::{Ask, CONTROL, Given};

/// Ceph msgr2 default monitor port (ADR 0040 / storage-ceph.md).
const CEPH_MSGR2_PORT: u16 = 3300;

/// `fx storage list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct List {
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

const USAGE: &str = "give fx storage add <name> --nfs <address>:<path>, fx storage add <name> \
                     --iscsi <address>[:<port>] --target <iqn>, fx storage add <name> --kind \
                     iscsi|nfs ..., fx storage add <name> --ceph <mon[:3300],...> --osd-cidr \
                     <cidr> --pool <pool> --user <user> --credential <name>, fx storage remove \
                     <name> or fx storage list|ls";

/// The words and flags after `fx storage`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut once: Map<String, Value> = Map::new();
    let mut osd_cidrs: Vec<String> = Vec::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--osd-cidr" => {
                let raw = value()?;
                for part in raw.split(',') {
                    osd_cidrs.push(part.to_owned());
                }
            }
            flag @ ("--nfs" | "--iscsi" | "--ceph" | "--kind" | "--portal" | "--server"
            | "--export" | "--nfs-version" | "--target" | "--target-iqn"
            | "--initiator" | "--initiator-iqn" | "--chap-secret" | "--lun" | "--pool"
            | "--rados-namespace" | "--osd-ports" | "--encryption" | "--user"
            | "--group" | "--credential" | "--wait-secs") => {
                if once.insert(flag.to_owned(), value()?.into()).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    let flag = escape(arg.as_bytes());
                    return Err(format!("unknown flag {flag:?} for fx storage"));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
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
        Some(_) if matches!(words.first(), Some(&"list" | &"ls")) => {
            return Err("--wait-secs is not for fx storage list, which sends nothing".to_owned());
        }
        Some(v) => (v.parse::<u64>().ok())
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    let ask = match words.as_slice() {
        ["add", name] => Some(Ask::StorageAdd {
            name: named(name)?,
            body: added(&mut take, &mut osd_cidrs)?,
        }),
        ["remove", name] => Some(Ask::StorageRemove { name: named(name)? }),
        ["list" | "ls"] => None,
        _ => return Err(USAGE.to_owned()),
    };
    if !osd_cidrs.is_empty() {
        let of = match &ask {
            Some(Ask::StorageAdd { .. }) => "a Ceph backend with --ceph",
            _ => "fx storage add",
        };
        return Err(format!("--osd-cidr is for {of}"));
    }
    if let Some(flag) = once.keys().next() {
        let of = match (&ask, flag.as_str()) {
            (
                Some(Ask::StorageAdd { .. }),
                "--target" | "--target-iqn" | "--portal" | "--initiator" | "--initiator-iqn"
                | "--chap-secret",
            ) => "a box with --iscsi".to_owned(),
            (Some(Ask::StorageAdd { .. }), "--lun") => {
                "fx volume create --storage <box> --lun <n> (LUNs are per volume, not per box)"
                    .to_owned()
            }
            (Some(Ask::StorageAdd { .. }), "--credential") => {
                "a box with --iscsi or --ceph".to_owned()
            }
            (
                Some(Ask::StorageAdd { .. }),
                "--pool" | "--rados-namespace" | "--osd-ports" | "--encryption",
            ) => "a Ceph backend with --ceph".to_owned(),
            (Some(Ask::StorageAdd { .. }), _) => "a box with --nfs".to_owned(),
            _ => "fx storage add".to_owned(),
        };
        return Err(format!("{flag} is for {of}"));
    }
    let conn = conn(&given, env)?;
    Ok(match ask {
        None => Command::StorageList(Box::new(List { json, conn })),
        Some(ask) => Command::Typed(Box::new(Given {
            ask,
            wait: Duration::from_secs(wait),
            json,
            conn,
        })),
    })
}

fn named(name: &str) -> Result<String, String> {
    if body::vm_name_ok(name) {
        Ok(name.to_owned())
    } else {
        Err(format!(
            "{} is not a storage box's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        ))
    }
}

/// Takes either of two synonymous flags, rejecting if both are given.
fn take_either(
    take: &mut dyn FnMut(&str) -> Option<String>,
    primary: &str,
    alias: &str,
) -> Result<Option<String>, String> {
    match (take(primary), take(alias)) {
        (Some(_), Some(_)) => Err(format!("give either {primary} or {alias}, not both")),
        (Some(v), None) | (None, Some(v)) => Ok(Some(v)),
        (None, None) => Ok(None),
    }
}

/// The body of `storage/add@1`, checked as admission and the controller read
/// it.
fn added(
    take: &mut dyn FnMut(&str) -> Option<String>,
    osd_cidrs: &mut Vec<String>,
) -> Result<Value, String> {
    if take("--lun").is_some() {
        return Err(
            "--lun belongs on fx volume create <vol> --size <GiB> --storage <box> --lun <n>, \
             not fx storage add"
                .to_owned(),
        );
    }
    let mut body = Map::new();
    let mut set = |field: &str, value: Value| body.insert(field.to_owned(), value);
    let kind = take("--kind");
    let nfs_short = take("--nfs");
    let iscsi_short = take("--iscsi");
    let ceph_short = take("--ceph");
    let chosen = match (kind.as_deref(), nfs_short, iscsi_short, ceph_short) {
        (None, Some(share), None, None) => {
            let (address, path) = share_of(&share)?;
            ("nfs", Some((address, None, Some(path.to_owned()))), None)
        }
        (Some("nfs"), None, None, None) => {
            let server =
                take("--server").ok_or("name the NFS server IP with --server <address>")?;
            let export =
                take("--export").ok_or("name the NFS export path with --export </path>")?;
            let address = address_of(&server)?;
            ("nfs", Some((address, None, Some(export))), None)
        }
        (None, None, Some(at), None) => {
            let (address, port) = portal(&at)?;
            ("iscsi", Some((address, port, None)), None)
        }
        (Some("iscsi"), None, None, None) => {
            let at =
                take("--portal").ok_or("name the iSCSI portal with --portal <address>[:<port>]")?;
            let (address, port) = portal(&at)?;
            ("iscsi", Some((address, port, None)), None)
        }
        (None, None, None, Some(mons_raw)) => ("ceph", None, Some(mons_raw)),
        (Some(other), None, None, None) => {
            return Err(format!(
                "unknown --kind {:?}; use --kind nfs, --kind iscsi, or --ceph",
                escape(other.as_bytes())
            ));
        }
        (Some(_), ..) => {
            return Err("give either --kind or one of --nfs, --iscsi, --ceph, not both".to_owned());
        }
        _ => return Err("say where the box is, with --nfs, --iscsi or --ceph".to_owned()),
    };

    match chosen {
        ("nfs", Some((address, None, Some(path))), None) => {
            if let Some(ver) = take("--nfs-version")
                && ver != "3"
            {
                return Err(format!(
                    "--nfs-version {}: NineLives speaks NFS version 3 over TCP without kernel mounts",
                    escape(ver.as_bytes())
                ));
            }
            set("kind", "nfs".into());
            set("address", address.to_string().into());
            set("path", path.into());
            for (flag, field) in [("--user", "user"), ("--group", "group")] {
                if let Some(n) = take(flag) {
                    let n = n.parse::<u32>().map_err(|_| {
                        format!("{flag} is a number for --nfs, the one that owns the share")
                    })?;
                    set(field, n.into());
                }
            }
        }
        ("iscsi", Some((address, port, None)), None) => {
            set("kind", "iscsi".into());
            set("address", address.to_string().into());
            if let Some(port) = port {
                set("port", port.into());
            }
            let target = take_either(take, "--target", "--target-iqn")?
                .ok_or("name the target with --target <iqn> (or --target-iqn <iqn>)")?;
            set("target", target.into());
            if let Some(init) = take_either(take, "--initiator", "--initiator-iqn")? {
                set("initiator", init.into());
            }
            let credential = take_either(take, "--credential", "--chap-secret")?;
            match (take("--user"), credential) {
                (None, None) => {}
                (Some(user), Some(credential)) => {
                    set("user", user.into());
                    set("credential", credential.into());
                }
                _ => {
                    return Err(
                        "a target's sign-in is --user <name> with --credential <name> \
                         (or --chap-secret <name>), the stored password's name (fx credential set)"
                            .to_owned(),
                    );
                }
            }
        }
        ("ceph", None, Some(mons_raw)) => {
            let monitors = ceph_monitors(&mons_raw)?;
            if osd_cidrs.is_empty() {
                return Err(
                    "declare the Ceph OSD subnet(s) with --osd-cidr <cidr> (ADR 0040)".to_owned(),
                );
            }
            let cidrs = std::mem::take(osd_cidrs);
            let pool = take("--pool").ok_or("name the RBD pool with --pool <pool>")?;
            let user = take("--user")
                .ok_or("name the CephX client id with --user <user> (without client. prefix)")?;
            let credential = take("--credential").ok_or(
                "name the stored CephX credential with --credential <name> (fx credential set)",
            )?;
            set("kind", "ceph".into());
            set(
                "monitors",
                monitors
                    .into_iter()
                    .map(|m| Value::String(m.to_string()))
                    .collect(),
            );
            set("osd_cidrs", cidrs.into_iter().map(Value::String).collect());
            if let Some(ports_raw) = take("--osd-ports") {
                let (min, max) = osd_ports_of(&ports_raw)?;
                set("osd_ports", json!({"min": min, "max": max}));
            }
            set("pool", pool.into());
            if let Some(ns) = take("--rados-namespace") {
                set("rados_namespace", ns.into());
            }
            set("user", user.into());
            set("credential", credential.into());
            if let Some(enc) = take("--encryption") {
                set("encryption", enc.into());
            }
        }
        _ => return Err("say where the box is, with --nfs, --iscsi or --ceph".to_owned()),
    }
    let body = Value::Object(body);
    body::storage(&body).map_err(|e| e.to_string())?;
    Ok(body)
}

const NUMBERS: &str = "an address is numbers, such as 10.0.0.5 or [fd00::5], since whoever \
                       answers for a name could choose which box the machines write to";

/// `10.0.0.5:/volume1/vms` or `[fd00::5]:/volume1/vms`.
fn share_of(share: &str) -> Result<(IpAddr, &str), String> {
    let (address, path) = share
        .split_once(":/")
        .ok_or("--nfs is <address>:<path>, such as 10.0.0.5:/volume1/vms")?;
    let at = share.len().saturating_sub(path.len()).saturating_sub(1);
    Ok((address_of(address)?, share.get(at..).unwrap_or_default()))
}

/// `10.0.0.6`, `10.0.0.6:3261`, `fd00::6` or `[fd00::6]:3261`.
fn portal(at: &str) -> Result<(IpAddr, Option<u16>), String> {
    if let Ok(address) = address_of(at) {
        return Ok((address, None));
    }
    let with_port = at.parse::<SocketAddr>();
    let with_port =
        with_port.map_err(|_| format!("--iscsi {}: {NUMBERS}", escape(at.as_bytes())))?;
    Ok((with_port.ip(), Some(with_port.port())))
}

/// Comma-separated Ceph monitor endpoints; port defaults to `3300` (msgr2) when omitted.
fn ceph_monitors(raw: &str) -> Result<Vec<SocketAddr>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let addr = if let Ok(ip) = address_of(part) {
            SocketAddr::new(ip, CEPH_MSGR2_PORT)
        } else {
            part.parse::<SocketAddr>()
                .map_err(|_| format!("--ceph {}: {NUMBERS}", escape(part.as_bytes())))?
        };
        out.push(addr);
    }
    Ok(out)
}

/// `6800-7300` -> `(6800, 7300)`.
fn osd_ports_of(raw: &str) -> Result<(u16, u16), String> {
    let (min_s, max_s) = raw
        .split_once('-')
        .ok_or("--osd-ports is <min>-<max>, such as 6800-7300")?;
    let min = min_s
        .parse::<u16>()
        .map_err(|_| "--osd-ports min is not a port number".to_owned())?;
    let max = max_s
        .parse::<u16>()
        .map_err(|_| "--osd-ports max is not a port number".to_owned())?;
    Ok((min, max))
}

fn address_of(text: &str) -> Result<IpAddr, String> {
    let bare = text.strip_prefix('[').and_then(|t| t.strip_suffix(']'));
    let read = match bare {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6),
        None => text.parse::<IpAddr>().ok(),
    };
    read.ok_or_else(|| format!("{}: {NUMBERS}", escape(text.as_bytes())))
}

/// `fx storage list`, for people: a row for each box.
pub(crate) fn text(found: &Boxes) -> String {
    let mut out = String::new();
    for (name, of) in &found.boxes {
        let get = |field: &str| match of.get(field) {
            Some(Value::String(s)) => escape(s.as_bytes()),
            Some(v) => escape(v.to_string().as_bytes()),
            None => "?".to_owned(),
        };
        let list = |field: &str| match of.get(field).and_then(Value::as_array) {
            Some(items) => items
                .iter()
                .map(|v| match v {
                    Value::String(s) => escape(s.as_bytes()),
                    other => escape(other.to_string().as_bytes()),
                })
                .collect::<Vec<_>>()
                .join(","),
            None => "?".to_owned(),
        };
        let at = match of.get("kind").and_then(Value::as_str) {
            Some("nfs") => format!(
                "NFS {}:{} as user {}, group {}",
                get("address"),
                get("path"),
                get("user"),
                get("group")
            ),
            Some("iscsi") => {
                let init = match of.get("initiator") {
                    Some(_) => format!(", initiator {}", get("initiator")),
                    None => String::new(),
                };
                let signs_in = match of.get("credential") {
                    Some(_) => format!(", as {} with {}", get("user"), get("credential")),
                    None => String::new(),
                };
                format!(
                    "iSCSI {} port {}, target {}{init}{signs_in}",
                    get("address"),
                    get("port"),
                    get("target")
                )
            }
            Some("ceph") => {
                let ns = match of.get("rados_namespace") {
                    Some(_) => format!(" (namespace {})", get("rados_namespace")),
                    None => String::new(),
                };
                let ports = match of.get("osd_ports").and_then(Value::as_object) {
                    Some(p) => format!(
                        ":{}..={}",
                        p.get("min")
                            .map_or_else(|| "?".to_owned(), Value::to_string),
                        p.get("max")
                            .map_or_else(|| "?".to_owned(), Value::to_string)
                    ),
                    None => String::new(),
                };
                format!(
                    "Ceph {}, pool {}{ns}, osds {}{ports}, as {} with {} ({})",
                    list("monitors"),
                    get("pool"),
                    list("osd_cidrs"),
                    get("user"),
                    get("credential"),
                    get("encryption")
                )
            }
            _ => format!("a kind that this fx doesn't know: {}", get("kind")),
        };
        out.push_str(&format!(
            "{}  {at}; added by {}\n",
            escape(name.as_bytes()),
            get("owner")
        ));
    }
    if found.boxes.is_empty() {
        out.push_str("no storage box is on record\n");
    }
    if !found.whole {
        out.push_str(
            "a box may be missing: the records are not read from their beginning, which is gone \
             or too long ago\n",
        );
    }
    out
}

/// `fx storage list --json`.
pub(crate) fn json(found: &Boxes) -> String {
    let all = json!({"command": "storage list", "namespace": CONTROL, "storage": found.boxes,
        "complete": found.whole});
    escaped(all).to_string()
}

#[cfg(test)]
mod tests;
