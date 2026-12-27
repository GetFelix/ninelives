//! `fx storage add`, `fx storage remove` and `fx storage list`: the storage
//! boxes that volumes can be on (storage-box.md).
//!
//! `add` and `remove` each send one typed request, as `fx volume` does
//! ([`crate::typed`]). `list` reads what `vm-placement` keeps.

use std::net::IpAddr;
use std::time::Duration;

use nl_vm_placement::body;
use serde_json::{Map, Value, json};

use ninelives_reader::conn::Conn;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::storage::Boxes;

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped};
use crate::typed::{Ask, CONTROL, Given};

/// `fx storage list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct List {
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

const USAGE: &str = "give fx storage add <name> --nfs <address>:<path>, fx storage add <name> \
                     --iscsi <address> --target <target>, fx storage remove <name> or fx storage \
                     list";

/// The words and flags after `fx storage`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut once: Map<String, Value> = Map::new();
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
            flag @ ("--nfs" | "--iscsi" | "--target" | "--user" | "--group" | "--credential"
            | "--wait-secs") => {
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
        Some(_) if words.first() == Some(&"list") => {
            return Err("--wait-secs is not for fx storage list, which sends nothing".to_owned());
        }
        Some(v) => (v.parse::<u64>().ok())
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    let ask = match words.as_slice() {
        ["add", name] => Some(Ask::StorageAdd {
            name: named(name)?,
            body: added(&mut take)?,
        }),
        ["remove", name] => Some(Ask::StorageRemove { name: named(name)? }),
        ["list"] => None,
        _ => return Err(USAGE.to_owned()),
    };
    if let Some(flag) = once.keys().next() {
        let of = match (&ask, flag.as_str()) {
            (Some(Ask::StorageAdd { .. }), "--target" | "--credential") => {
                "a box with --iscsi".to_owned()
            }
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

/// The body of `storage/add@1`, checked as admission and the controller read
/// it.
fn added(take: &mut dyn FnMut(&str) -> Option<String>) -> Result<Value, String> {
    let mut body = Map::new();
    let mut set = |field: &str, value: Value| body.insert(field.to_owned(), value);
    match (take("--nfs"), take("--iscsi")) {
        (Some(share), None) => {
            let (address, path) = share_of(&share)?;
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
        (None, Some(at)) => {
            let (address, port) = portal(&at)?;
            set("kind", "iscsi".into());
            set("address", address.to_string().into());
            if let Some(port) = port {
                set("port", port.into());
            }
            let target = take("--target");
            let target = target.ok_or("name the target with --target, as the box shows it")?;
            set("target", target.into());
            match (take("--user"), take("--credential")) {
                (None, None) => {}
                (Some(user), Some(credential)) => {
                    set("user", user.into());
                    set("credential", credential.into());
                }
                _ => {
                    return Err(
                        "a target's sign-in is --user <name> with --credential <name>, the \
                         stored password's name (fx credential set)"
                            .to_owned(),
                    );
                }
            }
        }
        _ => return Err("say where the box is, with --nfs or --iscsi".to_owned()),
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
    let with_port = at.parse::<std::net::SocketAddr>();
    let with_port =
        with_port.map_err(|_| format!("--iscsi {}: {NUMBERS}", escape(at.as_bytes())))?;
    Ok((with_port.ip(), Some(with_port.port())))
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
        let at = match of.get("kind").and_then(Value::as_str) {
            Some("nfs") => format!(
                "NFS {}:{} as user {}, group {}",
                get("address"),
                get("path"),
                get("user"),
                get("group")
            ),
            Some("iscsi") => {
                let signs_in = match of.get("credential") {
                    Some(_) => format!(", as {} with {}", get("user"), get("credential")),
                    None => String::new(),
                };
                format!(
                    "iSCSI {} port {}, target {}{signs_in}",
                    get("address"),
                    get("port"),
                    get("target")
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
