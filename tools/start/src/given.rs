//! Requests about volumes, networks and VMs made from what a person gives,
//! and what is checked of it before anything is sent. `fx` and mission
//! control's forms both make them here, so they send the same for the same
//! input and refuse it for the same reason.
//!
//! A check that takes `what` names it in its message: `fx` gives the flag,
//! a form the field. What needs the cluster is the cluster's to say.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use ninelives_reader::path::valid_id;
use serde_json::{Map, Value, json};

use crate::typed::Request;

/// The largest volume, in GiB, as `vm-placement` takes it.
pub(crate) const MAX_GIB: u32 = 65_536;

/// Longest volume name, as `vm-placement` takes it: a path's segment.
pub(crate) const MAX_VOLUME_NAME: usize = 64;

/// Longest network name.
const MAX_NETWORK_NAME: usize = 32;

/// Most DNS servers a network gives its guests.
const MAX_DNS: usize = 3;

/// `bytes` as printable ASCII: itself for 0x20 to 0x7e except `\`, `\xNN`
/// for anything else.
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) && b != b'\\' {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

/// `ninelives:<kind>@1` about `key`, made from nothing that was read, so with
/// no `if`.
pub fn request(kind: &str, key: &str, body: Value) -> Request {
    Request {
        kind: format!("ninelives:{kind}@1"),
        key: key.to_owned(),
        seen: None,
        body,
    }
}

/// `ninelives:volume/create@1` of volume `name`: filled from `image`, and on
/// `machine`, or one that carries `labels`, now, in place of the machine of
/// the first VM that uses it.
pub fn volume_create(
    name: &str,
    size_gib: u32,
    image: Option<&str>,
    machine: Option<&str>,
    labels: &[String],
) -> Request {
    let mut body = Map::new();
    body.insert("size_gib".to_owned(), size_gib.into());
    if let Some(image) = image {
        body.insert("image".to_owned(), image.into());
    }
    if machine.is_some() || !labels.is_empty() {
        let mut on = Map::new();
        if let Some(machine) = machine {
            on.insert("machine".to_owned(), machine.into());
        }
        if !labels.is_empty() {
            on.insert("labels".to_owned(), json!(labels));
        }
        body.insert("on".to_owned(), Value::Object(on));
    }
    request("volume/create", name, Value::Object(body))
}

/// A network to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// The machines' own network, and otherwise a private one.
    pub lan: bool,
    /// As [`cidr`] spells it.
    pub subnet: String,
    /// The first and last address it hands out.
    pub pool: (Ipv4Addr, Ipv4Addr),
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    /// For a private one.
    pub vlan: Option<u16>,
}

impl Network {
    /// The body of `ninelives:network/create@1`.
    pub fn body(&self) -> Result<Value, String> {
        if self.lan && self.vlan.is_some() {
            return Err("a LAN has no VLAN: it is the machines' own network".to_owned());
        }
        let mut body = Map::new();
        let kind = if self.lan { "lan" } else { "private" };
        body.insert("kind".to_owned(), kind.into());
        body.insert("subnet".to_owned(), self.subnet.as_str().into());
        let (first, last) = self.pool;
        body.insert(
            "pool".to_owned(),
            json!([first.to_string(), last.to_string()]),
        );
        if let Some(gateway) = self.gateway {
            body.insert("gateway".to_owned(), gateway.to_string().into());
        }
        if !self.dns.is_empty() {
            let dns: Vec<Value> = self.dns.iter().map(|a| a.to_string().into()).collect();
            body.insert("dns".to_owned(), Value::Array(dns));
        }
        if let Some(vlan) = self.vlan {
            body.insert("vlan".to_owned(), vlan.into());
        }
        Ok(Value::Object(body))
    }
}

/// `ninelives:vm/start@1` of VM `name`.
pub fn vm_start(name: &str) -> Request {
    request("vm/start", name, json!({}))
}

/// `ninelives:vm/stop@1` of VM `name`: a clean stop, which its machine ends
/// after two minutes, as the request names no time of its own.
pub fn vm_stop(name: &str) -> Request {
    request("vm/stop", name, json!({"how": "clean"}))
}

/// `ninelives:vm/restart@1` of VM `name`: such a stop, and a start with what
/// was changed since the last one. A VM that is off is started.
pub fn vm_restart(name: &str) -> Request {
    request("vm/restart", name, json!({"how": "clean"}))
}

/// The addresses a network hands out, `<first>-<last>`.
pub fn pool(what: &str, text: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    text.split_once('-')
        .and_then(|(a, b)| Some((a.parse::<Ipv4Addr>().ok()?, b.parse::<Ipv4Addr>().ok()?)))
        .ok_or_else(|| format!("{what} is two addresses, <first>-<last>"))
}

pub fn address(what: &str, text: &str) -> Result<Ipv4Addr, String> {
    text.parse()
        .map_err(|_| format!("{what} is an IPv4 address"))
}

/// A network's DNS servers.
pub fn dns(what: &str, dns: &[String]) -> Result<Vec<Ipv4Addr>, String> {
    if dns.len() > MAX_DNS {
        return Err(format!("{what} is given {MAX_DNS} times at most"));
    }
    dns.iter().map(|server| address(what, server)).collect()
}

pub fn vlan(what: &str, text: &str) -> Result<u16, String> {
    text.parse::<u16>()
        .ok()
        .filter(|v| (1..=4094).contains(v))
        .ok_or_else(|| format!("{what} is 1 to 4094"))
}

/// `100`, `100G` or `100GiB`, 1 to 65536.
pub fn gib(what: &str, text: &str) -> Result<u32, String> {
    whole_gib(text).ok_or_else(|| {
        format!(
            "{what} {} is not 1 to {MAX_GIB} GiB, such as 100GiB",
            escape(text.as_bytes())
        )
    })
}

pub(crate) fn whole_gib(text: &str) -> Option<u32> {
    let number = text
        .strip_suffix("GiB")
        .or_else(|| text.strip_suffix('G'))
        .unwrap_or(text);
    let gib = number.parse::<u32>().ok()?;
    ((1..=MAX_GIB).contains(&gib) && gib.to_string() == number).then_some(gib)
}

pub(crate) fn volume_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_VOLUME_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn volume_name(name: &str) -> Result<String, String> {
    match volume_name_ok(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a volume's name: 1 to {MAX_VOLUME_NAME} of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

pub fn network_name(name: &str) -> Result<String, String> {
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

pub fn vm_name(name: &str) -> Result<String, String> {
    match valid_id(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a VM's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

/// A machine's name or one of the labels it carries.
pub fn machine_or_label(name: &str) -> Result<(), String> {
    match valid_id(name) {
        true => Ok(()),
        false => Err(format!(
            "{} is not a machine's name or a label: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

/// An image's name, `<namespace>/<id>`.
pub fn image(what: &str, image: &str) -> Result<(), String> {
    match image_ok(image) {
        true => Ok(()),
        false => Err(format!("{what} is <namespace>/<id>, such as lib/debian-13")),
    }
}

/// What a guest sees a disk by.
pub fn serial(what: &str, serial: &str) -> Result<(), String> {
    match serial_ok(serial) {
        true => Ok(()),
        false => Err(format!("{what} is 1 to 20 of A-Z, a-z, 0-9 and '-'")),
    }
}

pub(crate) fn image_ok(image: &str) -> bool {
    image
        .split_once('/')
        .is_some_and(|(namespace, id)| valid_id(namespace) && valid_id(id))
}

pub(crate) fn serial_ok(serial: &str) -> bool {
    !serial.is_empty()
        && serial.len() <= 20
        && serial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// `10.20.0.0/24`, spelled one way.
pub fn cidr(what: &str, text: &str) -> Result<String, String> {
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
            "{what} {} is not a range of /8 to /30, such as 10.20.0.0/24",
            escape(text.as_bytes())
        )),
    }
}

#[cfg(test)]
mod tests;
