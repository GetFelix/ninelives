//! The bodies of `network/create@1` and `network/change@1`
//! (volumes-and-networks.md, "Networks"). Read strictly: a field that this
//! build doesn't know is an error, so that a request never means less than the
//! person asked.
//!
//! What needs the other networks, such as an overlap or a VLAN that is taken,
//! is the controller's to say. What is wrong with a body by itself is said
//! here, so admission refuses it before the controller sees it.

use std::net::Ipv4Addr;

use serde_json::{Map, Value};

use crate::alloc::NetworkAsk;
use crate::{Kind, LAN_VLAN, NetworkError, TUNNELS, VLANS};

/// Why a body was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyError {
    /// Not an object, a field that is missing, of another type or unknown.
    Shape(String),
    Network(NetworkError),
    /// A VLAN named for a LAN, which has none.
    LanVlan,
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shape(what) => f.write_str(what),
            Self::Network(NetworkError::Vlan) => f.write_str("vlan is not 1 to 4094"),
            Self::Network(NetworkError::Subnet) => {
                f.write_str("subnet is not a range of /8 to /30 with no bits after it")
            }
            Self::Network(NetworkError::Address) => {
                f.write_str("the gateway or the pool's last address is not a host of the subnet, or they are the same")
            }
            Self::Network(NetworkError::Pool) => f.write_str(
                "pool is not two addresses of the subnet, the lower first, without the gateway between them",
            ),
            Self::Network(NetworkError::Dns) => f.write_str("dns has more than 3 addresses"),
            Self::Network(NetworkError::Copy) => {
                f.write_str("only an app's copy has a network of a copy, and none is asked for here")
            }
            Self::LanVlan => f.write_str("a network of kind lan has no vlan"),
        }
    }
}

/// The body of `network/create@1`.
pub fn create(body: &Value) -> Result<(Kind, NetworkAsk), BodyError> {
    let mut fields = fields(body)?;
    let kind = match fields.remove("kind").as_ref().and_then(Value::as_str) {
        Some("private") => Kind::Private,
        Some("lan") => Kind::Lan,
        _ => return shape("kind is not private or lan"),
    };
    let ask = ask(fields)?;
    checked(&ask, kind)?;
    Ok((kind, ask))
}

/// The body of `network/change@1`: the network whole, of the kind it has. A
/// LAN's can't be told from here, so what only one kind allows is for the
/// controller.
pub fn change(body: &Value) -> Result<NetworkAsk, BodyError> {
    let ask = ask(fields(body)?)?;
    checked(&ask, Kind::Private)?;
    Ok(ask)
}

/// The body of `network/copy@1`: the network it is a copy of, and the app's copy
/// that it is for. Nobody asks for one by itself: admission makes it with an app's
/// copy (copies-and-undo.md).
pub fn copy(body: &Value) -> Result<(String, String), BodyError> {
    let mut fields = fields(body)?;
    let mut name = |field: &str| match fields.remove(field) {
        Some(Value::String(name)) if crate::alloc::name_ok(&name) => Ok(name),
        _ => shape(format!("{field} is not a name")),
    };
    let asked = (name("of")?, name("copy")?);
    if let Some(field) = fields.keys().next() {
        return shape(format!("{field:?} is not a field this build knows"));
    }
    Ok(asked)
}

fn checked(ask: &NetworkAsk, kind: Kind) -> Result<(), BodyError> {
    let vlan = match (kind, ask.vlan) {
        (Kind::Lan, Some(_)) => return Err(BodyError::LanVlan),
        (Kind::Lan, None) => LAN_VLAN,
        // Without one the controller picks a number, always a good one.
        (Kind::Private, None) => *TUNNELS.start(),
        (Kind::Private, Some(vlan)) if !VLANS.contains(&vlan) => {
            return Err(BodyError::Network(NetworkError::Vlan));
        }
        (Kind::Private, Some(vlan)) => vlan,
    };
    ask.network(kind, vlan).map_err(BodyError::Network)?;
    Ok(())
}

/// Provenance recorded in a `network/create@1` or `network/change@1` body by
/// `fx undo` (copies-and-undo.md, "Rules"): `{"to": <request>}` naming the
/// `sys.intake` offset it puts the network back to, or `{"time": "<rfc3339>"}`
/// when reverting to a timestamp with no prior request number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoMeta {
    pub to: Option<u64>,
    pub time: Option<String>,
}

/// Reads the optional `undo` metadata field from a network request body.
pub fn undo_meta(body: &Value) -> Result<Option<UndoMeta>, BodyError> {
    let fields = fields(body)?;
    match fields.get("undo") {
        None => Ok(None),
        Some(value) => parse_undo(value).map(Some),
    }
}

fn parse_undo(value: &Value) -> Result<UndoMeta, BodyError> {
    let mut fields = match value {
        Value::Object(fields) => fields.clone(),
        _ => return shape(r#"undo is not {"to": <request>}"#),
    };
    let to = match fields.remove("to") {
        None => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n),
            None => return shape("undo.to is not a request offset"),
        },
    };
    let time = match fields.remove("time") {
        None => None,
        Some(Value::String(s))
            if !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| (0x20..=0x7e).contains(&b)) =>
        {
            Some(s)
        }
        Some(_) => return shape("undo.time is not 1 to 64 printable ASCII bytes"),
    };
    if let Some(field) = fields.keys().next() {
        return shape(format!("undo.{field:?} is not a field this build knows"));
    }
    if to.is_none() && time.is_none() {
        return shape(r#"undo must name "to" or "time""#);
    }
    Ok(UndoMeta { to, time })
}

fn ask(mut fields: Map<String, Value>) -> Result<NetworkAsk, BodyError> {
    if let Some(undo) = fields.remove("undo") {
        parse_undo(&undo)?;
    }
    let subnet = fields.remove("subnet");
    let subnet = subnet.as_ref().and_then(Value::as_str);
    let subnet = subnet.and_then(|s| s.split_once('/'));
    let parsed = subnet.and_then(|(at, prefix)| {
        // One spelling: `u8` reads +24 and 024 too.
        let prefix = prefix
            .parse::<u8>()
            .ok()
            .filter(|p| p.to_string() == prefix);
        Some((at.parse::<Ipv4Addr>().ok()?, prefix?))
    });
    let Some((subnet, prefix)) = parsed else {
        return shape("subnet is not such as 10.20.0.0/24");
    };
    let pool = addresses(fields.remove("pool"), "pool")?;
    let [first, last] = pool[..] else {
        return shape("pool is not two addresses, the first and the last");
    };
    let gateway = match fields.remove("gateway") {
        None => None,
        Some(value) => Some(address(&value, "gateway")?),
    };
    let dns = match fields.remove("dns") {
        None => Vec::new(),
        some => addresses(some, "dns")?,
    };
    let vlan = match fields.remove("vlan") {
        None => None,
        Some(value) => match value.as_u64().and_then(|v| u16::try_from(v).ok()) {
            Some(vlan) => Some(vlan),
            None => return Err(BodyError::Network(NetworkError::Vlan)),
        },
    };
    if let Some(field) = fields.keys().next() {
        return shape(format!("{field:?} is not a field this build knows"));
    }
    Ok(NetworkAsk {
        subnet,
        prefix,
        pool: (first, last),
        gateway,
        dns,
        vlan,
    })
}

fn fields(body: &Value) -> Result<Map<String, Value>, BodyError> {
    match body {
        Value::Object(fields) => Ok(fields.clone()),
        _ => shape("the body is not an object"),
    }
}

fn addresses(value: Option<Value>, field: &str) -> Result<Vec<Ipv4Addr>, BodyError> {
    match value {
        Some(Value::Array(list)) => list.iter().map(|v| address(v, field)).collect(),
        _ => shape(format!("{field} is not a list of addresses")),
    }
}

fn address(value: &Value, field: &str) -> Result<Ipv4Addr, BodyError> {
    match value.as_str().and_then(|s| s.parse().ok()) {
        Some(address) => Ok(address),
        None => shape(format!("{field} is not an IPv4 address")),
    }
}

fn shape<T>(what: impl Into<String>) -> Result<T, BodyError> {
    Err(BodyError::Shape(what.into()))
}

#[cfg(test)]
mod tests;
