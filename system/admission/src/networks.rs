//! Requests about networks, which the address controller (`nl-ipam`) acts on.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_ipam::alloc::{NetworkAsk, name_ok};
use nl_ipam::{Kind, body};

use serde_json::{Value, json};

use crate::invalid;

/// A grant for a network on the wire the machines are on.
const LAN: &str = "network.lan";
/// A grant for naming the VLAN of a private network.
const VLAN: &str = "network.vlan";

pub(crate) const ALSO: &[&str] = &[LAN, VLAN];

pub(crate) fn create(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    let (kind, ask) = body::create(&asked.request.body).map_err(invalid)?;
    let kept = if kind == Kind::Lan {
        asked.holds(LAN, &asked.request.key)?;
        json!({"lan": true})
    } else {
        Value::Null
    };
    vlan(asked, &ask, kept)
}

/// Whether `network` is the wire the machines are on, by the request that made
/// it. An app's copy has no network in place of that one.
pub(crate) fn is_lan(asked: &Asked, network: &str) -> bool {
    let network = asked.other("network", network);
    network.is_some_and(|network| network.body.get("lan").is_some())
}

/// A change doesn't say of which kind the network is. It can't make a LAN of
/// another, so it needs no more than the grant to change this one.
pub(crate) fn change(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    let ask = body::change(&asked.request.body).map_err(invalid)?;
    let kept = asked.held().map_or(Value::Null, |held| held.body.clone());
    vlan(asked, &ask, kept)
}

pub(crate) fn delete(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    nothing(asked)?;
    Ok(Change::Delete.into())
}

fn vlan(asked: &Asked, ask: &NetworkAsk, kept: Value) -> Result<Allowed, Refusal> {
    if ask.vlan.is_some() {
        asked.holds(VLAN, &asked.request.key)?;
    }
    Ok(Change::Hold(kept).into())
}

fn named(asked: &Asked) -> Result<(), Refusal> {
    if name_ok(&asked.request.key) {
        Ok(())
    } else {
        Err(Refusal::new(
            "invalid_key",
            "a network's name is 1 to 32 of a-z, 0-9 and -, with no - at either end",
        ))
    }
}

/// A body with nothing in it.
pub(crate) fn nothing(asked: &Asked) -> Result<(), Refusal> {
    match asked.request.body.as_object() {
        Some(fields) if fields.is_empty() => Ok(()),
        _ => Err(invalid("the body is not {}")),
    }
}
