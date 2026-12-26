//! Putting a network back as it was (copies-and-undo.md, "Putting back"):
//! the controller at two moments in, the one request that puts the
//! network's entry back out, with what it changes.
//!
//! As vm-placement's `undo` for a VM, both moments come from a replay of the
//! controller's inputs, and the request is tried on a copy of the later one.

use std::fmt;
use std::net::Ipv4Addr;

use super::{Cause, Input, Ipam, NetworkAsk, NetworkRefusal, NetworkRequest, Outcome, Record};
use crate::{Kind, Network, TUNNELS, VLANS};

/// What an undo comes to. It has sent nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Undo {
    /// There was no such network then.
    NotThere,
    /// It is as it was.
    Same,
    /// It is an app's copy's, now or then. A copy ends and isn't put back.
    OfCopy,
    /// The network was deleted, and another one of a different kind has its
    /// name. A change can't change the kind.
    OtherKind(Kind),
    /// The request that puts it back.
    Ask {
        /// A create for a network that was deleted, else a change.
        request: NetworkRequest,
        changes: Vec<Change>,
        /// Why the controller would refuse the request as things are now, or
        /// why the network can't be as it was.
        refused: Option<NetworkRefusal>,
    },
}

/// One difference that the request takes back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The network is deleted and is made again.
    Made,
    Range {
        now: (Ipv4Addr, u8),
        then: (Ipv4Addr, u8),
    },
    /// The first and last address set aside for NineLives.
    Pool {
        now: (Ipv4Addr, Ipv4Addr),
        then: (Ipv4Addr, Ipv4Addr),
    },
    Gateway {
        now: Option<Ipv4Addr>,
        then: Option<Ipv4Addr>,
    },
    Dns {
        now: Vec<Ipv4Addr>,
        then: Vec<Ipv4Addr>,
    },
    Vlan {
        now: u16,
        then: u16,
    },
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let one = |a: &Option<Ipv4Addr>| a.map_or_else(|| "none".to_owned(), |a| a.to_string());
        let all = |a: &[Ipv4Addr]| {
            if a.is_empty() {
                "none".to_owned()
            } else {
                a.iter()
                    .map(Ipv4Addr::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        let wire = |v: &u16| match VLANS.contains(v) {
            true => format!("VLAN {v}"),
            false => "the tunnel".to_owned(),
        };
        match self {
            Self::Made => f.write_str("made again"),
            Self::Range { now, then } => {
                write!(f, "range {}/{} -> {}/{}", now.0, now.1, then.0, then.1)
            }
            Self::Pool { now, then } => {
                write!(f, "pool {}-{} -> {}-{}", now.0, now.1, then.0, then.1)
            }
            Self::Gateway { now, then } => write!(f, "gateway {} -> {}", one(now), one(then)),
            Self::Dns { now, then } => write!(f, "DNS {} -> {}", all(now), all(then)),
            Self::Vlan { now, then } => write!(f, "{} -> {}", wire(now), wire(then)),
        }
    }
}

/// The request's body that gives `n`. The responder is the pool's last.
fn asked(n: &Network, vlan: Option<u16>) -> NetworkAsk {
    NetworkAsk {
        subnet: n.subnet,
        prefix: n.prefix,
        pool: (n.pool.0, n.responder),
        gateway: n.gateway,
        dns: n.dns.clone(),
        vlan,
    }
}

/// Whether both are in the same VLAN, or both go through the tunnel. Nobody
/// but the machines sees which number a network has there.
fn same_wire(one: &Network, other: &Network) -> bool {
    one.vlan == other.vlan || (TUNNELS.contains(&one.vlan) && TUNNELS.contains(&other.vlan))
}

fn changes(now: &Network, then: &Network) -> Vec<Change> {
    let mut out = Vec::new();
    let range = |n: &Network| (n.subnet, n.prefix);
    let pool = |n: &Network| (n.pool.0, n.responder);
    if range(now) != range(then) {
        out.push(Change::Range {
            now: range(now),
            then: range(then),
        });
    }
    if pool(now) != pool(then) {
        out.push(Change::Pool {
            now: pool(now),
            then: pool(then),
        });
    }
    if now.gateway != then.gateway {
        out.push(Change::Gateway {
            now: now.gateway,
            then: then.gateway,
        });
    }
    if now.dns != then.dns {
        out.push(Change::Dns {
            now: now.dns.clone(),
            then: then.dns.clone(),
        });
    }
    if !same_wire(now, then) {
        out.push(Change::Vlan {
            now: now.vlan,
            then: then.vlan,
        });
    }
    out
}

/// What puts the network `name` back from `now` to what it was at `then`.
/// Both are the controller, replayed up to a moment.
pub fn undo(then: &Ipam, now: &Ipam, name: &str) -> Undo {
    let Some(was) = then.networks.get(name) else {
        return Undo::NotThere;
    };
    let is = now.networks.get(name);
    if was.copy.is_some() || is.is_some_and(|n| n.copy.is_some()) {
        return Undo::OfCopy;
    }
    let changes = match is {
        Some(n) if n.kind != was.kind => return Undo::OtherKind(n.kind),
        Some(n) => changes(n, was),
        None => vec![Change::Made],
    };
    if changes.is_empty() {
        return Undo::Same;
    }
    let request = |vlan| match is {
        Some(_) => NetworkRequest::Change(asked(was, vlan)),
        None => NetworkRequest::Create(was.kind, asked(was, vlan)),
    };
    // Naming a VLAN takes a grant of its own, so it is named only when the
    // network doesn't have it.
    let has = is.is_some_and(|n| n.vlan == was.vlan);
    let named = (VLANS.contains(&was.vlan) && !has).then_some(was.vlan);
    let request = request(named);
    let refused = match tried(now, name, &request) {
        Ok(Some(n)) if !same_wire(&n, was) => Some(NetworkRefusal::HasVlan),
        other => other.err(),
    };
    Undo::Ask {
        request,
        changes,
        refused,
    }
}

/// What the controller would write for the request now, or why not.
fn tried(
    now: &Ipam,
    name: &str,
    request: &NetworkRequest,
) -> Result<Option<Network>, NetworkRefusal> {
    let out = now.clone().step(&Record {
        // No quarantine ends by trying.
        at_ms: 0,
        cause: Cause {
            stream: "undo".to_owned(),
            offset: 0,
        },
        input: Input::Request {
            name: name.to_owned(),
            ask: request.clone(),
        },
    });
    for o in out {
        match o {
            Outcome::NetworkEntry { network, .. } => return Ok(network),
            Outcome::NetworkRefused { reason, .. } => return Err(reason),
            _ => {}
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
