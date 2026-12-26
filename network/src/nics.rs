//! Which NICs get a lease (network.md, "Which NICs"): the service's
//! `--nic` arguments, each `any`, `name:<kernel name>` or `mac:<MAC>`.
//! `any` takes every NIC that sits on a device and is not made in
//! software; a name or a MAC takes that link as the image named it.
//!
//! On a machine whose guests are on the machines' own network the init has
//! made the NIC a port of the bridge `nll0`, which has the NIC's MAC
//! (volumes-and-networks.md, "LAN: how"). There `nll0` is the machine's
//! port: `any` and the NIC's MAC take it, and no rule takes a link that is
//! a bridge's port, since an address on one is never seen.

#[cfg(test)]
mod tests;

use crate::rtnl::{ARPHRD_ETHER, Link};

/// The bridge the init makes for the machines' own network, with the NIC as
/// its port and the NIC's MAC.
pub const LAN_BRIDGE: &str = "nll0";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rule {
    Any,
    Name(String),
    Mac([u8; 6]),
}

/// The `--nic` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    rules: Vec<Rule>,
}

/// A `--nic` argument that does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadNic(pub String);

fn mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for slot in &mut out {
        let p = parts.next()?;
        if p.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

impl Selector {
    /// From the `--nic` values, at least one.
    pub fn new<'a>(args: impl IntoIterator<Item = &'a str>) -> Result<Selector, BadNic> {
        let mut rules = Vec::new();
        for a in args {
            let rule = match a.split_once(':') {
                None if a == "any" => Rule::Any,
                Some(("name", n))
                    if !n.is_empty()
                        && n.len() <= 15
                        && n.bytes()
                            .all(|c| c.is_ascii_graphic() && c != b'/' && c != b':') =>
                {
                    Rule::Name(n.to_owned())
                }
                Some(("mac", m)) => Rule::Mac(mac(m).ok_or_else(|| BadNic(a.to_owned()))?),
                _ => return Err(BadNic(a.to_owned())),
            };
            rules.push(rule);
        }
        if rules.is_empty() {
            return Err(BadNic(String::new()));
        }
        Ok(Selector { rules })
    }

    /// Whether `link` gets a lease. Never loopback, never a link that is
    /// not Ethernet or has no MAC, never a bridge's port.
    pub fn chosen(&self, link: &Link) -> bool {
        if link.kind != ARPHRD_ETHER
            || link.mac.is_none()
            || link.name == "lo"
            || link.master.is_some()
        {
            return false;
        }
        self.rules.iter().any(|r| match r {
            Rule::Any => (link.has_parent && !link.has_kind) || link.name == LAN_BRIDGE,
            Rule::Name(n) => *n == link.name,
            Rule::Mac(m) => link.mac == Some(*m),
        })
    }
}
