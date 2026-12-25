//! The lease bounds (network.md, "What a lease may say"): what a server's
//! offer or ack may make the applier do. The parser checks every offer and
//! ack with [`check`], and the applier checks the parser's answer with it
//! again, so a parser bug reaches no further than a lease that passes.

#[cfg(test)]
mod tests;

use std::net::Ipv4Addr;

use crate::wire::{MAX_DNS, MAX_ROUTES, Reason, Reply, Route};

/// The shortest lease taken, in seconds.
pub const MIN_LEASE_SECS: u32 = 60;
/// The longest lease scheduled, in seconds: 7 days.
pub const MAX_LEASE_SECS: u32 = 7 * 24 * 3600;
/// The soonest T1 taken from the server, in seconds: a server that asks for
/// less would have every machine on the link send it a REQUEST a second.
pub const MIN_T1_SECS: u32 = 30;
/// The MTUs taken from option 26; any other is dropped.
pub const MTU_RANGE: std::ops::RangeInclusive<u16> = 576..=9001;
/// The shortest prefix of a route on the link itself.
const MIN_ON_LINK_PREFIX: u8 = 8;

/// A lease that passed every bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub server: Ipv4Addr,
    /// The routes to add, on-link ones first: option 121's, or a default
    /// route through option 3's first router when there is no option 121.
    pub routes: Vec<Route>,
    pub mtu: Option<u16>,
    pub dns: Vec<Ipv4Addr>,
    /// In seconds, at most [`MAX_LEASE_SECS`], with [`MIN_T1_SECS`] <= t1 < t2 < lease.
    pub lease_secs: u32,
    pub t1: u32,
    pub t2: u32,
}

/// Whether `a` is in `net`/`prefix`.
pub fn within(a: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let mask = u32::MAX
        .checked_shl(32u32.saturating_sub(u32::from(prefix)))
        .unwrap_or(0);
    u32::from(a) & mask == u32::from(net) & mask
}

/// Never a host's address: 0/8, 127/8, 224/4 (multicast) and 240/4 with
/// the broadcast address.
fn reserved(a: Ipv4Addr) -> bool {
    let [first, ..] = a.octets();
    first == 0 || first == 127 || first >= 224
}

/// An address a host on the network may hold.
fn host(a: Ipv4Addr) -> bool {
    !reserved(a) && !a.is_link_local()
}

/// The subnet's own address and its broadcast, which no host holds when the
/// prefix is under 31.
fn subnet_edge(a: Ipv4Addr, address: Ipv4Addr, prefix: u8) -> bool {
    if prefix >= 31 || !within(a, address, prefix) {
        return false;
    }
    let host_bits = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
    let low = u32::from(a) & host_bits;
    low == 0 || low == host_bits
}

/// Checks an offer or an ack against the bounds. A NAK has no lease.
pub fn check(r: &Reply) -> Result<Lease, Reason> {
    let server = r.server.ok_or(Reason::Server)?;
    if reserved(server) {
        return Err(Reason::Server);
    }
    let prefix = r.prefix.ok_or(Reason::Prefix)?;
    if !(1..=32).contains(&prefix) {
        return Err(Reason::Prefix);
    }
    let address = r.yiaddr;
    if !host(address) || subnet_edge(address, address, prefix) {
        return Err(Reason::Address);
    }
    let routes = routes(r, address, prefix)?;
    if r.dns.len() > MAX_DNS || r.dns.iter().any(|d| reserved(*d)) {
        return Err(Reason::Dns);
    }
    let given = r.lease_secs.ok_or(Reason::LeaseTime)?;
    if given < MIN_LEASE_SECS {
        return Err(Reason::LeaseTime);
    }
    let lease_secs = given.min(MAX_LEASE_SECS);
    let (t1, t2) = match (r.t1, r.t2) {
        (Some(t1), Some(t2)) if MIN_T1_SECS <= t1 && t1 < t2 && t2 < lease_secs => (t1, t2),
        _ => (lease_secs / 2, (lease_secs / 8).saturating_mul(7)),
    };
    Ok(Lease {
        address,
        prefix,
        server,
        routes,
        mtu: r.mtu.filter(|m| MTU_RANGE.contains(m)),
        dns: r.dns.clone(),
        lease_secs,
        t1,
        t2,
    })
}

/// Option 121's routes, or option 3's default route, each checked: a
/// destination with no host bits set, not loopback or multicast, never
/// twice; a route on the link with a prefix of 8 or more; any other
/// through a gateway on the link, which is inside the lease's prefix or a
/// route on the link of the same option.
fn routes(r: &Reply, address: Ipv4Addr, prefix: u8) -> Result<Vec<Route>, Reason> {
    let given: Vec<Route> = if r.routes.is_empty() {
        r.router
            .map(|gateway| Route {
                dest: Ipv4Addr::UNSPECIFIED,
                prefix: 0,
                gateway,
            })
            .into_iter()
            .collect()
    } else {
        r.routes.clone()
    };
    if given.len() > MAX_ROUTES {
        return Err(Reason::Route);
    }
    for (i, route) in given.iter().enumerate() {
        let host_bits = u32::MAX.checked_shr(u32::from(route.prefix)).unwrap_or(0);
        let [first, ..] = route.dest.octets();
        if route.prefix > 32
            || u32::from(route.dest) & host_bits != 0
            || (route.prefix > 0 && (first == 0 || first == 127 || first >= 224))
            || given
                .get(..i)
                .unwrap_or_default()
                .iter()
                .any(|o| o.dest == route.dest && o.prefix == route.prefix)
        {
            return Err(Reason::Route);
        }
        if route.gateway.is_unspecified() && route.prefix < MIN_ON_LINK_PREFIX {
            return Err(Reason::Route);
        }
    }
    let on_link = |g: Ipv4Addr| {
        within(g, address, prefix)
            || given
                .iter()
                .any(|o| o.gateway.is_unspecified() && within(g, o.dest, o.prefix))
    };
    for route in &given {
        let g = route.gateway;
        if g.is_unspecified() {
            continue;
        }
        if reserved(g) || g == address || subnet_edge(g, address, prefix) || !on_link(g) {
            return Err(Reason::Gateway);
        }
    }
    let (mut first, rest): (Vec<Route>, Vec<Route>) =
        given.into_iter().partition(|o| o.gateway.is_unspecified());
    first.extend(rest);
    Ok(first)
}
