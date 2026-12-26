//! The tunnel between the machines (net-bridge.md, "The tunnel"): one WireGuard
//! interface per machine, and a VXLAN interface through it per guest network
//! with a number from 4096 up.
//!
//! VXLAN's packets go between link-local addresses of the WireGuard interface.
//! With any other kind the kernel forgets, for a machine it learned, which
//! interface it is behind, and sends the guests' frames out by the routing
//! table, unencrypted. A link-local address it can't use without the interface.
//!
//! What the kernel holds is the only state: a helper that starts again reads it
//! back.

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use rustix::net::netlink::GENERIC;
use rustix::rand::{GetRandomFlags, getrandom};

use super::{Error, Netlink, Socket, unreadable};
use crate::names::{Network, TUNNEL_MTU};
use crate::rtnl::{self, Reply, Vxlan};
use crate::wg::{self, Device, Key, Machine, PER_MESSAGE};

/// The machine's WireGuard interface.
pub const WIREGUARD: &str = "nlw0";

const WIREGUARD_MTU: u32 = 1440;

/// WireGuard's half of the tunnel, once it is there.
#[derive(Debug)]
pub(super) struct Tunnel {
    wg: Socket,
    family: u16,
    link: u32,
    key: Key,
}

impl Netlink {
    /// This machine's public key for the tunnel. The first call in a boot
    /// makes the interface and its key, which stays in the kernel; a helper
    /// that starts again finds both.
    pub fn tunnel_key(&mut self) -> Result<Key, Error> {
        Ok(self.tunnel()?.key)
    }

    /// `others` is every other machine that guest networks go to. One that isn't
    /// in the list any more is cut off, and one that was keeps its session.
    pub fn machines(&mut self, others: &[Machine]) -> Result<(), Error> {
        let (link, key) = {
            let tunnel = self.tunnel()?;
            (tunnel.link, tunnel.key)
        };
        check(key, others)?;
        let had = self.wireguard_has()?.machines;
        let tunnels = self.tunnels()?;
        let gone: Vec<Key> = had
            .iter()
            .map(|m| m.key)
            .filter(|key| !others.iter().any(|m| m.key == *key))
            .collect();
        for keys in gone.chunks(PER_MESSAGE) {
            // What leads to a machine goes before the machine does, so if this
            // stops half way the next list still finds it in WireGuard.
            for (index, key) in tunnels
                .iter()
                .flat_map(|t| keys.iter().map(move |k| (*t, k)))
            {
                self.request("forget a machine", |s| {
                    rtnl::vxlan_forget(s, index, key.inside())
                })?;
            }
            self.wg("cut a machine off", |s, family| {
                wg::remove(s, family, WIREGUARD, keys)
            })?;
        }
        let new: Vec<Machine> = others
            .iter()
            .copied()
            .filter(|m| !had.contains(m))
            .collect();
        for machines in new.chunks(PER_MESSAGE) {
            self.wg("add a machine to the tunnel", |s, family| {
                wg::add(s, family, WIREGUARD, machines)
            })?;
        }
        for index in tunnels {
            self.reach(index, link, others)?;
        }
        Ok(())
    }

    /// `nlx<number>`, a port of the network's bridge that goes to every machine
    /// WireGuard has. Finished like the bridge if an earlier one was left part
    /// way.
    pub(super) fn vxlan(&mut self, network: Network, bridge: u32) -> Result<u32, Error> {
        let (link, from) = {
            let tunnel = self.tunnel()?;
            (tunnel.link, tunnel.key.inside())
        };
        let name = network.uplink();
        let index = match self.index(&name)? {
            Some(index) => index,
            None => {
                let max_learned = self.max_learned;
                self.request("make a tunnel", |s| {
                    rtnl::new_vxlan(
                        s,
                        &Vxlan {
                            name: &name,
                            number: network.number(),
                            link,
                            from,
                            mtu: TUNNEL_MTU.into(),
                            max_learned,
                        },
                    )
                })?;
                self.made(&name)?
            }
        };
        self.no_addresses(index)?;
        self.request("add a tunnel to its bridge", |s| {
            rtnl::set_master(s, index, bridge)
        })?;
        let machines = self.wireguard_has()?.machines;
        self.reach(index, link, &machines)?;
        self.request("bring a tunnel up", |s| rtnl::up(s, index))?;
        Ok(index)
    }

    /// These machines get what goes to everybody.
    fn reach(&mut self, index: u32, link: u32, machines: &[Machine]) -> Result<(), Error> {
        for machine in machines {
            self.request("send a tunnel to a machine", |s| {
                rtnl::vxlan_reach(s, index, link, machine.key.inside())
            })?;
        }
        Ok(())
    }

    /// The tunnels that are there, whoever made them.
    fn tunnels(&mut self) -> Result<Vec<u32>, Error> {
        let links = self.request("read the links", rtnl::dump_links)?;
        Ok(links
            .into_iter()
            .filter_map(|reply| match reply {
                Reply::Link { index, name, .. } => Network::of_tunnel(&name?).map(|_| index),
                _ => None,
            })
            .collect())
    }

    /// The WireGuard interface, made if it isn't there, with a key, its address
    /// and up.
    fn tunnel(&mut self) -> Result<&mut Tunnel, Error> {
        let tunnel = match self.tunnel.take() {
            Some(tunnel) => tunnel,
            None => self.wireguard()?,
        };
        Ok(self.tunnel.insert(tunnel))
    }

    fn wireguard(&mut self) -> Result<Tunnel, Error> {
        let link = match self.index(WIREGUARD)? {
            Some(link) => link,
            None => {
                self.request("make the tunnel's interface", |s| {
                    rtnl::new_wireguard(s, WIREGUARD, WIREGUARD_MTU)
                })?;
                self.made(WIREGUARD)?
            }
        };
        self.no_addresses(link)?;
        let mut wg = Socket::open(Some(GENERIC))?;
        let family = wg
            .request("find WireGuard", wg::find_family)?
            .first()
            .ok_or_else(|| Error::Reply("no WireGuard family".to_owned()))
            .and_then(|(_, body)| wg::family(body).map_err(unreadable))?;
        let key = match has(&mut wg, family)?.key {
            Some(key) => key,
            None => {
                let private = random()?;
                wg.request("set the tunnel's key", |s| {
                    wg::set_own(s, family, WIREGUARD, &private)
                })?;
                has(&mut wg, family)?
                    .key
                    .ok_or_else(|| Error::Reply("the tunnel has no key once set".to_owned()))?
            }
        };
        self.request("bring the tunnel's interface up", |s| rtnl::up(s, link))?;
        self.request("set the tunnel's address", |s| {
            rtnl::link_local(s, link, key.inside())
        })?;
        Ok(Tunnel {
            wg,
            family,
            link,
            key,
        })
    }

    fn wireguard_has(&mut self) -> Result<Device, Error> {
        let tunnel = self.tunnel()?;
        has(&mut tunnel.wg, tunnel.family)
    }

    fn wg(
        &mut self,
        what: &'static str,
        build: impl FnOnce(u32, u16) -> Vec<u8>,
    ) -> Result<(), Error> {
        let tunnel = self.tunnel()?;
        let family = tunnel.family;
        tunnel.wg.request(what, |s| build(s, family)).map(drop)
    }
}

fn has(wg: &mut Socket, family: u16) -> Result<Device, Error> {
    let mut device = Device::default();
    for (_, body) in wg.request("read the tunnel", |s| wg::get(s, family, WIREGUARD))? {
        device.read(&body).map_err(unreadable)?;
    }
    Ok(device)
}

fn random() -> Result<[u8; 32], Error> {
    let mut out = [0u8; 32];
    let mut at = 0usize;
    while let Some(rest) = out.get_mut(at..).filter(|rest| !rest.is_empty()) {
        at = at.saturating_add(getrandom(rest, GetRandomFlags::empty())?);
    }
    Ok(out)
}

/// Two machines with one key, one address or one place inside can't both be
/// reached, and this machine isn't one of the others.
fn check(own: Key, others: &[Machine]) -> Result<(), Error> {
    let usable = |a: Ipv4Addr| {
        !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
    };
    let (mut inside, mut addresses) = (BTreeSet::from([own.inside()]), BTreeSet::new());
    if !others.iter().all(|m| usable(m.address)) {
        return Err(Error::Machines("an address no machine has"));
    }
    if !others.iter().all(|m| inside.insert(m.key.inside())) {
        return Err(Error::Machines("one key twice, or this machine's own"));
    }
    if !others.iter().all(|m| addresses.insert(m.address)) {
        return Err(Error::Machines("one address twice"));
    }
    Ok(())
}
