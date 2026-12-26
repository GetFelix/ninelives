//! WireGuard's messages (net-bridge.md, "The tunnel"), over generic netlink as
//! `<linux/wireguard.h>` has them. Pure, like [`crate::rtnl`].

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::rtnl::{Message, NLM_F_ACK, NLM_F_DUMP, ParseError, attrs, u16_at};

/// The family that finds the others.
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_VERSION: u8 = 1;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;
const WG_VERSION: u8 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REMOVE_ME: u32 = 1;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// The bytes of generic netlink's own header, before a message's attributes.
const GENL_HEADER: usize = 4;

/// The UDP port of every machine's tunnel. The packet filter opens it
/// (guest-network.md, "Tunnels").
pub const PORT: u16 = 51820;

/// The mark on the packets WireGuard sends, by which the packet filter tells
/// them from a program's: only `CAP_NET_ADMIN` or `CAP_NET_RAW` can set one.
pub const MARK: u32 = 0x4e4c;

/// The most machines one message carries: a list of them has to fit in 64 KiB.
pub const PER_MESSAGE: usize = 256;

/// A machine's key, the public half.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(pub [u8; 32]);

impl Key {
    /// Where the machine with this key is inside the tunnel: a link-local
    /// address with the key's first 8 bytes. Nobody has to hand these out, and
    /// a machine can't pick a key for another's: it would have to try 2^64.
    pub fn inside(self) -> Ipv6Addr {
        let mut address = [0; 16];
        let inside = [0xfe, 0x80, 0, 0, 0, 0, 0, 0].into_iter().chain(self.0);
        for (slot, byte) in address.iter_mut().zip(inside) {
            *slot = byte;
        }
        address.into()
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0.iter().take(4) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("…")
    }
}

/// Another machine of the cluster that guest networks go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Machine {
    pub key: Key,
    /// Its address on the machines' network, where its tunnel listens.
    pub address: Ipv4Addr,
}

/// Asks for the number of WireGuard's family.
pub fn find_family(seq: u32) -> Vec<u8> {
    Message::new(GENL_ID_CTRL, NLM_F_ACK, seq)
        .genl(CTRL_CMD_GETFAMILY, CTRL_VERSION)
        .name(CTRL_ATTR_FAMILY_NAME, "wireguard")
        .finish()
}

/// The number in the answer to [`find_family`].
pub fn family(body: &[u8]) -> Result<u16, ParseError> {
    attributes(body)
        .find(|(kind, _)| *kind == CTRL_ATTR_FAMILY_ID)
        .ok_or(ParseError("no family"))
        .and_then(|(_, value)| u16_at(value, 0))
}

/// Gives the interface `name` its own key, the port and the mark.
pub fn set_own(seq: u32, family: u16, name: &str, private: &[u8; 32]) -> Vec<u8> {
    Message::new(family, NLM_F_ACK, seq)
        .genl(WG_CMD_SET_DEVICE, WG_VERSION)
        .name(WGDEVICE_A_IFNAME, name)
        .attr(WGDEVICE_A_PRIVATE_KEY, private)
        .attr(WGDEVICE_A_LISTEN_PORT, &PORT.to_ne_bytes())
        .attr(WGDEVICE_A_FWMARK, &MARK.to_ne_bytes())
        .finish()
}

/// Adds these machines, or moves the ones it has to their new addresses. Each
/// may send from its own address inside and no other. At most
/// [`PER_MESSAGE`].
pub fn add(seq: u32, family: u16, name: &str, machines: &[Machine]) -> Vec<u8> {
    let mut m = peers(seq, family, name);
    for machine in machines {
        m = m
            .begin(0)
            .attr(WGPEER_A_PUBLIC_KEY, &machine.key.0)
            .attr(WGPEER_A_FLAGS, &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes())
            .attr(WGPEER_A_ENDPOINT, &sockaddr(machine.address))
            .begin(WGPEER_A_ALLOWEDIPS)
            .begin(0)
            .attr(WGALLOWEDIP_A_FAMILY, &AF_INET6.to_ne_bytes())
            .attr(WGALLOWEDIP_A_IPADDR, &machine.key.inside().octets())
            .attr(WGALLOWEDIP_A_CIDR_MASK, &[128])
            .end()
            .end()
            .end();
    }
    m.end().finish()
}

/// Takes the machines with these keys away, with every session they have. At
/// most [`PER_MESSAGE`].
pub fn remove(seq: u32, family: u16, name: &str, keys: &[Key]) -> Vec<u8> {
    let mut m = peers(seq, family, name);
    for key in keys {
        m = m
            .begin(0)
            .attr(WGPEER_A_PUBLIC_KEY, &key.0)
            .attr(WGPEER_A_FLAGS, &WGPEER_F_REMOVE_ME.to_ne_bytes())
            .end();
    }
    m.end().finish()
}

fn peers(seq: u32, family: u16, name: &str) -> Message {
    Message::new(family, NLM_F_ACK, seq)
        .genl(WG_CMD_SET_DEVICE, WG_VERSION)
        .name(WGDEVICE_A_IFNAME, name)
        .begin(WGDEVICE_A_PEERS)
}

/// `struct sockaddr_in`.
fn sockaddr(address: Ipv4Addr) -> [u8; 16] {
    let mut out = [0; 16];
    let fields = [
        &AF_INET.to_ne_bytes()[..],
        &PORT.to_be_bytes(),
        &address.octets(),
    ];
    for (slot, byte) in out.iter_mut().zip(fields.concat()) {
        *slot = byte;
    }
    out
}

/// Asks for the interface's own key and its machines, in one or more messages.
pub fn get(seq: u32, family: u16, name: &str) -> Vec<u8> {
    Message::new(family, NLM_F_DUMP, seq)
        .genl(WG_CMD_GET_DEVICE, WG_VERSION)
        .name(WGDEVICE_A_IFNAME, name)
        .finish()
}

/// What an interface has, from the answers to [`get`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    /// Its own public key; none until [`set_own`].
    pub key: Option<Key>,
    /// Its machines, each where WireGuard last heard from it or was told it is.
    pub machines: Vec<Machine>,
}

impl Device {
    /// Reads one more message of the answer. A machine that didn't fit whole
    /// at the end of one begins the next again, with the rest of what the
    /// kernel says of it.
    pub fn read(&mut self, body: &[u8]) -> Result<(), ParseError> {
        for (kind, value) in attributes(body) {
            match kind {
                WGDEVICE_A_PUBLIC_KEY => self.key = Some(key(value)?),
                WGDEVICE_A_PEERS => {
                    for (_, peer) in attrs(value) {
                        let more = machine(peer)?;
                        if self.machines.last().is_none_or(|last| last.key != more.key) {
                            self.machines.push(more);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn machine(peer: &[u8]) -> Result<Machine, ParseError> {
    let (mut found, mut address) = (None, Ipv4Addr::UNSPECIFIED);
    for (kind, value) in attrs(peer) {
        match kind {
            WGPEER_A_PUBLIC_KEY => found = Some(key(value)?),
            // `struct sockaddr_in`: the family and the port come first.
            WGPEER_A_ENDPOINT if u16_at(value, 0)? == AF_INET => {
                address = value
                    .get(4..8)
                    .and_then(|ip| <[u8; 4]>::try_from(ip).ok())
                    .map_or(address, Ipv4Addr::from);
            }
            _ => {}
        }
    }
    Ok(Machine {
        key: found.ok_or(ParseError("a machine without a key"))?,
        address,
    })
}

fn key(value: &[u8]) -> Result<Key, ParseError> {
    value
        .try_into()
        .map(Key)
        .map_err(|_| ParseError("a key's length"))
}

fn attributes(body: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    attrs(body.get(GENL_HEADER..).unwrap_or_default()).into_iter()
}
