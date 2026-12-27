//! Which port is which VM's card. net-bridge's helper pins a card's MAC on its
//! port, and only the helper can: so the entry that is static and sticky says
//! whose port it is, whatever the guest sends. Reading them, and hearing of
//! changes, needs no capability.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::OwnedFd;

use nl_net_bridge::names::Network;
use nl_net_bridge::rtnl::{self, NTF_STICKY, NUD_NOARP, RTMGRP_LINK, Reply};
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, send, socket_with,
};

use crate::record::Which;

/// linux/rtnetlink.h's `RTMGRP_NEIGH`: the bridges' entries among them.
const RTMGRP_NEIGH: u32 = 0x4;

/// Each card's port, by its index, and which card it is.
pub type Ports = BTreeMap<u32, Which>;

/// Hears of ports that come and go.
#[derive(Debug)]
pub struct Watch(OwnedFd);

fn socket(groups: u32) -> io::Result<OwnedFd> {
    let flags = SocketFlags::CLOEXEC;
    let fd = socket_with(AddressFamily::NETLINK, SocketType::RAW, flags, None)?;
    bind(&fd, &SocketAddrNetlink::new(0, groups))?;
    Ok(fd)
}

/// The port, the bridge and the MAC of the card that `reply` is about, if it is
/// about one.
fn card(reply: &Reply) -> Option<(u32, Option<u32>, [u8; 6])> {
    match reply {
        Reply::Neigh {
            port,
            state,
            flags,
            mac: Some(mac),
            master,
        } if state & NUD_NOARP != 0 && flags & NTF_STICKY != 0 => Some((*port, *master, *mac)),
        _ => None,
    }
}

/// The replies in one datagram.
fn replies(fd: &OwnedFd, room: &mut [u8]) -> io::Result<Vec<Reply>> {
    let n = loop {
        match recv(fd, &mut *room, RecvFlags::empty()) {
            Ok((n, _)) => break n,
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    };
    let parsed = rtnl::parse(room.get(..n).unwrap_or_default());
    let parsed = parsed.map_err(|e| io::Error::other(e.to_string()))?;
    Ok(parsed.into_iter().map(|(_, reply)| reply).collect())
}

/// The answers to `ask`, which asks for all of something.
fn all(ask: &[u8]) -> io::Result<Vec<Reply>> {
    let fd = socket(0)?;
    send(&fd, ask, SendFlags::empty())?;
    let mut room = vec![0; 64 << 10];
    let mut out = Vec::new();
    loop {
        for reply in replies(&fd, &mut room)? {
            match reply {
                Reply::Done => return Ok(out),
                Reply::Status(e) if e != 0 => return Err(io::Error::from_raw_os_error(e)),
                reply => out.push(reply),
            }
        }
    }
}

/// Every card's port on this machine now.
pub fn ports() -> io::Result<Ports> {
    let links = all(&rtnl::dump_links(1))?;
    let networks: BTreeMap<u32, u16> = links
        .iter()
        .filter_map(|link| match link {
            Reply::Link {
                index,
                name: Some(name),
                ..
            } => Some((*index, Network::of_bridge(name)?.number())),
            _ => None,
        })
        .collect();
    // No bridge has the index 0: every one's entries.
    let entries = all(&rtnl::dump_fdb(1, 0))?;
    let cards = entries.iter().filter_map(card);
    Ok(cards
        .filter_map(|(port, bridge, mac)| Some((port, (*networks.get(&bridge?)?, mac))))
        .collect())
}

impl Watch {
    pub fn open() -> io::Result<Self> {
        socket(RTMGRP_LINK | RTMGRP_NEIGH).map(Self)
    }

    /// Waits until a card's port may have come. A port that goes is no hurry:
    /// its entry is nobody's then, since no port gets its index again.
    pub fn next(&self) -> io::Result<()> {
        let mut room = vec![0; 64 << 10];
        loop {
            match replies(&self.0, &mut room) {
                Ok(all) if all.iter().any(|reply| card(reply).is_some()) => return Ok(()),
                Ok(_) => {}
                // More changes than there was room for: one may have been it.
                Err(e) if e.raw_os_error() == Some(Errno::NOBUFS.raw_os_error()) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }
}
