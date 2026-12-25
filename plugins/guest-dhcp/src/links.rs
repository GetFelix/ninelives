//! Noticing a guest port come up (guest-network.md, "Guests that set their
//! own address"): the announcement sent before QEMU opens a tap is lost,
//! so the responder announces again when a guest port gets carrier. It
//! listens to rtnetlink's link changes, which needs no capability.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use nl_net_bridge::names::is_guest_port;
use nl_net_bridge::rtnl::{self, IFF_LOWER_UP, RTMGRP_LINK, Reply};
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, send, socket_with,
};

/// The VLAN a bridge's name says it serves, `nlb<vlan>`.
fn bridge_vlan(name: &str) -> Option<u16> {
    name.strip_prefix("nlb")?.parse().ok()
}

/// Link changes in this network namespace, as the VLANs whose guest ports
/// got carrier.
#[derive(Debug)]
pub struct LinkWatch {
    fd: OwnedFd,
    /// Bridge index to its VLAN.
    bridges: HashMap<u32, u16>,
    /// Guest port index to whether it had carrier.
    carrier: HashMap<u32, bool>,
}

impl LinkWatch {
    /// Subscribes to link changes, then reads every link once, so a port
    /// that already has carrier is not taken for one that just got it.
    pub fn open() -> io::Result<Self> {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            None,
        )?;
        bind(&fd, &SocketAddrNetlink::new(0, RTMGRP_LINK))?;
        let mut w = Self {
            fd,
            bridges: HashMap::new(),
            carrier: HashMap::new(),
        };
        send(&w.fd, &rtnl::dump_links(1), SendFlags::empty())?;
        let mut buf = vec![0u8; 64 * 1024];
        'dump: loop {
            let (n, _) = recv(&w.fd, &mut buf[..], RecvFlags::empty())?;
            let replies = rtnl::parse(buf.get(..n).unwrap_or_default())
                .map_err(|e| io::Error::other(e.to_string()))?;
            for (_, reply) in replies {
                match reply {
                    Reply::Done => break 'dump,
                    Reply::Status(e) if e != 0 => {
                        return Err(Errno::from_raw_os_error(e).into());
                    }
                    other => {
                        w.note(&other);
                    }
                }
            }
        }
        rustix::fs::fcntl_setfl(
            &w.fd,
            rustix::fs::fcntl_getfl(&w.fd)? | rustix::fs::OFlags::NONBLOCK,
        )?;
        Ok(w)
    }

    /// Records a link; the VLAN if it is a guest port that just got
    /// carrier.
    fn note(&mut self, reply: &Reply) -> Option<u16> {
        let Reply::Link {
            index,
            flags,
            name: Some(name),
            master,
        } = reply
        else {
            return None;
        };
        if let Some(vlan) = bridge_vlan(name) {
            self.bridges.insert(*index, vlan);
            return None;
        }
        if !is_guest_port(name) {
            return None;
        }
        let now = flags & IFF_LOWER_UP != 0;
        let before = self.carrier.insert(*index, now).unwrap_or(false);
        let vlan = master.and_then(|m| self.bridges.get(&m).copied())?;
        (now && !before).then_some(vlan)
    }

    /// Every VLAN whose guest port got carrier since the last read, in the
    /// order they did. A removed port's entry stays: the kernel does not
    /// give its index to another link until the indexes wrap.
    pub fn read(&mut self) -> io::Result<Vec<u16>> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match recv(&self.fd, &mut buf[..], RecvFlags::empty()) {
                Ok((n, _)) => n,
                Err(Errno::AGAIN) => return Ok(out),
                Err(Errno::INTR) => continue,
                // The kernel dropped changes: start again from a full read,
                // and announce on every VLAN, as a port may have come up.
                Err(Errno::NOBUFS) => {
                    *self = Self::open()?;
                    out.extend(self.bridges.values().copied());
                    return Ok(out);
                }
                Err(e) => return Err(e.into()),
            };
            let replies = rtnl::parse(buf.get(..n).unwrap_or_default())
                .map_err(|e| io::Error::other(e.to_string()))?;
            for (_, reply) in replies {
                if let Reply::Other(rtnl::RTM_DELLINK) = reply {
                    continue;
                }
                if let Some(vlan) = self.note(&reply) {
                    out.push(vlan);
                }
            }
        }
    }
}

impl AsFd for LinkWatch {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
