//! The helper's steps (net-bridge.md, "Devices"), on an rtnetlink socket in
//! the calling thread's network namespace. One request at a time: the
//! helper serves its socket on one thread, so the check that a MAC is not
//! pinned elsewhere and the pin itself have nothing between them.

#[cfg(test)]
mod tests;

use std::fmt;
use std::io;
use std::os::fd::OwnedFd;

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, send, socket_with,
};
use rustix::time::{ClockId, clock_gettime};

use crate::names::{Mac, Vlan, guest_port};
use crate::rtnl::{self, NTF_STICKY, NUD_NOARP, PortFlags, Reply};
use crate::sys;

/// How many learned entries a bridge keeps, by default (net-bridge.md, "The
/// helper's configuration"): the uplink still learns, and a network that
/// floods the table from outside fills this and no more.
pub const MAX_LEARNED: u32 = 4096;

/// Why a step failed.
#[derive(Debug)]
pub enum Error {
    /// The uplink NIC is not on this machine.
    NoUplink(String),
    /// A guest port of the VLAN's bridge already has the MAC pinned (N3).
    MacInUse,
    /// The kernel refused a request.
    Kernel {
        what: &'static str,
        errno: Errno,
    },
    /// A reply that does not parse, or not the reply asked for.
    Reply(String),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoUplink(nic) => write!(f, "no uplink NIC {nic}"),
            Self::MacInUse => f.write_str("the MAC is pinned on another port of the bridge"),
            Self::Kernel { what, errno } => write!(f, "{what}: {errno}"),
            Self::Reply(what) => write!(f, "rtnetlink: {what}"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Errno> for Error {
    fn from(e: Errno) -> Self {
        Self::Io(e.into())
    }
}

/// The guest port flags (N2): only the pinned MAC gets in, nothing is
/// learned from the guest, nothing is flooded to it.
pub const GUEST: PortFlags = PortFlags {
    locked: true,
    learning: false,
    flood: false,
    mcast_flood: false,
};

/// The responder's: its own MAC is learned, so replies to it go to it and
/// nowhere else; broadcasts reach it, unknown unicast does not.
pub const RESPONDER: PortFlags = PortFlags {
    locked: false,
    learning: true,
    flood: false,
    mcast_flood: false,
};

/// An rtnetlink socket and the helper's steps on it.
#[derive(Debug)]
pub struct Netlink {
    fd: OwnedFd,
    seq: u32,
    /// None only in tests whose kernel has no 802.1Q: bridges stand alone.
    uplink: Option<String>,
    max_learned: u32,
}

impl Netlink {
    /// A socket in the calling thread's network namespace, with `uplink` the
    /// NIC the VLANs go out on.
    pub fn open(uplink: &str, max_learned: u32) -> Result<Self, Error> {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            None,
        )?;
        bind(&fd, &SocketAddrNetlink::new(0, 0))?;
        Ok(Self {
            fd,
            seq: 0,
            uplink: Some(uplink.to_owned()),
            max_learned,
        })
    }

    /// Bridges with no uplink, for tests on a kernel without 802.1Q, here
    /// and in the crates that use the taps socket (feature `test-util`).
    #[cfg(any(test, feature = "test-util"))]
    pub fn standalone(max_learned: u32) -> Result<Self, Error> {
        let mut nl = Self::open("", max_learned)?;
        nl.uplink = None;
        Ok(nl)
    }

    /// The VLAN's bridge and its uplink, made the first time a VLAN is asked
    /// for. The bridge's index.
    pub fn vlan(&mut self, vlan: Vlan) -> Result<u32, Error> {
        let bridge = self.bridge(vlan)?;
        if self.uplink.is_some() {
            self.uplink(vlan, bridge)?;
        }
        Ok(bridge)
    }

    fn next(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// Sends `msg` and reads until its ack or error; what came before the
    /// ack, for a request that asked for a reply, is returned.
    fn exchange(&mut self, seq: u32, msg: &[u8], what: &'static str) -> Result<Vec<Reply>, Error> {
        send(&self.fd, msg, SendFlags::empty())?;
        let mut got = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let (n, _) = recv(&self.fd, &mut buf[..], RecvFlags::empty())?;
            let replies = rtnl::parse(buf.get(..n).unwrap_or_default())
                .map_err(|e| Error::Reply(e.to_string()))?;
            for (s, reply) in replies {
                if s != seq {
                    continue;
                }
                match reply {
                    Reply::Status(0) | Reply::Done => return Ok(got),
                    Reply::Status(errno) => {
                        return Err(Error::Kernel {
                            what,
                            errno: Errno::from_raw_os_error(errno),
                        });
                    }
                    other => got.push(other),
                }
            }
        }
    }

    fn request(
        &mut self,
        what: &'static str,
        build: impl FnOnce(u32) -> Vec<u8>,
    ) -> Result<Vec<Reply>, Error> {
        let seq = self.next();
        let msg = build(seq);
        self.exchange(seq, &msg, what)
    }

    /// The index of the link named `name`, if there is one.
    pub fn index(&mut self, name: &str) -> Result<Option<u32>, Error> {
        match self.request("find a link", |s| rtnl::get_link(s, name)) {
            Ok(replies) => replies
                .into_iter()
                .find_map(|r| match r {
                    Reply::Link { index, .. } => Some(index),
                    _ => None,
                })
                .map(Some)
                .ok_or_else(|| Error::Reply(format!("no link in the reply for {name}"))),
            Err(Error::Kernel {
                errno: Errno::NODEV,
                ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The VLAN's bridge, made the first time it is asked for: a limit on
    /// learned entries, no addresses, then up. VLAN filtering stays off.
    /// The steps after making it are repeated on one that is there, and do
    /// nothing on one that is whole: a helper that stopped, or a request
    /// that failed, part way would otherwise leave it down for the boot.
    pub fn bridge(&mut self, vlan: Vlan) -> Result<u32, Error> {
        let name = vlan.bridge();
        let index = match self.index(&name)? {
            Some(index) => index,
            None => {
                let max = self.max_learned;
                match self.request("make a bridge", |s| rtnl::new_bridge(s, &name, max)) {
                    Ok(_)
                    | Err(Error::Kernel {
                        errno: Errno::EXIST,
                        ..
                    }) => {}
                    Err(e) => return Err(e),
                }
                self.made(&name)?
            }
        };
        self.no_addresses(index)?;
        self.request("bring a bridge up", |s| rtnl::up(s, index))?;
        Ok(index)
    }

    /// The VLAN's uplink on the uplink NIC, a port of the VLAN's bridge.
    /// Finished like the bridge if an earlier one was left part way.
    pub fn uplink(&mut self, vlan: Vlan, bridge: u32) -> Result<u32, Error> {
        let nic = self.uplink.clone().unwrap_or_default();
        let link = self
            .index(&nic)?
            .ok_or_else(|| Error::NoUplink(nic.clone()))?;
        let name = vlan.uplink();
        let index = match self.index(&name)? {
            Some(index) => index,
            None => {
                self.request("bring the uplink NIC up", |s| rtnl::up(s, link))?;
                self.request("make an uplink", |s| {
                    rtnl::new_vlan(s, &name, link, vlan.id())
                })?;
                self.made(&name)?
            }
        };
        self.no_addresses(index)?;
        self.request("add an uplink to its bridge", |s| {
            rtnl::set_master(s, index, bridge)
        })?;
        self.request("bring an uplink up", |s| rtnl::up(s, index))?;
        Ok(index)
    }

    /// IPv6 address generation off on `index`. A kernel without IPv6
    /// refuses the request, and gives the link no address to turn off.
    fn no_addresses(&mut self, index: u32) -> Result<(), Error> {
        match self.request("turn a link's addresses off", |s| {
            rtnl::no_addresses(s, index)
        }) {
            Ok(_)
            | Err(Error::Kernel {
                errno: Errno::AFNOSUPPORT,
                ..
            }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn made(&mut self, name: &str) -> Result<u32, Error> {
        self.index(name)?
            .ok_or_else(|| Error::Reply(format!("{name} is not there once made")))
    }

    /// Whether `bridge` has `mac` pinned on a port: a static, sticky entry,
    /// which only the helper adds, and only on guest ports.
    fn pinned(&mut self, bridge: u32, mac: Mac) -> Result<bool, Error> {
        let entries = self.request("read the bridge's entries", |s| rtnl::dump_fdb(s, bridge))?;
        Ok(entries.into_iter().any(|r| {
            matches!(r, Reply::Neigh { state, flags, mac: Some(m), master, .. }
                if m == mac.bytes()
                    && state & NUD_NOARP != 0
                    && flags & NTF_STICKY != 0
                    && master.is_none_or(|b| b == bridge))
        }))
    }

    /// A guest port on `vlan` for `mac`: a tap named by the time since boot,
    /// made a port of the VLAN's bridge with no addresses, locked, learning
    /// and flooding off, the MAC pinned on it, and only then up (N2). The
    /// MAC must not be pinned on another port of the bridge (N3). The tap
    /// goes when its descriptor is closed, also when a step here fails.
    pub fn guest_port(&mut self, vlan: Vlan, mac: Mac) -> Result<(String, OwnedFd), Error> {
        let bridge = self.vlan(vlan)?;
        if self.pinned(bridge, mac)? {
            return Err(Error::MacInUse);
        }
        let (name, tap) = self.new_tap()?;
        let index = self.made(&name)?;
        self.port(index, bridge, GUEST)?;
        self.request("pin the MAC", |s| rtnl::pin(s, index, mac.bytes()))?;
        self.request("bring a guest port up", |s| rtnl::up(s, index))?;
        Ok((name, tap))
    }

    /// The responder's tap on `vlan`, `nld<vlan>`. One that is there from
    /// an earlier responder is deleted first, since only one runs.
    pub fn responder_port(&mut self, vlan: Vlan) -> Result<OwnedFd, Error> {
        let bridge = self.vlan(vlan)?;
        let name = vlan.responder();
        if let Some(old) = self.index(&name)? {
            self.request("remove the old responder port", |s| rtnl::del_link(s, old))?;
        }
        let tap = sys::tap(&name, sys::IFF_TAP | sys::IFF_NO_PI)?;
        let index = self.made(&name)?;
        self.port(index, bridge, RESPONDER)?;
        self.request("bring the responder port up", |s| rtnl::up(s, index))?;
        Ok(tap)
    }

    /// A tap with a guest port's name. A name the kernel already has, as
    /// when the clock reads the same microsecond twice, takes the next.
    fn new_tap(&mut self) -> Result<(String, OwnedFd), Error> {
        let mut micros = boot_micros();
        for _ in 0..4 {
            let name = guest_port(micros);
            match sys::tap(&name, sys::IFF_TAP | sys::IFF_NO_PI | sys::IFF_VNET_HDR) {
                Ok(fd) => return Ok((name, fd)),
                Err(e) if e.raw_os_error() == Some(Errno::BUSY.raw_os_error()) => {
                    micros = boot_micros().max(micros.saturating_add(1));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::Reply("no free guest port name".to_owned()))
    }

    /// No addresses, then a port of `bridge` with `flags`, still down.
    fn port(&mut self, index: u32, bridge: u32, flags: PortFlags) -> Result<(), Error> {
        self.no_addresses(index)?;
        self.request("add a port to its bridge", |s| {
            rtnl::set_master(s, index, bridge)
        })?;
        self.request("set a port's flags", |s| rtnl::set_port(s, index, flags))?;
        Ok(())
    }
}

fn boot_micros() -> u64 {
    let t = clock_gettime(ClockId::Boottime);
    let secs = u64::try_from(t.tv_sec).unwrap_or(0);
    let micros = u64::try_from(t.tv_nsec / 1000).unwrap_or(0);
    secs.saturating_mul(1_000_000).saturating_add(micros)
}
