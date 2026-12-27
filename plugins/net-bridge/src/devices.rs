//! The helper's steps (net-bridge.md, "Devices"), on an rtnetlink socket in
//! the calling thread's network namespace. One request at a time: the
//! helper serves its socket on one thread, so the check that a MAC is not
//! pinned elsewhere and the pin itself have nothing between them.

#[cfg(test)]
mod tests;
mod tunnel;

use std::fmt;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

use nl_vm_rules::bpf::{FROM_GUEST, Program, TO_GUEST};
use nl_vm_rules::program::Way;
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    AddressFamily, Protocol, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, send,
    socket_with,
};
use rustix::time::{ClockId, clock_gettime};

use crate::names::{Mac, Network, guest_port};
use crate::rtnl::{
    self, NLMSG_DONE, NLMSG_ERROR, NTF_STICKY, NUD_NOARP, ParseError, PortFlags, RTM_NEWLINK, Raw,
    Reply,
};
use crate::sys;
use tunnel::Tunnel;
pub use tunnel::WIREGUARD;

/// How many learned entries a bridge keeps, by default (net-bridge.md, "The
/// helper's configuration"): the uplink still learns, and a network that
/// floods the table from outside fills this and no more.
pub const MAX_LEARNED: u32 = 4096;

/// Why a step failed.
#[derive(Debug)]
pub enum Error {
    /// The uplink NIC is not on this machine.
    NoUplink(String),
    /// Guests can't be on this machine's own network: its image's profile
    /// doesn't say so, and the init made no bridge for it.
    NoLan,
    /// A MAC on the machines' own network that they wouldn't know for a
    /// guest's.
    NotGuests(Mac),
    /// A list of machines that can't be one.
    Machines(&'static str),
    /// A guest port of the network's bridge already has the MAC pinned (N3).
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
            Self::NoLan => f.write_str("no bridge for guests on the machine's own network"),
            Self::NotGuests(mac) => write!(f, "{mac} is no guest's MAC"),
            Self::Machines(why) => write!(f, "the list of machines: {why}"),
            Self::MacInUse => f.write_str("the MAC is pinned on another port of the bridge"),
            Self::Kernel { what, errno } => write!(f, "{what}: {errno}"),
            Self::Reply(what) => write!(f, "netlink: {what}"),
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

/// A netlink socket. One request at a time, each answered before the next.
#[derive(Debug)]
struct Socket {
    fd: OwnedFd,
    seq: u32,
}

/// One message of an answer that isn't its end: its kind and what follows the
/// header.
type Answer = (u16, Vec<u8>);

impl Socket {
    fn open(protocol: Option<Protocol>) -> Result<Self, Error> {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            protocol,
        )?;
        bind(&fd, &SocketAddrNetlink::new(0, 0))?;
        Ok(Self { fd, seq: 0 })
    }

    /// Sends what `build` makes and reads until its ack or error; what came
    /// before the ack, for a request that asked for a reply, is returned.
    fn request(
        &mut self,
        what: &'static str,
        build: impl FnOnce(u32) -> Vec<u8>,
    ) -> Result<Vec<Answer>, Error> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        send(&self.fd, &build(seq), SendFlags::empty())?;
        let mut got = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let (n, _) = recv(&self.fd, &mut buf[..], RecvFlags::empty())?;
            let messages = rtnl::split(buf.get(..n).unwrap_or_default()).map_err(unreadable)?;
            for m in messages.iter().filter(|m| m.seq == seq) {
                match m.kind {
                    NLMSG_DONE => return Ok(got),
                    NLMSG_ERROR => match m.reply().map_err(unreadable)? {
                        Reply::Status(errno) if errno != 0 => {
                            return Err(Error::Kernel {
                                what,
                                errno: Errno::from_raw_os_error(errno),
                            });
                        }
                        _ => return Ok(got),
                    },
                    kind => got.push((kind, m.body.to_vec())),
                }
            }
        }
    }
}

#[expect(clippy::needless_pass_by_value, reason = "map_err passes it so")]
fn unreadable(e: ParseError) -> Error {
    Error::Reply(e.to_string())
}

/// An rtnetlink socket and the helper's steps on it.
#[derive(Debug)]
pub struct Netlink {
    rt: Socket,
    /// None only in tests whose kernel has no 802.1Q: bridges stand alone.
    uplink: Option<String>,
    max_learned: u32,
    tunnel: Option<Tunnel>,
    /// What holds each guest port to its VM's firewall rules, both ways.
    rules: Option<[Program; 2]>,
}

impl Netlink {
    /// A socket in the calling thread's network namespace, with `uplink` the
    /// NIC the VLANs go out on. An empty name is a machine with no uplink:
    /// every VLAN is refused [`Error::NoUplink`], and the machines' own
    /// network and the tunnel's still work.
    pub fn open(uplink: &str, max_learned: u32) -> Result<Self, Error> {
        Ok(Self {
            rt: Socket::open(None)?,
            uplink: Some(uplink.to_owned()),
            max_learned,
            tunnel: None,
            rules: None,
        })
    }

    /// The machine's network cards, by name.
    pub fn cards(&mut self) -> Result<Vec<String>, Error> {
        let mut cards: Vec<String> = self
            .rt
            .request("list the links", rtnl::dump_links)?
            .iter()
            .filter(|(kind, _)| *kind == RTM_NEWLINK)
            .filter_map(|(_, body)| rtnl::card(body))
            .collect();
        cards.sort();
        Ok(cards)
    }

    /// Holds each guest port made from now on to its VM's firewall rules, by
    /// the program with its names in `dir` (vm-rules.md).
    pub fn set_rules(&mut self, dir: &Path) -> std::io::Result<()> {
        self.rules = Some([
            Program::open(&dir.join(FROM_GUEST), Way::FromGuest)?,
            Program::open(&dir.join(TO_GUEST), Way::ToGuest)?,
        ]);
        Ok(())
    }

    /// The NIC that VLANs go out on from now on, as [`Netlink::open`] takes it.
    pub fn set_uplink(&mut self, uplink: &str) {
        self.uplink = Some(uplink.to_owned());
    }

    /// Bridges with no uplink, for tests on a kernel without 802.1Q, here
    /// and in the crates that use the taps socket (feature `test-util`).
    #[cfg(any(test, feature = "test-util"))]
    pub fn standalone(max_learned: u32) -> Result<Self, Error> {
        let mut nl = Self::open("", max_learned)?;
        nl.uplink = None;
        Ok(nl)
    }

    /// The network's bridge and its way to the other machines, made the first
    /// time the network is asked for. The bridge's index. That of the machine's
    /// own network has the machine's address and card, so it is the init's to
    /// make and nothing here changes it.
    pub fn network(&mut self, network: Network) -> Result<u32, Error> {
        if network.is_lan() {
            return self.index(&network.bridge())?.ok_or(Error::NoLan);
        }
        let bridge = self.bridge(network)?;
        if network.is_tunnel() {
            self.vxlan(network, bridge)?;
        } else if self.uplink.is_some() {
            self.uplink(network, bridge)?;
        }
        Ok(bridge)
    }

    fn request(
        &mut self,
        what: &'static str,
        build: impl FnOnce(u32) -> Vec<u8>,
    ) -> Result<Vec<Reply>, Error> {
        self.rt
            .request(what, build)?
            .iter()
            .map(|(kind, body)| {
                Raw {
                    seq: 0,
                    kind: *kind,
                    body,
                }
                .reply()
                .map_err(unreadable)
            })
            .collect()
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

    /// The network's bridge, made the first time it is asked for: a limit on
    /// learned entries, no addresses, then up. VLAN filtering stays off.
    /// The steps after making it are repeated on one that is there, and do
    /// nothing on one that is whole: a helper that stopped, or a request
    /// that failed, part way would otherwise leave it down for the boot.
    pub fn bridge(&mut self, network: Network) -> Result<u32, Error> {
        let name = network.bridge();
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

    /// A VLAN's uplink on the uplink NIC, a port of its bridge.
    /// Finished like the bridge if an earlier one was left part way.
    pub fn uplink(&mut self, network: Network, bridge: u32) -> Result<u32, Error> {
        let nic = self.uplink.clone().unwrap_or_default();
        if nic.is_empty() {
            // The machine names no uplink (`nl-net-bridge` without --uplink).
            return Err(Error::NoUplink(nic));
        }
        let link = self
            .index(&nic)?
            .ok_or_else(|| Error::NoUplink(nic.clone()))?;
        let name = network.uplink();
        let index = match self.index(&name)? {
            Some(index) => index,
            None => {
                self.request("bring the uplink NIC up", |s| rtnl::up(s, link))?;
                self.request("make an uplink", |s| {
                    rtnl::new_vlan(s, &name, link, network.number())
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

    /// A guest port on `network` for `mac`: a tap named by the time since boot,
    /// made a port of the network's bridge with no addresses, locked, learning
    /// and flooding off, held to its VM's rules, the MAC pinned on it, and only
    /// then up (N2). The
    /// MAC must not be pinned on another port of the bridge (N3). The tap
    /// goes when its descriptor is closed, also when a step here fails.
    pub fn guest_port(&mut self, network: Network, mac: Mac) -> Result<(String, OwnedFd), Error> {
        if network.is_lan() && !mac.is_guests() {
            return Err(Error::NotGuests(mac));
        }
        let bridge = self.network(network)?;
        if self.pinned(bridge, mac)? {
            return Err(Error::MacInUse);
        }
        let (name, tap) = self.new_tap(network)?;
        let index = self.made(&name)?;
        // Before anything passes: a port with no rules written yet is closed.
        for program in self.rules.iter().flatten() {
            program.attach(index)?;
        }
        self.port(index, bridge, GUEST)?;
        self.request("pin the MAC", |s| rtnl::pin(s, index, mac.bytes()))?;
        self.request("bring a guest port up", |s| rtnl::up(s, index))?;
        Ok((name, tap))
    }

    /// The responder's tap on `network`, `nld<number>`. One that is there from
    /// an earlier responder is deleted first, since only one runs.
    pub fn responder_port(&mut self, network: Network) -> Result<OwnedFd, Error> {
        let bridge = self.network(network)?;
        let name = network.responder();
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
    fn new_tap(&mut self, network: Network) -> Result<(String, OwnedFd), Error> {
        let mut micros = boot_micros();
        for _ in 0..4 {
            let name = guest_port(network, micros);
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
