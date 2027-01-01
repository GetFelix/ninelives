//! The responder's service: a tap per guest VLAN, each from net-bridge's
//! taps socket, its frames read and answered with [`Responder`], and every
//! lease announced on its schedule (guest-network.md, "Guests that set
//! their own address"). One thread, one poll.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, Instant};

use nl_net_bridge::names::Network;
use nl_net_bridge::taps::wire::{Reply, Request};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{Errno, read, write};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect, recvmsg, sendmsg, socket_with,
};

use crate::links::LinkWatch;
use crate::probe::{self, EXPIRE_AFTER, PROBE_EVERY, ProbeReport, TOKEN_LEN, is_probe_vlan};
use crate::responder::{Lease, LeaseError, Responder};

/// Where the image puts net-bridge's taps socket.
pub const TAPS_SOCKET: &str = "/run/ninelives/net-bridge/taps";
/// The largest frame a tap gives: the MTU and its Ethernet header.
const MAX_FRAME: usize = 1514;
/// Frames read from one VLAN's tap in a turn at most. The poll is level
/// triggered, so what is left is read at the next turn, after every other
/// VLAN has had its own: one guest's flood can't starve the others, whose
/// pins would lapse without their answers.
pub const FRAMES_PER_TURN: usize = 64;
/// How long after a guest port comes up its VLAN is announced to again.
/// rtnetlink says a port is up before the bridge has made it forwarding, so
/// the first announcement may be dropped.
pub const AGAIN_AFTER_CARRIER: Duration = Duration::from_secs(1);

/// The responder's MAC on `vlan`: locally administered, unicast, one per
/// VLAN, so the bridge learns it on that VLAN's responder port alone.
pub fn responder_mac(vlan: u16) -> [u8; 6] {
    let [hi, lo] = vlan.to_be_bytes();
    [0x02, b'n', b'l', hi, lo, 0x01]
}

/// Asks net-bridge for the responder's tap on `vlan`.
pub fn responder_tap(socket: &Path, vlan: u16) -> io::Result<OwnedFd> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    connect(&fd, &SocketAddrUnix::new(socket)?)?;
    let bytes = Request::Responder { vlan }.encode();
    let mut none: [MaybeUninit<u8>; 0] = [];
    sendmsg(
        &fd,
        &[io::IoSlice::new(&bytes)],
        &mut SendAncillaryBuffer::new(&mut none),
        SendFlags::NOSIGNAL,
    )?;
    let mut buf = [0u8; 256];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = recvmsg(
        &fd,
        &mut [io::IoSliceMut::new(&mut buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut fds = Vec::new();
    for m in control.drain() {
        if let RecvAncillaryMessage::ScmRights(got) = m {
            fds.extend(got);
        }
    }
    let reply = Reply::decode(buf.get(..msg.bytes).unwrap_or_default())
        .map_err(|e| io::Error::other(e.to_string()))?;
    match (reply, fds.pop()) {
        (Reply::Opened { .. }, Some(tap)) if fds.is_empty() => Ok(tap),
        (Reply::Refused(reason), _) => Err(io::Error::other(format!(
            "net-bridge refused the tap for VLAN {vlan}: {reason}"
        ))),
        (other, _) => Err(io::Error::other(format!("net-bridge answered {other:?}"))),
    }
}

/// One VLAN's tap and what it answers.
#[derive(Debug)]
struct Port {
    tap: OwnedFd,
    responder: Responder,
    /// When every lease is next announced.
    next: Instant,
    /// MACs to announce at the next turn: new leases, or all of them after
    /// a guest port came up.
    pending: BTreeSet<[u8; 6]>,
    /// The second announcement after a guest port came up, and when.
    again: Option<Instant>,
    /// When the next VLAN reachability probe (`0x88b5`) is due (#582).
    next_probe: Instant,
    /// Peer probe tokens heard on this VLAN and when each was last seen.
    heard: BTreeMap<[u8; TOKEN_LEN], Instant>,
}

/// What one turn did, for tests and logs.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Turn {
    pub read: usize,
    pub answered: usize,
    pub announced: usize,
    pub probed: usize,
}

/// Every VLAN's port.
#[derive(Debug, Default)]
pub struct Service {
    ports: BTreeMap<u16, Port>,
    xid: u32,
    links: Option<LinkWatch>,
    /// Per-boot random token for VLAN reachability probes (`0x88b5`), when
    /// enabled via [`Service::with_probe`].
    probe_token: Option<[u8; TOKEN_LEN]>,
}

impl Service {
    pub fn new(xid_seed: u32) -> Self {
        Self {
            ports: BTreeMap::new(),
            xid: xid_seed,
            links: None,
            probe_token: None,
        }
    }

    /// Enables inter-compute VLAN reachability probing (`0x88b5`) on every
    /// tagged VLAN (`1..=4094`) using `token` (#582).
    #[must_use]
    pub fn with_probe(mut self, token: [u8; TOKEN_LEN]) -> Self {
        self.probe_token = Some(token);
        self
    }

    /// Watches guest ports' carrier with `links`: a VLAN whose guest port
    /// comes up is announced to at once, as [`Service::carrier`] does.
    pub fn watch_links(&mut self, links: LinkWatch) {
        self.links = Some(links);
    }

    /// Serves `vlan` on `tap` as `ip`, with the profile's lease time. The
    /// tap is made non-blocking. A VLAN served already gets the new tap and
    /// keeps its leases.
    pub fn add_vlan(
        &mut self,
        vlan: u16,
        tap: OwnedFd,
        ip: Ipv4Addr,
        lease_secs: u32,
        now: Instant,
    ) -> io::Result<()> {
        fcntl_setfl(&tap, fcntl_getfl(&tap)? | OFlags::NONBLOCK)?;
        let mut responder = Responder::new(ip, responder_mac(vlan), lease_secs)
            .with_mtu(Network::new(vlan).and_then(Network::mtu));
        let mut pending = BTreeSet::new();
        let mut heard = BTreeMap::new();
        if let Some(old) = self.ports.remove(&vlan) {
            let leases = old.responder.leases().cloned().collect::<Vec<_>>();
            pending.extend(leases.iter().map(|l| l.mac));
            let _ = responder.set_leases(leases);
            heard = old.heard;
        }
        self.ports.insert(
            vlan,
            Port {
                tap,
                responder,
                next: now,
                pending,
                again: None,
                next_probe: now,
                heard,
            },
        );
        Ok(())
    }

    /// The VLAN's leases on this machine. A lease new to it, or one whose
    /// MAC has another address now, is announced at the next turn, so a
    /// guest with no DHCP client is pinned at once to the address it has.
    pub fn set_leases(&mut self, vlan: u16, leases: Vec<Lease>) -> Result<(), (usize, LeaseError)> {
        let Some(port) = self.ports.get_mut(&vlan) else {
            return Ok(());
        };
        let before: BTreeMap<[u8; 6], Lease> = port
            .responder
            .leases()
            .map(|l| (l.mac, l.clone()))
            .collect();
        port.responder.set_leases(leases)?;
        port.pending.extend(
            port.responder
                .leases()
                .filter(|l| before.get(&l.mac) != Some(*l))
                .map(|l| l.mac),
        );
        port.pending
            .retain(|m| port.responder.macs().any(|n| n == m));
        Ok(())
    }

    /// A guest port on `vlan` came up at `now`: its guest is announced to
    /// at the next turn, and again [`AGAIN_AFTER_CARRIER`] later. Which port
    /// is whose is the bridge's, so every lease on the VLAN is.
    pub fn carrier(&mut self, vlan: u16, now: Instant) {
        if let Some(port) = self.ports.get_mut(&vlan) {
            let all: Vec<[u8; 6]> = port.responder.macs().copied().collect();
            port.pending.extend(all);
            port.again = now.checked_add(AGAIN_AFTER_CARRIER);
        }
    }

    /// Current VLAN reachability observation for `host`, or `None` if probing
    /// is disabled or no tagged VLANs (`1..=4094`) are served.
    #[must_use]
    pub fn probe_report(&self, host: &str) -> Option<ProbeReport> {
        let token = self.probe_token?;
        let vlans: BTreeMap<u16, Vec<[u8; TOKEN_LEN]>> = self
            .ports
            .iter()
            .filter(|(vlan, _)| is_probe_vlan(**vlan))
            .map(|(vlan, port)| (*vlan, port.heard.keys().copied().collect()))
            .collect();
        (!vlans.is_empty()).then(|| ProbeReport::new(host, token, vlans))
    }

    /// When the next announcement or VLAN probe is due, if any.
    pub fn next_due(&self) -> Option<Instant> {
        let announce = self
            .ports
            .values()
            .filter(|p| p.responder.macs().next().is_some())
            .map(|p| {
                if p.pending.is_empty() {
                    p.again.map_or(p.next, |again| again.min(p.next))
                } else {
                    Instant::now()
                }
            })
            .min();
        let probe = self.probe_token.and_then(|_| {
            self.ports
                .iter()
                .filter(|(vlan, _)| is_probe_vlan(**vlan))
                .map(|(_, p)| p.next_probe)
                .min()
        });
        match (announce, probe) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Waits up to `timeout`, or until an announcement or probe is due, for
    /// frames; answers every frame waiting, records incoming peer VLAN probes,
    /// then sends the announcements and probes due at `now()`.
    pub fn turn(
        &mut self,
        timeout: Option<Duration>,
        now: impl Fn() -> Instant,
    ) -> io::Result<Turn> {
        let mut wait = timeout;
        if let Some(due) = self.next_due() {
            let left = due.saturating_duration_since(now());
            wait = Some(wait.map_or(left, |w| w.min(left)));
        }
        let ts = wait.map(|d| Timespec {
            tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(d.subsec_nanos()),
        });
        let (links_ready, ready): (bool, Vec<bool>) = {
            let mut fds: Vec<PollFd<'_>> = self
                .ports
                .values()
                .map(|p| PollFd::new(&p.tap, PollFlags::IN))
                .collect();
            if let Some(links) = &self.links {
                fds.push(PollFd::new(links, PollFlags::IN));
            }
            match poll(&mut fds, ts.as_ref()) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            let mut ready: Vec<bool> = fds.iter().map(|p| !p.revents().is_empty()).collect();
            let links_ready = self.links.is_some() && ready.pop().unwrap_or(false);
            (links_ready, ready)
        };
        if links_ready && let Some(links) = &mut self.links {
            let at = now();
            for vlan in links.read()? {
                self.carrier(vlan, at);
            }
        }
        let at = now();
        let mut turn = Turn::default();
        let self_token = self.probe_token;
        for ((vlan, port), ready) in self.ports.iter_mut().zip(ready) {
            if ready {
                let record_probes = self_token.filter(|_| is_probe_vlan(*vlan));
                answer_all(port, record_probes, at, &mut turn)?;
            }
        }
        let at = now();
        for (vlan, port) in &mut self.ports {
            if port.again.is_some_and(|again| at >= again) {
                port.again = None;
                let all: Vec<[u8; 6]> = port.responder.macs().copied().collect();
                port.pending.extend(all);
            }
            let due: Vec<[u8; 6]> = if at >= port.next {
                let every = Duration::from_secs(u64::from(port.responder.announce_every_secs()));
                port.next = at.checked_add(every).unwrap_or(at);
                port.pending.clear();
                port.responder.macs().copied().collect()
            } else {
                std::mem::take(&mut port.pending).into_iter().collect()
            };
            for mac in due {
                self.xid = self.xid.wrapping_add(1);
                if let Some(frame) = port.responder.announce(mac, self.xid) {
                    send(&port.tap, &frame)?;
                    turn.announced = turn.announced.saturating_add(1);
                }
            }
            if let Some(token) = self_token
                && is_probe_vlan(*vlan)
            {
                port.heard
                    .retain(|_, seen| at.saturating_duration_since(*seen) <= EXPIRE_AFTER);
                if at >= port.next_probe {
                    port.next_probe = at.checked_add(PROBE_EVERY).unwrap_or(at);
                    let frame = probe::encode(token);
                    send(&port.tap, &frame)?;
                    turn.probed = turn.probed.saturating_add(1);
                }
            }
        }
        Ok(turn)
    }
}

/// Reads up to [`FRAMES_PER_TURN`] frames waiting on the port's tap, records
/// any peer VLAN reachability probes (`0x88b5`), and answers each DHCP/ARP
/// frame that gets an answer. A frame that does not parse is dropped.
fn answer_all(
    port: &mut Port,
    self_token: Option<[u8; TOKEN_LEN]>,
    at: Instant,
    turn: &mut Turn,
) -> io::Result<()> {
    let mut buf = [0u8; MAX_FRAME];
    let mut read_here = 0usize;
    loop {
        if read_here >= FRAMES_PER_TURN {
            return Ok(());
        }
        let n = match read(&port.tap, &mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(Errno::AGAIN) => return Ok(()),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        };
        turn.read = turn.read.saturating_add(1);
        read_here = read_here.saturating_add(1);
        let frame = buf.get(..n).unwrap_or_default();
        if let Some(ours) = self_token
            && let Some(peer) = probe::decode(frame)
        {
            if peer != ours {
                port.heard.insert(peer, at);
            }
            continue;
        }
        if let Ok(Some(reply)) = port.responder.answer(frame) {
            send(&port.tap, &reply)?;
            turn.answered = turn.answered.saturating_add(1);
        }
    }
}

/// Writes one frame. A tap whose queue is full drops it, as a wire would;
/// the guest asks again, and the next announcement comes anyway.
fn send(tap: &OwnedFd, frame: &[u8]) -> io::Result<()> {
    match write(tap, frame) {
        Ok(_) | Err(Errno::AGAIN) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
