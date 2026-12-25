//! The two services' loops (network.md, "Two services, one socket").
//!
//! - [`Applier`]: the `network` service. It opens one packet socket per
//!   chosen NIC, drops `CAP_NET_RAW`, copies each frame it reads to the
//!   parser unread, hands the typed answer to that NIC's [`Client`], and
//!   carries out what the client asks: frames it builds itself, and leases
//!   through [`Apply`]. Single-threaded, since capabilities are per thread.
//! - [`serve`]: the `network-parse` service. One connection at a time,
//!   from the applier's uid only, one answer per frame.

#[cfg(test)]
mod tests;

use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::socket_peercred;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, accept_with,
    bind, connect, listen, recv, send, socket_with,
};
use rustix::thread::{
    CapabilitySet, capabilities, configure_capability_in_ambient_set, set_capabilities,
};

use crate::apply::{Apply, Nic};
use crate::client::{Action, Client, Note, Random};
use crate::ipc::{self, Answer, MAX_MESSAGE};
use crate::nics::Selector;
use crate::rtnl::{self, IFF_LOWER_UP, Link, RTMGRP_LINK, Reply};
use crate::wire::{self, MAX_FRAME};
use crate::{parser, resolv, sys};

/// How long the applier waits for the parser's answer to one frame.
pub const ANSWER_WAIT: Duration = Duration::from_secs(1);
/// How often the applier tries to reach a parser that is not there.
const RECONNECT_MS: u64 = 1_000;
/// The first NIC's metric; the next ones count up from it.
const FIRST_METRIC: u32 = 100;

/// A xorshift generator seeded from the kernel: transaction ids and jitter
/// need to be unpredictable to someone off the link, not secret.
pub struct Seeded(u64);

impl Seeded {
    pub fn new() -> Seeded {
        let mut b = [0u8; 8];
        let seed = match rustix::rand::getrandom(&mut b, rustix::rand::GetRandomFlags::empty()) {
            Ok(_) => u64::from_ne_bytes(b),
            Err(_) => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(1, |d| u64::try_from(d.as_nanos()).unwrap_or(1)),
        };
        Seeded(seed | 1)
    }
}

impl Default for Seeded {
    fn default() -> Self {
        Seeded::new()
    }
}

impl Random for Seeded {
    fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        u32::try_from(x >> 32).unwrap_or(0)
    }
}

/// One chosen NIC: its socket and its client.
struct Port {
    nic: Nic,
    sock: OwnedFd,
    client: Client,
    carrier: bool,
}

/// The `network` service.
pub struct Applier<A: Apply> {
    apply: A,
    links: OwnedFd,
    ports: Vec<Port>,
    parser_path: PathBuf,
    parser: Option<OwnedFd>,
    tried_parser_ms: Option<u64>,
    resolv: PathBuf,
    resolv_written: Option<String>,
    rng: Seeded,
    epoch: Instant,
    out: Box<dyn Write>,
}

/// Drops `CAP_NET_RAW` from the calling thread's ambient, permitted,
/// effective and inheritable sets, so no packet socket can be opened again.
pub fn drop_net_raw() -> io::Result<()> {
    configure_capability_in_ambient_set(CapabilitySet::NET_RAW, false)?;
    let mut sets = capabilities(None)?;
    sets.effective.remove(CapabilitySet::NET_RAW);
    sets.permitted.remove(CapabilitySet::NET_RAW);
    sets.inheritable.remove(CapabilitySet::NET_RAW);
    set_capabilities(None, sets)?;
    Ok(())
}

fn link_events() -> io::Result<OwnedFd> {
    let fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None, // NETLINK_ROUTE
    )?;
    bind(&fd, &SocketAddrNetlink::new(0, RTMGRP_LINK))?;
    Ok(fd)
}

impl<A: Apply> Applier<A> {
    /// Chooses the NICs among `links`, brings each up through `up`, opens
    /// its packet socket, then drops `CAP_NET_RAW`. `links` comes from a
    /// dump taken after the link events' socket was opened, so no change
    /// falls between the two.
    pub fn start(
        mut apply: A,
        nics: &Selector,
        links_now: impl FnOnce(&mut A) -> io::Result<Vec<Link>>,
        mut up: impl FnMut(&mut A, u32) -> io::Result<()>,
        parser_path: &Path,
        resolv: &Path,
        out: Box<dyn Write>,
    ) -> io::Result<Applier<A>> {
        let links = link_events()?;
        let mut chosen: Vec<Link> = links_now(&mut apply)?
            .into_iter()
            .filter(|l| nics.chosen(l))
            .collect();
        chosen.sort_by_key(|l| l.index);
        let epoch = Instant::now();
        let mut rng = Seeded::new();
        let mut ports = Vec::with_capacity(chosen.len());
        for (position, link) in chosen.into_iter().enumerate() {
            let Some(mac) = link.mac else { continue };
            up(&mut apply, link.index)?;
            let sock = sys::packet_socket(link.index, wire::CLIENT_PORT)?;
            let metric = FIRST_METRIC.saturating_add(u32::try_from(position).unwrap_or(u32::MAX));
            ports.push(Port {
                nic: Nic {
                    index: link.index,
                    name: link.name.clone(),
                    mac,
                    metric,
                },
                sock,
                client: Client::new(mac, 0, &mut rng),
                carrier: link.flags & IFF_LOWER_UP != 0,
            });
        }
        drop_net_raw()?;
        let mut a = Applier {
            apply,
            links,
            ports,
            parser_path: parser_path.to_owned(),
            parser: None,
            tried_parser_ms: None,
            resolv: resolv.to_owned(),
            resolv_written: None,
            rng,
            epoch,
            out,
        };
        let names: Vec<&str> = a.ports.iter().map(|p| p.nic.name.as_str()).collect();
        let line = format!("network: nics {}", names.join(" "));
        a.note(&line);
        Ok(a)
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn note(&mut self, line: &str) {
        let _ = writeln!(self.out, "{line}");
    }

    /// The NICs and the lease each holds.
    pub fn leases(&self) -> Vec<(Nic, Option<crate::lease::Lease>)> {
        self.ports
            .iter()
            .map(|p| (p.nic.clone(), p.client.held().map(|h| h.lease.clone())))
            .collect()
    }

    fn connect_parser(&mut self, now: u64) {
        if self.parser.is_some()
            || self
                .tried_parser_ms
                .is_some_and(|t| now < t.saturating_add(RECONNECT_MS))
        {
            return;
        }
        self.tried_parser_ms = Some(now);
        let attempt = || -> io::Result<OwnedFd> {
            let fd = socket_with(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )?;
            connect(&fd, &SocketAddrUnix::new(self.parser_path.as_path())?)?;
            rustix::net::sockopt::set_socket_timeout(
                &fd,
                rustix::net::sockopt::Timeout::Recv,
                Some(ANSWER_WAIT),
            )?;
            rustix::net::sockopt::set_socket_timeout(
                &fd,
                rustix::net::sockopt::Timeout::Send,
                Some(ANSWER_WAIT),
            )?;
            Ok(fd)
        };
        if let Ok(fd) = attempt() {
            self.parser = Some(fd);
            self.note("network: parser connected");
        }
    }

    /// The parser's answer to one frame, or `None` with the connection
    /// closed if it fails, is slow or breaks the layout.
    fn ask(&mut self, frame: &[u8], sum: wire::UdpSum) -> Option<Answer> {
        let fd = self.parser.as_ref()?;
        let message = ipc::encode_frame(frame, sum).ok()?;
        let mut buf = vec![0u8; MAX_MESSAGE];
        let answer = send(fd, &message, SendFlags::NOSIGNAL)
            .and_then(|_| recv(fd, &mut buf, RecvFlags::empty()))
            .ok()
            .and_then(|(n, _)| ipc::decode_answer(buf.get(..n).unwrap_or_default()).ok());
        if answer.is_none() {
            self.parser = None;
            self.note("network: parser dropped");
        }
        answer
    }

    /// One turn: the timers, then whatever is readable, waiting at most
    /// `wait`.
    pub fn turn(&mut self, wait: Duration) -> io::Result<()> {
        let now = self.now_ms();
        self.connect_parser(now);
        for i in 0..self.ports.len() {
            let actions = match self.ports.get_mut(i) {
                Some(p) => p.client.tick(now, &mut self.rng),
                None => continue,
            };
            self.act(i, actions)?;
        }
        let due = self
            .ports
            .iter()
            .map(|p| p.client.next_ms())
            .min()
            .unwrap_or(u64::MAX);
        let mut left = Duration::from_millis(due.saturating_sub(now)).min(wait);
        if self.parser.is_none() {
            left = left.min(Duration::from_millis(RECONNECT_MS));
        }
        let ts = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let (links_ready, ready): (bool, Vec<bool>) = {
            let mut fds: Vec<PollFd<'_>> = self
                .ports
                .iter()
                .map(|p| PollFd::new(&p.sock, PollFlags::IN))
                .collect();
            fds.push(PollFd::new(&self.links, PollFlags::IN));
            match poll(&mut fds, Some(&ts)) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            let mut ready: Vec<bool> = fds.iter().map(|p| !p.revents().is_empty()).collect();
            (ready.pop().unwrap_or(false), ready)
        };
        if links_ready {
            self.read_links()?;
        }
        for (i, ready) in ready.into_iter().enumerate() {
            if ready {
                self.read_frames(i)?;
            }
        }
        Ok(())
    }

    fn read_links(&mut self) -> io::Result<()> {
        let mut buf = vec![0u8; 32768];
        loop {
            let n = match recv(&self.links, &mut buf, RecvFlags::DONTWAIT) {
                Ok((n, _)) => n,
                Err(Errno::AGAIN) => return Ok(()),
                // The kernel dropped changes: carrier is read again from the
                // next change for each NIC.
                Err(Errno::NOBUFS) => continue,
                Err(e) => return Err(e.into()),
            };
            let now = self.now_ms();
            for reply in rtnl::parse(buf.get(..n).unwrap_or_default()) {
                match reply {
                    Reply::Link(l) => self.carrier(now, &l),
                    Reply::LinkGone(index) => {
                        if let Some(p) = self.ports.iter().find(|p| p.nic.index == index) {
                            let line = format!("network: {} gone", p.nic.name);
                            self.note(&line);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn carrier(&mut self, now: u64, l: &Link) {
        let Some(p) = self.ports.iter_mut().find(|p| p.nic.index == l.index) else {
            return;
        };
        let up = l.flags & IFF_LOWER_UP != 0;
        if up == p.carrier {
            return;
        }
        p.carrier = up;
        if up {
            p.client.carrier_up(now);
        }
        let line = format!(
            "network: {} carrier {}",
            p.nic.name,
            if up { "up" } else { "down" }
        );
        self.note(&line);
    }

    fn read_frames(&mut self, i: usize) -> io::Result<()> {
        let mut buf = vec![0u8; MAX_FRAME];
        loop {
            let Some(p) = self.ports.get(i) else {
                return Ok(());
            };
            let f = match sys::recv_frame(&p.sock, &mut buf) {
                Ok(f) if f.length > MAX_FRAME => continue,
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let sum = if f.checksum_not_ready {
                wire::UdpSum::NotReady
            } else {
                wire::UdpSum::Check
            };
            let Some(answer) = self.ask(buf.get(..f.copied).unwrap_or_default(), sum) else {
                continue;
            };
            let Answer::Reply(reply) = answer else {
                continue;
            };
            let now = self.now_ms();
            let actions = match self.ports.get_mut(i) {
                Some(p) => p.client.reply(now, &reply, &mut self.rng),
                None => return Ok(()),
            };
            self.act(i, actions)?;
        }
    }

    fn act(&mut self, i: usize, actions: Vec<Action>) -> io::Result<()> {
        let mut leases_changed = false;
        for action in actions {
            let Some(p) = self.ports.get(i) else {
                return Ok(());
            };
            let name = p.nic.name.clone();
            match action {
                Action::Send(out) => {
                    let frame = wire::build(p.nic.mac, &out);
                    if let Err(e) = send(&p.sock, &frame, SendFlags::empty()) {
                        self.note(&format!("network: {name} send: {e}"));
                    }
                }
                Action::Apply { old, new } => {
                    let nic = p.nic.clone();
                    let line = match self.apply.apply(&nic, old.as_ref(), &new) {
                        Ok(()) => format!(
                            "network: {name} lease {}/{} from {} for {} s",
                            new.address, new.prefix, new.server, new.lease_secs
                        ),
                        Err(e) => format!("network: {name} apply: {e}"),
                    };
                    self.note(&line);
                    leases_changed = true;
                }
                Action::Remove(lease) => {
                    let nic = p.nic.clone();
                    let line = match self.apply.remove(&nic, &lease) {
                        Ok(()) => format!("network: {name} removed {}", lease.address),
                        Err(e) => format!("network: {name} remove: {e}"),
                    };
                    self.note(&line);
                    leases_changed = true;
                }
                Action::Note(n) => {
                    let line = match n {
                        Note::Refused(r) => format!("network: {name} refused: {}", r.as_str()),
                        Note::Nak => format!("network: {name} nak"),
                        Note::Expired => format!("network: {name} lease expired"),
                        Note::NoLease { since_ms } => {
                            format!("network: {name} no lease after {} s", since_ms / 1000)
                        }
                    };
                    self.note(&line);
                }
            }
        }
        if leases_changed {
            self.write_resolv();
        }
        Ok(())
    }

    /// The DNS servers of the first NIC, in metric order, that holds a
    /// lease.
    fn write_resolv(&mut self) {
        let dns = self
            .ports
            .iter()
            .find_map(|p| p.client.held())
            .map(|h| h.lease.dns.clone())
            .unwrap_or_default();
        let contents = resolv::render(&dns);
        if self.resolv_written.as_ref() == Some(&contents) {
            return;
        }
        match resolv::write(&self.resolv, &contents) {
            Ok(()) => self.resolv_written = Some(contents),
            Err(e) => {
                let line = format!("network: resolv.conf: {e}");
                self.note(&line);
            }
        }
    }
}

/// The parser's listener at `path`, for the applier at uid `caller` only:
/// a `SOCK_SEQPACKET` socket, mode 0666, any earlier one there removed.
pub fn listen_at(path: &Path) -> io::Result<OwnedFd> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    listen(&fd, 1)?;
    Ok(fd)
}

/// Serves the applier, one connection at a time, forever. A connection from
/// any uid but `caller` is closed before anything it sent is read.
pub fn serve(listener: &OwnedFd, caller: u32, out: &mut dyn Write) -> io::Result<()> {
    loop {
        let conn = match accept_with(listener, SocketFlags::CLOEXEC) {
            Ok(c) => c,
            Err(Errno::INTR | Errno::CONNABORTED) => continue,
            Err(e) => return Err(e.into()),
        };
        match socket_peercred(&conn) {
            Ok(cred) if cred.uid.as_raw() == caller => {}
            Ok(cred) => {
                let _ = writeln!(out, "network-parse: refused uid {}", cred.uid.as_raw());
                continue;
            }
            Err(e) => {
                let _ = writeln!(out, "network-parse: peer: {e}");
                continue;
            }
        }
        serve_one(&conn, out);
    }
}

/// Answers one connection until it closes or breaks the layout.
pub fn serve_one(conn: &OwnedFd, out: &mut dyn Write) {
    let mut buf = vec![0u8; MAX_MESSAGE.saturating_add(1)];
    loop {
        let n = match recv(conn, &mut buf, RecvFlags::TRUNC) {
            Ok((_, 0)) => return,
            Ok((_, n)) if n > MAX_MESSAGE => {
                let _ = writeln!(out, "network-parse: message too long");
                return;
            }
            Ok((n, _)) => n,
            Err(Errno::INTR) => continue,
            Err(_) => return,
        };
        let answer = match parser::answer(buf.get(..n).unwrap_or_default()) {
            Ok(a) => a,
            Err(m) => {
                let _ = writeln!(out, "network-parse: {}", m.0);
                return;
            }
        };
        if send(conn, &answer, SendFlags::NOSIGNAL).is_err() {
            return;
        }
    }
}
