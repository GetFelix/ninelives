//! The taps socket (net-bridge.md, "The taps socket"): one
//! `SOCK_SEQPACKET` listener, each connection kept only if `SO_PEERCRED`
//! gives the VM driver's uid, the guest DHCP responder's or the tunnel
//! service's, and each request answered on the [`Netlink`] in this thread's namespace, one at
//! a time. A tap goes out with its `opened` reply and is closed here once
//! sent (N6).

pub mod wire;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{AtFlags, CWD, Mode, OFlags, openat, renameat, unlinkat};
use rustix::io::{Errno, read, write};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind,
    listen as listen_on, recvmsg, sendmsg, socket_with, sockopt::socket_peercred,
};

use crate::devices::{Error, Netlink};
use crate::firewall::{FirewallEnforcer, NoopEnforcer};
use crate::names::{Mac, Network};
use wire::{MAX_MACHINES_MESSAGE, MAX_MESSAGE, MAX_TAP_MESSAGE, Reason, Reply, Request, VmId};

/// The most connections held at once.
pub const MAX_CONNECTIONS: usize = 8;

/// Who a connection is, from its uid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    Driver,
    Responder,
    /// What reads the other machines' keys and hands them over.
    Tunnel,
}

/// The highest epoch a `tap` or `close` carried for each VM, one file per
/// VM under a directory in `/run`, so a restarted helper still refuses an
/// older claim within the boot (N5).
#[derive(Debug)]
pub struct Epochs {
    dir: OwnedFd,
}

impl Epochs {
    /// The directory at `path`, which must exist.
    pub fn open(path: &Path) -> io::Result<Self> {
        let dir = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self { dir })
    }

    /// The VM's highest epoch, 0 if it has none.
    pub fn held(&self, vm: &VmId) -> io::Result<u64> {
        let fd = match openat(
            &self.dir,
            vm.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut buf = [0u8; 24];
        let n = read(&fd, &mut buf)?;
        std::str::from_utf8(buf.get(..n).unwrap_or_default())
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| {
                io::Error::other(format!("epoch file of {} does not parse", vm.as_str()))
            })
    }

    /// Refuses `epoch` below the VM's highest (Err with the highest), and
    /// records it if it is higher, replacing the file whole.
    pub fn raise(&mut self, vm: &VmId, epoch: u64) -> io::Result<Result<(), u64>> {
        let held = self.held(vm)?;
        if epoch < held {
            return Ok(Err(held));
        }
        if epoch > held {
            let tmp = format!(".{}.tmp", vm.as_str());
            let fd = openat(
                &self.dir,
                tmp.as_str(),
                OFlags::WRONLY
                    | OFlags::CREATE
                    | OFlags::TRUNC
                    | OFlags::NOFOLLOW
                    | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )?;
            let text = format!("{epoch}\n");
            if write(&fd, text.as_bytes())? != text.len() {
                return Err(io::Error::other("short write of an epoch"));
            }
            drop(fd);
            renameat(&self.dir, tmp.as_str(), &self.dir, vm.as_str())?;
        }
        Ok(Ok(()))
    }
}

/// Binds the taps socket at `path`, replacing one a previous run left.
pub fn listen(path: &Path) -> io::Result<OwnedFd> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    match unlinkat(CWD, path, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    listen_on(&fd, i32::try_from(MAX_CONNECTIONS).unwrap_or(8))?;
    Ok(fd)
}

/// The listener and its connections.
#[derive(Debug)]
pub struct Service {
    listener: OwnedFd,
    driver: u32,
    responder: u32,
    tunnel: Option<u32>,
    conns: Vec<(OwnedFd, Peer)>,
    enforcer: Box<dyn FirewallEnforcer>,
    filtered_taps: BTreeMap<VmId, Vec<String>>,
}

impl Service {
    /// Serves on `listener` for the VM driver's uid and the responder's.
    pub fn new(listener: OwnedFd, driver: u32, responder: u32) -> Self {
        Self {
            listener,
            driver,
            responder,
            tunnel: None,
            conns: Vec::new(),
            enforcer: Box::new(NoopEnforcer),
            filtered_taps: BTreeMap::new(),
        }
    }

    /// Takes the list of machines too, from the service with this uid.
    #[must_use]
    pub fn with_tunnel(mut self, uid: u32) -> Self {
        self.tunnel = Some(uid);
        self
    }

    /// Uses `enforcer` to apply and clean up per-VM NIC firewall rules (#340).
    #[must_use]
    pub fn with_firewall(mut self, enforcer: Box<dyn FirewallEnforcer>) -> Self {
        self.enforcer = enforcer;
        self
    }

    pub fn connections(&self) -> usize {
        self.conns.len()
    }

    /// Serves until the listener fails.
    pub fn run(&mut self, nl: &mut Netlink, epochs: &mut Epochs) -> io::Result<()> {
        loop {
            self.turn(nl, epochs, None)?;
        }
    }

    /// Waits up to `timeout` for a connection or a request, then accepts
    /// and answers what is waiting. Only the listener's failure is an
    /// error; a connection that fails is closed.
    pub fn turn(
        &mut self,
        nl: &mut Netlink,
        epochs: &mut Epochs,
        timeout: Option<Duration>,
    ) -> io::Result<()> {
        let ts = timeout.map(|d| Timespec {
            tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(d.subsec_nanos()),
        });
        let ready: Vec<bool> = {
            let mut fds: Vec<PollFd<'_>> = std::iter::once(&self.listener)
                .chain(self.conns.iter().map(|(fd, _)| fd))
                .map(|fd| PollFd::new(fd, PollFlags::IN))
                .collect();
            match poll(&mut fds, ts.as_ref()) {
                Ok(_) => {}
                Err(Errno::INTR) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
            fds.iter().map(|p| !p.revents().is_empty()).collect()
        };
        let mut ready = ready.into_iter();
        let listener = ready.next().unwrap_or(false);
        let mut keep = Vec::with_capacity(self.conns.len());
        for ((conn, peer), ready) in self.conns.iter().zip(ready) {
            keep.push(
                !ready
                    || serve(
                        nl,
                        epochs,
                        self.enforcer.as_mut(),
                        &mut self.filtered_taps,
                        conn.as_fd(),
                        *peer,
                    ),
            );
        }
        let mut keep = keep.into_iter();
        self.conns.retain(|_| keep.next().unwrap_or(true));
        if listener {
            self.accept()?;
        }
        Ok(())
    }

    fn accept(&mut self) -> io::Result<()> {
        loop {
            let conn =
                match accept_with(&self.listener, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK) {
                    Ok(conn) => conn,
                    Err(Errno::AGAIN) => return Ok(()),
                    Err(Errno::CONNABORTED | Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                };
            // N4: taps go to the first two uids and nobody else.
            let peer = match socket_peercred(&conn).map(|c| c.uid.as_raw()) {
                Ok(uid) if uid == self.driver => Peer::Driver,
                Ok(uid) if uid == self.responder => Peer::Responder,
                Ok(uid) if Some(uid) == self.tunnel => Peer::Tunnel,
                _ => continue,
            };
            if self.conns.len() < MAX_CONNECTIONS {
                self.conns.push((conn, peer));
            }
        }
    }
}

fn serve(
    nl: &mut Netlink,
    epochs: &mut Epochs,
    enforcer: &mut dyn FirewallEnforcer,
    filtered_taps: &mut BTreeMap<VmId, Vec<String>>,
    conn: BorrowedFd<'_>,
    peer: Peer,
) -> bool {
    let mut buf = match peer {
        Peer::Tunnel => vec![0u8; MAX_MACHINES_MESSAGE],
        Peer::Driver => vec![0u8; MAX_TAP_MESSAGE],
        Peer::Responder => vec![0u8; MAX_MESSAGE],
    };
    let room = buf.len();
    let mut control = RecvAncillaryBuffer::new(&mut []);
    let msg = match recvmsg(
        conn,
        &mut [io::IoSliceMut::new(&mut buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC | RecvFlags::TRUNC,
    ) {
        Ok(msg) => msg,
        Err(Errno::AGAIN | Errno::INTR) => return true,
        Err(_) => return false,
    };
    if msg.bytes == 0 {
        return false;
    }
    let malformed = msg.flags.contains(ReturnFlags::TRUNC)
        || msg.flags.contains(ReturnFlags::CTRUNC)
        || msg.bytes > room;
    let (reply, tap) = match buf.get(..msg.bytes).map(Request::decode) {
        Some(Ok(request)) if !malformed => {
            answer_with_firewall(nl, epochs, enforcer, filtered_taps, peer, &request)
        }
        _ => (Reply::Refused(Reason::Layout), None),
    };
    send(conn, &reply, tap.as_ref().map(AsFd::as_fd)).is_ok()
}

fn send(conn: BorrowedFd<'_>, reply: &Reply, tap: Option<BorrowedFd<'_>>) -> io::Result<()> {
    let bytes = reply.encode();
    let fds: Vec<BorrowedFd<'_>> = tap.into_iter().collect();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("no room for the tap"));
    }
    let sent = sendmsg(
        conn,
        &[io::IoSlice::new(&bytes)],
        &mut control,
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    )?;
    if sent == bytes.len() {
        Ok(())
    } else {
        Err(io::Error::other("short send"))
    }
}

/// The reply to one request from `peer`, and the tap an `opened` carries.
pub fn answer(
    nl: &mut Netlink,
    epochs: &mut Epochs,
    peer: Peer,
    request: &Request,
) -> (Reply, Option<OwnedFd>) {
    let mut noop = NoopEnforcer;
    let mut taps = BTreeMap::new();
    answer_with_firewall(nl, epochs, &mut noop, &mut taps, peer, request)
}

/// The reply to one request from `peer`, applying and cleaning up per-NIC
/// firewall rules through `enforcer` (#340).
pub fn answer_with_firewall(
    nl: &mut Netlink,
    epochs: &mut Epochs,
    enforcer: &mut dyn FirewallEnforcer,
    filtered_taps: &mut BTreeMap<VmId, Vec<String>>,
    peer: Peer,
    request: &Request,
) -> (Reply, Option<OwnedFd>) {
    let refused = |r| (Reply::Refused(r), None);
    match (peer, request) {
        (
            Peer::Driver,
            Request::Tap {
                vm,
                vlan,
                mac,
                epoch,
                firewall,
                ..
            },
        ) => {
            let Some(vlan) = Network::new(*vlan) else {
                return refused(Reason::Vlan);
            };
            let Some(mac) = Mac::new(*mac) else {
                return refused(Reason::Mac);
            };
            if firewall.check().is_err() {
                return refused(Reason::Layout);
            }
            // The fence goes up before anything is made, so a newer holder
            // fences older ones even when its own tap is then refused.
            match epochs.raise(vm, *epoch) {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return refused(Reason::Fenced),
                Err(_) => return refused(Reason::Failed),
            }
            match nl.guest_port(vlan, mac) {
                Ok((name, tap)) => {
                    if !firewall.is_empty() {
                        if let Err(e) = enforcer.apply(&name, mac, firewall) {
                            let _ = writeln!(
                                io::stderr(),
                                "nl-net-bridge: refused: firewall apply on {name}: {e}"
                            );
                            drop(tap);
                            return refused(Reason::Failed);
                        }
                        filtered_taps
                            .entry(vm.clone())
                            .or_default()
                            .push(name.clone());
                    }
                    (Reply::Opened { name }, Some(tap))
                }
                Err(e) => refused(reason(&e)),
            }
        }
        (Peer::Driver, Request::Close { vm, epoch }) => match epochs.raise(vm, *epoch) {
            Ok(Ok(())) => {
                if let Some(taps) = filtered_taps.remove(vm) {
                    for tap in taps {
                        if let Err(e) = enforcer.remove(&tap) {
                            let _ = writeln!(
                                io::stderr(),
                                "nl-net-bridge: firewall cleanup on {tap}: {e}"
                            );
                        }
                    }
                }
                (Reply::Closed, None)
            }
            Ok(Err(_)) => refused(Reason::Fenced),
            Err(_) => refused(Reason::Failed),
        },
        (Peer::Responder, Request::Responder { vlan }) => {
            let Some(vlan) = Network::new(*vlan) else {
                return refused(Reason::Vlan);
            };
            match nl.responder_port(vlan) {
                Ok(tap) => (
                    Reply::Opened {
                        name: vlan.responder(),
                    },
                    Some(tap),
                ),
                Err(e) => refused(reason(&e)),
            }
        }
        (Peer::Tunnel, Request::Key) => match nl.tunnel_key() {
            Ok(key) => (Reply::Public(key), None),
            Err(e) => refused(reason(&e)),
        },
        (Peer::Tunnel, Request::Machines(others)) => match nl.machines(others) {
            Ok(()) => (Reply::Reached, None),
            Err(e) => refused(reason(&e)),
        },
        _ => refused(Reason::NotYours),
    }
}

/// The refusal a device step's error is sent as. What the kernel said doesn't
/// fit in it, so that goes to this service's own log.
pub fn reason(e: &Error) -> Reason {
    if let Error::Kernel { .. } | Error::Reply(_) | Error::Io(_) = e {
        let _ = writeln!(io::stderr(), "nl-net-bridge: refused: {e}");
    }
    match e {
        Error::MacInUse => Reason::MacInUse,
        Error::NoUplink(_) => Reason::NoUplink,
        Error::NoLan => Reason::NoLan,
        Error::NotGuests(_) => Reason::Mac,
        Error::Machines(_) => Reason::Machines,
        Error::Kernel { .. } | Error::Reply(_) | Error::Io(_) => Reason::Failed,
    }
}
