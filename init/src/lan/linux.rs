//! Makes `nll0` over routing netlink, as root before the drop. Every reply
//! is read without blocking: the kernel answers a request inside `sendto`,
//! and fills a dump's next part inside the `recv` that takes the last, so a
//! reply that is not there yet never comes and is a failure, not a hang.

use rustix::fd::OwnedFd;
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recv, sendto, socket_with,
};

use super::{AddrGen, BRIDGE, Link, Reply};
use crate::machine::Failure;

struct Rtnl {
    fd: OwnedFd,
    seq: u32,
    buf: Vec<u8>,
}

impl Rtnl {
    fn open() -> Result<Self, i32> {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            // NETLINK_ROUTE is protocol 0, which rustix spells as none.
            None,
        )
        .map_err(|e| e.raw_os_error())?;
        Ok(Self {
            fd,
            seq: 0,
            buf: vec![0; 64 * 1024],
        })
    }

    fn next(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn send(&self, msg: &[u8]) -> Result<(), i32> {
        let sent = sendto(
            &self.fd,
            msg,
            SendFlags::empty(),
            &SocketAddrNetlink::new(0, 0),
        )
        .map_err(|e| e.raw_os_error())?;
        if sent == msg.len() {
            Ok(())
        } else {
            Err(Errno::MSGSIZE.raw_os_error())
        }
    }

    /// The next datagram's messages.
    fn read(&mut self) -> Result<Vec<Reply>, i32> {
        loop {
            match recv(&self.fd, self.buf.as_mut_slice(), RecvFlags::DONTWAIT) {
                Ok((got, _)) => {
                    let got = self.buf.get(..got).ok_or(Errno::PROTO.raw_os_error())?;
                    return Ok(super::parse(got));
                }
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Err(Errno::PROTO.raw_os_error()),
                Err(e) => return Err(e.raw_os_error()),
            }
        }
    }

    /// Sends a request that asks for an acknowledgement and waits for it.
    fn ask(&mut self, build: impl FnOnce(u32) -> Vec<u8>) -> Result<(), i32> {
        let seq = self.next();
        self.send(&build(seq))?;
        loop {
            for reply in self.read()? {
                if let Reply::Ack { seq: s, error } = reply
                    && s == seq
                {
                    return if error == 0 {
                        Ok(())
                    } else {
                        Err(error.saturating_neg())
                    };
                }
            }
        }
    }

    /// Every link, from a dump.
    fn links(&mut self) -> Result<Vec<Link>, i32> {
        let seq = self.next();
        self.send(&super::dump_links(seq))?;
        let mut out = Vec::new();
        loop {
            for reply in self.read()? {
                match reply {
                    Reply::Link(l) => out.push(l),
                    Reply::Done => return Ok(out),
                    Reply::Ack { error, .. } if error != 0 => return Err(error.saturating_neg()),
                    Reply::Ack { .. } | Reply::Other => {}
                }
            }
        }
    }

    /// The link named `name`. A name nobody has is `ENODEV`.
    fn link(&mut self, name: &str) -> Result<Link, i32> {
        let seq = self.next();
        self.send(&super::get_link(seq, name))?;
        loop {
            for reply in self.read()? {
                match reply {
                    Reply::Link(l) if l.name == name => return Ok(l),
                    Reply::Ack { error, .. } if error != 0 => return Err(error.saturating_neg()),
                    Reply::Ack { .. } | Reply::Link(_) | Reply::Done | Reply::Other => {}
                }
            }
        }
    }
}

fn at(step: &'static str) -> impl Fn(i32) -> Failure {
    move |errno| Failure { step, errno }
}

/// Makes the bridge with the NIC [`super::port`] picks as its port and
/// returns that NIC's name. On a failure after the bridge exists the bridge
/// is deleted and the NIC given its IPv6 address back, so the machine is as
/// it was and the network service leases on the NIC: it has no LAN for
/// guests, and keeps its own address.
pub(crate) fn make() -> Result<String, Failure> {
    let mut rtnl = Rtnl::open().map_err(at("lan bridge: socket"))?;
    let links = rtnl.links().map_err(at("lan bridge: read links"))?;
    let port = super::port(&links)?.clone();
    with_port(&mut rtnl, &port)?;
    Ok(port.name)
}

/// The steps after the NIC is picked; `init probe lan` runs them on a link
/// the caller names, since a test's network namespace has no NIC on a
/// device.
#[cfg(feature = "test-image")]
pub(crate) fn make_on(name: &str) -> Result<(), Failure> {
    let mut rtnl = Rtnl::open().map_err(at("lan bridge: socket"))?;
    let port = rtnl.link(name).map_err(at("lan bridge: read links"))?;
    let mac = port.mac.ok_or(Failure {
        step: "lan bridge: no NIC",
        errno: Errno::NODEV.raw_os_error(),
    })?;
    with_port(
        &mut rtnl,
        &Link {
            mac: Some(mac),
            ..port
        },
    )
}

fn with_port(rtnl: &mut Rtnl, port: &Link) -> Result<(), Failure> {
    let Some(mac) = port.mac else {
        return Err(Failure {
            step: "lan bridge: no NIC",
            errno: Errno::NODEV.raw_os_error(),
        });
    };
    // A kernel without IPv6 gives the port no address to begin with.
    match rtnl.ask(|s| super::addr_gen(s, port.index, AddrGen::None)) {
        Ok(()) => {}
        Err(errno) if errno == Errno::AFNOSUPPORT.raw_os_error() => {}
        Err(errno) => {
            return Err(Failure {
                step: "lan bridge: port address",
                errno,
            });
        }
    }
    if let Err(errno) = rtnl.ask(|s| super::new_bridge(s, mac)) {
        undo(rtnl, port, None);
        return Err(Failure {
            step: "lan bridge: make",
            errno,
        });
    }
    let bridge = match rtnl.link(BRIDGE) {
        Ok(b) => b.index,
        Err(errno) => {
            undo(rtnl, port, None);
            return Err(Failure {
                step: "lan bridge: read links",
                errno,
            });
        }
    };
    let done = rtnl
        .ask(|s| super::set_master(s, port.index, bridge))
        .map_err(at("lan bridge: add port"))
        .and_then(|()| {
            rtnl.ask(|s| super::up(s, port.index))
                .map_err(at("lan bridge: port up"))
        })
        .and_then(|()| {
            rtnl.ask(|s| super::up(s, bridge))
                .map_err(at("lan bridge: up"))
        });
    if done.is_err() {
        undo(rtnl, port, Some(bridge));
    }
    done
}

/// Puts the NIC back as it was, as well as it can: a step that fails here
/// has no better answer, and the first failure is the one recorded.
fn undo(rtnl: &mut Rtnl, port: &Link, bridge: Option<u32>) {
    if let Some(bridge) = bridge {
        let _ = rtnl.ask(|s| super::del_link(s, bridge));
    }
    let _ = rtnl.ask(|s| super::addr_gen(s, port.index, AddrGen::Eui64));
}
