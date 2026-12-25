//! What the applier does with a lease, behind a trait so the client's
//! service can be tested without the capability: [`Apply`], and
//! [`Netlink`], which does it over routing netlink.

#[cfg(test)]
mod tests;

use std::io;

use crate::lease::Lease;
use crate::rtnl::{self, Step};

/// A NIC the service gives a lease to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nic {
    pub index: u32,
    pub name: String,
    pub mac: [u8; 6],
    /// Its routes' metric: 100 plus its position in index order, so the
    /// first NIC's default route wins.
    pub metric: u32,
}

/// Applying and removing leases on NICs.
pub trait Apply {
    /// Takes `nic` from `old` to `new`.
    fn apply(&mut self, nic: &Nic, old: Option<&Lease>, new: &Lease) -> io::Result<()>;
    /// Takes `lease` away from `nic`.
    fn remove(&mut self, nic: &Nic, lease: &Lease) -> io::Result<()>;
}

/// A removal that found nothing to remove: the kernel already took the
/// address away at the end of its lifetime, and its routes with it.
fn gone(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(
            libc_errno::ESRCH | libc_errno::EADDRNOTAVAIL | libc_errno::ENOENT | libc_errno::ENODEV
        )
    )
}

/// The errnos [`gone`] reads, as Linux numbers them on every architecture
/// this runs on.
mod libc_errno {
    pub(super) const ENOENT: i32 = 2;
    pub(super) const ESRCH: i32 = 3;
    pub(super) const ENODEV: i32 = 19;
    pub(super) const EADDRNOTAVAIL: i32 = 99;
}

/// Runs the steps through `call`, one request each, in order. A removal
/// that finds nothing is not an error; any other failure stops the rest.
pub fn run(
    steps: &[Step],
    nic: &Nic,
    new: &Lease,
    mut call: impl FnMut(Vec<u8>) -> io::Result<()>,
) -> io::Result<()> {
    for step in steps {
        let request = rtnl::request(0, nic.index, new, step, nic.metric);
        match call(request) {
            Ok(()) => {}
            Err(e) if matches!(step, Step::DelAddress(_) | Step::DelRoute(_)) && gone(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub use linux::Netlink;

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::os::fd::OwnedFd;
    use std::time::Duration;

    use rustix::net::netlink::SocketAddrNetlink;
    use rustix::net::sockopt::{Timeout, set_socket_timeout};
    use rustix::net::{
        AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, send, socket_with,
    };

    use super::{Apply, Nic, run};
    use crate::lease::Lease;
    use crate::rtnl::{self, Link, Reply};

    /// Requests over a routing netlink socket of its own, each acknowledged
    /// before the next is sent.
    pub struct Netlink {
        fd: OwnedFd,
        seq: u32,
    }

    impl Netlink {
        /// A routing netlink socket that waits at most a second for an
        /// answer.
        pub fn new() -> io::Result<Netlink> {
            let fd = socket_with(
                AddressFamily::NETLINK,
                SocketType::RAW,
                SocketFlags::CLOEXEC,
                None, // NETLINK_ROUTE
            )?;
            bind(&fd, &SocketAddrNetlink::new(0, 0))?;
            set_socket_timeout(&fd, Timeout::Recv, Some(Duration::from_secs(1)))?;
            Ok(Netlink { fd, seq: 0 })
        }

        fn next_seq(&mut self) -> u32 {
            self.seq = self.seq.wrapping_add(1);
            self.seq
        }

        /// Sends one request, with its sequence number set, and waits for its
        /// acknowledgement.
        pub fn call(&mut self, mut request: Vec<u8>) -> io::Result<()> {
            let seq = self.next_seq();
            if let Some(slot) = request.get_mut(8..12) {
                slot.copy_from_slice(&seq.to_ne_bytes());
            }
            send(&self.fd, &request, SendFlags::empty())?;
            let mut buf = vec![0u8; 8192];
            loop {
                let (n, _) = recv(&self.fd, &mut buf, RecvFlags::empty())?;
                for reply in rtnl::parse(buf.get(..n).unwrap_or_default()) {
                    if let Reply::Ack { seq: s, error } = reply
                        && s == seq
                    {
                        return match error {
                            0 => Ok(()),
                            e => Err(io::Error::from_raw_os_error(e.saturating_neg())),
                        };
                    }
                }
            }
        }

        /// Every message of a dump, as (type, body), for the tests' reads of
        /// addresses and routes.
        #[cfg(test)]
        pub(crate) fn dump(&mut self, mut request: Vec<u8>) -> io::Result<Vec<(u16, Vec<u8>)>> {
            let seq = self.next_seq();
            if let Some(slot) = request.get_mut(8..12) {
                slot.copy_from_slice(&seq.to_ne_bytes());
            }
            send(&self.fd, &request, SendFlags::empty())?;
            let mut buf = vec![0u8; 65536];
            let mut out = Vec::new();
            loop {
                let (n, _) = recv(&self.fd, &mut buf, RecvFlags::empty())?;
                let mut b = buf.get(..n).unwrap_or_default();
                while b.len() >= 16 {
                    let len =
                        usize::try_from(u32::from_ne_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0);
                    let kind = u16::from_ne_bytes([b[4], b[5]]);
                    if len < 16 || len > b.len() {
                        break;
                    }
                    if kind == rtnl::NLMSG_DONE {
                        return Ok(out);
                    }
                    out.push((kind, b[16..len].to_vec()));
                    b = &b[len.next_multiple_of(4).min(b.len())..];
                }
            }
        }

        /// Every link the kernel has.
        pub fn links(&mut self) -> io::Result<Vec<Link>> {
            let seq = self.next_seq();
            send(&self.fd, &rtnl::get_links(seq), SendFlags::empty())?;
            let mut buf = vec![0u8; 32768];
            let mut links = Vec::new();
            loop {
                let (n, _) = recv(&self.fd, &mut buf, RecvFlags::empty())?;
                for reply in rtnl::parse(buf.get(..n).unwrap_or_default()) {
                    match reply {
                        Reply::Link(l) => links.push(l),
                        Reply::Done => return Ok(links),
                        Reply::Ack { error, .. } if error != 0 => {
                            return Err(io::Error::from_raw_os_error(error.saturating_neg()));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    impl Apply for Netlink {
        fn apply(&mut self, nic: &Nic, old: Option<&Lease>, new: &Lease) -> io::Result<()> {
            run(&rtnl::plan(old, new), nic, new, |r| self.call(r))
        }

        fn remove(&mut self, nic: &Nic, lease: &Lease) -> io::Result<()> {
            run(&rtnl::plan_removal(lease), nic, lease, |r| self.call(r))
        }
    }
}
