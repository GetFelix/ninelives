//! Sends the batch `encode` built and checks that the kernel took every
//! message. Needs `CAP_NET_ADMIN`; the firewall service holds it in phase 0
//! only (init.md, "What each service keeps").

use std::collections::BTreeSet;

use rustix::io::Errno;
use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recv, sendto, socket_with,
};

use super::{Ruleset, encode, read_replies};

/// Loads the ruleset in one transaction. Returns the errno of the first
/// thing that failed; the kernel applies the batch whole or not at all, so
/// on any error the ruleset loaded before, if any, is still in place.
pub(crate) fn load(r: &Ruleset) -> Result<(), i32> {
    let batch = encode(r, 1).map_err(|_| Errno::MSGSIZE.raw_os_error())?;
    let fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::NETFILTER),
    )
    .map_err(|e| e.raw_os_error())?;
    let sent = sendto(
        &fd,
        &batch.bytes,
        SendFlags::empty(),
        &SocketAddrNetlink::new(0, 0),
    )
    .map_err(|e| e.raw_os_error())?;
    if sent != batch.bytes.len() {
        return Err(Errno::MSGSIZE.raw_os_error());
    }
    // nfnetlink runs the batch inside sendto, so every reply is queued by
    // now. Reading without blocking means a reply that never comes is a
    // failure, not a hang.
    let mut pending: BTreeSet<u32> = batch.acked.into_iter().collect();
    let mut buf = vec![0u8; 64 * 1024];
    while !pending.is_empty() {
        let (got, _) = match recv(&fd, buf.as_mut_slice(), RecvFlags::DONTWAIT) {
            Ok(n) => n,
            Err(Errno::AGAIN) => return Err(Errno::PROTO.raw_os_error()),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.raw_os_error()),
        };
        let replies = buf.get(..got).ok_or(Errno::PROTO.raw_os_error())?;
        read_replies(replies, &mut pending)?;
    }
    Ok(())
}
