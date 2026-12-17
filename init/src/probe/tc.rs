//! The traffic-control half of `init probe sysctl` (K10): requests to
//! create a qdisc, a filter and an action, as a process holding
//! `CAP_NET_ADMIN` sends them over `NETLINK_ROUTE`, and how to read the
//! kernel's answer. The image's kernel builds no `NET_SCHED`, so rtnetlink
//! has no handler for any of them and must answer `EOPNOTSUPP`; it answers
//! `EPERM` first to a process without `CAP_NET_ADMIN`, which is why the
//! probe that holds it sends them.

/// rtnetlink's request types (`linux/rtnetlink.h`).
pub(super) const RTM_NEWQDISC: u16 = 36;
pub(super) const RTM_NEWTFILTER: u16 = 44;
pub(super) const RTM_NEWACTION: u16 = 48;
/// What the probe sends, with the names it prints.
pub(super) const REQUESTS: [(u16, &str); 3] = [
    (RTM_NEWQDISC, "RTM_NEWQDISC"),
    (RTM_NEWTFILTER, "RTM_NEWTFILTER"),
    (RTM_NEWACTION, "RTM_NEWACTION"),
];
pub(super) const EOPNOTSUPP: i32 = 95;

const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const HEADER: usize = 16;
/// The loopback device's index, where a qdisc or filter would go; a kernel
/// that took one would change only the test machine's `lo`.
const LOOPBACK: i32 = 1;
const TC_H_ROOT: u32 = 0xFFFF_FFFF;

/// One request with sequence number `seq`: a `nlmsghdr` that asks for an
/// acknowledgement, then a `tcmsg` on `lo`'s root for a qdisc or filter,
/// or an empty `tcamsg` for an action. No attribute names a kind, so even a
/// kernel with `NET_SCHED` would refuse it, just not with `EOPNOTSUPP`.
pub(super) fn request(kind: u16, seq: u32) -> Vec<u8> {
    // family, two pad bytes, then the tcmsg's ifindex, handle, parent, info.
    let mut body = vec![0_u8; 4];
    if kind != RTM_NEWACTION {
        body.extend(LOOPBACK.to_ne_bytes());
        body.extend(0_u32.to_ne_bytes());
        body.extend(TC_H_ROOT.to_ne_bytes());
        body.extend(0_u32.to_ne_bytes());
    }
    let len = u32::try_from(body.len().saturating_add(HEADER)).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(HEADER.saturating_add(body.len()));
    out.extend(len.to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend((NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE).to_ne_bytes());
    out.extend(seq.to_ne_bytes());
    out.extend(0_u32.to_ne_bytes());
    out.extend(body);
    out
}

/// The errno the kernel's acknowledgement of request `seq` carries, 0 for
/// one it carried out, from the first message of `reply`.
pub(super) fn ack_errno(reply: &[u8], seq: u32) -> Result<i32, String> {
    let u32_at = |at: usize| -> Option<u32> {
        let b: [u8; 4] = reply.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(u32::from_ne_bytes(b))
    };
    let (Some(len), Some(head), Some(got_seq), Some(error)) =
        (u32_at(0), u32_at(4), u32_at(8), u32_at(HEADER))
    else {
        return Err(format!("a {}-byte reply", reply.len()));
    };
    let kind = u16::from_ne_bytes([head.to_ne_bytes()[0], head.to_ne_bytes()[1]]);
    if kind != NLMSG_ERROR {
        return Err(format!("a reply of type {kind}, not an acknowledgement"));
    }
    if usize::try_from(len).map_or(true, |l| l > reply.len() || l < HEADER.saturating_add(4)) {
        return Err(format!(
            "an acknowledgement {len} bytes long in {}",
            reply.len()
        ));
    }
    if got_seq != seq {
        return Err(format!(
            "the acknowledgement of request {got_seq}, not {seq}"
        ));
    }
    // The kernel puts a negative errno, or 0.
    Ok(i32::from_ne_bytes(error.to_ne_bytes())
        .checked_neg()
        .unwrap_or(i32::MAX))
}

/// What is wrong with the answer to the request named `name`; `None` if
/// it was `EOPNOTSUPP`, which says no handler exists for it.
pub(super) fn problem(name: &str, answer: Result<i32, String>) -> Option<String> {
    match answer {
        Ok(EOPNOTSUPP) => None,
        Ok(0) => Some(format!("{name} was carried out")),
        Ok(e) => Some(format!("{name}: errno {e}, not EOPNOTSUPP")),
        Err(e) => Some(format!("{name}: {e}")),
    }
}

#[cfg(test)]
mod tests;
