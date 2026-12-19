//! The test image's stand-in for the network service
//! ([`super::Probe::Net`]): until the DHCP client exists (init.md,
//! "Programs it starts"), a multi-machine test in qemu needs each machine
//! on one link with an address the host can predict. The host gives each
//! machine's NIC a MAC under [`MAC_PREFIX`] and the probe turns its last
//! byte into the machine's address in [`NETWORK`]: MAC `…:0b` is
//! `10.77.0.11/24`. A NIC with any other MAC, or none, is left alone, so a
//! test that attaches no NIC sees nothing change.
//!
//! The rules are here, where they are unit tested; [`run`] is the part
//! that reads `/sys/class/net` and talks to rtnetlink.

/// The MAC prefix a test host gives the NICs it wants configured: a
/// locally administered qemu prefix (`52:54:00`) followed by "NL".
pub(crate) const MAC_PREFIX: &str = "52:54:00:4e:4c:";
/// The test network, `10.77.0.0/24`; the host is `.1`.
pub(crate) const NETWORK: [u8; 3] = [10, 77, 0];
pub(crate) const PREFIX_LEN: u8 = 24;

/// rtnetlink's request types and the flags the probe sends
/// (`linux/rtnetlink.h`, `linux/netlink.h`, `linux/if.h`).
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const IFF_UP: u32 = 0x1;
const AF_INET: u8 = 2;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const HEADER: usize = 16;
pub(crate) const EEXIST: i32 = 17;

/// The address for a NIC whose MAC, as `/sys/class/net/<if>/address`
/// gives it, is `mac`: `None` unless it is under [`MAC_PREFIX`] and its
/// last byte is a host in the network, 2 to 254 (`.1` is the host, `.0`
/// and `.255` are not hosts).
pub(crate) fn address_for(mac: &str) -> Option<[u8; 4]> {
    let last = mac.trim().strip_prefix(MAC_PREFIX)?;
    if last.len() != 2
        || !last
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let host = u8::from_str_radix(last, 16)
        .ok()
        .filter(|h| (2..=254).contains(h))?;
    let [a, b, c] = NETWORK;
    Some([a, b, c, host])
}

fn message(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len().saturating_add(HEADER)).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(HEADER.saturating_add(body.len()));
    out.extend(len.to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(flags.to_ne_bytes());
    out.extend(seq.to_ne_bytes());
    out.extend(0_u32.to_ne_bytes());
    out.extend(body);
    out
}

/// `RTM_NEWLINK` that sets `IFF_UP` on interface `index` and changes no
/// other flag.
pub(crate) fn link_up(index: i32, seq: u32) -> Vec<u8> {
    // ifinfomsg: family, pad, type, index, flags, change.
    let mut body = vec![0_u8; 4];
    body.extend(index.to_ne_bytes());
    body.extend(IFF_UP.to_ne_bytes());
    body.extend(IFF_UP.to_ne_bytes());
    message(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq, &body)
}

/// `RTM_NEWADDR` that adds `addr`/[`PREFIX_LEN`] to interface `index`,
/// refused with `EEXIST` if it is already there.
pub(crate) fn add_address(index: u32, addr: [u8; 4], seq: u32) -> Vec<u8> {
    // ifaddrmsg: family, prefix length, flags, scope (universe), index.
    let mut body = vec![AF_INET, PREFIX_LEN, 0, 0];
    body.extend(index.to_ne_bytes());
    for kind in [IFA_LOCAL, IFA_ADDRESS] {
        body.extend(8_u16.to_ne_bytes());
        body.extend(kind.to_ne_bytes());
        body.extend(addr);
    }
    message(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
        &body,
    )
}

#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
pub(super) fn run() -> i32 {
    let code = match configure() {
        Ok(Some((name, [a, b, c, d]))) => {
            println!("init probe net: {name} is up as {a}.{b}.{c}.{d}/{PREFIX_LEN}");
            0
        }
        Ok(None) => {
            println!("init probe net: no interface with a {MAC_PREFIX}xx address, nothing to do");
            0
        }
        Err(e) => {
            println!("init probe net: {e}");
            1
        }
    };
    if code != 0 {
        return code;
    }
    // A long-running service, like the DHCP client it stands in for; the
    // power button's SIGTERM ends it.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

/// Finds the NIC under [`MAC_PREFIX`], brings it up and gives it its
/// address; an address already there, from an earlier start of this
/// service, is fine.
#[cfg(all(target_os = "linux", not(test)))]
fn configure() -> Result<Option<(String, [u8; 4])>, String> {
    let entries =
        std::fs::read_dir("/sys/class/net").map_err(|e| format!("reading /sys/class/net: {e}"))?;
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect();
    names.sort();
    for name in names {
        let dir = format!("/sys/class/net/{name}");
        let Ok(mac) = std::fs::read_to_string(format!("{dir}/address")) else {
            continue;
        };
        let Some(addr) = address_for(&mac) else {
            continue;
        };
        let index: u32 = std::fs::read_to_string(format!("{dir}/ifindex"))
            .map_err(|e| format!("reading {dir}/ifindex: {e}"))?
            .trim()
            .parse()
            .map_err(|e| format!("{dir}/ifindex: {e}"))?;
        let signed = i32::try_from(index).map_err(|_| format!("{dir}/ifindex: {index}"))?;
        match request(&link_up(signed, 1), 1)? {
            0 => {}
            e => return Err(format!("bringing {name} up: errno {e}")),
        }
        match request(&add_address(index, addr, 2), 2)? {
            0 | EEXIST => {}
            e => return Err(format!("adding {name}'s address: errno {e}")),
        }
        return Ok(Some((name, addr)));
    }
    Ok(None)
}

/// Sends one request over a fresh `NETLINK_ROUTE` socket and reads the
/// errno of its acknowledgement, 0 for done. rtnetlink handles a request
/// inside `sendto`, so the answer is queued by the time it returns.
#[cfg(all(target_os = "linux", not(test)))]
fn request(req: &[u8], seq: u32) -> Result<i32, String> {
    use rustix::io::Errno;
    use rustix::net::netlink::SocketAddrNetlink;
    use rustix::net::{
        AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recv, sendto, socket_with,
    };
    let fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| format!("socket: {e}"))?;
    sendto(&fd, req, SendFlags::empty(), &SocketAddrNetlink::new(0, 0))
        .map_err(|e| format!("sendto: {e}"))?;
    let mut buf = [0_u8; 1024];
    loop {
        match recv(&fd, &mut buf, RecvFlags::DONTWAIT) {
            Ok((got, _)) => {
                let reply = buf.get(..got).ok_or("a reply longer than its buffer")?;
                return super::tc::ack_errno(reply, seq);
            }
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) => return Err("no acknowledgement".to_owned()),
            Err(e) => return Err(format!("recv: {e}")),
        }
    }
}

#[cfg(test)]
mod tests;
