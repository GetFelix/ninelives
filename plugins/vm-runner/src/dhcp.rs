//! Minimal DHCPv4 wire codec and Linux rtnetlink message builder for
//! `nl-runner` (`app-runner.md`, "In the guest", step 3).
//!
//! Pure safe Rust: builds DHCP `DISCOVER`/`REQUEST` packets, parses
//! `OFFER`/`ACK` leases, constructs `RTM_SETLINK`/`RTM_NEWADDR`/`RTM_NEWROUTE`
//! netlink requests, and formats `/etc/resolv.conf`.

use std::net::Ipv4Addr;

/// DHCPv4 magic cookie (RFC 2131).
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

pub const DHCP_DISCOVER: u8 = 1;
pub const DHCP_OFFER: u8 = 2;
pub const DHCP_REQUEST: u8 = 3;
pub const DHCP_ACK: u8 = 5;

/// Parsed DHCPv4 lease returned by `OFFER` or `ACK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub msg_type: u8,
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub router: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub lease_secs: u32,
}

/// Builds a DHCPv4 `DISCOVER` packet for `mac` and transaction id `xid`.
pub fn build_discover(mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut pkt = base_packet(mac, xid);
    // Option 53: DHCP Message Type = DISCOVER
    pkt.extend_from_slice(&[53, 1, DHCP_DISCOVER]);
    // Option 55: Parameter Request List (subnet, router, DNS)
    pkt.extend_from_slice(&[55, 3, 1, 3, 6]);
    // End option
    pkt.push(255);
    pad_bootp(&mut pkt);
    pkt
}

/// Builds a DHCPv4 `REQUEST` packet confirming `requested` from `server_id`.
pub fn build_request(
    mac: [u8; 6],
    xid: u32,
    requested: Ipv4Addr,
    server_id: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut pkt = base_packet(mac, xid);
    pkt.extend_from_slice(&[53, 1, DHCP_REQUEST]);
    pkt.extend_from_slice(&[50, 4]);
    pkt.extend_from_slice(&requested.octets());
    if let Some(sid) = server_id {
        pkt.extend_from_slice(&[54, 4]);
        pkt.extend_from_slice(&sid.octets());
    }
    pkt.extend_from_slice(&[55, 3, 1, 3, 6]);
    pkt.push(255);
    pad_bootp(&mut pkt);
    pkt
}

fn base_packet(mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    if let Some(b) = pkt.get_mut(0) {
        *b = 1; // BOOTREQUEST
    }
    if let Some(b) = pkt.get_mut(1) {
        *b = 1; // Ethernet
    }
    if let Some(b) = pkt.get_mut(2) {
        *b = 6; // MAC length
    }
    if let Some(dst) = pkt.get_mut(4..8) {
        dst.copy_from_slice(&xid.to_be_bytes());
    }
    // Broadcast flag (0x8000) so the DHCP server broadcasts replies before
    // our IP is configured on the interface.
    if let Some(dst) = pkt.get_mut(10..12) {
        dst.copy_from_slice(&0x8000u16.to_be_bytes());
    }
    if let Some(dst) = pkt.get_mut(28..34) {
        dst.copy_from_slice(&mac);
    }
    if let Some(dst) = pkt.get_mut(236..240) {
        dst.copy_from_slice(&MAGIC_COOKIE);
    }
    pkt
}

fn pad_bootp(pkt: &mut Vec<u8>) {
    if pkt.len() < 300 {
        pkt.resize(300, 0);
    }
}

/// Parses a DHCPv4 `OFFER` or `ACK` matching `xid` and `mac`.
pub fn parse_reply(pkt: &[u8], xid: u32, mac: [u8; 6]) -> Option<Lease> {
    if pkt.len() < 240 {
        return None;
    }
    if *pkt.first()? != 2 {
        return None; // must be BOOTREPLY
    }
    let rx_xid: [u8; 4] = pkt.get(4..8)?.try_into().ok()?;
    if u32::from_be_bytes(rx_xid) != xid {
        return None;
    }
    if pkt.get(28..34)? != mac.as_slice() {
        return None;
    }
    if pkt.get(236..240)? != MAGIC_COOKIE.as_slice() {
        return None;
    }
    let yiaddr: [u8; 4] = pkt.get(16..20)?.try_into().ok()?;
    let address = Ipv4Addr::from(yiaddr);
    if address.is_unspecified() {
        return None;
    }

    let mut msg_type = 0u8;
    let mut prefix_len = 24u8;
    let mut router = None;
    let mut dns = Vec::new();
    let mut server_id = None;
    let mut lease_secs = 3600u32;

    let mut i = 240usize;
    while i < pkt.len() {
        let code = *pkt.get(i)?;
        i = i.saturating_add(1);
        if code == 0 {
            continue;
        }
        if code == 255 {
            break;
        }
        let len = usize::from(*pkt.get(i)?);
        i = i.saturating_add(1);
        let end = i.saturating_add(len);
        let val = pkt.get(i..end)?;
        i = end;

        match code {
            53 if val.len() == 1 => {
                msg_type = *val.first()?;
            }
            1 if val.len() == 4 => {
                let mask: [u8; 4] = val.try_into().ok()?;
                let bits = u32::from_be_bytes(mask);
                if bits.leading_ones().saturating_add(bits.trailing_zeros()) == 32 {
                    prefix_len = u8::try_from(bits.leading_ones()).unwrap_or(24);
                }
            }
            3 if val.len() >= 4 => {
                let gw: [u8; 4] = val.get(0..4)?.try_into().ok()?;
                router = Some(Ipv4Addr::from(gw));
            }
            6 => {
                for &ip in val.as_chunks::<4>().0.iter().take(4) {
                    dns.push(Ipv4Addr::from(ip));
                }
            }
            51 if val.len() == 4 => {
                let s: [u8; 4] = val.try_into().ok()?;
                lease_secs = u32::from_be_bytes(s);
            }
            54 if val.len() == 4 => {
                let sid: [u8; 4] = val.try_into().ok()?;
                server_id = Some(Ipv4Addr::from(sid));
            }
            _ => {}
        }
    }
    if msg_type != DHCP_OFFER && msg_type != DHCP_ACK {
        return None;
    }
    Some(Lease {
        msg_type,
        address,
        prefix_len,
        router,
        dns,
        server_id,
        lease_secs,
    })
}

/// Formats `/etc/resolv.conf` from leased DNS servers.
pub fn format_resolv_conf(dns: &[Ipv4Addr]) -> String {
    let mut out = String::new();
    for ip in dns.iter().take(4) {
        out.push_str("nameserver ");
        out.push_str(&ip.to_string());
        out.push('\n');
    }
    out
}

/// Parses a colon-separated MAC address (`52:54:00:xx:yy:zz`) from `/sys/class/net/<if>/address`.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.trim().split(':');
    for slot in &mut out {
        *slot = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

// --- Minimal Linux rtnetlink request builders (pure safe bytes) ---

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_CREATE: u16 = 0x0400;
const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const AF_INET: u8 = 2;
const IFF_UP: u32 = 0x1;
const IFA_LOCAL: u16 = 2;
const IFA_ADDRESS: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;

fn nlmsg(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let total = 16usize.saturating_add(payload.len());
    let len = u32::try_from(total).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&(flags | NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(payload);
    out
}

fn push_rta(buf: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let len = u16::try_from(4usize.saturating_add(data.len())).unwrap_or(u16::MAX);
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(data);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// Builds an `RTM_SETLINK` message setting `IFF_UP` on `ifindex`.
pub fn rtnl_link_up(ifindex: i32, seq: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    body.push(0); // ifi_family = AF_UNSPEC
    body.push(0); // pad
    body.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    body.extend_from_slice(&ifindex.to_ne_bytes());
    body.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
    body.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
    nlmsg(RTM_SETLINK, 0, seq, &body)
}

/// Builds an `RTM_NEWADDR` message adding `addr/prefix` to `ifindex`.
pub fn rtnl_add_addr(ifindex: i32, addr: Ipv4Addr, prefix: u8, seq: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    body.push(AF_INET);
    body.push(prefix);
    body.push(0); // ifa_flags
    body.push(0); // ifa_scope = RT_SCOPE_UNIVERSE
    body.extend_from_slice(&ifindex.to_ne_bytes());
    push_rta(&mut body, IFA_LOCAL, &addr.octets());
    push_rta(&mut body, IFA_ADDRESS, &addr.octets());
    nlmsg(RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE, seq, &body)
}

/// Builds an `RTM_NEWROUTE` message setting the default IPv4 gateway via `gateway`.
pub fn rtnl_default_route(ifindex: i32, gateway: Ipv4Addr, seq: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    body.push(AF_INET);
    body.push(0); // rtm_dst_len = 0 (default route)
    body.push(0); // rtm_src_len
    body.push(0); // rtm_tos
    body.push(RT_TABLE_MAIN);
    body.push(RTPROT_BOOT);
    body.push(RT_SCOPE_UNIVERSE);
    body.push(RTN_UNICAST);
    body.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags
    push_rta(&mut body, RTA_GATEWAY, &gateway.octets());
    push_rta(&mut body, RTA_OIF, &ifindex.to_ne_bytes());
    nlmsg(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, seq, &body)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn dhcp_discover_request_and_reply_parsing() {
        let mac = [0x52, 0x54, 0x00, 0x4e, 0x4c, 0x10];
        let xid = 0x1234_5678;
        let disc = build_discover(mac, xid);
        assert!(disc.len() >= 300);
        assert_eq!(disc[0], 1);
        assert_eq!(&disc[236..240], &MAGIC_COOKIE);

        let req = build_request(
            mac,
            xid,
            Ipv4Addr::new(10, 20, 0, 10),
            Some(Ipv4Addr::new(10, 20, 0, 1)),
        );
        assert!(req.len() >= 300);

        // Build a synthetic DHCP ACK reply.
        let mut ack = vec![0u8; 240];
        ack[0] = 2; // BOOTREPLY
        ack[4..8].copy_from_slice(&xid.to_be_bytes());
        ack[16..20].copy_from_slice(&[10, 20, 0, 10]);
        ack[28..34].copy_from_slice(&mac);
        ack[236..240].copy_from_slice(&MAGIC_COOKIE);
        ack.extend_from_slice(&[53, 1, DHCP_ACK]);
        ack.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
        ack.extend_from_slice(&[3, 4, 10, 20, 0, 1]);
        ack.extend_from_slice(&[6, 4, 10, 20, 0, 1]);
        ack.extend_from_slice(&[51, 4, 0, 0, 0x0e, 0x10]);
        ack.extend_from_slice(&[54, 4, 10, 20, 0, 1]);
        ack.push(255);

        let lease = parse_reply(&ack, xid, mac).unwrap();
        assert_eq!(lease.msg_type, DHCP_ACK);
        assert_eq!(lease.address, Ipv4Addr::new(10, 20, 0, 10));
        assert_eq!(lease.prefix_len, 24);
        assert_eq!(lease.router, Some(Ipv4Addr::new(10, 20, 0, 1)));
        assert_eq!(lease.dns, vec![Ipv4Addr::new(10, 20, 0, 1)]);
        assert_eq!(lease.lease_secs, 3600);
        assert_eq!(format_resolv_conf(&lease.dns), "nameserver 10.20.0.1\n");
    }

    #[test]
    fn parse_mac_and_rtnl_messages() {
        assert_eq!(
            parse_mac("52:54:00:4e:4c:10\n"),
            Some([0x52, 0x54, 0x00, 0x4e, 0x4c, 0x10])
        );
        assert_eq!(parse_mac("not-a-mac"), None);
        let up = rtnl_link_up(2, 1);
        assert_eq!(
            u32::from_ne_bytes(up[0..4].try_into().unwrap()) as usize,
            up.len()
        );
        let addr = rtnl_add_addr(2, Ipv4Addr::new(10, 20, 0, 10), 24, 2);
        assert_eq!(
            u32::from_ne_bytes(addr[0..4].try_into().unwrap()) as usize,
            addr.len()
        );
        let route = rtnl_default_route(2, Ipv4Addr::new(10, 20, 0, 1), 3);
        assert_eq!(
            u32::from_ne_bytes(route[0..4].try_into().unwrap()) as usize,
            route.len()
        );
    }
}
