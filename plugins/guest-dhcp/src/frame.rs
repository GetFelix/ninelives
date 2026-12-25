//! Frames the responder reads and writes. Parsing refuses anything that is
//! not exactly what it expects (an IPv4 header with options, a fragment, a
//! VLAN tag, a bad checksum, an option that runs past its frame), since the
//! guest writes every byte of what it sends.

use std::net::Ipv4Addr;

pub const ETH_IPV4: u16 = 0x0800;
pub const ETH_ARP: u16 = 0x0806;
const ETH: usize = 14;
const IP: usize = 20;
const UDP: usize = 8;
/// The fixed part of a BOOTP message, before the magic cookie.
const BOOTP: usize = 236;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Where a reply's options start: right after the cookie. Option 53 is
/// always here, so the bridge rule can read a reply's type at a fixed
/// offset (guest-network.md).
pub const OPTIONS_AT: usize = ETH + IP + UDP + BOOTP + 4;
pub const SERVER_PORT: u16 = 67;
pub const CLIENT_PORT: u16 = 68;
/// The smallest frame put on the wire, without the FCS.
const MIN_FRAME: usize = 60;
/// The smallest BOOTP message (RFC 1542), padded to.
const MIN_BOOTP: usize = 300;

pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];
/// The broadcast flag in a BOOTP message's flags.
pub const FLAG_BROADCAST: u16 = 0x8000;

/// DHCP message types (option 53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Discover,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Kind::Discover => 1,
            Kind::Offer => 2,
            Kind::Request => 3,
            Kind::Decline => 4,
            Kind::Ack => 5,
            Kind::Nak => 6,
            Kind::Release => 7,
            Kind::Inform => 8,
        }
    }

    fn from_code(code: u8) -> Option<Kind> {
        Some(match code {
            1 => Kind::Discover,
            2 => Kind::Offer,
            3 => Kind::Request,
            4 => Kind::Decline,
            5 => Kind::Ack,
            6 => Kind::Nak,
            7 => Kind::Release,
            8 => Kind::Inform,
            _ => return None,
        })
    }
}

/// What the responder needs of a client's DHCP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcp {
    /// The frame's Ethernet source, which the bridge vouches for.
    pub eth_src: [u8; 6],
    pub kind: Kind,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    /// The client's MAC as it wrote it, which nothing vouches for.
    pub chaddr: [u8; 6],
    /// Option 50.
    pub requested: Option<Ipv4Addr>,
    /// Option 54.
    pub server: Option<Ipv4Addr>,
}

/// An ARP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpRequest {
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_ip: Ipv4Addr,
}

/// A frame the responder may answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Dhcp(Dhcp),
    Arp(ArpRequest),
}

/// Why a frame was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ignored(pub &'static str);

fn get<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N], Ignored> {
    b.get(at..at.saturating_add(N))
        .and_then(|s| s.try_into().ok())
        .ok_or(Ignored("short"))
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, Ignored> {
    get::<2>(b, at).map(u16::from_be_bytes)
}

fn ip_at(b: &[u8], at: usize) -> Result<Ipv4Addr, Ignored> {
    get::<4>(b, at).map(Ipv4Addr::from)
}

/// The Internet checksum of `b`, added to `start`.
fn checksum(b: &[u8], start: u32) -> u16 {
    let mut sum = start;
    let (pairs, rest) = b.as_chunks::<2>();
    for pair in pairs {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(*pair)));
    }
    if let [last] = rest {
        sum = sum.wrapping_add(u32::from(*last) << 8);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0xffff)
}

/// The UDP checksum of `udp`, whose checksum field is zero.
fn udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&u16::try_from(udp.len()).unwrap_or(u16::MAX).to_be_bytes());
    let start = u32::from(!checksum(&pseudo, 0));
    match checksum(udp, start) {
        0 => 0xffff,
        c => c,
    }
}

/// A UDP datagram in an IPv4 packet in an Ethernet frame, checksums set.
fn frame(
    eth: ([u8; 6], [u8; 6]),
    ip: (Ipv4Addr, Ipv4Addr),
    ports: (u16, u16),
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = u16::try_from(UDP.saturating_add(payload.len())).unwrap_or(u16::MAX);
    let mut udp = Vec::with_capacity(usize::from(udp_len));
    udp.extend_from_slice(&ports.0.to_be_bytes());
    udp.extend_from_slice(&ports.1.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let sum = udp_checksum(ip.0, ip.1, &udp);
    if let Some(slot) = udp.get_mut(6..8) {
        slot.copy_from_slice(&sum.to_be_bytes());
    }
    let total = u16::try_from(IP.saturating_add(udp.len())).unwrap_or(u16::MAX);
    let mut header = Vec::with_capacity(IP);
    header.extend_from_slice(&[0x45, 0x10]);
    header.extend_from_slice(&total.to_be_bytes());
    // id 0, don't fragment, TTL 64, UDP, checksum to come.
    header.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
    header.extend_from_slice(&ip.0.octets());
    header.extend_from_slice(&ip.1.octets());
    let sum = checksum(&header, 0);
    if let Some(slot) = header.get_mut(10..12) {
        slot.copy_from_slice(&sum.to_be_bytes());
    }
    let mut f = Vec::with_capacity(ETH.saturating_add(usize::from(total)));
    f.extend_from_slice(&eth.1);
    f.extend_from_slice(&eth.0);
    f.extend_from_slice(&ETH_IPV4.to_be_bytes());
    f.extend_from_slice(&header);
    f.extend_from_slice(&udp);
    f
}

/// A BOOTP message: `op`, the fixed fields, the cookie, option 53 first,
/// then `options`, the end, padded to the smallest BOOTP message.
#[allow(clippy::too_many_arguments)]
fn bootp(
    op: u8,
    kind: Kind,
    xid: u32,
    flags: u16,
    ciaddr: Ipv4Addr,
    yiaddr: Ipv4Addr,
    siaddr: Ipv4Addr,
    chaddr: [u8; 6],
    options: &[(u8, Vec<u8>)],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(MIN_BOOTP);
    m.extend_from_slice(&[op, 1, 6, 0]);
    m.extend_from_slice(&xid.to_be_bytes());
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&flags.to_be_bytes());
    m.extend_from_slice(&ciaddr.octets());
    m.extend_from_slice(&yiaddr.octets());
    m.extend_from_slice(&siaddr.octets());
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(&chaddr);
    m.resize(BOOTP, 0);
    m.extend_from_slice(&COOKIE);
    m.extend_from_slice(&[53, 1, kind.code()]);
    for (code, value) in options {
        m.push(*code);
        m.push(u8::try_from(value.len()).unwrap_or(0));
        m.extend_from_slice(value);
    }
    m.push(255);
    if m.len() < MIN_BOOTP {
        m.resize(MIN_BOOTP, 0);
    }
    m
}

/// Reads a frame from a guest's tap.
pub fn parse(b: &[u8]) -> Result<Frame, Ignored> {
    let eth_src = get::<6>(b, 6)?;
    match u16_at(b, 12)? {
        ETH_ARP => parse_arp(b, eth_src).map(Frame::Arp),
        ETH_IPV4 => parse_dhcp(b, eth_src).map(Frame::Dhcp),
        _ => Err(Ignored("not IPv4 or ARP")),
    }
}

fn parse_arp(b: &[u8], eth_src: [u8; 6]) -> Result<ArpRequest, Ignored> {
    let a = b.get(ETH..).ok_or(Ignored("short"))?;
    if get::<8>(a, 0)? != [0, 1, 8, 0, 6, 4, 0, 1] {
        return Err(Ignored("not an Ethernet IPv4 ARP request"));
    }
    let sender_mac = get::<6>(a, 8)?;
    if sender_mac != eth_src {
        return Err(Ignored("ARP sender is not the frame's source"));
    }
    Ok(ArpRequest {
        sender_mac,
        sender_ip: ip_at(a, 14)?,
        target_ip: ip_at(a, 24)?,
    })
}

fn parse_dhcp(b: &[u8], eth_src: [u8; 6]) -> Result<Dhcp, Ignored> {
    let ip = b.get(ETH..).ok_or(Ignored("short"))?;
    if get::<1>(ip, 0)? != [0x45] {
        return Err(Ignored("IPv4 with options, or not version 4"));
    }
    let total = usize::from(u16_at(ip, 2)?);
    let frag = u16_at(ip, 6)?;
    if frag & 0x3fff != 0 {
        return Err(Ignored("a fragment"));
    }
    if get::<1>(ip, 9)? != [17] {
        return Err(Ignored("not UDP"));
    }
    let header = ip.get(..IP).ok_or(Ignored("short"))?;
    if checksum(header, 0) != 0 {
        return Err(Ignored("IPv4 header checksum"));
    }
    if total < IP + UDP || total > ip.len() {
        return Err(Ignored("IPv4 length"));
    }
    let src = ip_at(ip, 12)?;
    let dst = ip_at(ip, 16)?;
    let udp = ip.get(IP..total).ok_or(Ignored("short"))?;
    if u16_at(udp, 0)? != CLIENT_PORT || u16_at(udp, 2)? != SERVER_PORT {
        return Err(Ignored("not DHCP from a client"));
    }
    if usize::from(u16_at(udp, 4)?) != udp.len() {
        return Err(Ignored("UDP length"));
    }
    let sum = u16_at(udp, 6)?;
    if sum != 0 {
        let mut zeroed = udp.to_vec();
        if let Some(s) = zeroed.get_mut(6..8) {
            s.copy_from_slice(&[0, 0]);
        }
        if udp_checksum(src, dst, &zeroed) != sum {
            return Err(Ignored("UDP checksum"));
        }
    }
    let m = udp.get(UDP..).ok_or(Ignored("short"))?;
    if get::<4>(m, 0)? != [1, 1, 6, 0] {
        return Err(Ignored("not an Ethernet BOOTREQUEST"));
    }
    if get::<4>(m, BOOTP)? != COOKIE {
        return Err(Ignored("no magic cookie"));
    }
    let (mut kind, mut requested, mut server) = (None, None, None);
    let mut opts = m.get(BOOTP + 4..).ok_or(Ignored("short"))?;
    loop {
        match opts {
            [] => return Err(Ignored("options with no end")),
            [255, ..] => break,
            [0, rest @ ..] => opts = rest,
            [code, len, rest @ ..] => {
                let len = usize::from(*len);
                let value = rest.get(..len).ok_or(Ignored("an option past its frame"))?;
                match (*code, value) {
                    (53, [t]) => kind = Kind::from_code(*t),
                    (50, [a, b2, c, d]) => requested = Some(Ipv4Addr::new(*a, *b2, *c, *d)),
                    (54, [a, b2, c, d]) => server = Some(Ipv4Addr::new(*a, *b2, *c, *d)),
                    (53 | 50 | 54, _) => return Err(Ignored("an option of the wrong length")),
                    _ => {}
                }
                opts = rest.get(len..).unwrap_or_default();
            }
            [_] => return Err(Ignored("an option past its frame")),
        }
    }
    Ok(Dhcp {
        eth_src,
        kind: kind.ok_or(Ignored("no message type"))?,
        xid: u32::from_be_bytes(get::<4>(m, 4)?),
        flags: u16_at(m, 10)?,
        ciaddr: ip_at(m, 12)?,
        chaddr: get::<6>(m, 28)?,
        requested,
        server,
    })
}

/// A reply's addressing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct To {
    /// Always the client's MAC, never broadcast (guest-network.md).
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
}

/// A BOOTREPLY in a whole frame from the responder at `from`.
#[allow(clippy::too_many_arguments)]
pub fn reply(
    from_mac: [u8; 6],
    from_ip: Ipv4Addr,
    to: To,
    kind: Kind,
    xid: u32,
    flags: u16,
    yiaddr: Ipv4Addr,
    chaddr: [u8; 6],
    options: &[(u8, Vec<u8>)],
) -> Vec<u8> {
    let m = bootp(
        2,
        kind,
        xid,
        flags,
        Ipv4Addr::UNSPECIFIED,
        yiaddr,
        from_ip,
        chaddr,
        options,
    );
    frame(
        (from_mac, to.mac),
        (from_ip, to.ip),
        (SERVER_PORT, CLIENT_PORT),
        &m,
    )
}

/// An ARP reply from `from` to the asker.
pub fn arp_reply(from_mac: [u8; 6], from_ip: Ipv4Addr, to: &ArpRequest) -> Vec<u8> {
    let mut f = Vec::with_capacity(MIN_FRAME);
    f.extend_from_slice(&to.sender_mac);
    f.extend_from_slice(&from_mac);
    f.extend_from_slice(&ETH_ARP.to_be_bytes());
    f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    f.extend_from_slice(&from_mac);
    f.extend_from_slice(&from_ip.octets());
    f.extend_from_slice(&to.sender_mac);
    f.extend_from_slice(&to.sender_ip.octets());
    f.resize(MIN_FRAME, 0);
    f
}

/// A client's message as a guest sends it, broadcast: for tests.
#[cfg(test)]
pub fn request(
    eth_src: [u8; 6],
    chaddr: [u8; 6],
    kind: Kind,
    xid: u32,
    ciaddr: Ipv4Addr,
    options: &[(u8, Vec<u8>)],
) -> Vec<u8> {
    let m = bootp(
        1,
        kind,
        xid,
        0,
        ciaddr,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        chaddr,
        options,
    );
    frame(
        (eth_src, BROADCAST_MAC),
        (ciaddr, Ipv4Addr::BROADCAST),
        (CLIENT_PORT, SERVER_PORT),
        &m,
    )
}

/// Whether a frame's IPv4 and UDP checksums hold: for tests.
#[cfg(test)]
pub fn checksums_hold(f: &[u8]) -> bool {
    let Some(ip) = f.get(ETH..ETH + IP) else {
        return false;
    };
    let (Ok(src), Ok(dst)) = (ip_at(ip, 12), ip_at(ip, 16)) else {
        return false;
    };
    let Some(udp) = f.get(ETH + IP..) else {
        return false;
    };
    let mut zeroed = udp.to_vec();
    zeroed[6] = 0;
    zeroed[7] = 0;
    checksum(ip, 0) == 0 && udp_checksum(src, dst, &zeroed).to_be_bytes() == [udp[6], udp[7]]
}
