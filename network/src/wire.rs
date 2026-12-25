//! The frames the client reads and writes (network.md, "Its state
//! machine"). Parsing reads a server's BOOTREPLY out of a whole Ethernet
//! frame and refuses anything it does not expect, since anyone on the link
//! writes every byte of it. Building makes the DISCOVER and REQUEST frames
//! the applier sends, from typed fields only.

#[cfg(test)]
mod tests;

use std::net::Ipv4Addr;

pub(crate) const ETH: usize = 14;
const IP: usize = 20;
const UDP: usize = 8;
/// The fixed part of a BOOTP message, before the magic cookie.
const BOOTP: usize = 236;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
pub const ETH_IPV4: u16 = 0x0800;
pub const SERVER_PORT: u16 = 67;
pub const CLIENT_PORT: u16 = 68;
/// The largest frame read or passed to the parser, without the FCS: 1500
/// bytes of IPv4 and an Ethernet header with an 802.1Q tag's room.
pub const MAX_FRAME: usize = 1518;
/// The smallest BOOTP message (RFC 1542), padded to.
const MIN_BOOTP: usize = 300;
/// The most classless static routes a lease may carry.
pub const MAX_ROUTES: usize = 16;
/// The most DNS servers kept from a lease.
pub const MAX_DNS: usize = 3;
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];

/// What a server's message is to a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Offer,
    Ack,
    Nak,
}

impl Kind {
    pub fn code(self) -> u8 {
        match self {
            Kind::Offer => 2,
            Kind::Ack => 5,
            Kind::Nak => 6,
        }
    }

    pub fn from_code(code: u8) -> Option<Kind> {
        match code {
            2 => Some(Kind::Offer),
            5 => Some(Kind::Ack),
            6 => Some(Kind::Nak),
            _ => None,
        }
    }
}

/// One classless static route (option 121). A gateway of 0.0.0.0 is a
/// route on the link itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub dest: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
}

/// What the client needs of a server's message, as the parser read it.
/// Nothing here has been checked against the lease bounds
/// ([`crate::lease::check`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub kind: Kind,
    pub xid: u32,
    /// The client's MAC as the server wrote it.
    pub chaddr: [u8; 6],
    /// The frame's Ethernet source: where a renewal is sent.
    pub eth_src: [u8; 6],
    pub yiaddr: Ipv4Addr,
    /// Option 54.
    pub server: Option<Ipv4Addr>,
    /// Options 51, 58 and 59, in seconds.
    pub lease_secs: Option<u32>,
    pub t1: Option<u32>,
    pub t2: Option<u32>,
    /// Option 1, as a prefix length.
    pub prefix: Option<u8>,
    /// The first router of option 3.
    pub router: Option<Ipv4Addr>,
    /// Option 121, at most [`MAX_ROUTES`].
    pub routes: Vec<Route>,
    /// Option 26.
    pub mtu: Option<u16>,
    /// The first [`MAX_DNS`] servers of option 6.
    pub dns: Vec<Ipv4Addr>,
}

/// Why a frame or a lease was not taken. Each has a code, so the parser
/// can say which over its socket and the applier can record it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Short = 1,
    NotIpv4 = 2,
    IpHeader = 3,
    Fragment = 4,
    NotUdp = 5,
    IpChecksum = 6,
    IpLength = 7,
    NotDhcpReply = 8,
    UdpLength = 9,
    UdpChecksum = 10,
    NotBootReply = 11,
    NoCookie = 12,
    OptionsNoEnd = 13,
    OptionPastFrame = 14,
    OptionLength = 15,
    NoMessageType = 16,
    NotForClient = 17,
    BadMask = 18,
    BadRoutes = 19,
    TooManyRoutes = 20,
    // The lease bounds (lease.rs).
    Address = 32,
    Prefix = 33,
    Gateway = 34,
    Route = 35,
    Dns = 36,
    LeaseTime = 37,
    Server = 38,
}

impl Reason {
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(code: u8) -> Option<Reason> {
        use Reason::*;
        const ALL: [Reason; 27] = [
            Short,
            NotIpv4,
            IpHeader,
            Fragment,
            NotUdp,
            IpChecksum,
            IpLength,
            NotDhcpReply,
            UdpLength,
            UdpChecksum,
            NotBootReply,
            NoCookie,
            OptionsNoEnd,
            OptionPastFrame,
            OptionLength,
            NoMessageType,
            NotForClient,
            BadMask,
            BadRoutes,
            TooManyRoutes,
            Address,
            Prefix,
            Gateway,
            Route,
            Dns,
            LeaseTime,
            Server,
        ];
        ALL.into_iter().find(|r| r.code() == code)
    }

    pub fn as_str(self) -> &'static str {
        use Reason::*;
        match self {
            Short => "short",
            NotIpv4 => "not IPv4",
            IpHeader => "IPv4 header",
            Fragment => "a fragment",
            NotUdp => "not UDP",
            IpChecksum => "IPv4 header checksum",
            IpLength => "IPv4 length",
            NotDhcpReply => "not DHCP from a server",
            UdpLength => "UDP length",
            UdpChecksum => "UDP checksum",
            NotBootReply => "not an Ethernet BOOTREPLY",
            NoCookie => "no magic cookie",
            OptionsNoEnd => "options with no end",
            OptionPastFrame => "an option past its frame",
            OptionLength => "an option of the wrong length",
            NoMessageType => "no message type",
            NotForClient => "not an offer, ack or nak",
            BadMask => "a subnet mask that is not contiguous",
            BadRoutes => "classless routes that do not parse",
            TooManyRoutes => "more than 16 classless routes",
            Address => "address",
            Prefix => "prefix",
            Gateway => "gateway not on the link",
            Route => "route",
            Dns => "DNS server",
            LeaseTime => "lease time",
            Server => "server identifier",
        }
    }
}

fn get<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N], Reason> {
    b.get(at..at.saturating_add(N))
        .and_then(|s| s.try_into().ok())
        .ok_or(Reason::Short)
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, Reason> {
    get::<2>(b, at).map(u16::from_be_bytes)
}

fn ip_at(b: &[u8], at: usize) -> Result<Ipv4Addr, Reason> {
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
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = 17;
    pseudo[10..].copy_from_slice(&u16::try_from(udp.len()).unwrap_or(u16::MAX).to_be_bytes());
    let start = u32::from(!checksum(&pseudo, 0));
    match checksum(udp, start) {
        0 => 0xffff,
        c => c,
    }
}

/// A prefix length from a subnet mask, or `None` if it is not contiguous.
pub fn mask_prefix(mask: Ipv4Addr) -> Option<u8> {
    let m = u32::from(mask);
    let ones = m.leading_ones();
    let rest = m.checked_shl(ones).unwrap_or(0);
    (rest == 0).then(|| u8::try_from(ones).ok()).flatten()
}

/// The options of one message, each code's instances joined (RFC 3396).
struct Options {
    values: Vec<(u8, Vec<u8>)>,
}

impl Options {
    fn read(mut opts: &[u8]) -> Result<Options, Reason> {
        let mut values: Vec<(u8, Vec<u8>)> = Vec::new();
        loop {
            match opts {
                [] => return Err(Reason::OptionsNoEnd),
                [255, ..] => break,
                [0, rest @ ..] => opts = rest,
                [code, len, rest @ ..] => {
                    let len = usize::from(*len);
                    let value = rest.get(..len).ok_or(Reason::OptionPastFrame)?;
                    match values.iter_mut().find(|(c, _)| c == code) {
                        Some((_, v)) => v.extend_from_slice(value),
                        None => values.push((*code, value.to_vec())),
                    }
                    opts = rest.get(len..).unwrap_or_default();
                }
                [_] => return Err(Reason::OptionPastFrame),
            }
        }
        Ok(Options { values })
    }

    fn get(&self, code: u8) -> Option<&[u8]> {
        self.values
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v.as_slice())
    }

    fn u32(&self, code: u8) -> Result<Option<u32>, Reason> {
        self.get(code)
            .map(|v| {
                <[u8; 4]>::try_from(v)
                    .map(u32::from_be_bytes)
                    .map_err(|_| Reason::OptionLength)
            })
            .transpose()
    }

    fn ip(&self, code: u8) -> Result<Option<Ipv4Addr>, Reason> {
        Ok(self.u32(code)?.map(Ipv4Addr::from))
    }

    /// A list of addresses: one or more, four bytes each.
    fn ips(&self, code: u8) -> Result<Vec<Ipv4Addr>, Reason> {
        let Some(v) = self.get(code) else {
            return Ok(Vec::new());
        };
        let (quads, rest) = v.as_chunks::<4>();
        if quads.is_empty() || !rest.is_empty() {
            return Err(Reason::OptionLength);
        }
        Ok(quads.iter().map(|q| Ipv4Addr::from(*q)).collect())
    }
}

/// Option 121 (RFC 3442): a width, the destination's significant octets,
/// then the gateway, repeated.
fn classless(mut v: &[u8]) -> Result<Vec<Route>, Reason> {
    let mut routes = Vec::new();
    while let [width, rest @ ..] = v {
        let prefix = *width;
        if prefix > 32 {
            return Err(Reason::BadRoutes);
        }
        let octets = usize::from(prefix.div_ceil(8));
        let dest_part = rest.get(..octets).ok_or(Reason::BadRoutes)?;
        let after = rest.get(octets..).unwrap_or_default();
        let gateway = get::<4>(after, 0).map_err(|_| Reason::BadRoutes)?;
        let mut dest = [0u8; 4];
        if let Some(slot) = dest.get_mut(..octets) {
            slot.copy_from_slice(dest_part);
        }
        let dest = u32::from_be_bytes(dest);
        let host_bits = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
        if dest & host_bits != 0 {
            return Err(Reason::BadRoutes);
        }
        if routes.len() == MAX_ROUTES {
            return Err(Reason::TooManyRoutes);
        }
        routes.push(Route {
            dest: Ipv4Addr::from(dest),
            prefix,
            gateway: Ipv4Addr::from(gateway),
        });
        v = after.get(4..).unwrap_or_default();
    }
    Ok(routes)
}

/// Whether a frame's UDP checksum is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpSum {
    /// Checked, unless it is 0 (none sent).
    Check,
    /// Not checked: the kernel says it is not filled in yet, as for a frame
    /// from this host's own stack or a virtio peer with checksum offload,
    /// which fills it in only on the way out of the host. dhclient and
    /// dhcpcd read the same status and skip the same check.
    NotReady,
}

/// Reads a server's message out of a whole Ethernet frame.
pub fn parse(b: &[u8]) -> Result<Reply, Reason> {
    parse_as(b, UdpSum::Check)
}

/// [`parse`], with the UDP checksum checked or not as `sum` says.
pub fn parse_as(b: &[u8], sum_check: UdpSum) -> Result<Reply, Reason> {
    let eth_src = get::<6>(b, 6)?;
    if u16_at(b, 12)? != ETH_IPV4 {
        return Err(Reason::NotIpv4);
    }
    let ip = b.get(ETH..).ok_or(Reason::Short)?;
    let [vhl] = get::<1>(ip, 0)?;
    let ihl = usize::from(vhl & 0x0f).saturating_mul(4);
    if vhl >> 4 != 4 || ihl < IP {
        return Err(Reason::IpHeader);
    }
    let header = ip.get(..ihl).ok_or(Reason::Short)?;
    if u16_at(ip, 6)? & 0x3fff != 0 {
        return Err(Reason::Fragment);
    }
    if get::<1>(ip, 9)? != [17] {
        return Err(Reason::NotUdp);
    }
    if checksum(header, 0) != 0 {
        return Err(Reason::IpChecksum);
    }
    let total = usize::from(u16_at(ip, 2)?);
    if total < ihl.saturating_add(UDP) || total > ip.len() {
        return Err(Reason::IpLength);
    }
    let src = ip_at(ip, 12)?;
    let dst = ip_at(ip, 16)?;
    let udp = ip.get(ihl..total).ok_or(Reason::Short)?;
    if u16_at(udp, 0)? != SERVER_PORT || u16_at(udp, 2)? != CLIENT_PORT {
        return Err(Reason::NotDhcpReply);
    }
    if usize::from(u16_at(udp, 4)?) != udp.len() {
        return Err(Reason::UdpLength);
    }
    let sum = u16_at(udp, 6)?;
    if sum != 0 && sum_check == UdpSum::Check {
        let mut zeroed = udp.to_vec();
        if let Some(s) = zeroed.get_mut(6..8) {
            s.copy_from_slice(&[0, 0]);
        }
        if udp_checksum(src, dst, &zeroed) != sum {
            return Err(Reason::UdpChecksum);
        }
    }
    let m = udp.get(UDP..).ok_or(Reason::Short)?;
    if get::<4>(m, 0)? != [2, 1, 6, 0] {
        return Err(Reason::NotBootReply);
    }
    if get::<4>(m, BOOTP)? != COOKIE {
        return Err(Reason::NoCookie);
    }
    let opts = Options::read(m.get(BOOTP.saturating_add(4)..).unwrap_or_default())?;
    let kind = match opts.get(53) {
        None => return Err(Reason::NoMessageType),
        Some([t]) => Kind::from_code(*t).ok_or(Reason::NotForClient)?,
        Some(_) => return Err(Reason::OptionLength),
    };
    let prefix = match opts.ip(1)? {
        None => None,
        Some(mask) => Some(mask_prefix(mask).ok_or(Reason::BadMask)?),
    };
    let mtu = match opts.get(26) {
        None => None,
        Some([a, b2]) => Some(u16::from_be_bytes([*a, *b2])),
        Some(_) => return Err(Reason::OptionLength),
    };
    let mut dns = opts.ips(6)?;
    dns.truncate(MAX_DNS);
    Ok(Reply {
        kind,
        xid: u32::from_be_bytes(get::<4>(m, 4)?),
        chaddr: get::<6>(m, 28)?,
        eth_src,
        yiaddr: ip_at(m, 16)?,
        server: opts.ip(54)?,
        lease_secs: opts.u32(51)?,
        t1: opts.u32(58)?,
        t2: opts.u32(59)?,
        prefix,
        router: opts.ips(3)?.first().copied(),
        routes: opts
            .get(121)
            .map(classless)
            .transpose()?
            .unwrap_or_default(),
        mtu,
        dns,
    })
}

/// A message the client sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Send {
    Discover,
    Request,
}

/// Where a client's frame goes: broadcast, or to the server that gave the
/// lease, at the Ethernet address its ack came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To {
    Broadcast,
    Server { mac: [u8; 6], ip: Ipv4Addr },
}

/// One frame the client sends, as typed fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outgoing {
    pub kind: Send,
    pub xid: u32,
    /// Seconds since the exchange began.
    pub secs: u16,
    /// The client's address, while it holds a lease (renewing, rebinding).
    pub ciaddr: Ipv4Addr,
    /// Option 50, in SELECTING's request.
    pub requested: Option<Ipv4Addr>,
    /// Option 54, in SELECTING's request.
    pub server: Option<Ipv4Addr>,
    pub to: To,
}

/// The options a client asks for (option 55).
const PARAMETERS: [u8; 9] = [1, 3, 6, 26, 51, 54, 58, 59, 121];

/// The whole Ethernet frame for `out`, from `mac`, checksums set.
pub fn build(mac: [u8; 6], out: &Outgoing) -> Vec<u8> {
    let mut m = Vec::with_capacity(MIN_BOOTP);
    m.extend_from_slice(&[1, 1, 6, 0]);
    m.extend_from_slice(&out.xid.to_be_bytes());
    m.extend_from_slice(&out.secs.to_be_bytes());
    m.extend_from_slice(&[0, 0]); // flags: replies come to the MAC
    m.extend_from_slice(&out.ciaddr.octets());
    m.resize(28, 0); // yiaddr, siaddr, giaddr
    m.extend_from_slice(&mac);
    m.resize(BOOTP, 0);
    m.extend_from_slice(&COOKIE);
    let kind = match out.kind {
        Send::Discover => 1,
        Send::Request => 3,
    };
    m.extend_from_slice(&[53, 1, kind]);
    // The largest message this client reads: 1500 bytes of IPv4.
    m.extend_from_slice(&[57, 2, 0x05, 0xdc]);
    if let Some(a) = out.requested {
        m.extend_from_slice(&[50, 4]);
        m.extend_from_slice(&a.octets());
    }
    if let Some(s) = out.server {
        m.extend_from_slice(&[54, 4]);
        m.extend_from_slice(&s.octets());
    }
    m.extend_from_slice(&[55, 9]);
    m.extend_from_slice(&PARAMETERS);
    m.push(255);
    if m.len() < MIN_BOOTP {
        m.resize(MIN_BOOTP, 0);
    }
    let (dst_mac, dst_ip) = match out.to {
        To::Broadcast => (BROADCAST_MAC, Ipv4Addr::BROADCAST),
        To::Server { mac, ip } => (mac, ip),
    };
    udp_frame(
        (mac, dst_mac),
        (out.ciaddr, dst_ip),
        (CLIENT_PORT, SERVER_PORT),
        &m,
    )
}

/// A UDP datagram in an IPv4 packet in an Ethernet frame, checksums set.
fn udp_frame(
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

/// A server's reply as a whole frame: for the tests' server.
#[cfg(test)]
pub(crate) fn server_frame(
    from: ([u8; 6], Ipv4Addr),
    to: ([u8; 6], Ipv4Addr),
    xid: u32,
    yiaddr: Ipv4Addr,
    chaddr: [u8; 6],
    options: &[(u8, Vec<u8>)],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(MIN_BOOTP);
    m.extend_from_slice(&[2, 1, 6, 0]);
    m.extend_from_slice(&xid.to_be_bytes());
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(&[0; 4]); // ciaddr
    m.extend_from_slice(&yiaddr.octets());
    m.extend_from_slice(&from.1.octets()); // siaddr
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(&chaddr);
    m.resize(BOOTP, 0);
    m.extend_from_slice(&COOKIE);
    for (code, value) in options {
        m.push(*code);
        m.push(u8::try_from(value.len()).unwrap_or(0));
        m.extend_from_slice(value);
    }
    m.push(255);
    if m.len() < MIN_BOOTP {
        m.resize(MIN_BOOTP, 0);
    }
    udp_frame(
        (from.0, to.0),
        (from.1, to.1),
        (SERVER_PORT, CLIENT_PORT),
        &m,
    )
}

/// A client's request as the tests' server reads it: kind (option 53),
/// xid, ciaddr, chaddr, option 50 and option 54.
#[cfg(test)]
pub(crate) type Request = (
    u8,
    u32,
    Ipv4Addr,
    [u8; 6],
    Option<Ipv4Addr>,
    Option<Ipv4Addr>,
);

#[cfg(test)]
pub(crate) fn read_request(f: &[u8]) -> Option<Request> {
    let ip = f.get(ETH..)?;
    let ihl = usize::from(ip.first()? & 0x0f) * 4;
    let udp = ip.get(ihl..)?;
    if u16_at(udp, 2).ok()? != SERVER_PORT {
        return None;
    }
    let m = udp.get(UDP..)?;
    let opts = Options::read(m.get(BOOTP + 4..)?).ok()?;
    Some((
        *opts.get(53)?.first()?,
        u32::from_be_bytes(get::<4>(m, 4).ok()?),
        ip_at(m, 12).ok()?,
        get::<6>(m, 28).ok()?,
        opts.ip(50).ok()?,
        opts.ip(54).ok()?,
    ))
}

/// Whether a frame's IPv4 and UDP checksums hold: for tests.
#[cfg(test)]
pub(crate) fn checksums_hold(f: &[u8]) -> bool {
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
