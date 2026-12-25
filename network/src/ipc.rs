//! The messages on the parser's socket (network.md, "Messages on the
//! parser's socket"): fixed layouts, one per `SOCK_SEQPACKET` datagram,
//! version byte first, integers little-endian. The applier sends a frame
//! it has not read; the parser answers with a typed reply or a reason.

#[cfg(test)]
mod tests;

use std::net::Ipv4Addr;

use crate::wire::{Kind, MAX_DNS, MAX_FRAME, MAX_ROUTES, Reason, Reply, Route, UdpSum};

pub const VERSION: u8 = 1;
const FRAME: u8 = 1;
const REPLY: u8 = 2;
const IGNORED: u8 = 3;

/// The fixed length of a `reply`.
pub const REPLY_LEN: usize = 2 // version, type
    + 1 // kind
    + 1 // which optional fields are present
    + 4 // xid
    + 6 // chaddr
    + 6 // the frame's Ethernet source
    + 4 // yiaddr
    + 4 // server
    + 4 * 3 // lease, T1, T2
    + 1 // prefix
    + 4 // router
    + 2 // MTU
    + 1 + 9 * MAX_ROUTES // the routes' count and slots
    + 1 + 4 * MAX_DNS; // the DNS servers' count and slots

/// The largest message either side sends.
pub const MAX_MESSAGE: usize = 3 + MAX_FRAME;

/// A `frame`'s one flag: the kernel says its UDP checksum is not filled in
/// yet ([`UdpSum::NotReady`]). Any other bit is refused.
const SUM_NOT_READY: u8 = 1;

const HAS_SERVER: u8 = 1;
const HAS_LEASE: u8 = 2;
const HAS_T1: u8 = 4;
const HAS_T2: u8 = 8;
const HAS_PREFIX: u8 = 16;
const HAS_ROUTER: u8 = 32;
const HAS_MTU: u8 = 64;

/// What the parser answers about one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Reply(Reply),
    Ignored(Reason),
}

/// Why a message was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

/// A `frame` message: the applier's, carrying bytes it has not read and
/// the kernel's word on their UDP checksum.
pub fn encode_frame(frame: &[u8], sum: UdpSum) -> Result<Vec<u8>, Malformed> {
    if frame.len() > MAX_FRAME {
        return Err(Malformed("frame too long"));
    }
    let flags = match sum {
        UdpSum::Check => 0,
        UdpSum::NotReady => SUM_NOT_READY,
    };
    let mut m = Vec::with_capacity(3usize.saturating_add(frame.len()));
    m.extend_from_slice(&[VERSION, FRAME, flags]);
    m.extend_from_slice(frame);
    Ok(m)
}

/// The frame in a `frame` message, and whether its UDP checksum is checked.
pub fn decode_frame(m: &[u8]) -> Result<(&[u8], UdpSum), Malformed> {
    match m {
        [VERSION, FRAME, 0, frame @ ..] if frame.len() <= MAX_FRAME => Ok((frame, UdpSum::Check)),
        [VERSION, FRAME, SUM_NOT_READY, frame @ ..] if frame.len() <= MAX_FRAME => {
            Ok((frame, UdpSum::NotReady))
        }
        [VERSION, FRAME, 0 | SUM_NOT_READY, ..] => Err(Malformed("frame too long")),
        [VERSION, FRAME, _, ..] => Err(Malformed("frame flags")),
        [VERSION, FRAME] => Err(Malformed("frame flags")),
        [VERSION, ..] => Err(Malformed("not a frame")),
        _ => Err(Malformed("version")),
    }
}

/// An answer as one message.
pub fn encode_answer(a: &Answer) -> Result<Vec<u8>, Malformed> {
    match a {
        Answer::Ignored(reason) => Ok(vec![VERSION, IGNORED, reason.code()]),
        Answer::Reply(r) => encode_reply(r),
    }
}

fn encode_reply(r: &Reply) -> Result<Vec<u8>, Malformed> {
    if r.routes.len() > MAX_ROUTES || r.dns.len() > MAX_DNS {
        return Err(Malformed("too many routes or DNS servers"));
    }
    let mut flags = 0;
    for (present, bit) in [
        (r.server.is_some(), HAS_SERVER),
        (r.lease_secs.is_some(), HAS_LEASE),
        (r.t1.is_some(), HAS_T1),
        (r.t2.is_some(), HAS_T2),
        (r.prefix.is_some(), HAS_PREFIX),
        (r.router.is_some(), HAS_ROUTER),
        (r.mtu.is_some(), HAS_MTU),
    ] {
        if present {
            flags |= bit;
        }
    }
    let zero = Ipv4Addr::UNSPECIFIED;
    let mut m = Vec::with_capacity(REPLY_LEN);
    m.extend_from_slice(&[VERSION, REPLY, r.kind.code(), flags]);
    m.extend_from_slice(&r.xid.to_le_bytes());
    m.extend_from_slice(&r.chaddr);
    m.extend_from_slice(&r.eth_src);
    m.extend_from_slice(&r.yiaddr.octets());
    m.extend_from_slice(&r.server.unwrap_or(zero).octets());
    for t in [r.lease_secs, r.t1, r.t2] {
        m.extend_from_slice(&t.unwrap_or(0).to_le_bytes());
    }
    m.push(r.prefix.unwrap_or(0));
    m.extend_from_slice(&r.router.unwrap_or(zero).octets());
    m.extend_from_slice(&r.mtu.unwrap_or(0).to_le_bytes());
    m.push(u8::try_from(r.routes.len()).unwrap_or(u8::MAX));
    for i in 0..MAX_ROUTES {
        match r.routes.get(i) {
            Some(route) => {
                m.extend_from_slice(&route.dest.octets());
                m.push(route.prefix);
                m.extend_from_slice(&route.gateway.octets());
            }
            None => m.extend_from_slice(&[0; 9]),
        }
    }
    m.push(u8::try_from(r.dns.len()).unwrap_or(u8::MAX));
    for i in 0..MAX_DNS {
        m.extend_from_slice(&r.dns.get(i).copied().unwrap_or(zero).octets());
    }
    Ok(m)
}

/// Reads fixed-size fields off the front of a message.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or(Malformed("short"))?;
        self.0 = rest;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(u8::from_le_bytes(self.take()?))
    }

    fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_le_bytes(self.take()?))
    }

    fn ip(&mut self) -> Result<Ipv4Addr, Malformed> {
        Ok(Ipv4Addr::from(self.take::<4>()?))
    }
}

/// The answer in a message, which must be exactly one of the two layouts.
/// Absent fields must be zero, unused slots must be zero, and no count may
/// pass its slots, so each answer has one encoding.
pub fn decode_answer(m: &[u8]) -> Result<Answer, Malformed> {
    match m {
        [VERSION, IGNORED, code] => Reason::from_code(*code)
            .map(Answer::Ignored)
            .ok_or(Malformed("reason")),
        [VERSION, IGNORED, ..] => Err(Malformed("ignored's length")),
        [VERSION, REPLY, ..] if m.len() != REPLY_LEN => Err(Malformed("reply's length")),
        [VERSION, REPLY, ..] => decode_reply(m.get(2..).unwrap_or_default()),
        [VERSION, ..] => Err(Malformed("not an answer")),
        _ => Err(Malformed("version")),
    }
}

fn decode_reply(m: &[u8]) -> Result<Answer, Malformed> {
    let mut r = Reader(m);
    let kind = Kind::from_code(r.u8()?).ok_or(Malformed("kind"))?;
    let flags = r.u8()?;
    if flags & 0x80 != 0 {
        return Err(Malformed("flags"));
    }
    let xid = r.u32()?;
    let chaddr = r.take::<6>()?;
    let eth_src = r.take::<6>()?;
    let yiaddr = r.ip()?;
    let zero = Ipv4Addr::UNSPECIFIED;
    let present = |bit: u8| flags & bit != 0;
    fn field<T: PartialEq + Default>(present: bool, v: T) -> Result<Option<T>, Malformed> {
        if present {
            Ok(Some(v))
        } else if v == T::default() {
            Ok(None)
        } else {
            Err(Malformed("an absent field that is not zero"))
        }
    }
    let server = r.ip()?;
    let server = if present(HAS_SERVER) {
        Some(server)
    } else if server == zero {
        None
    } else {
        return Err(Malformed("an absent field that is not zero"));
    };
    let lease_secs = field(present(HAS_LEASE), r.u32()?)?;
    let t1 = field(present(HAS_T1), r.u32()?)?;
    let t2 = field(present(HAS_T2), r.u32()?)?;
    let prefix = field(present(HAS_PREFIX), r.u8()?)?;
    let router = r.ip()?;
    let router = if present(HAS_ROUTER) {
        Some(router)
    } else if router == zero {
        None
    } else {
        return Err(Malformed("an absent field that is not zero"));
    };
    let mtu = field(present(HAS_MTU), u16::from_le_bytes(r.take()?))?;
    let count = usize::from(r.u8()?);
    if count > MAX_ROUTES {
        return Err(Malformed("routes' count"));
    }
    let mut routes = Vec::with_capacity(count);
    for i in 0..MAX_ROUTES {
        let dest = r.ip()?;
        let prefix = r.u8()?;
        let gateway = r.ip()?;
        if i < count {
            routes.push(Route {
                dest,
                prefix,
                gateway,
            });
        } else if dest != zero || prefix != 0 || gateway != zero {
            return Err(Malformed("an unused slot that is not zero"));
        }
    }
    let count = usize::from(r.u8()?);
    if count > MAX_DNS {
        return Err(Malformed("DNS servers' count"));
    }
    let mut dns = Vec::with_capacity(count);
    for i in 0..MAX_DNS {
        let d = r.ip()?;
        if i < count {
            dns.push(d);
        } else if d != zero {
            return Err(Malformed("an unused slot that is not zero"));
        }
    }
    if !r.0.is_empty() {
        return Err(Malformed("reply's length"));
    }
    Ok(Answer::Reply(Reply {
        kind,
        xid,
        chaddr,
        eth_src,
        yiaddr,
        server,
        lease_secs,
        t1,
        t2,
        prefix,
        router,
        routes,
        mtu,
        dns,
    }))
}
