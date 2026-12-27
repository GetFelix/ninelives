//! What a card's `allow` says (volumes-and-networks.md, "Firewall rules"):
//! who may begin a connection to the VM, one rule to a line.
//!
//! ```text
//! tcp 5432 from office
//! tcp 80 from any
//! udp 5000-5100 from 10.20.0.7
//! icmp from 10.20.0.0/24
//! ```
//!
//! A card with no list takes what its network lets in. One with a list takes
//! that alone, and an empty list takes nothing. What the VM itself begins is
//! never held up here, nor are the answers to it.

use std::fmt;
use std::net::Ipv4Addr;

/// The most rules of a card.
pub const MOST: usize = 32;

/// What of IPv4 a rule is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    /// Each of them, and every other.
    Any,
}

/// The ports of the VM's that a rule is for, both ends in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ports {
    pub first: u16,
    pub last: u16,
}

impl Ports {
    pub const ALL: Ports = Ports {
        first: 0,
        last: u16::MAX,
    };
}

/// Addresses that begin alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Range {
    pub address: Ipv4Addr,
    pub prefix: u8,
}

impl Range {
    pub const ALL: Range = Range {
        address: Ipv4Addr::UNSPECIFIED,
        prefix: 0,
    };

    fn mask(self) -> u32 {
        let host = 32u32.saturating_sub(u32::from(self.prefix));
        u32::MAX.checked_shl(host).unwrap_or(0)
    }

    /// `10.20.0.0/24`, or one address. No bit after the prefix may be set.
    pub fn read(text: &str) -> Option<Range> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => {
                let plain = prefix.bytes().all(|b| b.is_ascii_digit())
                    && (prefix == "0" || !prefix.starts_with('0'));
                (address, prefix.parse().ok().filter(|p| plain && *p <= 32)?)
            }
            None => (text, 32),
        };
        let range = Range {
            address: address.parse().ok()?,
            prefix,
        };
        (range.address.to_bits() & !range.mask() == 0).then_some(range)
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.prefix {
            32 => write!(f, "{}", self.address),
            prefix => write!(f, "{}/{prefix}", self.address),
        }
    }
}

/// Who a rule lets in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum From {
    Any,
    Range(Range),
    /// Everybody on the network with this name.
    Network(String),
}

/// One rule, as a person writes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rule {
    pub proto: Proto,
    pub ports: Ports,
    pub from: From,
}

/// Why a line is no rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    Shape,
    Proto,
    Ports,
    From,
}

impl Unread {
    /// What a line has to be.
    pub fn why(self) -> &'static str {
        match self {
            Self::Shape => "a rule is `<tcp|udp|icmp|any> [<port>[-<port>]] from <whom>`",
            Self::Proto => "a rule is for tcp, udp, icmp or any",
            Self::Ports => {
                "a rule for tcp or udp may name a port or `<first>-<last>`, 1 to 65535, and no other may"
            }
            Self::From => {
                "a rule is from any, a network by its name, an IPv4 address, or a range such as 10.20.0.0/24"
            }
        }
    }
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.why())
    }
}

impl std::error::Error for Unread {}

/// A network's name, as its request has it: 1 to 64 of a-z, 0-9 and `-`.
fn name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn port(text: &str) -> Option<u16> {
    let plain = text.bytes().all(|b| b.is_ascii_digit()) && !text.starts_with('0');
    text.parse().ok().filter(|_| plain)
}

impl Rule {
    pub fn read(line: &str) -> Result<Rule, Unread> {
        let words: Vec<&str> = line.split(' ').collect();
        let (proto, ports, from) = match words.as_slice() {
            [proto, "from", from] => (*proto, None, *from),
            [proto, ports, "from", from] => (*proto, Some(*ports), *from),
            _ => return Err(Unread::Shape),
        };
        let proto = match proto {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            "icmp" => Proto::Icmp,
            "any" => Proto::Any,
            _ => return Err(Unread::Proto),
        };
        let ports = match ports {
            None => Ports::ALL,
            Some(_) if !matches!(proto, Proto::Tcp | Proto::Udp) => return Err(Unread::Ports),
            Some(text) => {
                let (first, last) = text.split_once('-').unwrap_or((text, text));
                let both = port(first).zip(port(last));
                let (first, last) = both.filter(|(a, b)| a <= b).ok_or(Unread::Ports)?;
                Ports { first, last }
            }
        };
        // What could be an address is one or nothing: no network is called so.
        let from = match from {
            "any" => From::Any,
            text if text.contains(['.', '/']) => {
                From::Range(Range::read(text).ok_or(Unread::From)?)
            }
            name if name_ok(name) => From::Network(name.to_owned()),
            _ => return Err(Unread::From),
        };
        Ok(Rule { proto, ports, from })
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.proto {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Icmp => "icmp",
            Proto::Any => "any",
        })?;
        match self.ports {
            Ports::ALL => {}
            Ports { first, last } if first == last => write!(f, " {first}")?,
            Ports { first, last } => write!(f, " {first}-{last}")?,
        }
        match &self.from {
            From::Any => f.write_str(" from any"),
            From::Range(range) => write!(f, " from {range}"),
            From::Network(name) => write!(f, " from {name}"),
        }
    }
}

/// A rule whose network is known by its addresses: what a port is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Held {
    pub proto: Proto,
    pub ports: Ports,
    pub from: Range,
}

/// The bytes of one rule in a port's entry.
pub const RULE: usize = 16;
/// The bytes of an entry: how many rules, or [`OPEN`], and room for [`MOST`].
pub const ENTRY: usize = 8 + MOST * RULE;
/// In place of the number of rules, for a card that has no list.
pub const OPEN: u32 = u32::MAX;

/// The entry of a port in the map: `None` is a card without a list, and
/// nothing for more than [`MOST`] rules. Of a rule: the address and the mask as
/// they are in a packet, the first and the last port as the machine has
/// numbers, the protocol (255 for any) and three bytes of nothing.
pub fn entry(rules: Option<&[Held]>) -> Option<[u8; ENTRY]> {
    let mut out = [0; ENTRY];
    let n = match rules {
        None => OPEN,
        Some(rules) => u32::try_from(rules.len())
            .ok()
            .filter(|_| rules.len() <= MOST)?,
    };
    let (head, room) = out.split_at_mut(8);
    head.get_mut(..4)?.copy_from_slice(&n.to_ne_bytes());
    let rules = rules.unwrap_or_default();
    for (held, at) in rules.iter().zip(room.as_chunks_mut::<RULE>().0) {
        let proto = match held.proto {
            Proto::Tcp => 6,
            Proto::Udp => 17,
            Proto::Icmp => 1,
            Proto::Any => 255,
        };
        let [a, b, c, d] = held.from.address.octets();
        let [m, n, o, p] = held.from.mask().to_be_bytes();
        let [first, first_] = held.ports.first.to_ne_bytes();
        let [last, last_] = held.ports.last.to_ne_bytes();
        *at = [
            a, b, c, d, m, n, o, p, first, first_, last, last_, proto, 0, 0, 0,
        ];
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn a_rule_reads_and_writes_as_it_was() {
        for line in [
            "tcp 5432 from office",
            "udp 5000-5100 from 10.20.0.7",
            "icmp from 10.20.0.0/24",
            "any from any",
            "tcp from any",
            "tcp 1-65535 from 0.0.0.0/0",
        ] {
            assert_eq!(Rule::read(line).unwrap().to_string(), line);
        }
        let rule = Rule::read("tcp 5432 from office").unwrap();
        assert_eq!(rule.from, From::Network("office".to_owned()));
        assert_eq!((rule.ports.first, rule.ports.last), (5432, 5432));
    }

    #[test]
    fn what_is_no_rule_says_why() {
        for (line, why) in [
            ("", Unread::Shape),
            ("tcp 5432 office", Unread::Shape),
            ("tcp  5432 from office", Unread::Shape),
            ("sctp from any", Unread::Proto),
            ("TCP from any", Unread::Proto),
            ("tcp 0 from any", Unread::Ports),
            ("tcp 080 from any", Unread::Ports),
            ("tcp 65536 from any", Unread::Ports),
            ("tcp 9-8 from any", Unread::Ports),
            ("tcp 8- from any", Unread::Ports),
            ("tcp +8 from any", Unread::Ports),
            ("icmp 8 from any", Unread::Ports),
            ("tcp 80 from 10.20.0.1/24", Unread::From),
            ("tcp 80 from 10.20.0.0/33", Unread::From),
            ("tcp 80 from 10.20.0.0/+8", Unread::From),
            ("tcp 80 from 10.20.0", Unread::From),
            ("tcp 80 from Office", Unread::From),
            ("tcp 80 from fe80::1", Unread::From),
        ] {
            assert_eq!(Rule::read(line), Err(why), "{line}");
        }
    }

    #[test]
    fn an_entry_has_its_rules_in_order() {
        assert_eq!(entry(None).unwrap()[..4], OPEN.to_ne_bytes());
        assert_eq!(entry(Some(&[])).unwrap(), [0; ENTRY]);
        let held = Held {
            proto: Proto::Tcp,
            ports: Ports {
                first: 80,
                last: 443,
            },
            from: Range::read("10.20.0.0/24").unwrap(),
        };
        let two = entry(Some(&[held, held])).unwrap();
        assert_eq!(two[..4], 2u32.to_ne_bytes());
        let mut rule = vec![10, 20, 0, 0, 255, 255, 255, 0];
        rule.extend(80u16.to_ne_bytes());
        rule.extend(443u16.to_ne_bytes());
        rule.extend([6, 0, 0, 0]);
        assert_eq!(two[8..24], rule);
        assert_eq!(two[24..40], rule);
        assert_eq!(two[40..], [0; ENTRY - 40]);
        assert_eq!(entry(Some(&[held; MOST + 1])), None);
        assert_eq!(Range::ALL.mask(), 0);
        assert_eq!(Range::read("10.0.0.1").unwrap().mask(), u32::MAX);
    }
}
