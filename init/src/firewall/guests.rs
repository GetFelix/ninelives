//! The guests' table, `bridge nl-guests` (guest-network.md, "The rules"): what
//! a VM's network card may send, and to whom. It is loaded in phase 0 with the
//! host's rules and nothing changes it afterwards (G1). The one thing that
//! grows is the set of pins, which the kernel adds to itself when the guest
//! DHCP responder's ACK passes: this port, with this MAC, has this address.
//!
//! The net-bridge helper names every device by what it is, so a rule needs no
//! more than the first three letters.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use super::{
    Builder, IPPROTO_UDP, In, NFPROTO_BRIDGE, NFT_CMP_EQ, NFT_CMP_NEQ, NFT_META_IIFNAME,
    NFT_META_L4PROTO, NFT_META_OIFNAME, NFT_MSG_NEWSET, NFT_PAYLOAD_LL_HEADER,
    NFT_PAYLOAD_NETWORK_HEADER, NFT_PAYLOAD_TRANSPORT_HEADER, NFT_REG_1, NLM_F_CREATE, TooLarge,
    Verdict, attr, begins, cmp, cstr, expr, listed, meta, nested, payload, payload_to, set_mark,
    verdict, within,
};
use crate::config::{Guest, Lan, Net, Port, Proto};

pub(super) const TABLE: In = In(NFPROTO_BRIDGE, "nl-guests");
const PINS: &str = "pins";

/// A VM's tap.
const PORT: &str = "nlt";
/// The same, of a VM on the machines' own network.
const LAN_PORT: &str = "nla";
/// The guest DHCP responder's tap.
const RESPONDER: &str = "nld";
/// A VLAN's way to the other machines.
const UPLINK: &str = "nlu";
/// A tunnelled network's way there: its VXLAN interface.
const VXLANS: &str = "nlx";
const BRIDGE: &str = "nlb";
/// Every device that carries guests' frames, by how its name begins.
/// The bridge of the machines' own network, `nll0`, is the host's too and not here.
pub(super) const DEVICES: [&str; 6] = [BRIDGE, PORT, LAN_PORT, RESPONDER, UPLINK, VXLANS];

/// What every guest's MAC begins with, and no machine's (vm-placement.md).
const MACS: [u8; 2] = [0x02, 0x4e];

/// WireGuard's interface, which carries the VXLAN packets of every tunnelled
/// network between the machines (net-bridge.md, "The tunnel").
pub(super) const TUNNEL: &str = "nlw";
/// The UDP ports of both.
pub(super) const VXLAN: Port = Port {
    proto: Proto::Udp,
    number: 4789,
};
pub(super) const WIREGUARD: Port = Port {
    proto: Proto::Udp,
    number: 51820,
};
/// The mark of what the kernel sends for guests: their frames on the way into a
/// tunnel, which a rule here gives them, and WireGuard's own packets, by
/// net-bridge's word. A program can't give its packets one.
pub(super) const MARK: u32 = 0x4e4c;

/// What asks for an address says it is from.
const NOWHERE: Net = Net {
    addr: Ipv4Addr::UNSPECIFIED,
    prefix: 32,
};

/// Where cloud metadata answers, on any platform.
const LINK_LOCAL: Net = Net {
    addr: Ipv4Addr::new(169, 254, 0, 0),
    prefix: 16,
};

/// The pins at most. 1,000 VMs with a few cards each, and the ones of VMs that
/// went, until their time is up.
const MAX_PINS: u32 = 65_536;

const ETH_IP: u16 = 0x0800;
const ETH_ARP: u16 = 0x0806;
/// Local-use EtherType for inter-compute VLAN reachability probes (#582).
const ETH_PROBE: u16 = 0x88b5;
const DHCP_SERVER: u16 = 67;
const DHCP_CLIENT: u16 = 68;
/// Reserved: no packet has it.
const NO_PROTOCOL: u8 = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Match {
    /// The port the frame came in on, by how its name begins.
    From(&'static str),
    /// The port it would go out on.
    To(&'static str),
    /// The EtherType in the frame itself. The kernel's own idea of the protocol
    /// looks past a VLAN tag, and a guest could so send what no rule meant.
    Ether(u16),
    /// The kernel could read the IPv4 header: its version and both lengths fit
    /// the frame. It knows no protocol of any other, so no rule about ports
    /// matches one, yet a DHCP client that reads whole frames may take it.
    Whole,
    UdpFrom(u16),
    Udp(u16, u16),
    /// The frame's source is no guest's MAC, by [`MACS`].
    NoGuestMac,
    /// The IPv4 source is in this network.
    Source(Net),
    Daddr(Net),
    /// An ARP packet that maps an IPv4 address to an Ethernet one, so its
    /// addresses are where the next match reads them.
    ArpOfIpv4,
    /// The port, with the ARP sender's MAC and address, is a pin.
    ArpPinned,
    /// The port, with the frame's source MAC and IPv4 source, is a pin.
    Pinned,
    NotBroadcast,
    /// The first DHCP option says that the message is an ACK. The responder
    /// writes that option first in every reply.
    Ack,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    matches: Vec<Match>,
    then: Then,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    Is(Verdict),
    /// Pins the port the frame goes out on to its destination MAC and the
    /// address the message gives, or starts the pin's time again, and accepts.
    Pin,
    /// Gives it [`MARK`], and the next rule decides.
    Mark,
}

/// The table for one profile. Its `forward` chain drops what no rule accepts;
/// `input` only drops, since a machine can have a bridge that isn't a guests'.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Table {
    pin_s: u32,
    input: Vec<Rule>,
    forward: Vec<Rule>,
}

fn rule(matches: &[Match], verdict: Verdict) -> Rule {
    Rule {
        matches: matches.to_vec(),
        then: Then::Is(verdict),
    }
}

/// What a guest's port may send. `sources` are the networks its address may be
/// from, any if there are none, and `machines` are the ones it is kept from.
fn from_guest(port: &'static str, sources: &[Net], machines: &[Net]) -> Vec<Rule> {
    use Match::{ArpOfIpv4, ArpPinned, Daddr, Ether, From, Pinned, Source, To, Udp, UdpFrom};
    use Verdict::{Accept, Drop};

    // It asks for an address with none; from then on it sends from the one it was
    // given and no other (G2).
    let ask = [
        From(port),
        To(RESPONDER),
        Ether(ETH_IP),
        Source(NOWHERE),
        Udp(DHCP_CLIENT, DHCP_SERVER),
    ];
    let mut out = vec![
        rule(&ask, Accept),
        // G6: no guest answers another's DHCP.
        rule(&[From(port), Ether(ETH_IP), UdpFrom(DHCP_SERVER)], Drop),
        rule(&[From(port), Ether(ETH_ARP), ArpOfIpv4, ArpPinned], Accept),
    ];
    for &net in std::iter::once(&LINK_LOCAL).chain(machines) {
        out.push(rule(&[From(port), Ether(ETH_IP), Daddr(net)], Drop));
    }
    let mut its_own = |source: &[Match]| {
        let first = [From(port), Ether(ETH_IP)];
        let matches = [&first[..], source, &[Match::Whole, Pinned]].concat();
        out.push(rule(&matches, Accept));
    };
    if sources.is_empty() {
        its_own(&[]);
    }
    for &net in sources {
        its_own(&[Source(net)]);
    }
    out.push(rule(&[From(port)], Drop));
    out
}

/// What the responder may send, to this machine's guests alone: another
/// machine's have their own. Only an ACK pins (G3).
fn from_responder(port: &'static str) -> [Rule; 3] {
    use Match::{Ack, Ether, From, NotBroadcast, To, Udp};
    let to_guest = [From(RESPONDER), To(port)];
    let reply = [Ether(ETH_IP), Udp(DHCP_SERVER, DHCP_CLIENT)];
    [
        Rule {
            matches: [&to_guest[..], &reply, &[NotBroadcast, Ack]].concat(),
            then: Then::Pin,
        },
        rule(&[&to_guest[..], &reply].concat(), Verdict::Accept),
        rule(
            &[&to_guest[..], &[Ether(ETH_ARP)]].concat(),
            Verdict::Accept,
        ),
    ]
}

/// `nll0`: guests' ports, the responder and the machine's own card, which is the
/// only one of them whose name isn't ours. The network behind it is the one the
/// machines are on, so a guest can't be kept from it. What keeps it from the
/// machines is that each takes nothing from a guest's MAC or range.
fn on_the_lan(lan: &Lan, machines: &[Net]) -> Vec<Rule> {
    use Match::{Ether, From, NoGuestMac, To, UdpFrom, Whole};
    use Verdict::{Accept, Drop};

    // Their other networks are still none of a guest's business.
    let others: Vec<Net> = machines
        .iter()
        .copied()
        .filter(|m| !lan.guests.iter().any(|range| m.holds(*range)))
        .collect();
    let mut out = vec![rule(&[From(LAN_PORT), NoGuestMac], Drop)];
    // The machines know a guest by its range where a router took its MAC, so one
    // with an address from elsewhere, by a mistake in a setting, sends nothing.
    out.extend(from_guest(LAN_PORT, &lan.guests, &others));
    out.extend(from_responder(LAN_PORT));
    // From here on what is for a guest comes from the network, where anybody can
    // send anything.
    let ip = [To(LAN_PORT), Ether(ETH_IP)];
    out.extend([
        rule(&[From(RESPONDER)], Drop),
        rule(&[&ip[..], &[UdpFrom(DHCP_SERVER)]].concat(), Drop),
        rule(&[&ip[..], &[Whole]].concat(), Accept),
        rule(&[To(LAN_PORT), Ether(ETH_ARP)], Accept),
    ]);
    out
}

pub(super) fn compile(guest: &Guest, lan: Option<&Lan>) -> Table {
    use Match::{Ether, From, To, UdpFrom, Whole};
    use Verdict::{Accept, Drop};

    // What a bridge would hand to the host itself, ARP for the host's addresses
    // too, which the `inet` table never sees (G4).
    let input = [PORT, LAN_PORT, RESPONDER, UPLINK, VXLANS]
        .map(|from| rule(&[From(from)], Drop))
        .to_vec();

    let mut forward = vec![Rule {
        matches: vec![From(PORT), To(VXLANS)],
        then: Then::Mark,
    }];
    forward.extend(from_guest(PORT, &[], &guest.machines));
    forward.extend(from_responder(PORT));
    // From the network. The other machines filtered what their guests sent,
    // but a VLAN has whatever else is on it: IPv4 that the kernel can read and
    // ARP, as on the LAN, and nothing else. No IPv6, so no router there gives a
    // guest an address or a route past these rules, and no frame a DHCP client
    // that reads whole frames may take for IPv4.
    for network in [UPLINK, VXLANS] {
        let to_guest = [From(network), To(PORT)];
        forward.extend([
            rule(&[From(network), Ether(ETH_IP), UdpFrom(DHCP_SERVER)], Drop),
            rule(&[&to_guest[..], &[Ether(ETH_IP), Whole]].concat(), Accept),
            rule(&[&to_guest[..], &[Ether(ETH_ARP)]].concat(), Accept),
        ]);
    }
    // VLAN reachability probes (#582): only between the responder tap and the
    // 802.1Q uplink; never from or to any guest port (`nlt*`, `nla*`) or tunnel.
    forward.extend([
        rule(&[From(RESPONDER), To(UPLINK), Ether(ETH_PROBE)], Accept),
        rule(&[From(UPLINK), To(RESPONDER), Ether(ETH_PROBE)], Accept),
    ]);
    if let Some(lan) = lan {
        forward.extend(on_the_lan(lan, &guest.machines));
    }

    Table {
        pin_s: guest.lease_s,
        input,
        forward,
    }
}

// ---------------------------------------------------------------- render

/// The table as `nft list ruleset` shows it.
pub(super) fn render(table: &Table) -> String {
    let mut out = format!("table bridge {} {{\n\tset {PINS} {{\n", TABLE.1);
    out.push_str("\t\ttype ifname . ether_addr . ipv4_addr\n");
    let _ = writeln!(out, "\t\tsize {MAX_PINS}");
    out.push_str("\t\tflags dynamic,timeout\n");
    let _ = writeln!(out, "\t\ttimeout {}\n\t}}", duration(table.pin_s));
    for (chain, policy, rules) in table.chains() {
        let _ = writeln!(
            out,
            "\n\tchain {chain} {{\n\t\ttype filter hook {chain} priority filter; policy {};",
            policy.word()
        );
        for rule in rules {
            let _ = writeln!(out, "\t\t{}", show(rule));
        }
        out.push_str("\t}\n");
    }
    out.push_str("}\n");
    out
}

/// [`MACS`] as nft writes a prefix.
pub(super) fn macs() -> String {
    let [a, b] = MACS;
    format!("{a:02x}:{b:02x}:00:00:00:00/16")
}

/// Seconds as nft writes them: `10m`, `1h30m`.
fn duration(seconds: u32) -> String {
    let units = [("d", 86_400), ("h", 3_600), ("m", 60), ("s", 1)];
    let mut left = seconds;
    let mut out = String::new();
    for (unit, size) in units {
        let count = left.checked_div(size).unwrap_or(0);
        left = left.checked_rem(size).unwrap_or(0);
        if count > 0 {
            let _ = write!(out, "{count}{unit}");
        }
    }
    out
}

/// Every EtherType is written, also where `nft list` leaves it out because
/// another match in the rule needs it: read without it, nft would compare the
/// kernel's idea of the protocol, which is not what the rule does.
fn show(rule: &Rule) -> String {
    let mut parts: Vec<String> = Vec::new();
    for m in &rule.matches {
        parts.push(match m {
            Match::From(name) => format!("iifname \"{name}*\""),
            Match::To(name) => format!("oifname \"{name}*\""),
            Match::Ether(ETH_IP) => "ether type ip".to_owned(),
            Match::Ether(ETH_ARP) => "ether type arp".to_owned(),
            Match::Ether(other) => format!("ether type {other:#06x}"),
            Match::Whole => format!("meta l4proto != {NO_PROTOCOL}"),
            Match::UdpFrom(port) => format!("udp sport {port}"),
            Match::Udp(from, to) => format!("udp sport {from} udp dport {to}"),
            Match::NoGuestMac => format!("ether saddr != {}", macs()),
            Match::Source(net) => format!("ip saddr {}", listed(*net)),
            Match::Daddr(net) => format!("ip daddr {}", listed(*net)),
            Match::ArpOfIpv4 => "arp htype 1 arp ptype ip arp hlen 6 arp plen 4".to_owned(),
            Match::ArpPinned => format!("iifname . arp saddr ether . arp saddr ip @{PINS}"),
            Match::Pinned => format!("iifname . ether saddr . ip saddr @{PINS}"),
            Match::NotBroadcast => "ether daddr != ff:ff:ff:ff:ff:ff".to_owned(),
            Match::Ack => "@th,1984,24 0x350105".to_owned(),
        });
    }
    parts.push(match rule.then {
        Then::Is(verdict) => verdict.word().to_owned(),
        Then::Pin => format!("update @{PINS} {{ oifname . ether daddr . @th,192,32 }} accept"),
        Then::Mark => format!("meta mark set {MARK:#010x}"),
    });
    parts.join(" ")
}

// ---------------------------------------------------------------- encode

const NF_BR_LOCAL_IN: u32 = 1;
const NF_BR_FORWARD: u32 = 2;
/// `filter` in the family `bridge` (NF_BR_PRI_FILTER_BRIDGED).
const PRIORITY: i32 = -200;
const NFTA_SET_NAME: u16 = 2;
const NFTA_SET_FLAGS: u16 = 3;
const NFTA_SET_KEY_TYPE: u16 = 4;
const NFTA_SET_KEY_LEN: u16 = 5;
const NFTA_SET_DESC: u16 = 9;
const NFTA_SET_ID: u16 = 10;
const NFTA_SET_TIMEOUT: u16 = 11;
const NFTA_SET_DESC_SIZE: u16 = 1;
const NFT_SET_TIMEOUT: u32 = 0x10;
/// Rules add to it.
const NFT_SET_EVAL: u32 = 0x20;
const NFTA_LOOKUP_SET: u16 = 1;
const NFTA_LOOKUP_SREG: u16 = 2;
const NFTA_DYNSET_SET_NAME: u16 = 1;
const NFTA_DYNSET_OP: u16 = 3;
const NFTA_DYNSET_SREG_KEY: u16 = 4;
/// Adds the element, or starts its time again if it is there.
const NFT_DYNSET_OP_UPDATE: u32 = 1;

/// nft's numbers for the types of a key's parts, six bits each. The kernel keeps
/// them for nft to read back and gives them no meaning.
const KEY_TYPE: u32 = (41 << 12) | (9 << 6) | 7;
/// A name of 16 bytes, a MAC in 8 and an address in 4.
const KEY_LEN: u32 = 16 + 8 + 4;
// A key's parts lie one after the other from register 1. It and register 2 are 16
// bytes wide, and the ones of 4 bytes that share their room begin at 8.
const REG_MAC: u32 = 2;
const REG_ADDR: u32 = 14;

impl Table {
    fn chains(&self) -> [(&'static str, Verdict, &[Rule]); 2] {
        [
            ("input", Verdict::Accept, &self.input),
            ("forward", Verdict::Drop, &self.forward),
        ]
    }
}

pub(super) fn encode(table: &Table, b: &mut Builder) -> Result<(), TooLarge> {
    b.table(TABLE)?;
    let millis = u64::from(table.pin_s).saturating_mul(1000);
    let mut set = attr(NFTA_SET_NAME, &cstr(PINS))?;
    set.extend(attr(
        NFTA_SET_FLAGS,
        &(NFT_SET_TIMEOUT | NFT_SET_EVAL).to_be_bytes(),
    )?);
    set.extend(attr(NFTA_SET_KEY_TYPE, &KEY_TYPE.to_be_bytes())?);
    set.extend(attr(NFTA_SET_KEY_LEN, &KEY_LEN.to_be_bytes())?);
    set.extend(attr(NFTA_SET_ID, &1u32.to_be_bytes())?);
    set.extend(attr(NFTA_SET_TIMEOUT, &millis.to_be_bytes())?);
    let size = attr(NFTA_SET_DESC_SIZE, &MAX_PINS.to_be_bytes())?;
    set.extend(nested(NFTA_SET_DESC, &size)?);
    b.nft(TABLE, NFT_MSG_NEWSET, NLM_F_CREATE, &set)?;
    for ((chain, policy, _), hook) in table.chains().iter().zip([NF_BR_LOCAL_IN, NF_BR_FORWARD]) {
        b.chain(TABLE, chain, hook, PRIORITY, *policy)?;
    }
    for (chain, _, rules) in table.chains() {
        for rule in rules {
            b.rule(TABLE, chain, &expressions(rule)?)?;
        }
    }
    Ok(())
}

fn expressions(rule: &Rule) -> Result<Vec<u8>, TooLarge> {
    let mut list = Vec::new();
    for m in &rule.matches {
        match *m {
            Match::From(name) => list.extend(begins(NFT_META_IIFNAME, name)?),
            Match::To(name) => list.extend(begins(NFT_META_OIFNAME, name)?),
            Match::Ether(kind) => {
                list.extend(payload(NFT_PAYLOAD_LL_HEADER, 12, 2)?);
                list.extend(cmp(NFT_CMP_EQ, &kind.to_be_bytes())?);
            }
            Match::Whole => {
                list.extend(meta(NFT_META_L4PROTO)?);
                list.extend(cmp(NFT_CMP_NEQ, &[NO_PROTOCOL])?);
            }
            Match::UdpFrom(port) => list.extend(udp(&port.to_be_bytes())?),
            Match::Udp(from, to) => {
                list.extend(udp(&[from.to_be_bytes(), to.to_be_bytes()].concat())?);
            }
            Match::NoGuestMac => list.extend(from_macs(NFT_CMP_NEQ)?),
            Match::Source(net) => list.extend(within(12, net)?),
            Match::Daddr(net) => list.extend(within(16, net)?),
            // Ethernet, IPv4, then the lengths of their addresses.
            Match::ArpOfIpv4 => {
                list.extend(payload(NFT_PAYLOAD_NETWORK_HEADER, 0, 4)?);
                list.extend(cmp(NFT_CMP_EQ, &[0, 1, 8, 0])?);
                list.extend(payload(NFT_PAYLOAD_NETWORK_HEADER, 4, 2)?);
                list.extend(cmp(NFT_CMP_EQ, &[6, 4])?);
            }
            Match::ArpPinned => list.extend(pinned(
                payload_to(REG_MAC, NFT_PAYLOAD_NETWORK_HEADER, 8, 6)?,
                payload_to(REG_ADDR, NFT_PAYLOAD_NETWORK_HEADER, 14, 4)?,
            )?),
            Match::Pinned => list.extend(pinned(
                payload_to(REG_MAC, NFT_PAYLOAD_LL_HEADER, 6, 6)?,
                payload_to(REG_ADDR, NFT_PAYLOAD_NETWORK_HEADER, 12, 4)?,
            )?),
            Match::NotBroadcast => {
                list.extend(payload(NFT_PAYLOAD_LL_HEADER, 0, 6)?);
                list.extend(cmp(NFT_CMP_NEQ, &[0xff; 6])?);
            }
            // UDP's 8 bytes, BOOTP's 236 and the magic cookie's 4 come first:
            // option 53, one byte, 5.
            Match::Ack => {
                list.extend(payload(NFT_PAYLOAD_TRANSPORT_HEADER, 248, 3)?);
                list.extend(cmp(NFT_CMP_EQ, &[53, 1, 5])?);
            }
        }
    }
    if rule.then == Then::Pin {
        list.extend(meta(NFT_META_OIFNAME)?);
        list.extend(payload_to(REG_MAC, NFT_PAYLOAD_LL_HEADER, 0, 6)?);
        // `yiaddr`, 16 bytes into BOOTP.
        list.extend(payload_to(REG_ADDR, NFT_PAYLOAD_TRANSPORT_HEADER, 24, 4)?);
        let mut update = attr(NFTA_DYNSET_SET_NAME, &cstr(PINS))?;
        update.extend(attr(NFTA_DYNSET_OP, &NFT_DYNSET_OP_UPDATE.to_be_bytes())?);
        update.extend(attr(NFTA_DYNSET_SREG_KEY, &NFT_REG_1.to_be_bytes())?);
        list.extend(expr("dynset", &update)?);
    }
    list.extend(match rule.then {
        Then::Is(is) => verdict(is)?,
        Then::Pin => verdict(Verdict::Accept)?,
        Then::Mark => set_mark(MARK)?,
    });
    Ok(list)
}

/// The frame's source begins, or doesn't, with [`MACS`].
pub(super) fn from_macs(op: u32) -> Result<Vec<u8>, TooLarge> {
    let mut list = payload(NFT_PAYLOAD_LL_HEADER, 6, 2)?;
    list.extend(cmp(op, &MACS)?);
    Ok(list)
}

/// UDP whose header begins with `ports`: the source, or both.
fn udp(ports: &[u8]) -> Result<Vec<u8>, TooLarge> {
    let len = u32::try_from(ports.len()).map_err(|_| TooLarge)?;
    let mut list = meta(NFT_META_L4PROTO)?;
    list.extend(cmp(NFT_CMP_EQ, &[IPPROTO_UDP])?);
    list.extend(payload(NFT_PAYLOAD_TRANSPORT_HEADER, 0, len)?);
    list.extend(cmp(NFT_CMP_EQ, ports)?);
    Ok(list)
}

/// The port the frame came in on, with the MAC and the address these load, is
/// in the set.
fn pinned(mac: Vec<u8>, addr: Vec<u8>) -> Result<Vec<u8>, TooLarge> {
    let mut list = meta(NFT_META_IIFNAME)?;
    list.extend(mac);
    list.extend(addr);
    let mut lookup = attr(NFTA_LOOKUP_SET, &cstr(PINS))?;
    lookup.extend(attr(NFTA_LOOKUP_SREG, &NFT_REG_1.to_be_bytes())?);
    list.extend(expr("lookup", &lookup)?);
    Ok(list)
}

#[cfg(test)]
mod tests;
