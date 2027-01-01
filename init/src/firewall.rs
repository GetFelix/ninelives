//! The packet filter (firewall.md): the ruleset that enforces S7 (only
//! listed ports are open) and S18 (each service reaches only what its role
//! needs), compiled from the init's config into one nf_tables netlink
//! batch.
//!
//! Pure: `compile` turns a config and a scope into rules, `render` prints
//! them in nft's syntax for review, and `encode` writes the batch the kernel
//! takes. The image build runs those three (`init filters`, `filters.rs`,
//! and `init firewall print`); the firewall service only reads the batch
//! file back with `read_batch`, and `firewall/linux.rs` sends it.
//!
//! On a machine that runs VMs the same batch holds a second table for the
//! frames of guests (`firewall/guests.rs`).

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::config::{
    Config, Kind, METADATA_PORT, NTP_PORT, NTS_KE_PORT, Net, Port, Proto, Role, Service,
};

/// The one table, family `inet`, so one ruleset covers IPv4 and IPv6.
pub(crate) const TABLE: &str = "ninelives";

pub(crate) mod guests;

/// Which services the ruleset is for. PID 1 passes the firewall service
/// the scope: `FirstBoot` while `$DATA/join/role` does not exist, else the
/// role it read and checked from that file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    FirstBoot,
    Role(Role),
}

impl Scope {
    /// The word the loader takes as its last argument.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Scope::FirstBoot => "first-boot",
            Scope::Role(r) => r.name(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Accept,
    Drop,
}

impl Verdict {
    fn word(self) -> &'static str {
        match self {
            Verdict::Accept => "accept",
            Verdict::Drop => "drop",
        }
    }

    fn code(self) -> u32 {
        match self {
            Verdict::Accept => NF_ACCEPT,
            Verdict::Drop => NF_DROP,
        }
    }
}

/// One comparison a rule makes. Every rule is a list of these, all of
/// which must hold, then a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Match {
    /// `ct state` has any of these bits.
    CtState(u32),
    /// The input interface is loopback (ifindex 1 in every namespace).
    Loopback,
    /// The output interface is loopback: the packet goes to this machine.
    LoopbackOut,
    /// The input interface's name begins with this.
    From(&'static str),
    /// The output interface's name begins with this.
    To(&'static str),
    /// IPv4 from an address in this network.
    Within(Net),
    /// IPv4 to an address in this network.
    Towards(Net),
    /// From a guest's network card, by its MAC ([`guests::MACS`]).
    GuestMac,
    /// The packet's mark, which a program without `CAP_NET_ADMIN` or
    /// `CAP_NET_RAW` can't set.
    Mark(u32),
    /// The socket that sent the packet belongs to this uid.
    SkUid(u32),
    Ipv6,
    Port(Port),
    Icmpv6Type(u8),
    Daddr(IpAddr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    pub(crate) matches: Vec<Match>,
    pub(crate) verdict: Verdict,
}

/// Every chain's policy is drop; only these rules let a packet through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ruleset {
    pub(crate) input: Vec<Rule>,
    pub(crate) output: Vec<Rule>,
    /// The guests' table, on a machine that runs VMs.
    pub(crate) guests: Option<guests::Table>,
}

pub(crate) const CT_INVALID: u32 = 1;
pub(crate) const CT_ESTABLISHED: u32 = 1 << 1;
pub(crate) const CT_RELATED: u32 = 1 << 2;

/// Neighbour discovery, which IPv6 needs on any link, and the multicast
/// listener reports the kernel sends for the groups ND joins. Router
/// discovery is not here: the network design decides how IPv6 is
/// configured.
const ICMPV6_NEIGHBOUR_SOLICIT: u8 = 135;
const ICMPV6_NEIGHBOUR_ADVERT: u8 = 136;
const ICMPV6_MLD2_REPORT: u8 = 143;

/// The services a ruleset covers. On a role, every service that runs on it
/// except the join, which never runs once the role exists (T71). On first
/// boot, every service in the config: the ruleset is loaded in phase 0,
/// before the join has said which role this is, and nothing can load
/// another until the next boot (firewall.md, "First boot").
pub(crate) fn services(config: &Config, scope: Scope) -> Vec<&Service> {
    config
        .services
        .iter()
        .filter(|s| match scope {
            Scope::Role(role) => s.roles.contains(&role) && !s.first_boot,
            Scope::FirstBoot => true,
        })
        .collect()
}

/// The ruleset for one scope. Rules are in a fixed order: anything the
/// config does not list falls through to the chain's drop policy.
pub(crate) fn compile(config: &Config, scope: Scope) -> Ruleset {
    let running = services(config, scope);

    // Before anything is accepted: the host takes nothing that comes in on a
    // guest's device, nor from a guest's address on any other (guest-network.md,
    // G4). The bridge table drops the first too, for what `inet` never sees.
    let mut input = Vec::new();
    if let Some(lan) = &config.lan {
        // Guests that share the machines' network, on whichever machine they are.
        // The second is for what comes by way of the router, with its MAC.
        input.push(rule(&[Match::GuestMac], Verdict::Drop));
        for &range in &lan.guests {
            input.push(rule(&[Match::Within(range)], Verdict::Drop));
        }
    }
    if let Some(guest) = &config.guest {
        for device in guests::DEVICES {
            input.push(rule(&[Match::From(device)], Verdict::Drop));
        }
        for &subnet in &guest.subnets {
            input.push(rule(&[Match::Within(subnet)], Verdict::Drop));
        }
        // From the other machines' tunnels their guests' frames, and nothing
        // for the host.
        let inside = Match::From(guests::TUNNEL);
        input.push(rule(&[inside, Match::Port(guests::VXLAN)], Verdict::Accept));
        input.push(rule(&[inside], Verdict::Drop));
    }
    input.extend([
        rule(&[Match::CtState(CT_INVALID)], Verdict::Drop),
        rule(
            &[Match::CtState(CT_ESTABLISHED | CT_RELATED)],
            Verdict::Accept,
        ),
        // Loopback traffic was filtered on its way out, by its sender's uid.
        rule(&[Match::Loopback], Verdict::Accept),
    ]);
    for t in [ICMPV6_NEIGHBOUR_SOLICIT, ICMPV6_NEIGHBOUR_ADVERT] {
        input.push(rule(&[Match::Ipv6, Match::Icmpv6Type(t)], Verdict::Accept));
    }
    let listen: BTreeSet<Port> = running
        .iter()
        .filter(|s| s.kind == Kind::LongRunning)
        .flat_map(|s| s.listen.iter().copied())
        .collect();
    for port in listen {
        input.push(rule(&[Match::Port(port)], Verdict::Accept));
    }

    let mut output = Vec::new();
    if let Some(guest) = &config.guest {
        // Into the tunnel guests' frames alone, which the bridge table marked.
        // Before the connections there are, so that no program's is one.
        let inside = Match::To(guests::TUNNEL);
        let marked = Match::Mark(guests::MARK);
        output.push(rule(
            &[inside, marked, Match::Port(guests::VXLAN)],
            Verdict::Accept,
        ));
        output.push(rule(&[inside], Verdict::Drop));
        // The tunnel itself, between the machines. The kernel sends it, for no
        // uid, with the mark that net-bridge told WireGuard to use.
        for &net in &guest.machines {
            let tunnel = Match::Port(guests::WIREGUARD);
            input.push(rule(&[Match::Within(net), tunnel], Verdict::Accept));
            output.push(rule(
                &[marked, Match::Towards(net), tunnel],
                Verdict::Accept,
            ));
        }
    }
    output.extend([
        rule(&[Match::CtState(CT_INVALID)], Verdict::Drop),
        rule(
            &[Match::CtState(CT_ESTABLISHED | CT_RELATED)],
            Verdict::Accept,
        ),
    ]);
    // Metadata first, so no port rule below can reach it: the join's uid
    // to its HTTP port, then nothing else from anyone.
    for &addr in &config.machine.metadata {
        for s in running.iter().filter(|s| s.metadata) {
            output.push(rule(
                &[
                    Match::SkUid(s.uid),
                    Match::Daddr(addr),
                    Match::Port(METADATA_PORT),
                ],
                Verdict::Accept,
            ));
        }
        output.push(rule(&[Match::Daddr(addr)], Verdict::Drop));
    }
    // NTS (RFC 8915, S15, #59): only the `time` service with `nts = true`
    // reaches `machine.nts_servers`, on TCP/4460 (NTS-KE) and UDP/123
    // (authenticated NTP). Plain NTP to any other address falls through to
    // the output chain's drop policy.
    for &addr in &config.machine.nts_servers {
        for s in running.iter().filter(|s| s.nts) {
            for port in [NTS_KE_PORT, NTP_PORT] {
                output.push(rule(
                    &[Match::SkUid(s.uid), Match::Daddr(addr), Match::Port(port)],
                    Verdict::Accept,
                ));
            }
        }
    }
    for t in [
        ICMPV6_NEIGHBOUR_SOLICIT,
        ICMPV6_NEIGHBOUR_ADVERT,
        ICMPV6_MLD2_REPORT,
    ] {
        output.push(rule(&[Match::Ipv6, Match::Icmpv6Type(t)], Verdict::Accept));
    }
    // By uid, so a renewal helper and its service, which share one, share
    // these rules too.
    let connect: BTreeSet<(u32, Port)> = running
        .iter()
        .flat_map(|s| s.connect.iter().map(|p| (s.uid, *p)))
        .collect();
    for (uid, port) in connect {
        output.push(rule(
            &[Match::SkUid(uid), Match::Port(port)],
            Verdict::Accept,
        ));
    }
    // `connect_local`: the same, to this machine only.
    let local: BTreeSet<(u32, Port)> = running
        .iter()
        .flat_map(|s| s.connect_local.iter().map(|p| (s.uid, *p)))
        .collect();
    for (uid, port) in local {
        output.push(rule(
            &[Match::SkUid(uid), Match::LoopbackOut, Match::Port(port)],
            Verdict::Accept,
        ));
    }

    Ruleset {
        input,
        output,
        guests: config
            .guest
            .as_ref()
            .map(|guest| guests::compile(guest, config.lan.as_ref())),
    }
}

fn rule(matches: &[Match], verdict: Verdict) -> Rule {
    Rule {
        matches: matches.to_vec(),
        verdict,
    }
}

// ---------------------------------------------------------------- render

/// The ruleset in nft's syntax: what `nft list ruleset` shows once it is
/// loaded. For review and `init firewall --print`; the kernel gets
/// `encode`'s bytes, not this.
pub(crate) fn render(r: &Ruleset) -> String {
    let mut out = format!("table inet {TABLE} {{\n");
    out.push_str(&chain("input", "input", &r.input));
    out.push('\n');
    out.push_str(&chain("forward", "forward", &[]));
    out.push('\n');
    out.push_str(&chain("output", "output", &r.output));
    out.push_str("}\n");
    if let Some(table) = &r.guests {
        out.push_str(&guests::render(table));
    }
    out
}

fn chain(name: &str, hook: &str, rules: &[Rule]) -> String {
    let mut out =
        format!("\tchain {name} {{\n\t\ttype filter hook {hook} priority filter; policy drop;\n");
    for r in rules {
        out.push_str("\t\t");
        out.push_str(&show_rule(r));
        out.push('\n');
    }
    out.push_str("\t}\n");
    out
}

fn show_rule(r: &Rule) -> String {
    let mut parts: Vec<String> = Vec::new();
    for m in &r.matches {
        parts.push(match m {
            Match::CtState(bits) => {
                let mut names = Vec::new();
                for (bit, name) in [
                    (CT_INVALID, "invalid"),
                    (CT_ESTABLISHED, "established"),
                    (CT_RELATED, "related"),
                ] {
                    if bits & bit != 0 {
                        names.push(name);
                    }
                }
                format!("ct state {}", names.join(","))
            }
            Match::Loopback => "iif \"lo\"".to_string(),
            Match::LoopbackOut => "oif \"lo\"".to_string(),
            Match::From(name) => format!("iifname \"{name}*\""),
            Match::To(name) => format!("oifname \"{name}*\""),
            Match::Within(net) => format!("ip saddr {}", listed(*net)),
            Match::Towards(net) => format!("ip daddr {}", listed(*net)),
            Match::GuestMac => format!("ether saddr {}", guests::macs()),
            Match::Mark(mark) => format!("meta mark {mark:#010x}"),
            Match::SkUid(uid) => format!("meta skuid {uid}"),
            // nft prints the family only through the match that needs it.
            Match::Ipv6 => continue,
            Match::Port(p) => format!("{} dport {}", proto_name(p.proto), p.number),
            Match::Icmpv6Type(t) => format!("icmpv6 type {}", icmpv6_name(*t)),
            Match::Daddr(IpAddr::V4(a)) => format!("ip daddr {a}"),
            Match::Daddr(IpAddr::V6(a)) => format!("ip6 daddr {a}"),
        });
    }
    parts.push(r.verdict.word().to_owned());
    parts.join(" ")
}

fn proto_name(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

fn icmpv6_name(t: u8) -> String {
    match t {
        ICMPV6_NEIGHBOUR_SOLICIT => "nd-neighbor-solicit".to_string(),
        ICMPV6_NEIGHBOUR_ADVERT => "nd-neighbor-advert".to_string(),
        ICMPV6_MLD2_REPORT => "mld2-listener-report".to_string(),
        other => other.to_string(),
    }
}

/// A network as nft lists it: one address is written alone.
fn listed(net: Net) -> String {
    match net.prefix {
        32 => net.addr.to_string(),
        _ => net.to_string(),
    }
}

// ---------------------------------------------------------------- encode

// Netlink and nfnetlink (linux/netlink.h, netfilter/nfnetlink.h).
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
pub(crate) const NLMSG_ERROR: u16 = 2;
const NLA_F_NESTED: u16 = 0x8000;
const NFNL_MSG_BATCH_BEGIN: u16 = 16;
const NFNL_MSG_BATCH_END: u16 = 17;
const NFNL_SUBSYS_NFTABLES: u16 = 10;

// nf_tables (netfilter/nf_tables.h).
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_NEWSET: u16 = 9;
const NFPROTO_INET: u8 = 1;
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_BRIDGE: u8 = 7;
const NFPROTO_IPV6: u8 = 10;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_META_SREG: u16 = 3;
const NFT_META_MARK: u32 = 3;
const NFT_META_IIF: u32 = 4;
const NFT_META_OIF: u32 = 5;
const NFT_META_IIFNAME: u32 = 6;
const NFT_META_OIFNAME: u32 = 7;
const NFT_META_IIFTYPE: u32 = 8;
const NFT_META_SKUID: u32 = 10;
const NFT_META_NFPROTO: u32 = 15;
const NFT_META_L4PROTO: u32 = 16;
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_NEQ: u32 = 1;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
const NFT_PAYLOAD_LL_HEADER: u32 = 0;
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
const NFTA_CT_DREG: u16 = 1;
const NFTA_CT_KEY: u16 = 2;
const NFT_CT_STATE: u32 = 0;
const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;
const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;
const NFT_REG_VERDICT: u32 = 0;
const NFT_REG_1: u32 = 1;
const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;
const NF_INET_LOCAL_IN: u32 = 1;
const NF_INET_FORWARD: u32 = 2;
const NF_INET_LOCAL_OUT: u32 = 3;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const ARPHRD_ETHER: u16 = 1;

/// The batch, and how many of its messages the kernel acknowledges.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Batch {
    pub(crate) bytes: Vec<u8>,
    /// Sequence numbers of the messages that ask for an acknowledgement.
    pub(crate) acked: Vec<u32>,
}

/// A batch too large for netlink's 16- and 32-bit lengths. Cannot happen
/// for a config under the 64 KiB cap, but is reported rather than assumed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TooLarge;

/// One batch that replaces the table atomically: create it if absent,
/// delete it, create it again, then its chains and rules. The kernel
/// applies all of it or none, so no packet ever sees half a ruleset.
pub(crate) fn encode(r: &Ruleset, first_seq: u32) -> Result<Batch, TooLarge> {
    let mut b = Builder {
        bytes: Vec::new(),
        seq: first_seq,
        acked: Vec::new(),
    };
    b.message(NFNL_MSG_BATCH_BEGIN, 0, 0, NFNL_SUBSYS_NFTABLES, &[])?;

    b.table(INET)?;
    for (name, hook) in [
        ("input", NF_INET_LOCAL_IN),
        ("forward", NF_INET_FORWARD),
        ("output", NF_INET_LOCAL_OUT),
    ] {
        b.chain(INET, name, hook, 0, Verdict::Drop)?;
    }
    for (chain, rules) in [("input", &r.input), ("output", &r.output)] {
        for rule in rules {
            b.rule(INET, chain, &expressions(rule)?)?;
        }
    }

    if let Some(table) = &r.guests {
        guests::encode(table, &mut b)?;
    }

    b.message(NFNL_MSG_BATCH_END, 0, 0, NFNL_SUBSYS_NFTABLES, &[])?;
    Ok(Batch {
        bytes: b.bytes,
        acked: b.acked,
    })
}

/// A table by its family and name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct In(u8, &'static str);

const INET: In = In(NFPROTO_INET, TABLE);

struct Builder {
    bytes: Vec<u8>,
    seq: u32,
    acked: Vec<u32>,
}

impl Builder {
    /// An nf_tables message about `table`, acknowledged. Every such message
    /// begins with the table's name.
    fn nft(&mut self, table: In, msg: u16, flags: u16, attrs: &[u8]) -> Result<(), TooLarge> {
        let ty = (NFNL_SUBSYS_NFTABLES << 8) | msg;
        self.acked.push(self.seq);
        let mut all = attr(TABLE_ATTR, &cstr(table.1))?;
        all.extend(attrs);
        self.message(ty, NLM_F_ACK | flags, table.0, 0, &all)
    }

    /// `table`, empty, whether it was there or not.
    fn table(&mut self, table: In) -> Result<(), TooLarge> {
        self.nft(table, NFT_MSG_NEWTABLE, NLM_F_CREATE, &[])?;
        self.nft(table, NFT_MSG_DELTABLE, 0, &[])?;
        self.nft(table, NFT_MSG_NEWTABLE, NLM_F_CREATE, &[])
    }

    fn chain(
        &mut self,
        table: In,
        name: &str,
        hook: u32,
        priority: i32,
        policy: Verdict,
    ) -> Result<(), TooLarge> {
        let mut a = attr(NFTA_CHAIN_NAME, &cstr(name))?;
        let mut h = attr(NFTA_HOOK_HOOKNUM, &hook.to_be_bytes())?;
        h.extend(attr(NFTA_HOOK_PRIORITY, &priority.to_be_bytes())?);
        a.extend(nested(NFTA_CHAIN_HOOK, &h)?);
        a.extend(attr(NFTA_CHAIN_POLICY, &policy.code().to_be_bytes())?);
        a.extend(attr(NFTA_CHAIN_TYPE, &cstr("filter"))?);
        self.nft(table, NFT_MSG_NEWCHAIN, NLM_F_CREATE, &a)
    }

    fn rule(&mut self, table: In, chain: &str, expressions: &[u8]) -> Result<(), TooLarge> {
        let mut a = attr(NFTA_RULE_CHAIN, &cstr(chain))?;
        a.extend(nested(NFTA_RULE_EXPRESSIONS, expressions)?);
        self.nft(table, NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, &a)
    }

    /// `nlmsghdr`, then `nfgenmsg`, then the attributes. Header fields are
    /// in host order; `res_id` is big-endian.
    fn message(
        &mut self,
        ty: u16,
        flags: u16,
        family: u8,
        res_id: u16,
        attrs: &[u8],
    ) -> Result<(), TooLarge> {
        let len = attrs.len().checked_add(16 + 4).ok_or(TooLarge)?;
        let len = u32::try_from(len).map_err(|_| TooLarge)?;
        self.bytes.extend(len.to_ne_bytes());
        self.bytes.extend(ty.to_ne_bytes());
        self.bytes.extend((NLM_F_REQUEST | flags).to_ne_bytes());
        self.bytes.extend(self.seq.to_ne_bytes());
        self.bytes.extend(0u32.to_ne_bytes());
        self.bytes.extend([family, 0]);
        self.bytes.extend(res_id.to_be_bytes());
        self.bytes.extend(attrs);
        self.seq = self.seq.wrapping_add(1);
        Ok(())
    }
}

/// The expressions of one rule: each match loads a value into register 1
/// and compares it, then an immediate sets the verdict.
fn expressions(rule: &Rule) -> Result<Vec<u8>, TooLarge> {
    let mut list = Vec::new();
    for m in &rule.matches {
        match *m {
            Match::CtState(bits) => {
                let mut ct = attr(NFTA_CT_DREG, &NFT_REG_1.to_be_bytes())?;
                ct.extend(attr(NFTA_CT_KEY, &NFT_CT_STATE.to_be_bytes())?);
                list.extend(expr("ct", &ct)?);
                // (state & bits) != 0. The state is a host-order u32.
                list.extend(masked(bits.to_ne_bytes())?);
                list.extend(cmp(NFT_CMP_NEQ, &0u32.to_ne_bytes())?);
            }
            Match::Loopback => {
                list.extend(meta(NFT_META_IIF)?);
                list.extend(cmp(NFT_CMP_EQ, &1u32.to_ne_bytes())?);
            }
            Match::LoopbackOut => {
                list.extend(meta(NFT_META_OIF)?);
                list.extend(cmp(NFT_CMP_EQ, &1u32.to_ne_bytes())?);
            }
            Match::From(name) => list.extend(begins(NFT_META_IIFNAME, name)?),
            Match::To(name) => list.extend(begins(NFT_META_OIFNAME, name)?),
            Match::Within(net) => {
                list.extend(meta(NFT_META_NFPROTO)?);
                list.extend(cmp(NFT_CMP_EQ, &[NFPROTO_IPV4])?);
                list.extend(within(12, net)?);
            }
            Match::Towards(net) => {
                list.extend(meta(NFT_META_NFPROTO)?);
                list.extend(cmp(NFT_CMP_EQ, &[NFPROTO_IPV4])?);
                list.extend(within(16, net)?);
            }
            Match::GuestMac => {
                // Only a frame has one: an Ethernet device's, as nft asks too.
                list.extend(meta(NFT_META_IIFTYPE)?);
                list.extend(cmp(NFT_CMP_EQ, &ARPHRD_ETHER.to_ne_bytes())?);
                list.extend(guests::from_macs(NFT_CMP_EQ)?);
            }
            Match::Mark(mark) => {
                list.extend(meta(NFT_META_MARK)?);
                list.extend(cmp(NFT_CMP_EQ, &mark.to_ne_bytes())?);
            }
            Match::SkUid(uid) => {
                list.extend(meta(NFT_META_SKUID)?);
                list.extend(cmp(NFT_CMP_EQ, &uid.to_ne_bytes())?);
            }
            Match::Ipv6 => {
                list.extend(meta(NFT_META_NFPROTO)?);
                list.extend(cmp(NFT_CMP_EQ, &[NFPROTO_IPV6])?);
            }
            Match::Port(p) => {
                let proto = match p.proto {
                    Proto::Tcp => IPPROTO_TCP,
                    Proto::Udp => IPPROTO_UDP,
                };
                list.extend(meta(NFT_META_L4PROTO)?);
                list.extend(cmp(NFT_CMP_EQ, &[proto])?);
                // The destination port: bytes 2 and 3 of either header.
                list.extend(payload(NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2)?);
                list.extend(cmp(NFT_CMP_EQ, &p.number.to_be_bytes())?);
            }
            Match::Icmpv6Type(t) => {
                list.extend(meta(NFT_META_L4PROTO)?);
                list.extend(cmp(NFT_CMP_EQ, &[IPPROTO_ICMPV6])?);
                list.extend(payload(NFT_PAYLOAD_TRANSPORT_HEADER, 0, 1)?);
                list.extend(cmp(NFT_CMP_EQ, &[t])?);
            }
            Match::Daddr(IpAddr::V4(a)) => {
                list.extend(meta(NFT_META_NFPROTO)?);
                list.extend(cmp(NFT_CMP_EQ, &[NFPROTO_IPV4])?);
                list.extend(payload(NFT_PAYLOAD_NETWORK_HEADER, 16, 4)?);
                list.extend(cmp(NFT_CMP_EQ, &a.octets())?);
            }
            Match::Daddr(IpAddr::V6(a)) => {
                list.extend(meta(NFT_META_NFPROTO)?);
                list.extend(cmp(NFT_CMP_EQ, &[NFPROTO_IPV6])?);
                list.extend(payload(NFT_PAYLOAD_NETWORK_HEADER, 24, 16)?);
                list.extend(cmp(NFT_CMP_EQ, &a.octets())?);
            }
        }
    }
    list.extend(verdict(rule.verdict)?);
    Ok(list)
}

fn verdict(verdict: Verdict) -> Result<Vec<u8>, TooLarge> {
    let mut imm = attr(NFTA_IMMEDIATE_DREG, &NFT_REG_VERDICT.to_be_bytes())?;
    let code = attr(NFTA_VERDICT_CODE, &verdict.code().to_be_bytes())?;
    let data = nested(NFTA_DATA_VERDICT, &code)?;
    imm.extend(nested(NFTA_IMMEDIATE_DATA, &data)?);
    expr("immediate", &imm)
}

fn meta(key: u32) -> Result<Vec<u8>, TooLarge> {
    let mut a = attr(NFTA_META_DREG, &NFT_REG_1.to_be_bytes())?;
    a.extend(attr(NFTA_META_KEY, &key.to_be_bytes())?);
    expr("meta", &a)
}

/// Gives the packet the mark `mark`.
fn set_mark(mark: u32) -> Result<Vec<u8>, TooLarge> {
    let mut imm = attr(NFTA_IMMEDIATE_DREG, &NFT_REG_1.to_be_bytes())?;
    let value = attr(NFTA_DATA_VALUE, &mark.to_ne_bytes())?;
    imm.extend(nested(NFTA_IMMEDIATE_DATA, &value)?);
    let mut list = expr("immediate", &imm)?;
    let mut a = attr(NFTA_META_KEY, &NFT_META_MARK.to_be_bytes())?;
    a.extend(attr(NFTA_META_SREG, &NFT_REG_1.to_be_bytes())?);
    list.extend(expr("meta", &a)?);
    Ok(list)
}

/// The interface name that `key` gives begins with `name`: its first bytes
/// are compared, without the NUL.
fn begins(key: u32, name: &str) -> Result<Vec<u8>, TooLarge> {
    let mut list = meta(key)?;
    list.extend(cmp(NFT_CMP_EQ, name.as_bytes())?);
    Ok(list)
}

/// The IPv4 address `at` bytes into the network header is in `net`. As nft
/// does, a prefix of whole bytes is compared by itself, and any other after
/// the bits past it are cleared.
fn within(at: u32, net: Net) -> Result<Vec<u8>, TooLarge> {
    let addr = net.addr.octets();
    let bytes = usize::from(net.prefix / 8);
    if net.prefix.is_multiple_of(8) {
        let mut list = payload(NFT_PAYLOAD_NETWORK_HEADER, at, (net.prefix / 8).into())?;
        list.extend(cmp(NFT_CMP_EQ, addr.get(..bytes).ok_or(TooLarge)?)?);
        return Ok(list);
    }
    let mut list = payload(NFT_PAYLOAD_NETWORK_HEADER, at, 4)?;
    list.extend(masked(net.mask().to_be_bytes())?);
    list.extend(cmp(NFT_CMP_EQ, &addr)?);
    Ok(list)
}

/// Clears the bits of register 1 that `mask` does not have.
fn masked(mask: [u8; 4]) -> Result<Vec<u8>, TooLarge> {
    let mut a = attr(NFTA_BITWISE_SREG, &NFT_REG_1.to_be_bytes())?;
    a.extend(attr(NFTA_BITWISE_DREG, &NFT_REG_1.to_be_bytes())?);
    a.extend(attr(NFTA_BITWISE_LEN, &4u32.to_be_bytes())?);
    a.extend(nested(NFTA_BITWISE_MASK, &value(&mask)?)?);
    a.extend(nested(NFTA_BITWISE_XOR, &value(&[0; 4])?)?);
    expr("bitwise", &a)
}

fn payload(base: u32, offset: u32, len: u32) -> Result<Vec<u8>, TooLarge> {
    payload_to(NFT_REG_1, base, offset, len)
}

/// [`payload`] into another register, for a key of several parts.
fn payload_to(reg: u32, base: u32, offset: u32, len: u32) -> Result<Vec<u8>, TooLarge> {
    let mut a = attr(NFTA_PAYLOAD_DREG, &reg.to_be_bytes())?;
    a.extend(attr(NFTA_PAYLOAD_BASE, &base.to_be_bytes())?);
    a.extend(attr(NFTA_PAYLOAD_OFFSET, &offset.to_be_bytes())?);
    a.extend(attr(NFTA_PAYLOAD_LEN, &len.to_be_bytes())?);
    expr("payload", &a)
}

fn cmp(op: u32, data: &[u8]) -> Result<Vec<u8>, TooLarge> {
    let mut a = attr(NFTA_CMP_SREG, &NFT_REG_1.to_be_bytes())?;
    a.extend(attr(NFTA_CMP_OP, &op.to_be_bytes())?);
    a.extend(nested(NFTA_CMP_DATA, &value(data)?)?);
    expr("cmp", &a)
}

fn value(data: &[u8]) -> Result<Vec<u8>, TooLarge> {
    attr(NFTA_DATA_VALUE, data)
}

/// One list element: the expression's name and its data.
fn expr(name: &str, data: &[u8]) -> Result<Vec<u8>, TooLarge> {
    let mut e = attr(NFTA_EXPR_NAME, &cstr(name))?;
    e.extend(nested(NFTA_EXPR_DATA, data)?);
    nested(NFTA_LIST_ELEM, &e)
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn nested(ty: u16, payload: &[u8]) -> Result<Vec<u8>, TooLarge> {
    attr(NLA_F_NESTED | ty, payload)
}

/// `nlattr`: length (header and payload, not padding), type, payload,
/// then zeros to a 4-byte boundary.
pub(crate) fn attr(ty: u16, payload: &[u8]) -> Result<Vec<u8>, TooLarge> {
    let len = payload.len().checked_add(4).ok_or(TooLarge)?;
    let len = u16::try_from(len).map_err(|_| TooLarge)?;
    let mut a = Vec::with_capacity(usize::from(len).saturating_add(3));
    a.extend(len.to_ne_bytes());
    a.extend(ty.to_ne_bytes());
    a.extend(payload);
    while a.len() % 4 != 0 {
        a.push(0);
    }
    Ok(a)
}

// ------------------------------------------------------------ batch files

/// The most bytes a batch file may hold, far more than a config under its
/// 64 KiB cap makes.
pub(crate) const MAX_BATCH: usize = 1 << 20;

/// `nlmsghdr` and `nfgenmsg`, the bytes before a message's attributes.
const HEADER: usize = 16 + 4;
/// The first attribute of every nf_tables message `encode` writes: the
/// table's name (`NFTA_TABLE_NAME`, `NFTA_CHAIN_TABLE`, `NFTA_RULE_TABLE`,
/// `NFTA_SET_TABLE`, all type 1).
const TABLE_ATTR: u16 = 1;

/// A batch file the image build wrote (`filters.rs`), checked before the
/// loader sends it: whole netlink messages with consecutive sequence
/// numbers, the batch's begin and end around nf_tables messages, that only
/// make, delete, or add chains and rules to [`TABLE`] of family `inet`, and
/// after it perhaps the same and sets to the guests' table of family
/// `bridge`, each asking for an acknowledgement, which is what `encode`
/// writes. `None` for anything else, so a wrong file can reach no other table
/// or subsystem, and no reply goes unasked for. A kernel built for a machine
/// without VMs has no family `bridge` and refuses the second table.
pub(crate) fn read_batch(bytes: &[u8]) -> Option<Batch> {
    if bytes.len() > MAX_BATCH {
        return None;
    }
    let mut messages = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let len = usize::try_from(u32_at(rest, 0)?).ok()?;
        if len < HEADER || !len.is_multiple_of(4) {
            return None;
        }
        messages.push(rest.get(..len)?);
        rest = rest.get(len..)?;
    }
    let seq = |m: &[u8]| u32_at(m, 8);
    for pair in messages.windows(2) {
        let [a, b] = pair else { return None };
        if seq(b)? != seq(a)?.checked_add(1)? {
            return None;
        }
    }
    let (first, rest) = messages.split_first()?;
    let (last, middle) = rest.split_last()?;
    let marker = |m: &[u8], ty: u16| {
        m.len() == HEADER
            && u16_at(m, 4) == Some(ty)
            && u16_at(m, 6) == Some(NLM_F_REQUEST)
            && m.get(16..18) == Some(&[0, 0][..])
            && m.get(18..20) == Some(&NFNL_SUBSYS_NFTABLES.to_be_bytes()[..])
    };
    if middle.is_empty()
        || !marker(first, NFNL_MSG_BATCH_BEGIN)
        || !marker(last, NFNL_MSG_BATCH_END)
    {
        return None;
    }
    let mut acked = Vec::with_capacity(middle.len());
    let mut table = INET;
    for (at, m) in middle.iter().enumerate() {
        if at > 0 && m.get(16) == Some(&guests::TABLE.0) {
            table = guests::TABLE;
        }
        let In(family, name) = table;
        let name = cstr(name);
        let ty = u16_at(m, 4)?;
        let flags = u16_at(m, 6)?;
        let msg = ty & 0xff;
        let makes = [
            NFT_MSG_NEWTABLE,
            NFT_MSG_DELTABLE,
            NFT_MSG_NEWCHAIN,
            NFT_MSG_NEWRULE,
        ]
        .contains(&msg)
            || (msg == NFT_MSG_NEWSET && table == guests::TABLE);
        let ours = ty >> 8 == NFNL_SUBSYS_NFTABLES
            && makes
            && flags & (NLM_F_REQUEST | NLM_F_ACK) == NLM_F_REQUEST | NLM_F_ACK
            && flags & !(NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND) == 0
            && m.get(16) == Some(&family)
            && usize::from(u16_at(m, HEADER)?) == name.len().checked_add(4)?
            && u16_at(m, HEADER.checked_add(2)?) == Some(TABLE_ATTR)
            && m.get(HEADER.checked_add(4)?..)?.starts_with(&name);
        if !ours {
            return None;
        }
        acked.push(seq(m)?);
    }
    Some(Batch {
        bytes: bytes.to_vec(),
        acked,
    })
}

// ---------------------------------------------------------------- replies

/// `EPROTO` on Linux: a reply that is not what was asked for.
pub(crate) const EPROTO: i32 = 71;

/// Reads what the kernel sent back. Each acknowledgement takes its
/// sequence number off `pending`; an error reply is returned as its errno,
/// and anything malformed, unasked for or of another type as `EPROTO`.
pub(crate) fn read_replies(bytes: &[u8], pending: &mut BTreeSet<u32>) -> Result<(), i32> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let len = u32_at(rest, 0).and_then(|n| usize::try_from(n).ok());
        let (Some(len), Some(ty), Some(seq)) = (len, u16_at(rest, 4), u32_at(rest, 8)) else {
            return Err(EPROTO);
        };
        let Some(message) = rest.get(..len).filter(|m| m.len() >= 16) else {
            return Err(EPROTO);
        };
        if ty != NLMSG_ERROR {
            return Err(EPROTO);
        }
        // `nlmsgerr`: 0 for an acknowledgement, else a negated errno.
        match u32_at(message, 16).map(|n| i32::from_ne_bytes(n.to_ne_bytes())) {
            Some(0) if pending.remove(&seq) => {}
            Some(code) if code < 0 => return Err(code.checked_neg().unwrap_or(EPROTO)),
            _ => return Err(EPROTO),
        }
        let next = len.checked_add(3).map(|n| n & !3).ok_or(EPROTO)?;
        rest = rest.get(next..).unwrap_or_default();
    }
    Ok(())
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let s: [u8; 2] = b.get(at..end)?.try_into().ok()?;
    Some(u16::from_ne_bytes(s))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let s: [u8; 4] = b.get(at..end)?.try_into().ok()?;
    Some(u32::from_ne_bytes(s))
}

#[cfg(target_os = "linux")]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
