// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::config::{self, tests::VALID};

fn valid() -> Config {
    config::load(VALID.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"))
}

fn tcp(number: u16) -> Port {
    Port {
        proto: Proto::Tcp,
        number,
    }
}

fn udp(number: u16) -> Port {
    Port {
        proto: Proto::Udp,
        number,
    }
}

fn names(c: &Config, scope: Scope) -> Vec<&str> {
    services(c, scope).iter().map(|s| s.name.as_str()).collect()
}

#[test]
fn first_boot_covers_every_service() {
    let c = valid();
    assert_eq!(
        names(&c, Scope::FirstBoot),
        [
            "firewall",
            "time",
            "join",
            "renew-felixd",
            "felix-controlplane",
            "felix-broker",
            "felixd"
        ]
    );
}

#[test]
fn a_role_covers_its_services_and_never_the_join() {
    let c = valid();
    assert_eq!(
        names(&c, Scope::Role(Role::Core)),
        [
            "firewall",
            "time",
            "renew-felixd",
            "felix-controlplane",
            "felix-broker",
            "felixd"
        ]
    );
    assert_eq!(
        names(&c, Scope::Role(Role::Worker)),
        ["firewall", "time", "renew-felixd", "felixd"]
    );
}

const FIRST_BOOT: &str = "\
table inet ninelives {
\tchain input {
\t\ttype filter hook input priority filter; policy drop;
\t\tct state invalid drop
\t\tct state established,related accept
\t\tiif \"lo\" accept
\t\ticmpv6 type nd-neighbor-solicit accept
\t\ticmpv6 type nd-neighbor-advert accept
\t\ttcp dport 7000 accept
\t\ttcp dport 8443 accept
\t\tudp dport 7000 accept
\t}

\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
\t}

\tchain output {
\t\ttype filter hook output priority filter; policy drop;
\t\tct state invalid drop
\t\tct state established,related accept
\t\tmeta skuid 1003 ip daddr 169.254.169.254 tcp dport 80 accept
\t\tip daddr 169.254.169.254 drop
\t\tmeta skuid 1003 ip6 daddr fd00:ec2::254 tcp dport 80 accept
\t\tip6 daddr fd00:ec2::254 drop
\t\ticmpv6 type nd-neighbor-solicit accept
\t\ticmpv6 type nd-neighbor-advert accept
\t\ticmpv6 type mld2-listener-report accept
\t\tmeta skuid 1002 udp dport 123 accept
\t\tmeta skuid 1003 tcp dport 443 accept
\t\tmeta skuid 1102 tcp dport 8443 accept
\t\tmeta skuid 1105 tcp dport 8443 accept
\t\tmeta skuid 1105 udp dport 7000 accept
\t\tmeta skuid 1105 oif \"lo\" tcp dport 9095 accept
\t}
}
";

#[test]
fn the_first_boot_ruleset() {
    assert_eq!(render(&compile(&valid(), Scope::FirstBoot)), FIRST_BOOT);
}

/// A `connect_local` port is reached on loopback alone: the rule names
/// the output interface, and comes after every `connect` rule.
#[test]
fn a_local_connect_goes_out_on_loopback_only() {
    let r = compile(&valid(), Scope::Role(Role::Core));
    let last = r.output.last().unwrap();
    assert_eq!(
        last.matches,
        [
            Match::SkUid(1105),
            Match::LoopbackOut,
            Match::Port(tcp(9095))
        ]
    );
    assert_eq!(last.verdict, Verdict::Accept);
    // No rule lets tcp/9095 out anywhere else.
    assert!(r.output.iter().all(|rule| {
        !rule.matches.contains(&Match::Port(tcp(9095)))
            || rule.matches.contains(&Match::LoopbackOut)
    }));
}

#[test]
fn a_role_opens_its_listen_ports_and_shares_rules_by_uid() {
    let r = compile(&valid(), Scope::Role(Role::Core));
    let listen: Vec<Match> = r
        .input
        .iter()
        .filter_map(|rule| match rule.matches.as_slice() {
            [m @ Match::Port(_)] => Some(*m),
            _ => None,
        })
        .collect();
    assert_eq!(
        listen,
        [
            Match::Port(tcp(7000)),
            Match::Port(tcp(8443)),
            Match::Port(udp(7000))
        ]
    );
    let connect: Vec<(u32, Port)> = r
        .output
        .iter()
        .filter_map(|rule| match rule.matches.as_slice() {
            [Match::SkUid(uid), Match::Port(p)] => Some((*uid, *p)),
            _ => None,
        })
        .collect();
    // felixd and its renewal helper share uid 1105 and both list tcp/8443:
    // one rule.
    assert_eq!(
        connect,
        [
            (1002, udp(123)),
            (1102, tcp(8443)),
            (1105, tcp(8443)),
            (1105, udp(7000))
        ]
    );
}

#[test]
fn after_the_join_nothing_reaches_metadata() {
    let r = compile(&valid(), Scope::Role(Role::Core));
    for rule in &r.output {
        if rule.matches.iter().any(|m| matches!(m, Match::Daddr(_))) {
            assert_eq!(rule.verdict, Verdict::Drop, "{rule:?}");
        }
    }
    let drops = r
        .output
        .iter()
        .filter(|r| matches!(r.matches.as_slice(), [Match::Daddr(_)]))
        .count();
    assert_eq!(drops, 2);
}

#[test]
fn metadata_rules_come_before_any_port_rule() {
    for scope in [Scope::FirstBoot, Scope::Role(Role::Core)] {
        let r = compile(&valid(), scope);
        let last_daddr = r
            .output
            .iter()
            .rposition(|r| r.matches.iter().any(|m| matches!(m, Match::Daddr(_))));
        let first_port = r
            .output
            .iter()
            .position(|r| matches!(r.matches.as_slice(), [Match::SkUid(_), Match::Port(_)]));
        assert!(last_daddr < first_port, "{scope:?}");
    }
}

#[test]
fn every_chain_starts_with_the_same_conntrack_rules() {
    let r = compile(&valid(), Scope::Role(Role::Storage));
    for chain in [&r.input, &r.output] {
        assert_eq!(
            chain.get(..2),
            Some(
                &[
                    rule(&[Match::CtState(CT_INVALID)], Verdict::Drop),
                    rule(
                        &[Match::CtState(CT_ESTABLISHED | CT_RELATED)],
                        Verdict::Accept
                    ),
                ][..]
            )
        );
    }
}

#[test]
fn an_attribute_is_padded_but_its_length_is_not() {
    assert_eq!(attr(1, b"abc"), Ok(vec![7, 0, 1, 0, b'a', b'b', b'c', 0]));
    assert_eq!(attr(2, b""), Ok(vec![4, 0, 2, 0]));
    assert_eq!(attr(1, &[0; 70_000]), Err(TooLarge));
}

/// Splits a batch into (type, flags, seq, family, res_id) per message,
/// checking that the lengths add up.
fn messages(bytes: &[u8]) -> Vec<(u16, u16, u32, u8, u16)> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let len = usize::try_from(u32_at(rest, 0).unwrap()).unwrap();
        assert_eq!(len % 4, 0, "messages are 4-byte aligned");
        let family = *rest.get(16).unwrap();
        let res_id = u16::from_be_bytes([*rest.get(18).unwrap(), *rest.get(19).unwrap()]);
        out.push((
            u16_at(rest, 4).unwrap(),
            u16_at(rest, 6).unwrap(),
            u32_at(rest, 8).unwrap(),
            family,
            res_id,
        ));
        rest = rest.get(len..).unwrap();
    }
    out
}

#[test]
fn the_batch_replaces_the_table_in_one_transaction() {
    let r = compile(&valid(), Scope::FirstBoot);
    let batch = encode(&r, 7).unwrap();
    let msgs = messages(&batch.bytes);
    let rules = r.input.len() + r.output.len();
    assert_eq!(msgs.len(), 2 + 3 + 3 + rules);

    let nft = |m: u16| (NFNL_SUBSYS_NFTABLES << 8) | m;
    let first = msgs.first().unwrap();
    let last = msgs.last().unwrap();
    assert_eq!(first, &(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 7, 0, 10));
    assert_eq!(last.0, NFNL_MSG_BATCH_END);
    assert_eq!(last.4, 10);
    let types: Vec<u16> = msgs.iter().skip(1).take(6).map(|m| m.0).collect();
    assert_eq!(
        types,
        [
            nft(NFT_MSG_NEWTABLE),
            nft(NFT_MSG_DELTABLE),
            nft(NFT_MSG_NEWTABLE),
            nft(NFT_MSG_NEWCHAIN),
            nft(NFT_MSG_NEWCHAIN),
            nft(NFT_MSG_NEWCHAIN)
        ]
    );
    let inner = msgs.get(1..msgs.len() - 1).unwrap();
    for m in inner {
        assert_eq!(m.3, NFPROTO_INET);
        assert_ne!(m.1 & NLM_F_ACK, 0, "every change is acknowledged");
    }
    assert!(
        inner
            .iter()
            .skip(6)
            .all(|m| m.0 == nft(NFT_MSG_NEWRULE) && m.1 & NLM_F_APPEND != 0)
    );
    // Sequence numbers run on from the first, and every inner message is
    // waited for.
    let seqs: Vec<u32> = msgs.iter().map(|m| m.2).collect();
    let want: Vec<u32> = (7..7 + u32::try_from(msgs.len()).unwrap()).collect();
    assert_eq!(seqs, want);
    assert_eq!(batch.acked, inner.iter().map(|m| m.2).collect::<Vec<_>>());
}

fn reply(seq: u32, code: i32, extra: usize) -> Vec<u8> {
    let len = 20 + 16 + extra;
    let mut m = Vec::new();
    m.extend(u32::try_from(len).unwrap().to_ne_bytes());
    m.extend(NLMSG_ERROR.to_ne_bytes());
    m.extend(0u16.to_ne_bytes());
    m.extend(seq.to_ne_bytes());
    m.extend(0u32.to_ne_bytes());
    m.extend(code.to_ne_bytes());
    m.extend([0u8; 16]);
    m.extend(vec![0u8; extra]);
    while m.len() % 4 != 0 {
        m.push(0);
    }
    m
}

#[test]
fn acknowledgements_clear_pending_and_errors_stop() {
    let mut pending: BTreeSet<u32> = [1, 2, 3].into();
    let mut bytes = reply(1, 0, 0);
    bytes.extend(reply(3, 0, 0));
    assert_eq!(read_replies(&bytes, &mut pending), Ok(()));
    assert_eq!(pending, [2].into());

    // An error carries the request back, so it can be any length.
    assert_eq!(read_replies(&reply(2, -22, 5), &mut pending), Err(22));
}

#[test]
fn anything_unexpected_in_the_replies_is_a_failure() {
    let mut pending: BTreeSet<u32> = [1].into();
    // An acknowledgement for something not sent.
    assert_eq!(read_replies(&reply(9, 0, 0), &mut pending), Err(EPROTO));
    // Truncated.
    let r = reply(1, 0, 0);
    assert_eq!(
        read_replies(r.get(..30).unwrap(), &mut pending),
        Err(EPROTO)
    );
    // A length shorter than a header, which would never advance.
    let mut zero = reply(1, 0, 0);
    zero.splice(0..4, 0u32.to_ne_bytes());
    assert_eq!(read_replies(&zero, &mut pending), Err(EPROTO));
    // Another message type.
    let mut other = reply(1, 0, 0);
    other.splice(4..6, 3u16.to_ne_bytes());
    assert_eq!(read_replies(&other, &mut pending), Err(EPROTO));
    // A positive code.
    assert_eq!(read_replies(&reply(1, 5, 0), &mut pending), Err(EPROTO));
    assert_eq!(pending, [1].into());
}

#[test]
fn a_batch_file_reads_back_as_encode_wrote_it() {
    let c = valid();
    for scope in [
        Scope::FirstBoot,
        Scope::Role(Role::Core),
        Scope::Role(Role::Storage),
        Scope::Role(Role::Worker),
    ] {
        let batch = encode(&compile(&c, scope), 1).unwrap();
        assert_eq!(read_batch(&batch.bytes), Some(batch), "{scope:?}");
    }
}

/// The first-boot batch's bytes, and where each message starts.
fn batch_and_starts() -> (Vec<u8>, Vec<usize>) {
    let bytes = encode(&compile(&valid(), Scope::FirstBoot), 1)
        .unwrap()
        .bytes;
    let mut starts = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        starts.push(at);
        at += u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    }
    (bytes, starts)
}

#[test]
fn a_batch_file_is_refused_unless_it_is_whole() {
    let (bytes, starts) = batch_and_starts();
    assert_eq!(read_batch(&[]), None);
    assert_eq!(read_batch(&bytes[..bytes.len() - 4]), None, "cut short");
    let mut longer = bytes.clone();
    longer.extend([0; 4]);
    assert_eq!(read_batch(&longer), None, "a trailing word");
    // Without its end marker, or its begin marker.
    let last = *starts.last().unwrap();
    assert_eq!(read_batch(&bytes[..last]), None);
    assert_eq!(read_batch(&bytes[starts[1]..]), None);
    // Begin and end with nothing between them.
    let mut empty = bytes[..starts[1]].to_vec();
    empty.extend(&bytes[last..]);
    assert_eq!(read_batch(&empty), None);
    // A message dropped from the middle leaves a gap in the sequence.
    let mut gap = bytes[..starts[2]].to_vec();
    gap.extend(&bytes[starts[3]..]);
    assert_eq!(read_batch(&gap), None);
    assert_eq!(read_batch(&vec![0; MAX_BATCH + 1]), None);
}

#[test]
fn a_batch_file_reaches_only_the_ninelives_table() {
    let (bytes, starts) = batch_and_starts();
    let rule = starts[7];
    let edited = |at: usize, with: &[u8]| {
        let mut b = bytes.clone();
        b[at..at + with.len()].copy_from_slice(with);
        read_batch(&b)
    };
    // As written, then each field of one rule's message changed.
    assert!(edited(rule, &bytes[rule..rule + 4]).is_some());
    let ty = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
    assert!(edited(rule + 4, &ty.to_ne_bytes()).is_some());
    // Another nf_tables message (DELRULE), another subsystem.
    assert_eq!(
        edited(rule + 4, &((NFNL_SUBSYS_NFTABLES << 8) | 8).to_ne_bytes()),
        None
    );
    assert_eq!(
        edited(rule + 4, &((9u16 << 8) | NFT_MSG_NEWRULE).to_ne_bytes()),
        None
    );
    // No acknowledgement asked for, or a flag encode never sets (REPLACE).
    let flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND;
    assert_eq!(edited(rule + 6, &flags.to_ne_bytes()), None);
    assert_eq!(
        edited(rule + 6, &(flags | NLM_F_ACK | 0x100).to_ne_bytes()),
        None
    );
    // Another family, another table of the same length.
    assert_eq!(edited(rule + 16, &[NFPROTO_IPV4]), None);
    assert_eq!(edited(rule + 24, b"ninelivez"), None);
    // The end marker for another subsystem.
    let last = *starts.last().unwrap();
    assert_eq!(edited(last + 18, &9u16.to_be_bytes()), None);
}

#[test]
fn nts_servers_pin_tcp_4460_and_udp_123_to_the_time_service_only() {
    let text = VALID
        .replacen(
            "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\n",
            "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\nnts_servers = [\"162.159.200.1\", \"2606:4700:f1::1\"]\n",
            1,
        )
        .replacen("connect = [\"udp/123\"]\n", "nts = true\n", 1);
    let c = config::load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    for scope in [
        Scope::FirstBoot,
        Scope::Role(Role::Core),
        Scope::Role(Role::Worker),
    ] {
        let r = compile(&c, scope);
        let rendered = render(&r);
        assert!(
            rendered.contains("\t\tmeta skuid 1002 ip daddr 162.159.200.1 tcp dport 4460 accept\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("\t\tmeta skuid 1002 ip daddr 162.159.200.1 udp dport 123 accept\n"),
            "{rendered}"
        );
        assert!(
            rendered
                .contains("\t\tmeta skuid 1002 ip6 daddr 2606:4700:f1::1 tcp dport 4460 accept\n"),
            "{rendered}"
        );
        assert!(
            rendered
                .contains("\t\tmeta skuid 1002 ip6 daddr 2606:4700:f1::1 udp dport 123 accept\n"),
            "{rendered}"
        );
        // No wildcard udp/123 or tcp/4460 rule is emitted.
        assert!(
            !rendered.contains("\t\tmeta skuid 1002 udp dport 123 accept\n"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("\t\tmeta skuid 1002 tcp dport 4460 accept\n"),
            "{rendered}"
        );
        // The batch encodes and round-trips through read_batch.
        let batch = encode(&r, 1).expect("NTS ruleset encodes");
        assert!(read_batch(&batch.bytes).is_some());
    }
    // Landlock allows TCP connect to 4460 for the `time` service.
    let time = c.services.iter().find(|s| s.name == "time").unwrap();
    let ports = crate::sandbox::ports(time);
    assert!(
        ports
            .iter()
            .any(|&(port, rights)| port == 4460 && rights == crate::sandbox::CONNECT_TCP)
    );
}
