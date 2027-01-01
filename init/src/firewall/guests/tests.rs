// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use super::super::{
    HEADER, MAX_BATCH, NFNL_SUBSYS_NFTABLES, Ruleset, Scope, compile as compile_all, encode,
    read_batch, render as render_all,
};
use super::*;
use crate::config::{
    self, Role,
    tests::{LAN, VALID, guest_config, lan_config},
};

fn ruleset(scope: Scope) -> Ruleset {
    ruleset_of(&guest_config(), scope)
}

fn ruleset_of(config: &str, scope: Scope) -> Ruleset {
    let config = config::load(config.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    compile_all(&config, scope)
}

const WORKER: Scope = Scope::Role(Role::Worker);

const GUESTS: &str = "\
table bridge nl-guests {
\tset pins {
\t\ttype ifname . ether_addr . ipv4_addr
\t\tsize 65536
\t\tflags dynamic,timeout
\t\ttimeout 10m
\t}

\tchain input {
\t\ttype filter hook input priority filter; policy accept;
\t\tiifname \"nlt*\" drop
\t\tiifname \"nla*\" drop
\t\tiifname \"nld*\" drop
\t\tiifname \"nlu*\" drop
\t\tiifname \"nlx*\" drop
\t}

\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
\t\tiifname \"nlt*\" oifname \"nlx*\" meta mark set 0x00004e4c
\t\tiifname \"nlt*\" oifname \"nld*\" ether type ip ip saddr 0.0.0.0 udp sport 68 udp dport 67 accept
\t\tiifname \"nlt*\" ether type ip udp sport 67 drop
\t\tiifname \"nlt*\" ether type arp arp htype 1 arp ptype ip arp hlen 6 arp plen 4 iifname . arp saddr ether . arp saddr ip @pins accept
\t\tiifname \"nlt*\" ether type ip ip daddr 169.254.0.0/16 drop
\t\tiifname \"nlt*\" ether type ip ip daddr 10.77.0.0/20 drop
\t\tiifname \"nlt*\" ether type ip ip daddr 192.0.2.7 drop
\t\tiifname \"nlt*\" ether type ip meta l4proto != 255 iifname . ether saddr . ip saddr @pins accept
\t\tiifname \"nlt*\" drop
\t\tiifname \"nld*\" oifname \"nlt*\" ether type ip udp sport 67 udp dport 68 ether daddr != ff:ff:ff:ff:ff:ff @th,1984,24 0x350105 update @pins { oifname . ether daddr . @th,192,32 } accept
\t\tiifname \"nld*\" oifname \"nlt*\" ether type ip udp sport 67 udp dport 68 accept
\t\tiifname \"nld*\" oifname \"nlt*\" ether type arp accept
\t\tiifname \"nlu*\" ether type ip udp sport 67 drop
\t\tiifname \"nlu*\" oifname \"nlt*\" ether type ip meta l4proto != 255 accept
\t\tiifname \"nlu*\" oifname \"nlt*\" ether type arp accept
\t\tiifname \"nlx*\" ether type ip udp sport 67 drop
\t\tiifname \"nlx*\" oifname \"nlt*\" ether type ip meta l4proto != 255 accept
\t\tiifname \"nlx*\" oifname \"nlt*\" ether type arp accept
\t\tiifname \"nld*\" oifname \"nlu*\" ether type 0x88b5 accept
\t\tiifname \"nlu*\" oifname \"nld*\" ether type 0x88b5 accept
\t}
}
";

#[test]
fn the_guests_table_follows_the_hosts_on_every_scope() {
    for scope in [Scope::FirstBoot, WORKER, Scope::Role(Role::Core)] {
        let text = render_all(&ruleset(scope));
        let (host, guests) = text.split_at(text.find("table bridge").unwrap());
        assert_eq!(guests, GUESTS, "{scope:?}");
        assert!(host.starts_with("table inet ninelives {"), "{host}");
    }
}

#[test]
fn a_machine_without_guests_has_no_table_for_them() {
    let config = config::load(config::tests::VALID.as_bytes()).unwrap();
    let text = render_all(&compile_all(&config, WORKER));
    assert!(!text.contains("bridge") && !text.contains("nlb"), "{text}");
}

/// Before the connections the host already has, or a guest that got one open
/// some other way would keep it.
#[test]
fn the_host_drops_guests_before_anything_else() {
    let text = render_all(&ruleset(WORKER));
    let input = text.split("policy drop;\n").nth(1).unwrap();
    assert!(
        input.starts_with(
            "\t\tiifname \"nlb*\" drop\n\
             \t\tiifname \"nlt*\" drop\n\
             \t\tiifname \"nla*\" drop\n\
             \t\tiifname \"nld*\" drop\n\
             \t\tiifname \"nlu*\" drop\n\
             \t\tiifname \"nlx*\" drop\n\
             \t\tip saddr 10.20.0.0/16 drop\n\
             \t\tip saddr 172.16.0.0/12 drop\n\
             \t\tiifname \"nlw*\" udp dport 4789 accept\n\
             \t\tiifname \"nlw*\" drop\n\
             \t\tct state invalid drop\n"
        ),
        "{input}"
    );
}

/// What the table gains with the LAN on. Everything before is as without it.
const ON_THE_LAN: &str = "\
\t\tiifname \"nla*\" ether saddr != 02:4e:00:00:00:00/16 drop
\t\tiifname \"nla*\" oifname \"nld*\" ether type ip ip saddr 0.0.0.0 udp sport 68 udp dport 67 accept
\t\tiifname \"nla*\" ether type ip udp sport 67 drop
\t\tiifname \"nla*\" ether type arp arp htype 1 arp ptype ip arp hlen 6 arp plen 4 iifname . arp saddr ether . arp saddr ip @pins accept
\t\tiifname \"nla*\" ether type ip ip daddr 169.254.0.0/16 drop
\t\tiifname \"nla*\" ether type ip ip daddr 192.0.2.7 drop
\t\tiifname \"nla*\" ether type ip ip saddr 10.77.12.0/22 meta l4proto != 255 iifname . ether saddr . ip saddr @pins accept
\t\tiifname \"nla*\" ether type ip ip saddr 10.77.8.8 meta l4proto != 255 iifname . ether saddr . ip saddr @pins accept
\t\tiifname \"nla*\" drop
\t\tiifname \"nld*\" oifname \"nla*\" ether type ip udp sport 67 udp dport 68 ether daddr != ff:ff:ff:ff:ff:ff @th,1984,24 0x350105 update @pins { oifname . ether daddr . @th,192,32 } accept
\t\tiifname \"nld*\" oifname \"nla*\" ether type ip udp sport 67 udp dport 68 accept
\t\tiifname \"nld*\" oifname \"nla*\" ether type arp accept
\t\tiifname \"nld*\" drop
\t\toifname \"nla*\" ether type ip udp sport 67 drop
\t\toifname \"nla*\" ether type ip meta l4proto != 255 accept
\t\toifname \"nla*\" ether type arp accept
\t}
}
";
/// And every machine's own table, before all else.
const NOT_FROM_THEM: &str = "\
\t\tether saddr 02:4e:00:00:00:00/16 drop
\t\tip saddr 10.77.12.0/22 drop
\t\tip saddr 10.77.8.8 drop
";

#[test]
fn guests_on_the_lan_add_to_the_rules_and_change_none() {
    for scope in [Scope::FirstBoot, WORKER, Scope::Role(Role::Core)] {
        let without = render_all(&ruleset(scope));
        let with = render_all(&ruleset_of(&lan_config(), scope));
        let first = with.find("policy drop;\n").unwrap() + "policy drop;\n".len();
        assert!(with[first..].starts_with(NOT_FROM_THEM), "{with}");
        assert!(with.ends_with(ON_THE_LAN), "{with}");
        let as_before = with
            .replacen(NOT_FROM_THEM, "", 1)
            .replacen(ON_THE_LAN, "\t}\n}\n", 1);
        assert_eq!(as_before, without, "{scope:?}");
    }
}

/// A core machine, or an issuer, that runs no guests of its own.
#[test]
fn every_machine_takes_nothing_from_a_guest_on_the_lan() {
    let config = VALID.replacen("[[mount]]", LAN, 1);
    let without = compile_all(&config::load(VALID.as_bytes()).unwrap(), WORKER);
    let with = render_all(&ruleset_of(&config, WORKER));
    assert_eq!(with.replacen(NOT_FROM_THEM, "", 1), render_all(&without));
    assert_ne!(with, render_all(&without));
}

/// WireGuard is reached from the machines' networks alone, and nothing but the
/// kernel's own packets, marked, goes into the tunnel or to its port.
#[test]
fn the_tunnel_is_the_kernels() {
    let text = render_all(&ruleset(WORKER));
    let mut chains = text.split("policy drop;\n").skip(1);
    let (input, output) = (chains.next().unwrap(), chains.nth(1).unwrap());
    for net in ["10.77.0.0/20", "192.0.2.7"] {
        let line = format!("\t\tip saddr {net} udp dport 51820 accept\n");
        assert!(input.contains(&line), "{input}");
    }
    assert!(
        output.starts_with(
            "\t\toifname \"nlw*\" meta mark 0x00004e4c udp dport 4789 accept\n\
             \t\toifname \"nlw*\" drop\n\
             \t\tmeta mark 0x00004e4c ip daddr 10.77.0.0/20 udp dport 51820 accept\n\
             \t\tmeta mark 0x00004e4c ip daddr 192.0.2.7 udp dport 51820 accept\n\
             \t\tct state invalid drop\n"
        ),
        "{output}"
    );
    assert_eq!(text.matches("51820").count(), 4, "{text}");
}

#[test]
fn times_read_as_nft_writes_them() {
    for (seconds, text) in [
        (60, "1m"),
        (90, "1m30s"),
        (600, "10m"),
        (3_661, "1h1m1s"),
        (86_400, "1d"),
    ] {
        assert_eq!(duration(seconds), text);
    }
}

/// Where each message of a batch starts, and its type.
fn messages(bytes: &[u8]) -> Vec<(usize, u16)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let kind = u16::from_ne_bytes(bytes[at + 4..at + 6].try_into().unwrap());
        out.push((at, kind & 0xff));
        at += u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    }
    out
}

/// `bytes` without its first and last message, which mark the batch, and with
/// the messages numbered from 2 again.
fn batch_of(parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = parts.concat();
    for (n, (at, _)) in (1u32..).zip(messages(&bytes)) {
        bytes[at + 8..at + 12].copy_from_slice(&n.to_ne_bytes());
    }
    bytes
}

#[test]
fn both_tables_go_in_one_batch_that_reads_back() {
    let batch = encode(&ruleset(WORKER), 1).unwrap();
    assert!(batch.bytes.len() < MAX_BATCH / 2, "{}", batch.bytes.len());
    let kinds = messages(&batch.bytes);
    assert_eq!(
        kinds.iter().filter(|(_, k)| *k == NFT_MSG_NEWSET).count(),
        1
    );
    assert_eq!(read_batch(&batch.bytes.clone()), Some(batch));
}

#[test]
fn a_batch_reaches_no_other_bridge_table_and_makes_no_other_set() {
    let bytes = encode(&ruleset(WORKER), 1).unwrap().bytes;
    let all = messages(&bytes);
    let guests = all
        .iter()
        .position(|&(at, _)| bytes[at + 16] == NFPROTO_BRIDGE)
        .unwrap();
    let (first, second, last) = (all[1].0, all[guests].0, all.last().unwrap().0);
    let (begin, host, guest, end) = (
        &bytes[..first],
        &bytes[first..second],
        &bytes[second..last],
        &bytes[last..],
    );
    assert!(read_batch(&batch_of(&[begin, host, guest, end])).is_some());
    assert!(read_batch(&batch_of(&[begin, host, end])).is_some());

    // The guests' alone, first, or the host's again after it.
    assert_eq!(read_batch(&batch_of(&[begin, guest, end])), None);
    assert_eq!(read_batch(&batch_of(&[begin, guest, host, end])), None);
    assert_eq!(
        read_batch(&batch_of(&[begin, host, guest, host, end])),
        None
    );

    let edited = |at: usize, with: &[u8]| {
        let mut b = bytes.clone();
        b[at..at + with.len()].copy_from_slice(with);
        read_batch(&b)
    };
    // A bridge table of another name.
    let name = second + HEADER + 4;
    assert_eq!(&bytes[name..name + 10], b"nl-guests\0");
    assert!(edited(name, b"nl-guests\0").is_some());
    assert_eq!(edited(name, b"nl-guestz\0"), None);
    // The guests' name in the host's family, and the other way round.
    assert_eq!(edited(second + 16, &[1]), None);
    // A set is made in the guests' table alone.
    let set = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET;
    assert_eq!(edited(all[4].0 + 4, &set.to_ne_bytes()), None);
}
