#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use super::*;
use crate::config::{self, Config};

fn nic(index: u32, name: &str) -> Link {
    Link {
        index,
        kind: ARPHRD_ETHER,
        name: name.into(),
        mac: Some([0x52, 0x54, 0, 0, 0, u8::try_from(index).unwrap()]),
        has_parent: true,
        has_kind: false,
        master: None,
    }
}

fn read(text: &str) -> Config {
    config::load(text.as_bytes()).unwrap()
}

#[test]
fn only_a_machine_with_lan_and_guest_gets_the_bridge() {
    let valid = config::tests::VALID;
    assert!(!wanted(&read(valid)));
    assert!(!wanted(&read(&config::tests::guest_config())));
    assert!(wanted(&read(&config::tests::lan_config())));
    let lan_alone = config::tests::VALID.replacen("[[mount]]", config::tests::LAN, 1);
    assert!(!wanted(&read(&lan_alone)));
}

#[test]
fn the_port_is_the_first_nic_on_a_device_that_nothing_made() {
    let mut lo = nic(1, "lo");
    lo.kind = 772;
    let mut bridge = nic(2, "br0");
    bridge.has_parent = false;
    bridge.has_kind = true;
    let mut veth = nic(3, "veth0");
    veth.has_parent = false;
    veth.has_kind = true;
    let mut bonded = nic(4, "enp0s1");
    bonded.master = Some(9);
    let mut no_mac = nic(5, "enp0s2");
    no_mac.mac = None;
    let links = vec![
        lo,
        bridge,
        veth,
        bonded,
        no_mac,
        nic(8, "enp2s0"),
        nic(6, "enp1s0"),
    ];
    assert_eq!(port(&links).unwrap().name, "enp1s0");
    let none = port(&links[..5]).unwrap_err();
    assert_eq!((none.step, none.errno), ("lan bridge: no NIC", 19));
    let mut taken = links.clone();
    taken.push(Link {
        name: BRIDGE.into(),
        ..nic(10, "")
    });
    assert_eq!(port(&taken).unwrap_err().errno, 17);
}

/// Attributes of a request, after its 16-byte header and the 16-byte
/// `ifinfomsg`, as (type, value), nests opened.
fn attrs(mut b: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    while b.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([b[0], b[1]]));
        let kind = u16::from_ne_bytes([b[2], b[3]]);
        let value = &b[4..len];
        if kind & NLA_F_NESTED != 0 {
            out.push((kind & NLA_TYPE_MASK, Vec::new()));
            out.extend(attrs(value));
        } else {
            out.push((kind, value.to_vec()));
        }
        b = &b[len.next_multiple_of(4).min(b.len())..];
    }
    out
}

fn header(msg: &[u8]) -> (u32, u16, u16, u32) {
    (
        u32::from_ne_bytes(msg[0..4].try_into().unwrap()),
        u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
        u16::from_ne_bytes(msg[6..8].try_into().unwrap()),
        u32::from_ne_bytes(msg[8..12].try_into().unwrap()),
    )
}

#[test]
fn the_bridge_has_the_nics_mac_and_a_learning_limit() {
    let mac = [0x52, 0x54, 0, 0xaa, 0xbb, 0xcc];
    let msg = new_bridge(7, mac);
    let (len, kind, flags, seq) = header(&msg);
    assert_eq!(usize::try_from(len).unwrap(), msg.len());
    assert_eq!(kind, RTM_NEWLINK);
    assert_eq!(flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    assert_eq!(seq, 7);
    assert_eq!(
        attrs(&msg[32..]),
        vec![
            (IFLA_IFNAME, b"nll0\0".to_vec()),
            (IFLA_ADDRESS, mac.to_vec()),
            (IFLA_LINKINFO, vec![]),
            (IFLA_INFO_KIND, b"bridge\0".to_vec()),
            (IFLA_INFO_DATA, vec![]),
            (IFLA_BR_FDB_MAX_LEARNED, 4096u32.to_ne_bytes().to_vec()),
        ]
    );
}

#[test]
fn the_other_requests_name_one_link_each() {
    let m = set_master(1, 3, 9);
    assert_eq!(header(&m).1, RTM_SETLINK);
    assert_eq!(u32::from_ne_bytes(m[20..24].try_into().unwrap()), 3);
    assert_eq!(
        attrs(&m[32..]),
        vec![(IFLA_MASTER, 9u32.to_ne_bytes().to_vec())]
    );

    let u = up(2, 3);
    assert_eq!(u32::from_ne_bytes(u[24..28].try_into().unwrap()), IFF_UP);
    assert_eq!(u32::from_ne_bytes(u[28..32].try_into().unwrap()), IFF_UP);

    for (mode, byte) in [(AddrGen::None, 1u8), (AddrGen::Eui64, 0)] {
        let a = addr_gen(3, 3, mode);
        assert_eq!(
            attrs(&a[32..]),
            vec![
                (IFLA_AF_SPEC, vec![]),
                (AF_INET6, vec![]),
                (IFLA_INET6_ADDR_GEN_MODE, vec![byte]),
            ]
        );
    }

    let d = del_link(4, 9);
    assert_eq!(header(&d).1, RTM_DELLINK);
    assert_eq!(u32::from_ne_bytes(d[20..24].try_into().unwrap()), 9);

    let dump = dump_links(5);
    assert_eq!(header(&dump).2, NLM_F_REQUEST | NLM_F_DUMP);
    let get = get_link(6, BRIDGE);
    assert_eq!(attrs(&get[32..]), vec![(IFLA_IFNAME, b"nll0\0".to_vec())]);
}

fn newlink(index: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = vec![0u8; 16];
    body[2..4].copy_from_slice(&ARPHRD_ETHER.to_ne_bytes());
    body[4..8].copy_from_slice(&index.to_ne_bytes());
    for (kind, value) in attrs {
        let len = u16::try_from(value.len() + 4).unwrap();
        body.extend_from_slice(&len.to_ne_bytes());
        body.extend_from_slice(&kind.to_ne_bytes());
        body.extend_from_slice(value);
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
    }
    let mut msg = Vec::new();
    msg.extend_from_slice(&u32::try_from(body.len() + 16).unwrap().to_ne_bytes());
    msg.extend_from_slice(&RTM_NEWLINK.to_ne_bytes());
    msg.extend_from_slice(&[0; 10]);
    msg.extend_from_slice(&body);
    msg
}

#[test]
fn links_and_acks_read_from_what_the_kernel_sends() {
    let mac = [0x52, 0x54, 0, 1, 2, 3];
    let mut b = newlink(
        2,
        &[
            (IFLA_IFNAME, b"enp1s0\0"),
            (IFLA_ADDRESS, &mac),
            (IFLA_PARENT_DEV_NAME, b"0000:01:00.0\0"),
            (IFLA_MASTER, &7u32.to_ne_bytes()),
        ],
    );
    b.extend(newlink(
        7,
        &[
            (IFLA_IFNAME, b"nll0\0"),
            (IFLA_LINKINFO | NLA_F_NESTED, &[0; 4]),
        ],
    ));
    let mut err = vec![0u8; 36];
    err[..4].copy_from_slice(&36u32.to_ne_bytes());
    err[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
    err[8..12].copy_from_slice(&5u32.to_ne_bytes());
    err[16..20].copy_from_slice(&(-17i32).to_ne_bytes());
    b.extend(err);
    let mut done = vec![0u8; 20];
    done[..4].copy_from_slice(&20u32.to_ne_bytes());
    done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
    b.extend(done);
    let replies = parse(&b);
    assert_eq!(
        replies[0],
        Reply::Link(Link {
            index: 2,
            kind: ARPHRD_ETHER,
            name: "enp1s0".into(),
            mac: Some(mac),
            has_parent: true,
            has_kind: false,
            master: Some(7),
        })
    );
    let Reply::Link(nll0) = &replies[1] else {
        panic!("{replies:?}")
    };
    assert!(nll0.has_kind && !nll0.has_parent && nll0.name == BRIDGE);
    assert_eq!(replies[2], Reply::Ack { seq: 5, error: -17 });
    assert_eq!(replies[3], Reply::Done);
}

#[test]
fn garbage_from_the_socket_never_panics() {
    let good = newlink(2, &[(IFLA_IFNAME, b"eth0\0"), (IFLA_MASTER, &[1, 2, 3, 4])]);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..20_000 {
        let mut b = good.clone();
        for _ in 0..=next() % 4 {
            let at = usize::try_from(next() % b.len() as u64).unwrap();
            b[at] = next() as u8;
        }
        let cut = usize::try_from(next() % (b.len() as u64 + 1)).unwrap();
        let _ = parse(&b[..cut]);
    }
}
