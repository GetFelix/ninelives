#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use super::*;

fn header(msg: &[u8]) -> (u32, u16, u16, u32) {
    (
        u32::from_ne_bytes(msg[0..4].try_into().unwrap()),
        u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
        u16::from_ne_bytes(msg[6..8].try_into().unwrap()),
        u32::from_ne_bytes(msg[8..12].try_into().unwrap()),
    )
}

/// The attributes after a request's fixed header, nested ones flattened
/// with their parent's kind in front.
fn tree(buf: &[u8], parent: Vec<u16>, out: &mut Vec<(Vec<u16>, Vec<u8>)>) {
    for (kind, value) in attrs(buf) {
        let mut path = parent.clone();
        path.push(kind);
        out.push((path.clone(), value.to_vec()));
        // Nested ones: the kinds this module nests.
        if matches!(
            path.as_slice(),
            [IFLA_LINKINFO]
                | [IFLA_LINKINFO, IFLA_INFO_DATA]
                | [IFLA_AF_SPEC]
                | [IFLA_AF_SPEC, 10]
                | [IFLA_PROTINFO]
        ) {
            tree(value, path, out);
        }
    }
}

fn attributes(msg: &[u8], fixed: usize) -> Vec<(Vec<u16>, Vec<u8>)> {
    let mut out = Vec::new();
    tree(&msg[16 + fixed..], Vec::new(), &mut out);
    out
}

fn find<'a>(a: &'a [(Vec<u16>, Vec<u8>)], path: &[u16]) -> &'a [u8] {
    &a.iter().find(|(p, _)| p == path).unwrap().1
}

#[test]
fn a_bridge() {
    let m = new_bridge(7, "nlb120", 4096);
    let (len, kind, flags, seq) = header(&m);
    assert_eq!(len as usize, m.len());
    assert_eq!(len % 4, 0);
    assert_eq!((kind, seq), (RTM_NEWLINK, 7));
    assert_eq!(flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    let a = attributes(&m, 16);
    assert_eq!(find(&a, &[IFLA_IFNAME]), b"nlb120\0");
    assert_eq!(find(&a, &[IFLA_LINKINFO, IFLA_INFO_KIND]), b"bridge\0");
    // VLAN filtering is left at its default, off, and not named.
    assert!(
        a.iter()
            .all(|(p, _)| p != &[IFLA_LINKINFO, IFLA_INFO_DATA, 7])
    );
    assert_eq!(
        find(
            &a,
            &[IFLA_LINKINFO, IFLA_INFO_DATA, IFLA_BR_FDB_MAX_LEARNED]
        ),
        4096u32.to_ne_bytes()
    );
}

#[test]
fn an_uplink_and_its_port() {
    let m = new_vlan(1, "nlu120", 3, 120);
    let a = attributes(&m, 16);
    assert_eq!(find(&a, &[IFLA_LINK]), 3u32.to_ne_bytes());
    assert_eq!(find(&a, &[IFLA_LINKINFO, IFLA_INFO_KIND]), b"vlan\0");
    assert_eq!(
        find(&a, &[IFLA_LINKINFO, IFLA_INFO_DATA, IFLA_VLAN_ID]),
        120u16.to_ne_bytes()
    );
    let m = set_master(2, 9, 4);
    assert_eq!(header(&m).1, RTM_SETLINK);
    assert_eq!(u32::from_ne_bytes(m[20..24].try_into().unwrap()), 9);
    assert_eq!(
        find(&attributes(&m, 16), &[IFLA_MASTER]),
        4u32.to_ne_bytes()
    );
}

fn vxlan(name: &str) -> Vxlan<'_> {
    Vxlan {
        name,
        number: 4096,
        link: 7,
        from: Ipv6Addr::LOCALHOST,
        mtu: 1370,
        max_learned: 64,
    }
}

#[test]
fn a_tunnel_and_where_it_goes() {
    let m = new_vxlan(2, &vxlan("nlx4096"));
    let a = attributes(&m, 16);
    assert_eq!(find(&a, &[IFLA_MTU]), 1370u32.to_ne_bytes());
    assert_eq!(find(&a, &[IFLA_LINKINFO, IFLA_INFO_KIND]), b"vxlan\0");
    let data = |kind| find(&a, &[IFLA_LINKINFO, IFLA_INFO_DATA, kind]);
    assert_eq!(data(IFLA_VXLAN_ID), 4096u32.to_ne_bytes());
    assert_eq!(data(IFLA_VXLAN_LINK), 7u32.to_ne_bytes());
    assert_eq!(data(IFLA_VXLAN_LOCAL6), Ipv6Addr::LOCALHOST.octets());
    assert_eq!(data(IFLA_VXLAN_LIMIT), 64u32.to_ne_bytes());
    assert_eq!(data(IFLA_VXLAN_PORT), [0x12, 0xb5]);

    let to = Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4);
    let m = vxlan_reach(3, 9, 7, to);
    let (_, kind, flags, _) = header(&m);
    assert_eq!(kind, RTM_NEWNEIGH);
    assert_eq!(
        flags,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND
    );
    let a = attributes(&m, 12);
    assert_eq!(find(&a, &[NDA_LLADDR]), [0; 6]);
    assert_eq!(find(&a, &[NDA_DST]), to.octets());
    // Without it the kernel would look the way up in the routing table.
    assert_eq!(find(&a, &[NDA_IFINDEX]), 7u32.to_ne_bytes());

    let m = vxlan_forget(4, 9, to);
    let (_, kind, flags, _) = header(&m);
    assert_eq!(
        (kind, flags),
        (RTM_DELNEIGH, NLM_F_REQUEST | NLM_F_ACK | NLM_F_BULK)
    );
    assert_eq!(find(&attributes(&m, 12), &[NDA_DST]), to.octets());
}

#[test]
fn addresses_off_and_up() {
    let m = no_addresses(1, 9);
    assert_eq!(
        find(
            &attributes(&m, 16),
            &[IFLA_AF_SPEC, 10, IFLA_INET6_ADDR_GEN_MODE]
        ),
        [IN6_ADDR_GEN_MODE_NONE]
    );
    let m = up(1, 9);
    // ifi_flags and ifi_change both IFF_UP, and nothing else.
    assert_eq!(
        &m[24..32],
        [IFF_UP.to_ne_bytes(), IFF_UP.to_ne_bytes()].concat()
    );
    assert_eq!(m.len(), 32);
}

#[test]
fn a_guest_port_is_locked_and_pinned() {
    let m = set_port(
        1,
        9,
        PortFlags {
            locked: true,
            learning: false,
            flood: false,
            mcast_flood: false,
        },
    );
    assert_eq!(m[16], AF_BRIDGE);
    let a = attributes(&m, 16);
    assert_eq!(find(&a, &[IFLA_PROTINFO, IFLA_BRPORT_LOCKED]), [1]);
    assert_eq!(find(&a, &[IFLA_PROTINFO, IFLA_BRPORT_LEARNING]), [0]);
    assert_eq!(find(&a, &[IFLA_PROTINFO, IFLA_BRPORT_UNICAST_FLOOD]), [0]);
    assert_eq!(find(&a, &[IFLA_PROTINFO, IFLA_BRPORT_MCAST_FLOOD]), [0]);

    let mac = [0x52, 0x54, 0, 1, 2, 3];
    let m = pin(4, 9, mac);
    let (_, kind, flags, _) = header(&m);
    assert_eq!(kind, RTM_NEWNEIGH);
    assert_eq!(
        flags,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    );
    // ndmsg: family, pads, index, state, flags, type.
    assert_eq!(m[16], AF_BRIDGE);
    assert_eq!(u32::from_ne_bytes(m[20..24].try_into().unwrap()), 9);
    assert_eq!(u16::from_ne_bytes(m[24..26].try_into().unwrap()), NUD_NOARP);
    assert_eq!(m[26], NTF_MASTER | NTF_STICKY);
    assert_eq!(find(&attributes(&m, 12), &[NDA_LLADDR]), mac);
}

#[test]
fn no_request_adds_a_route_or_an_address_but_the_tunnels() {
    // N1: RTM_NEWADDR is 20 and RTM_NEWROUTE 24; IFLA_ADDRESS (1) would set
    // a link's MAC. None of the builders sends them, but one the first.
    let inside = Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4);
    let address = link_local(1, 5, inside);
    assert_eq!(header(&address).1, 20);
    // IPv6, /64, no duplicate detection, link scope, then the interface.
    assert_eq!(address[16..24], [10, 64, 2, 253, 5, 0, 0, 0]);
    assert_eq!(
        find(&attributes(&address, 8), &[IFA_LOCAL]),
        inside.octets()
    );

    let all = [
        new_wireguard(1, "nlw0", 1440),
        new_vxlan(1, &vxlan("nlx4096")),
        vxlan_reach(1, 1, 2, inside),
        vxlan_forget(1, 1, inside),
        new_bridge(1, "nlb1", 1),
        new_vlan(1, "nlu1", 1, 1),
        no_addresses(1, 1),
        set_master(1, 1, 2),
        up(1, 1),
        set_port(
            1,
            1,
            PortFlags {
                locked: true,
                learning: false,
                flood: false,
                mcast_flood: false,
            },
        ),
        pin(1, 1, [2, 0, 0, 0, 0, 1]),
        get_link(1, "x"),
        del_link(1, 1),
        dump_fdb(1, 1),
    ];
    for m in &all {
        let (_, kind, _, _) = header(m);
        assert!(![20u16, 24].contains(&kind));
        if [RTM_NEWLINK, RTM_SETLINK].contains(&kind) {
            assert!(attributes(m, 16).iter().all(|(p, _)| p != &[1]));
        }
    }
}

#[test]
fn replies_parse() {
    // An ack, an error, and a link, in one datagram.
    let mut buf = Vec::new();
    let mut push = |kind: u16, seq: u32, body: &[u8]| {
        let len = 16 + body.len();
        buf.extend_from_slice(&(len as u32).to_ne_bytes());
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(body);
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    };
    push(NLMSG_ERROR, 1, &[0; 20]);
    push(NLMSG_ERROR, 2, &(-17i32).to_ne_bytes());
    let mut link = Vec::new();
    link.extend_from_slice(&[0, 0, 0, 0]);
    link.extend_from_slice(&5u32.to_ne_bytes());
    link.extend_from_slice(&IFF_UP.to_ne_bytes());
    link.extend_from_slice(&0u32.to_ne_bytes());
    link.extend_from_slice(&[11, 0, 3, 0, b'n', b'l', b'b', b'1', b'2', b'0', 0, 0]);
    link.extend_from_slice(&[8, 0, 10, 0]);
    link.extend_from_slice(&4u32.to_ne_bytes());
    push(RTM_NEWLINK, 3, &link);
    push(NLMSG_DONE, 4, &[0; 4]);
    assert_eq!(
        parse(&buf).unwrap(),
        [
            (1, Reply::Status(0)),
            (2, Reply::Status(17)),
            (
                3,
                Reply::Link {
                    index: 5,
                    flags: IFF_UP,
                    name: Some("nlb120".to_owned()),
                    master: Some(4)
                }
            ),
            (4, Reply::Done),
        ]
    );
    assert!(parse(&[255, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
}

/// A link's body as the kernel gives it: `ifinfomsg`, then attributes.
fn link(kind: u16, attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let mut m = Message::new(RTM_NEWLINK, 0, 1).attr(IFLA_MTU, &1500u32.to_ne_bytes());
    for (k, v) in attributes {
        m = m.attr(*k, v);
    }
    let whole = m.finish();
    let mut body = vec![0u8; 16];
    body[2..4].copy_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(&whole[HEADER..]);
    body
}

#[test]
fn a_card_is_ethernet_on_a_device() {
    let name = (IFLA_IFNAME, &b"eth0\0"[..]);
    let device = (IFLA_PARENT_DEV_NAME, &b"0000:00:03.0\0"[..]);
    let made = (IFLA_LINKINFO | 0x8000, &[][..]);
    assert_eq!(
        card(&link(ARPHRD_ETHER, &[name, device])).as_deref(),
        Some("eth0")
    );
    // The loopback, a veth's end or a bridge, and a VLAN on a card's device.
    for (kind, attributes) in [
        (772, &[name, device][..]),
        (ARPHRD_ETHER, &[name, made]),
        (ARPHRD_ETHER, &[name]),
        (ARPHRD_ETHER, &[name, device, made]),
        (ARPHRD_ETHER, &[device]),
    ] {
        assert_eq!(card(&link(kind, attributes)), None);
    }
    assert_eq!(card(&[1, 2]), None);
}
