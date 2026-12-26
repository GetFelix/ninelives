#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use super::*;
use crate::lease::check;
use crate::testutil::{frame, ip, lease_options};
use crate::wire::parse as parse_frame;

fn lease() -> Lease {
    check(&parse_frame(&frame(1, "10.0.2.15", &lease_options(5))).unwrap()).unwrap()
}

/// The attributes of a request after its fixed header of `fixed` bytes.
fn request_attrs(m: &[u8], fixed: usize) -> Vec<(u16, Vec<u8>)> {
    assert_eq!(
        u32::from_ne_bytes(m[..4].try_into().unwrap()) as usize,
        m.len()
    );
    assert_eq!(m.len() % 4, 0);
    attrs(&m[HEADER + fixed..])
        .into_iter()
        .map(|(t, v)| (t, v.to_vec()))
        .collect()
}

fn header(m: &[u8]) -> (u16, u16, u32) {
    (
        u16::from_ne_bytes([m[4], m[5]]),
        u16::from_ne_bytes([m[6], m[7]]),
        u32::from_ne_bytes(m[8..12].try_into().unwrap()),
    )
}

#[test]
fn an_address_carries_the_lease_as_its_lifetime() {
    let l = lease();
    let m = add_address(9, 3, &l);
    assert_eq!(
        header(&m),
        (
            RTM_NEWADDR,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            9
        )
    );
    let fixed = &m[HEADER..HEADER + 8];
    assert_eq!(fixed[0], AF_INET);
    assert_eq!(fixed[1], 24);
    assert_eq!(u32::from_ne_bytes(fixed[4..8].try_into().unwrap()), 3);
    let a = request_attrs(&m, 8);
    assert_eq!(a[0], (IFA_LOCAL, ip("10.0.2.15").octets().to_vec()));
    assert_eq!(a[1], (IFA_ADDRESS, ip("10.0.2.15").octets().to_vec()));
    assert_eq!(a[2], (IFA_BROADCAST, ip("10.0.2.255").octets().to_vec()));
    assert_eq!(a[3].0, IFA_CACHEINFO);
    assert_eq!(u32::from_ne_bytes(a[3].1[..4].try_into().unwrap()), 3600);
    assert_eq!(u32::from_ne_bytes(a[3].1[4..8].try_into().unwrap()), 3600);
    let mut slash32 = l.clone();
    slash32.prefix = 32;
    assert!(
        request_attrs(&add_address(1, 3, &slash32), 8)
            .iter()
            .all(|(t, _)| *t != IFA_BROADCAST)
    );
    let d = del_address(4, 3, &l);
    assert_eq!(header(&d), (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK, 4));
}

#[test]
fn routes_are_dhcp_s_in_the_main_table_through_their_nic_at_its_metric() {
    let l = lease();
    let default = l.routes[0];
    let m = add_route(1, 3, &l, &default, 100);
    let r = &m[HEADER..HEADER + 12];
    assert_eq!(
        r[..8],
        [
            AF_INET,
            0,
            0,
            0,
            RT_TABLE_MAIN,
            RTPROT_DHCP,
            RT_SCOPE_UNIVERSE,
            RTN_UNICAST
        ]
    );
    let a = request_attrs(&m, 12);
    assert_eq!(
        a,
        vec![
            (RTA_GATEWAY, ip("10.0.2.1").octets().to_vec()),
            (RTA_OIF, 3u32.to_ne_bytes().to_vec()),
            (RTA_PRIORITY, 100u32.to_ne_bytes().to_vec()),
            (RTA_PREFSRC, ip("10.0.2.15").octets().to_vec()),
        ]
    );
    let on_link = Route {
        dest: ip("10.128.0.1"),
        prefix: 32,
        gateway: ip("0.0.0.0"),
    };
    let m = add_route(1, 3, &l, &on_link, 101);
    assert_eq!(m[HEADER + 1], 32);
    assert_eq!(m[HEADER + 6], RT_SCOPE_LINK);
    let a = request_attrs(&m, 12);
    assert_eq!(a[0], (RTA_DST, ip("10.128.0.1").octets().to_vec()));
    assert!(a.iter().all(|(t, _)| *t != RTA_GATEWAY));
    let d = del_route(2, 3, &default, 100);
    assert_eq!(header(&d), (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, 2));
    assert!(request_attrs(&d, 12).iter().all(|(t, _)| *t != RTA_PREFSRC));
}

#[test]
fn link_requests_name_only_their_nic() {
    let m = link_up(1, 7);
    assert_eq!(header(&m), (RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, 1));
    assert_eq!(
        u32::from_ne_bytes(m[HEADER + 4..HEADER + 8].try_into().unwrap()),
        7
    );
    assert_eq!(
        u32::from_ne_bytes(m[HEADER + 8..HEADER + 12].try_into().unwrap()),
        IFF_UP
    );
    assert_eq!(
        u32::from_ne_bytes(m[HEADER + 12..HEADER + 16].try_into().unwrap()),
        IFF_UP
    );
    let m = set_mtu(1, 7, 1460);
    assert_eq!(
        request_attrs(&m, 16),
        vec![(IFLA_MTU, 1460u32.to_ne_bytes().to_vec())]
    );
    let d = get_links(5);
    assert_eq!(header(&d), (RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 5));
}

#[test]
fn a_new_lease_is_its_address_mtu_then_routes_on_the_link_first() {
    let mut l = lease();
    l.routes.insert(
        0,
        Route {
            dest: ip("10.128.0.1"),
            prefix: 32,
            gateway: ip("0.0.0.0"),
        },
    );
    assert_eq!(
        plan(None, &l),
        vec![
            Step::AddAddress,
            Step::Mtu(1500),
            Step::AddRoute(l.routes[0]),
            Step::AddRoute(l.routes[1]),
        ]
    );
}

#[test]
fn a_renewal_refreshes_the_address_and_drops_only_routes_that_went() {
    let old = lease();
    let mut new = old.clone();
    assert_eq!(
        plan(Some(&old), &new),
        vec![Step::AddAddress, Step::AddRoute(old.routes[0])]
    );
    new.routes.clear();
    new.mtu = Some(9000);
    assert_eq!(
        plan(Some(&old), &new),
        vec![
            Step::DelRoute(old.routes[0]),
            Step::AddAddress,
            Step::Mtu(9000)
        ]
    );
}

#[test]
fn a_new_address_takes_the_old_one_and_its_routes_away_first() {
    let old = lease();
    let mut new = old.clone();
    new.address = ip("10.0.2.16");
    assert_eq!(
        plan(Some(&old), &new),
        vec![
            Step::DelRoute(old.routes[0]),
            Step::DelAddress(old.clone()),
            Step::AddAddress,
            Step::AddRoute(new.routes[0]),
        ]
    );
    assert_eq!(
        plan_removal(&old),
        vec![Step::DelRoute(old.routes[0]), Step::DelAddress(old.clone())]
    );
}

/// A `RTM_NEWLINK` as the kernel writes it.
fn newlink(kind: u16, index: u32, flags: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&0u16.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&ARPHRD_ETHER.to_ne_bytes());
    m.extend_from_slice(&index.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    for (t, v) in attrs {
        m.extend_from_slice(&((4 + v.len()) as u16).to_ne_bytes());
        m.extend_from_slice(&t.to_ne_bytes());
        m.extend_from_slice(v);
        while !m.len().is_multiple_of(4) {
            m.push(0);
        }
    }
    let len = m.len() as u32;
    m[..4].copy_from_slice(&len.to_ne_bytes());
    m
}

#[test]
fn links_read_from_what_the_kernel_sends() {
    let mac = [0x52, 0x54, 0, 1, 2, 3];
    let mut b = newlink(
        RTM_NEWLINK,
        2,
        IFF_UP | IFF_LOWER_UP,
        &[
            (IFLA_IFNAME, b"enp1s0\0"),
            (IFLA_ADDRESS, &mac),
            (IFLA_MTU, &1500u32.to_ne_bytes()),
            (IFLA_PARENT_DEV_NAME, b"0000:01:00.0\0"),
            (IFLA_MASTER, &3u32.to_ne_bytes()),
        ],
    );
    b.extend(newlink(
        RTM_NEWLINK,
        3,
        0,
        &[(IFLA_IFNAME, b"br0\0"), (IFLA_LINKINFO | 0x8000, &[0; 8])],
    ));
    b.extend(newlink(RTM_DELLINK, 3, 0, &[]));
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
    let Reply::Link(nic) = &replies[0] else {
        panic!("{replies:?}")
    };
    assert_eq!(
        *nic,
        Link {
            index: 2,
            kind: ARPHRD_ETHER,
            flags: IFF_UP | IFF_LOWER_UP,
            name: "enp1s0".into(),
            mac: Some(mac),
            mtu: Some(1500),
            has_parent: true,
            has_kind: false,
            master: Some(3),
        }
    );
    let Reply::Link(br) = &replies[1] else {
        panic!("{replies:?}")
    };
    assert!(br.has_kind && !br.has_parent && br.mac.is_none() && br.master.is_none());
    assert_eq!(replies[2], Reply::LinkGone(3));
    assert_eq!(replies[3], Reply::Ack { seq: 5, error: -17 });
    assert_eq!(replies[4], Reply::Done);
}

#[test]
fn property_garbage_from_the_socket_never_panics() {
    let mut rng = crate::testutil::Rng(99);
    let good = newlink(RTM_NEWLINK, 2, 0, &[(IFLA_IFNAME, b"eth0\0")]);
    for _ in 0..20_000 {
        let mut b = good.clone();
        let n = rng.below(4);
        for _ in 0..=n {
            let at = rng.below(b.len());
            b[at] = rng.u64() as u8;
        }
        let cut = rng.below(b.len() + 1);
        let _ = parse(&b[..cut]);
        let n = rng.below(200);
        let _ = parse(&rng.bytes(n));
    }
}
