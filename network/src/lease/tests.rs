#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::testutil::{Rng, frame, ip, lease_options};
use crate::wire::{Kind, parse};

fn reply() -> Reply {
    parse(&frame(1, "10.0.2.15", &lease_options(5))).unwrap()
}

fn route(d: &str, p: u8, g: &str) -> Route {
    Route {
        dest: ip(d),
        prefix: p,
        gateway: ip(g),
    }
}

#[test]
fn a_plain_lease_is_its_address_a_default_route_mtu_and_dns() {
    let l = check(&reply()).unwrap();
    assert_eq!(l.address, ip("10.0.2.15"));
    assert_eq!(l.prefix, 24);
    assert_eq!(l.server, ip("10.0.2.2"));
    assert_eq!(l.routes, vec![route("0.0.0.0", 0, "10.0.2.1")]);
    assert_eq!(l.mtu, Some(1500));
    assert_eq!(l.dns, vec![ip("10.0.2.3"), ip("10.0.2.4")]);
    assert_eq!((l.lease_secs, l.t1, l.t2), (3600, 1800, 3150));
}

#[test]
fn addresses_no_host_holds_are_refused() {
    for a in [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "169.254.1.1",
        "224.0.0.1",
        "239.1.1.1",
        "240.0.0.1",
        "255.255.255.255",
        "10.0.2.0",   // the subnet's own address
        "10.0.2.255", // its broadcast
    ] {
        let mut r = reply();
        r.yiaddr = ip(a);
        assert_eq!(check(&r), Err(Reason::Address), "{a}");
    }
    // On a /31 or /32 both ends are hosts.
    let mut r = reply();
    r.prefix = Some(31);
    r.yiaddr = ip("10.0.2.0");
    r.router = Some(ip("10.0.2.1"));
    assert!(check(&r).is_ok());
}

#[test]
fn a_prefix_is_required_and_never_zero() {
    let mut r = reply();
    r.prefix = None;
    assert_eq!(check(&r), Err(Reason::Prefix));
    r.prefix = Some(0);
    assert_eq!(check(&r), Err(Reason::Prefix));
    r.prefix = Some(33);
    assert_eq!(check(&r), Err(Reason::Prefix));
}

#[test]
fn the_server_identifier_is_required_and_a_host() {
    let mut r = reply();
    r.server = None;
    assert_eq!(check(&r), Err(Reason::Server));
    for s in ["0.0.0.0", "127.0.0.1", "255.255.255.255", "224.0.0.9"] {
        r.server = Some(ip(s));
        assert_eq!(check(&r), Err(Reason::Server), "{s}");
    }
}

#[test]
fn option_3_gives_the_default_route_only_through_a_gateway_on_the_link() {
    let mut r = reply();
    for g in [
        "10.0.3.1",   // off the subnet
        "10.0.2.15",  // the lease's own address
        "10.0.2.0",   // the subnet's address
        "10.0.2.255", // its broadcast
        "127.0.0.1",
        "224.0.0.1",
    ] {
        r.router = Some(ip(g));
        assert_eq!(check(&r), Err(Reason::Gateway), "{g}");
    }
    r.router = None;
    assert_eq!(check(&r).unwrap().routes, vec![]);
}

#[test]
fn option_121_replaces_option_3_and_a_slash_32_reaches_its_gateway_by_a_route_on_the_link() {
    // As clouds that hand out a /32 write it.
    let mut r = reply();
    r.yiaddr = ip("10.128.0.5");
    r.prefix = Some(32);
    r.router = Some(ip("192.0.2.1")); // ignored once 121 is there
    r.routes = vec![
        route("0.0.0.0", 0, "10.128.0.1"),
        route("10.128.0.1", 32, "0.0.0.0"),
    ];
    let l = check(&r).unwrap();
    // On-link routes come first, so the gateway is reachable when the
    // default route is added.
    assert_eq!(
        l.routes,
        vec![
            route("10.128.0.1", 32, "0.0.0.0"),
            route("0.0.0.0", 0, "10.128.0.1"),
        ]
    );
    // Without the route on the link the gateway is off it.
    r.routes = vec![route("0.0.0.0", 0, "10.128.0.1")];
    assert_eq!(check(&r), Err(Reason::Gateway));
}

#[test]
fn classless_routes_are_held_to_the_bounds() {
    let cases = [
        (vec![route("10.1.0.1", 16, "10.0.2.1")], Reason::Route), // host bits
        (vec![route("127.0.0.0", 8, "10.0.2.1")], Reason::Route),
        (vec![route("224.0.0.0", 4, "10.0.2.1")], Reason::Route),
        (vec![route("240.0.0.0", 4, "10.0.2.1")], Reason::Route),
        (vec![route("0.0.0.0", 0, "0.0.0.0")], Reason::Route), // everything on the link
        (vec![route("10.0.0.0", 7, "0.0.0.0")], Reason::Route),
        (
            vec![
                route("192.168.0.0", 16, "10.0.2.1"),
                route("192.168.0.0", 16, "10.0.2.9"),
            ],
            Reason::Route,
        ),
        (
            vec![route("192.168.0.0", 16, "192.168.0.1")],
            Reason::Gateway,
        ),
        (vec![route("192.168.0.0", 16, "10.0.2.15")], Reason::Gateway),
    ];
    for (routes, want) in cases {
        let mut r = reply();
        r.routes = routes.clone();
        assert_eq!(check(&r), Err(want), "{routes:?}");
    }
    let mut r = reply();
    r.routes = (0..17u8)
        .map(|i| route(&format!("{}.0.0.0", i + 1), 8, "10.0.2.1"))
        .collect();
    assert_eq!(check(&r), Err(Reason::Route));
    r.routes.pop();
    assert_eq!(check(&r).unwrap().routes.len(), 16);
}

#[test]
fn an_mtu_outside_576_to_9001_is_dropped_not_refused() {
    for (given, kept) in [
        (575, None),
        (576, Some(576)),
        (9001, Some(9001)),
        (9002, None),
        (0, None),
    ] {
        let mut r = reply();
        r.mtu = Some(given);
        assert_eq!(check(&r).unwrap().mtu, kept, "{given}");
    }
}

#[test]
fn dns_servers_must_be_hosts() {
    for d in ["0.0.0.0", "127.0.0.53", "255.255.255.255", "224.0.0.251"] {
        let mut r = reply();
        r.dns = vec![ip("10.0.2.3"), ip(d)];
        assert_eq!(check(&r), Err(Reason::Dns), "{d}");
    }
    let mut r = reply();
    r.dns = vec![ip("10.0.2.3"); 4];
    assert_eq!(check(&r), Err(Reason::Dns));
}

#[test]
fn lease_times_are_bounded() {
    let mut r = reply();
    r.lease_secs = None;
    assert_eq!(check(&r), Err(Reason::LeaseTime));
    for short in [0, 1, 59] {
        r.lease_secs = Some(short);
        assert_eq!(check(&r), Err(Reason::LeaseTime), "{short}");
    }
    r.lease_secs = Some(60);
    assert_eq!(check(&r).unwrap().lease_secs, 60);
    r.lease_secs = Some(u32::MAX); // infinite
    let l = check(&r).unwrap();
    assert_eq!(
        (l.lease_secs, l.t1, l.t2),
        (MAX_LEASE_SECS, MAX_LEASE_SECS / 2, MAX_LEASE_SECS / 8 * 7)
    );
    // T1 and T2 are used only when 30 s <= T1 < T2 < lease.
    r.lease_secs = Some(1000);
    for (t1, t2, want) in [
        (Some(100), Some(900), (100, 900)),
        (Some(900), Some(100), (500, 875)),
        (Some(0), Some(100), (500, 875)),
        (Some(1), Some(2), (500, 875)),
        (Some(29), Some(900), (500, 875)),
        (Some(30), Some(31), (30, 31)),
        (Some(100), Some(1000), (500, 875)),
        (Some(100), None, (500, 875)),
        (None, Some(900), (500, 875)),
        (Some(500), Some(500), (500, 875)),
    ] {
        r.t1 = t1;
        r.t2 = t2;
        let l = check(&r).unwrap();
        assert_eq!((l.t1, l.t2), want, "{t1:?} {t2:?}");
    }
}

#[test]
fn within_reads_prefixes_of_every_length() {
    assert!(within(ip("10.0.2.15"), ip("10.0.2.0"), 24));
    assert!(!within(ip("10.0.3.15"), ip("10.0.2.0"), 24));
    assert!(within(ip("1.2.3.4"), ip("0.0.0.0"), 0));
    assert!(within(ip("10.0.2.15"), ip("10.0.2.15"), 32));
    assert!(!within(ip("10.0.2.16"), ip("10.0.2.15"), 32));
}

/// Whatever a reply says, a lease that passes holds every bound: the
/// property N3 rests on.
#[test]
fn property_every_lease_that_passes_holds_every_bound() {
    let mut rng = Rng(0x0dd_ba11);
    let mut passed = 0;
    let pick = |rng: &mut Rng| -> Ipv4Addr {
        match rng.below(4) {
            0 => Ipv4Addr::from(rng.u64() as u32),
            1 => Ipv4Addr::new(10, 0, 2, rng.u64() as u8),
            2 => Ipv4Addr::new(10, 128, 0, rng.u64() as u8),
            _ => Ipv4Addr::UNSPECIFIED,
        }
    };
    for _ in 0..100_000 {
        let n = rng.below(4);
        let routes = (0..n)
            .map(|_| {
                let prefix = [0u8, 8, 16, 24, 32, rng.below(33) as u8][rng.below(6)];
                let host_bits = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
                let dest = u32::from(pick(&mut rng)) & !host_bits;
                Route {
                    dest: Ipv4Addr::from(dest),
                    prefix,
                    gateway: pick(&mut rng),
                }
            })
            .collect();
        let r = Reply {
            kind: Kind::Ack,
            xid: 1,
            chaddr: [0; 6],
            eth_src: [0; 6],
            yiaddr: pick(&mut rng),
            server: Some(pick(&mut rng)),
            lease_secs: Some([0, 59, 60, 3600, u32::MAX][rng.below(5)]),
            t1: Some(rng.u64() as u32 % 4000),
            t2: Some(rng.u64() as u32 % 4000),
            prefix: Some([8u8, 24, 31, 32, rng.below(40) as u8][rng.below(5)]),
            router: Some(pick(&mut rng)),
            routes,
            mtu: Some(rng.u64() as u16),
            dns: (0..rng.below(4)).map(|_| pick(&mut rng)).collect(),
        };
        let Ok(l) = check(&r) else { continue };
        passed += 1;
        assert!((1..=32).contains(&l.prefix));
        assert!(host(l.address));
        assert!(l.routes.len() <= MAX_ROUTES);
        assert!(l.dns.len() <= MAX_DNS);
        assert!(l.mtu.is_none_or(|m| MTU_RANGE.contains(&m)));
        assert!(MIN_LEASE_SECS <= l.lease_secs && l.lease_secs <= MAX_LEASE_SECS);
        assert!(MIN_T1_SECS <= l.t1 && l.t1 < l.t2 && l.t2 < l.lease_secs);
        let mut seen_gateway_route = false;
        for route in &l.routes {
            if route.gateway.is_unspecified() {
                assert!(!seen_gateway_route, "on-link routes come first");
                assert!(route.prefix >= 8);
            } else {
                seen_gateway_route = true;
                let g = route.gateway;
                assert_ne!(g, l.address);
                assert!(
                    within(g, l.address, l.prefix)
                        || l.routes
                            .iter()
                            .any(|o| o.gateway.is_unspecified() && within(g, o.dest, o.prefix)),
                    "{route:?} off the link of {l:?}"
                );
            }
        }
    }
    assert!(passed > 100, "{passed}");
}
