#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;

use super::*;

fn mac() -> Mac {
    Mac::new([0x02, 0x4e, 0x00, 0x00, 0x00, 0x01]).unwrap()
}

fn ingress_tcp(src: Ipv4Addr, port: u16) -> Packet {
    Packet {
        direction: Direction::Ingress,
        src_mac: [0x02, 0x4e, 0x00, 0x00, 0x00, 0x99],
        src_ip: src,
        dst_ip: Ipv4Addr::new(10, 20, 0, 10),
        protocol: Protocol::Tcp,
        dst_port: Some(port),
        established: false,
    }
}

fn egress_tcp(src_mac: [u8; 6], dst: Ipv4Addr, port: u16) -> Packet {
    Packet {
        direction: Direction::Egress,
        src_mac,
        src_ip: Ipv4Addr::new(10, 20, 0, 10),
        dst_ip: dst,
        protocol: Protocol::Tcp,
        dst_port: Some(port),
        established: false,
    }
}

#[test]
fn deterministic_nftables_ruleset_blocks_disallowed_and_allows_permitted_traffic() {
    let fw = NicFirewall {
        security_groups: vec!["web".to_owned()],
        rules: vec![
            FirewallRule {
                direction: Direction::Ingress,
                action: Action::Drop,
                protocol: Protocol::Tcp,
                ports: Some(PortRange::new(80, 80).unwrap()),
                cidr: Some(CidrV4::new(Ipv4Addr::new(10, 99, 0, 5), 32).unwrap()),
                comment: Some("block noisy client".to_owned()),
            },
            FirewallRule {
                direction: Direction::Egress,
                action: Action::Drop,
                protocol: Protocol::Tcp,
                ports: Some(PortRange::new(25, 25).unwrap()),
                cidr: None,
                comment: Some("block smtp".to_owned()),
            },
        ],
    };

    let script = render_tap_ruleset("nlv120_100", mac(), &fw).unwrap();
    // Deterministic output on repeated calls.
    assert_eq!(
        script,
        render_tap_ruleset("nlv120_100", mac(), &fw).unwrap()
    );

    // Table, verdict maps, anti-spoof, explicit rules before security group rules, and default policies.
    assert!(script.contains("add table bridge nl_vm_fw\n"));
    assert!(script.contains("add rule bridge nl_vm_fw forward_in oifname vmap @in_ports\n"));
    assert!(script.contains("add rule bridge nl_vm_fw forward_out iifname vmap @out_ports\n"));
    assert!(script.contains(
        "add rule bridge nl_vm_fw out_nlv120_100 ether saddr != 02:4e:00:00:00:01 drop comment \"anti-spoof\"\n"
    ));
    assert!(script.contains(
        "add rule bridge nl_vm_fw in_nlv120_100 ip saddr 10.99.0.5/32 tcp dport 80 drop comment \"block noisy client\"\n"
    ));
    assert!(script.contains(
        "add rule bridge nl_vm_fw in_nlv120_100 ip saddr 0.0.0.0/0 tcp dport 80 accept comment \"sg:web http\"\n"
    ));
    assert!(script.contains(
        "add rule bridge nl_vm_fw in_nlv120_100 ip saddr 0.0.0.0/0 tcp dport 443 accept comment \"sg:web https\"\n"
    ));
    assert!(script.contains(
        "add rule bridge nl_vm_fw in_nlv120_100 drop comment \"default-deny-ingress\"\n"
    ));
    assert!(script.contains(
        "add rule bridge nl_vm_fw out_nlv120_100 tcp dport 25 drop comment \"block smtp\"\n"
    ));
    assert!(script.contains(
        "add rule bridge nl_vm_fw out_nlv120_100 accept comment \"default-allow-egress\"\n"
    ));
    assert!(script.contains(
        "add element bridge nl_vm_fw in_ports { \"nlv120_100\" : jump in_nlv120_100 }\n"
    ));
    assert!(script.contains(
        "add element bridge nl_vm_fw out_ports { \"nlv120_100\" : jump out_nlv120_100 }\n"
    ));
    // Explicit rule must appear BEFORE the expanded `sg:web` allow rule.
    let drop_pos = script.find("block noisy client").unwrap();
    let allow_pos = script.find("sg:web http").unwrap();
    assert!(drop_pos < allow_pos);

    // Packet-level evaluation matches generated nftables semantics:
    // 1. Blocked client on port 80 is dropped.
    assert_eq!(
        evaluate(&fw, mac(), &ingress_tcp(Ipv4Addr::new(10, 99, 0, 5), 80)),
        Action::Drop
    );
    // 2. Other client on port 80 and 443 is allowed.
    assert_eq!(
        evaluate(&fw, mac(), &ingress_tcp(Ipv4Addr::new(10, 20, 0, 9), 80)),
        Action::Allow
    );
    assert_eq!(
        evaluate(&fw, mac(), &ingress_tcp(Ipv4Addr::new(10, 99, 0, 5), 443)),
        Action::Allow
    );
    // 3. Unlisted ingress port (22) hits default-deny-ingress and is dropped.
    assert_eq!(
        evaluate(&fw, mac(), &ingress_tcp(Ipv4Addr::new(10, 20, 0, 9), 22)),
        Action::Drop
    );
    // 4. Egress SMTP (25) is dropped, HTTPS (443) is allowed.
    assert_eq!(
        evaluate(
            &fw,
            mac(),
            &egress_tcp(mac().bytes(), Ipv4Addr::new(1, 1, 1, 1), 25)
        ),
        Action::Drop
    );
    assert_eq!(
        evaluate(
            &fw,
            mac(),
            &egress_tcp(mac().bytes(), Ipv4Addr::new(1, 1, 1, 1), 443)
        ),
        Action::Allow
    );
    // 5. Spoofed source MAC on egress is ALWAYS dropped by anti-spoofing.
    assert_eq!(
        evaluate(
            &fw,
            mac(),
            &egress_tcp(
                [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
                Ipv4Addr::new(1, 1, 1, 1),
                443
            )
        ),
        Action::Drop
    );
}

#[test]
fn isolated_security_group_drops_all_ingress_and_egress() {
    let fw = NicFirewall {
        security_groups: vec!["isolated".to_owned()],
        rules: Vec::new(),
    };
    let script = render_tap_ruleset("nlv10_1", mac(), &fw).unwrap();
    assert!(script.contains("drop comment \"sg:isolated ingress\""));
    assert!(script.contains("drop comment \"sg:isolated egress\""));

    assert_eq!(
        evaluate(&fw, mac(), &ingress_tcp(Ipv4Addr::new(10, 0, 0, 1), 80)),
        Action::Drop
    );
    assert_eq!(
        evaluate(
            &fw,
            mac(),
            &egress_tcp(mac().bytes(), Ipv4Addr::new(10, 0, 0, 1), 443)
        ),
        Action::Drop
    );
}

#[test]
fn port_ranges_udp_and_icmp_render_cleanly() {
    let fw = NicFirewall {
        security_groups: Vec::new(),
        rules: vec![
            FirewallRule {
                direction: Direction::Ingress,
                action: Action::Allow,
                protocol: Protocol::Udp,
                ports: Some(PortRange::new(8000, 8080).unwrap()),
                cidr: Some(CidrV4::new(Ipv4Addr::new(10, 10, 0, 0), 16).unwrap()),
                comment: None,
            },
            FirewallRule {
                direction: Direction::Ingress,
                action: Action::Allow,
                protocol: Protocol::Icmp,
                ports: None,
                cidr: None,
                comment: Some("ping".to_owned()),
            },
        ],
    };
    let script = render_tap_ruleset("nlt000000000001", mac(), &fw).unwrap();
    assert!(script.contains("ip saddr 10.10.0.0/16 udp dport 8000-8080 accept\n"));
    assert!(script.contains("ip protocol icmp accept comment \"ping\"\n"));

    let udp_ok = Packet {
        direction: Direction::Ingress,
        src_mac: [0x02, 0x4e, 0, 0, 0, 2],
        src_ip: Ipv4Addr::new(10, 10, 5, 1),
        dst_ip: Ipv4Addr::new(10, 10, 0, 10),
        protocol: Protocol::Udp,
        dst_port: Some(8042),
        established: false,
    };
    let udp_outside_cidr = Packet {
        src_ip: Ipv4Addr::new(10, 11, 5, 1),
        ..udp_ok
    };
    let udp_outside_port = Packet {
        dst_port: Some(8081),
        ..udp_ok
    };
    assert_eq!(evaluate(&fw, mac(), &udp_ok), Action::Allow);
    assert_eq!(evaluate(&fw, mac(), &udp_outside_cidr), Action::Drop);
    assert_eq!(evaluate(&fw, mac(), &udp_outside_port), Action::Drop);
}

#[test]
fn cleanup_ruleset_deletes_verdict_map_entries_and_chains() {
    let cleanup = render_cleanup_ruleset("nlv120_100").unwrap();
    assert_eq!(
        cleanup,
        concat!(
            "delete element bridge nl_vm_fw in_ports { \"nlv120_100\" : jump in_nlv120_100 }\n",
            "delete element bridge nl_vm_fw out_ports { \"nlv120_100\" : jump out_nlv120_100 }\n",
            "flush chain bridge nl_vm_fw in_nlv120_100\n",
            "delete chain bridge nl_vm_fw in_nlv120_100\n",
            "flush chain bridge nl_vm_fw out_nlv120_100\n",
            "delete chain bridge nl_vm_fw out_nlv120_100\n",
        )
    );
    assert_eq!(
        render_cleanup_ruleset("bad;tap"),
        Err(FirewallError::TapName)
    );
}
