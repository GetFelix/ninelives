use std::net::Ipv4Addr;

use super::*;

#[test]
fn parses_and_validates_ports_and_cidrs() {
    assert_eq!(
        PortRange::parse("443"),
        Ok(PortRange {
            start: 443,
            end: 443
        })
    );
    assert_eq!(
        PortRange::parse("8000-8080"),
        Ok(PortRange {
            start: 8000,
            end: 8080
        })
    );
    assert_eq!(PortRange::parse("0"), Err(FirewallError::Ports));
    assert_eq!(PortRange::parse("8080-8000"), Err(FirewallError::Ports));
    assert_eq!(PortRange::parse("abc"), Err(FirewallError::Ports));

    let net = CidrV4::parse("10.20.0.0/16").unwrap();
    assert!(net.contains(Ipv4Addr::new(10, 20, 1, 5)));
    assert!(!net.contains(Ipv4Addr::new(10, 21, 0, 1)));
    assert_eq!(net.to_string(), "10.20.0.0/16");

    let host = CidrV4::parse("192.168.1.42/32").unwrap();
    assert!(host.contains(Ipv4Addr::new(192, 168, 1, 42)));
    assert!(!host.contains(Ipv4Addr::new(192, 168, 1, 43)));

    let all = CidrV4::parse("0.0.0.0/0").unwrap();
    assert!(all.contains(Ipv4Addr::new(1, 2, 3, 4)));

    assert_eq!(
        CidrV4::parse("10.20.0.5/24"),
        Err(FirewallError::CidrHostBits)
    );
    assert_eq!(CidrV4::parse("10.20.0.0/33"), Err(FirewallError::Cidr));
    assert_eq!(CidrV4::parse("10.20.0.0"), Err(FirewallError::Cidr));
}

#[test]
fn rejects_invalid_rules_and_limits() {
    let bad_proto_ports = FirewallRule {
        direction: FirewallDirection::Ingress,
        action: FirewallAction::Allow,
        protocol: FirewallProtocol::Icmp,
        ports: Some(PortRange { start: 80, end: 80 }),
        cidr: None,
        comment: None,
    };
    assert_eq!(
        bad_proto_ports.check(),
        Err(FirewallError::PortsWithoutTransport)
    );

    let bad_comment = FirewallRule {
        direction: FirewallDirection::Ingress,
        action: FirewallAction::Drop,
        protocol: FirewallProtocol::Any,
        ports: None,
        cidr: None,
        comment: Some("bad \"quote\"".to_owned()),
    };
    assert_eq!(bad_comment.check(), Err(FirewallError::Comment));

    let good_rule = FirewallRule {
        direction: FirewallDirection::Ingress,
        action: FirewallAction::Allow,
        protocol: FirewallProtocol::Tcp,
        ports: Some(PortRange { start: 22, end: 22 }),
        cidr: Some(CidrV4::parse("10.0.0.0/8").unwrap()),
        comment: Some("ssh from lan".to_owned()),
    };
    assert_eq!(good_rule.check(), Ok(()));

    let too_many_rules = vec![good_rule.clone(); MAX_FIREWALL_RULES + 1];
    assert_eq!(
        check_nic_firewall(&[], &too_many_rules),
        Err(FirewallError::TooManyRules)
    );

    let dup_sgs = vec!["web".to_owned(), "web".to_owned()];
    assert_eq!(
        check_nic_firewall(&dup_sgs, &[]),
        Err(FirewallError::DuplicateSecurityGroup)
    );

    let bad_sg = vec!["Web_1".to_owned()];
    assert_eq!(
        check_nic_firewall(&bad_sg, &[]),
        Err(FirewallError::SecurityGroupName)
    );

    let too_many_sgs: Vec<String> = (0..=MAX_SECURITY_GROUPS)
        .map(|i| format!("sg-{i}"))
        .collect();
    assert_eq!(
        check_nic_firewall(&too_many_sgs, &[]),
        Err(FirewallError::TooManySecurityGroups)
    );
}

#[test]
fn builtin_security_groups_expand_cleanly() {
    for sg in BUILTIN_SECURITY_GROUPS {
        let rules = expand_security_group(sg);
        assert!(!rules.is_empty(), "{sg} should expand to rules");
        assert_eq!(check_nic_firewall(&[(*sg).to_owned()], &rules), Ok(()));
    }
    assert!(expand_security_group("custom-app").is_empty());
}
