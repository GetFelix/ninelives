use super::*;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

#[test]
fn a_hosts_vms() {
    assert_eq!(
        host_vms(br#"{"format":1,"vms":["web","db","web"]}"#),
        Ok(vec!["db".into(), "web".into()])
    );
    assert_eq!(host_vms(br#"{"format":1,"vms":[]}"#), Ok(vec![]));
    for bad in [
        &br#"{"format":2,"vms":[]}"#[..],
        br#"{"format":1,"vms":["a/b"]}"#,
        br#"{"format":1,"vms":["a.b"]}"#,
        br#"{"format":1,"vms":["-a"]}"#,
        br#"{"format":1,"vms":[""]}"#,
        br#"{"format":1}"#,
    ] {
        assert!(host_vms(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn a_vms_nics() {
    let e = br#"{"format":1,"power":"on","spec":{"vcpus":1,"memory_mib":512,"disks":[],"nics":[{"network":"prod","mac":"02:4e:00:00:00:01"},{"network":"lab","mac":"02:4e:00:00:00:02"}]}}"#;
    assert_eq!(nics(e), Ok(2));
    assert_eq!(
        nics(br#"{"format":1,"power":"on","spec":{"vcpus":1}}"#),
        Ok(0)
    );
    assert!(nics(br#"{"format":2,"spec":{}}"#).is_err());
    assert!(nics(b"not json").is_err());
    let many = format!(
        r#"{{"format":1,"spec":{{"nics":[{}]}}}}"#,
        vec!["{}"; MAX_NICS + 1].join(",")
    );
    assert!(nics(many.as_bytes()).is_err());
}

#[test]
fn lease_records() {
    let l =
        br#"{"format": 1, "network": "prod", "mac": "02:4e:00:00:00:01", "address": "10.20.0.40",
 "cause": {"stream": "wl.vm-placement.out", "offset": 8812}}"#;
    assert_eq!(
        lease(l),
        Ok(LeaseRecord::Leased {
            network: "prod".into(),
            mac: [2, 0x4e, 0, 0, 0, 1],
            address: ip("10.20.0.40")
        })
    );
    let refused = br#"{"format":1,"network":"prod","refused":{"word":"taken","reason":"card 0 of db-1 has the address"},"cause":{"stream":"s","offset":1}}"#;
    assert_eq!(lease(refused), Ok(LeaseRecord::None));
    assert_eq!(lease(b""), Ok(LeaseRecord::None));
    for bad in [
        &br#"{"format":2,"network":"p","mac":"02:4e:00:00:00:01","address":"10.0.0.1"}"#[..],
        br#"{"format":1,"network":"p","mac":"02:4e:00:00:00","address":"10.0.0.1"}"#,
        br#"{"format":1,"network":"p","mac":"02:4e:00:00:00:01"}"#,
        br#"{"format":1,"network":"p","mac":"02:4e:00:00:00:01","address":"10.0.0.1","refused":{}}"#,
        br#"{"format":1}"#,
        b"[]",
    ] {
        assert!(lease(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn network_records() {
    let n = br#"{"format":1,"kind":"private","vlan":20,"subnet":"10.20.0.0/24","gateway":"10.20.0.1","dns":["10.20.0.2"],"pool":["10.20.0.10","10.20.0.249"],"responder":"10.20.0.250","cause":{"stream":"wl.admission.out","offset":8790}}"#;
    assert_eq!(
        network(n),
        Ok(Some(NetworkRecord {
            vlan: 20,
            prefix: 24,
            gateway: Some(ip("10.20.0.1")),
            dns: vec![ip("10.20.0.2")],
            responder: ip("10.20.0.250"),
        }))
    );
    let no_gw = br#"{"format":1,"kind":"private","vlan":21,"subnet":"10.21.0.0/16","gateway":null,"dns":[],"pool":["10.21.0.10","10.21.0.20"],"responder":"10.21.255.254","cause":{}}"#;
    assert_eq!(network(no_gw).unwrap().unwrap().gateway, None);
    assert_eq!(network(b" "), Ok(None));
    for bad in [
        &br#"{"format":1,"vlan":20,"subnet":"10.20.0.0","responder":"10.20.0.250"}"#[..],
        br#"{"format":1,"vlan":20,"subnet":"10.20.0.0/31","responder":"10.20.0.250"}"#,
        br#"{"format":1,"vlan":70000,"subnet":"10.20.0.0/24","responder":"10.20.0.250"}"#,
        br#"{"format":3,"vlan":20,"subnet":"10.20.0.0/24","responder":"10.20.0.250"}"#,
    ] {
        assert!(network(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

fn leased(network: &str, last: u8, address: &str) -> LeaseRecord {
    LeaseRecord::Leased {
        network: network.into(),
        mac: [2, 0x4e, 0, 0, 0, last],
        address: ip(address),
    }
}

fn net(vlan: u16, responder: &str) -> NetworkRecord {
    NetworkRecord {
        vlan,
        prefix: 24,
        gateway: None,
        dns: vec![],
        responder: ip(responder),
    }
}

#[test]
fn leases_go_to_their_networks_vlans() {
    let leases = BTreeMap::from([
        ("db/0".to_owned(), leased("prod", 1, "10.20.0.40")),
        ("db/1".to_owned(), leased("lab", 2, "10.30.0.40")),
        ("web/0".to_owned(), leased("prod", 3, "10.20.0.41")),
        ("web/1".to_owned(), LeaseRecord::None),
        ("cache/0".to_owned(), leased("gone", 4, "10.40.0.4")),
    ]);
    let networks = BTreeMap::from([
        ("prod".to_owned(), net(20, "10.20.0.250")),
        ("lab".to_owned(), net(30, "10.30.0.250")),
    ]);
    let w = assemble(&leases, &networks);
    assert_eq!(w.vlans.keys().copied().collect::<Vec<_>>(), [20, 30]);
    let prod = &w.vlans[&20];
    assert_eq!(prod.responder, ip("10.20.0.250"));
    assert_eq!(
        prod.leases.iter().map(|l| l.address).collect::<Vec<_>>(),
        [ip("10.20.0.40"), ip("10.20.0.41")]
    );
    assert_eq!(w.vlans[&30].leases.len(), 1);
    assert_eq!(w.left_out.len(), 1);
    assert!(w.left_out[0].starts_with("cache/0"), "{:?}", w.left_out);
}

#[test]
fn one_vlan_one_network_and_one_mac_per_vlan() {
    let leases = BTreeMap::from([
        ("a/0".to_owned(), leased("prod", 1, "10.20.0.40")),
        ("b/0".to_owned(), leased("other", 2, "10.21.0.40")),
        ("c/0".to_owned(), leased("prod", 1, "10.20.0.41")),
        (
            "d/0".to_owned(),
            LeaseRecord::Leased {
                network: "prod".into(),
                mac: [3, 0, 0, 0, 0, 1],
                address: ip("10.20.0.42"),
            },
        ),
    ]);
    let networks = BTreeMap::from([
        ("prod".to_owned(), net(20, "10.20.0.250")),
        ("other".to_owned(), net(20, "10.21.0.250")),
    ]);
    let w = assemble(&leases, &networks);
    assert_eq!(w.vlans[&20].leases.len(), 1);
    assert_eq!(w.left_out.len(), 3, "{:?}", w.left_out);
}
