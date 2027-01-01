use serde_json::json;

use super::*;

fn office() -> Value {
    json!({
        "kind": "private",
        "subnet": "10.20.0.0/24",
        "pool": ["10.20.0.10", "10.20.0.250"],
        "gateway": "10.20.0.1",
        "dns": ["10.20.0.2"],
        "vlan": 30,
    })
}

#[test]
fn a_body_reads_as_the_controller_takes_it() {
    let (kind, ask) = create(&office()).unwrap();
    assert_eq!(kind, Kind::Private);
    assert_eq!(
        ask,
        NetworkAsk {
            subnet: Ipv4Addr::new(10, 20, 0, 0),
            prefix: 24,
            pool: (Ipv4Addr::new(10, 20, 0, 10), Ipv4Addr::new(10, 20, 0, 250)),
            gateway: Some(Ipv4Addr::new(10, 20, 0, 1)),
            dns: vec![Ipv4Addr::new(10, 20, 0, 2)],
            vlan: Some(30),
        }
    );
    let least = json!({"kind": "lan", "subnet": "192.168.1.0/24",
        "pool": ["192.168.1.200", "192.168.1.220"]});
    let (kind, ask) = create(&least).unwrap();
    assert_eq!((kind, ask.gateway, ask.vlan), (Kind::Lan, None, None));
    let mut whole = office();
    whole.as_object_mut().unwrap().remove("kind");
    assert_eq!(change(&whole).unwrap().prefix, 24);
}

#[test]
fn what_is_wrong_with_a_body_by_itself_is_refused() {
    use NetworkError::*;
    let network = |e| Some(BodyError::Network(e));
    let cases = [
        ("/kind", json!("public"), None),
        ("/subnet", json!("10.20.0.0"), None),
        ("/subnet", json!("10.20.0.0/+24"), None),
        ("/subnet", json!("10.20.0.0/33"), network(Subnet)),
        ("/subnet", json!("10.20.0.1/24"), network(Subnet)),
        ("/pool", json!("10.20.0.10"), None),
        ("/pool", json!(["10.20.0.10"]), None),
        ("/pool", json!(["10.20.0.9", "10.20.0.9"]), network(Pool)),
        (
            "/pool",
            json!(["10.20.1.9", "10.20.1.20"]),
            network(Address),
        ),
        ("/gateway", json!(1), None),
        ("/gateway", json!("10.20.0.20"), network(Pool)),
        ("/dns", json!("10.20.0.2"), None),
        ("/dns", json!(vec!["10.20.0.2"; 4]), network(Dns)),
        ("/vlan", json!(0), network(Vlan)),
        ("/vlan", json!(4095), network(Vlan)),
        ("/vlan", json!(4096), network(Vlan)),
        ("/vlan", json!(70_000), network(Vlan)),
        ("/vlan", json!("30"), network(Vlan)),
    ];
    for (at, value, expected) in cases {
        let mut body = office();
        *body.pointer_mut(at).unwrap() = value.clone();
        let refused = create(&body).unwrap_err();
        match expected {
            Some(expected) => assert_eq!(refused, expected, "{at} {value}"),
            None => assert!(matches!(refused, BodyError::Shape(_)), "{at} {value}"),
        }
        assert!(!refused.to_string().is_empty());
    }
    let mut more = office();
    more["mtu"] = json!(9000);
    assert!(matches!(create(&more), Err(BodyError::Shape(_))));
    // A change keeps the kind, so it names none.
    assert!(matches!(change(&office()), Err(BodyError::Shape(_))));
    let mut lan = office();
    lan["kind"] = json!("lan");
    assert_eq!(create(&lan), Err(BodyError::LanVlan));
}

#[test]
fn undo_metadata_is_validated_on_create_and_change() {
    let mut created = office();
    created["undo"] = json!({"to": 4711});
    let (kind, ask) = create(&created).unwrap();
    assert_eq!(kind, Kind::Private);
    assert_eq!(ask.vlan, Some(30));
    assert_eq!(
        undo_meta(&created).unwrap(),
        Some(UndoMeta {
            to: Some(4711),
            time: None,
        })
    );

    let mut changed = office();
    changed.as_object_mut().unwrap().remove("kind");
    changed["undo"] = json!({"to": 42, "time": "2026-12-26T14:00:00Z"});
    assert_eq!(change(&changed).unwrap().prefix, 24);
    assert_eq!(
        undo_meta(&changed).unwrap(),
        Some(UndoMeta {
            to: Some(42),
            time: Some("2026-12-26T14:00:00Z".to_owned()),
        })
    );

    // Time-only undo metadata is accepted when reverting to a timestamp.
    changed["undo"] = json!({"time": "2026-12-26T14:00:00Z"});
    assert!(change(&changed).is_ok());

    // Invalid undo shapes are refused strictly.
    for bad in [
        json!(4711),
        json!({}),
        json!({"to": -1}),
        json!({"to": "4711"}),
        json!({"to": 4711, "extra": true}),
        json!({"time": ""}),
        json!({"time": "bad\nline"}),
        json!({"time": "a".repeat(65)}),
    ] {
        let mut c = office();
        c["undo"] = bad.clone();
        assert!(matches!(create(&c), Err(BodyError::Shape(_))), "{bad}");
        c.as_object_mut().unwrap().remove("kind");
        assert!(matches!(change(&c), Err(BodyError::Shape(_))), "{bad}");
    }
    // network/copy@1 does not carry undo metadata.
    assert!(copy(&json!({"of": "office", "copy": "try", "undo": {"to": 1}})).is_err());
}
