use super::*;

#[test]
fn every_kind_belongs_to_exactly_the_service_that_lists_it() {
    for kind in Kind::ALL {
        let holders: Vec<Service> = Service::ALL
            .into_iter()
            .filter(|s| s.kinds().contains(&kind))
            .collect();
        assert_eq!(holders, vec![Service::of(kind)], "{kind:?}");
    }
}

#[test]
fn each_services_kinds_are_in_wire_order() {
    for s in Service::ALL {
        let wire: Vec<u8> = s.kinds().iter().map(|k| k.wire()).collect();
        assert!(wire.windows(2).all(|w| w[0] < w[1]), "{s:?}");
    }
}

#[test]
fn the_service_names_are_the_credential_directories() {
    // join.md, "Certificates per role": credentials/felixd/, credentials/broker/,
    // credentials/control-plane/, credentials/storage-replicated/ and one for
    // each of the machine's other services.
    let names: Vec<&str> = Service::ALL.iter().map(|s| s.name()).collect();
    assert_eq!(
        names,
        [
            "felixd",
            "broker",
            "control-plane",
            "storage-replicated",
            "credentials",
            "figures",
            "tunnel"
        ]
    );
}
