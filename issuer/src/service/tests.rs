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
            "tunnel",
            "vm-qemu",
            "storage-local",
            "guest-dhcp",
            "felixd-system",
            "vm-console",
            "links",
            "apps",
            "storage-box",
            "vm-guest"
        ]
    );
}

#[test]
fn only_a_brokers_group_for_its_machine_begins_with_node() {
    // A machine may be named as another's driver would be.
    let brokers = Service::Broker.node_group("w1-vm-qemu").unwrap();
    assert_eq!(brokers, "node-w1-vm-qemu");
    for service in [
        Service::VmQemu,
        Service::StorageLocal,
        Service::StorageReplicated,
        Service::StorageBox,
        Service::VmConsole,
    ] {
        let group = service.node_group("w1").unwrap();
        assert_eq!(group, format!("{}-node-w1", service.name()));
        assert!(!group.starts_with("node-"));
    }
    // And no service's own group is another's for some machine.
    for a in Service::ALL {
        for b in Service::ALL {
            let prefix = b.node_group("").unwrap_or_else(|| "none/".to_owned());
            assert!(!a.name().starts_with(&prefix), "{a:?} {b:?}");
        }
    }
}

#[test]
fn only_felixd_s_system_half_is_in_the_group_of_the_system_programs_nodes() {
    for service in Service::ALL {
        let groups = service.groups("c1");
        assert_eq!(groups.first().map(String::as_str), Some(service.name()));
        assert_eq!(
            groups.iter().any(|g| g == FELIXD_CORE_GROUP),
            service == Service::FelixdSystem,
            "{service:?}"
        );
        // Nor is any service named as that group, so no name leads into it.
        assert_ne!(service.name(), FELIXD_CORE_GROUP);
    }
}
