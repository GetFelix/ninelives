use super::*;
use crate::config::load;
use crate::config::pool::tests::{POOL, with_pool};
use crate::config::tests::{DIR_SERVICES, VALID};

/// DIR_SERVICES's bridge with tun in its sandbox and given to it.
fn bridge_with_tun() -> String {
    DIR_SERVICES.replacen(
        "landlock = { execute = [\"/usr\"], write = [\"/run/ninelives/bridge\"] }",
        "landlock = { execute = [\"/usr\"], write = [\"/run/ninelives/bridge\"], devices = [\"/dev/net/tun\"] }\ngroup_devices = [\"/dev/net/tun\"]",
        1,
    )
}

/// POOL with KVM in its children's sandbox and given to the pool.
fn pool_with_kvm() -> String {
    POOL.replacen(
        "execute = [\"/usr/lib/felixd/felixd\"] }",
        "execute = [\"/usr/lib/felixd/felixd\"], devices = [\"/dev/kvm\"] }\ngroup_devices = [\"/dev/kvm\"]",
        1,
    )
}

#[test]
fn the_known_devices_are_the_misc_numbers_the_kernel_gives() {
    assert_eq!(known("/dev/kvm"), Some(("/dev/kvm", 10, 232)));
    assert_eq!(known("/dev/net/tun"), Some(("/dev/net/tun", 10, 200)));
    assert_eq!(known("/dev/vhost-net"), Some(("/dev/vhost-net", 10, 238)));
    assert_eq!(
        known("/dev/vhost-vsock"),
        Some(("/dev/vhost-vsock", 10, 241))
    );
    for other in [
        "/dev/sda",
        "/dev/tpmrm0",
        "/dev/ptp0",
        "/dev/mem",
        "/dev/kvm/",
        "kvm",
    ] {
        assert_eq!(known(other), None, "{other}");
    }
}

#[test]
fn a_services_device_goes_to_its_gid_and_a_pools_to_the_pools() {
    let text = format!("{}{}", with_pool(&pool_with_kvm()), bridge_with_tun());
    let c = load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(
        gives(&c),
        [
            Give {
                path: "/dev/net/tun",
                major: 10,
                minor: 200,
                gid: 950
            },
            Give {
                path: "/dev/kvm",
                major: 10,
                minor: 232,
                gid: 2100
            },
        ]
    );
    let plain = load(VALID.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    assert!(gives(&plain).is_empty());
}

#[test]
fn the_config_holds_group_devices_to_known_ones_in_the_sandbox_once() {
    for (text, why) in [
        (
            bridge_with_tun().replace("group_devices = [\"/dev/net/tun\"]", "group_devices = [\"/dev/sda\"]"),
            "not one of /dev/kvm",
        ),
        (
            bridge_with_tun().replace(
                "group_devices = [\"/dev/net/tun\"]",
                "group_devices = [\"/dev/net/tun\", \"/dev/net/tun\"]",
            ),
            "/dev/net/tun twice",
        ),
        (
            bridge_with_tun().replace("devices = [\"/dev/net/tun\"] }", "devices = [] }"),
            "Landlock `devices` does not list",
        ),
        (
            // The store given the same device as the bridge.
            bridge_with_tun().replacen(
                "landlock = { execute = [\"/usr\"], write = [\"/var/lib/ninelives-volumes/store\"] }",
                "landlock = { execute = [\"/usr\"], write = [\"/var/lib/ninelives-volumes/store\"], devices = [\"/dev/net/tun\"] }\ngroup_devices = [\"/dev/net/tun\"]",
                1,
            ),
            "another service or pool is given",
        ),
        (
            // Whoever enters the bridge's directory would get the tun too.
            bridge_with_tun()
                .replace("gid = 951 }", "gid = 950 }")
                .replacen("volumes_dir = true", "volumes_dir = true\ngroups = [950]", 1),
            "which store has in its `groups`",
        ),
    ] {
        let problems = load(format!("{VALID}{text}").as_bytes()).expect_err(why);
        assert!(problems.0.iter().any(|p| p.contains(why)), "{why}: {problems:#?}");
    }
    // A pool's list is held to its own sandbox.
    let bare = pool_with_kvm().replace(", devices = [\"/dev/kvm\"] }", " }");
    let problems = load(with_pool(&bare).as_bytes()).expect_err("pool");
    assert!(
        problems
            .0
            .iter()
            .any(|p| p.contains("Landlock `devices` does not list")),
        "{problems:#?}"
    );
}

#[test]
fn each_outcome_has_its_record() {
    assert_eq!(Given::Given.result(), "given");
    assert_eq!(Given::Absent.result(), "absent");
}
