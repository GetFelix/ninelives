use super::*;
use crate::config;

fn valid() -> Config {
    match config::load(config::tests::VALID.as_bytes()) {
        Ok(c) => c,
        Err(p) => panic!("{p:?}"),
    }
}

fn n(path: &'static str, kind: Kind, uid: u32, gid: u32, mode: u32) -> Node {
    Node {
        path,
        kind,
        uid,
        gid,
        mode,
    }
}

/// init.md step 5 and "Signals and requests": the init's directory, the
/// FIFO in it (init, group `nl-stop`, 0620) and `/run/resolv` for the
/// network service, parents first.
#[test]
fn the_init_gets_its_fifo_and_the_network_its_directory() {
    let mut c = valid();
    let network = c.services.iter().position(|s| s.name == "time");
    if let Some(i) = network {
        c.services[i].name = NETWORK.to_owned();
    }
    assert_eq!(
        nodes(&c),
        vec![
            n("ninelives", Kind::Dir, 0, 0, 0o755),
            n("ninelives/init", Kind::Dir, 900, 900, 0o755),
            n("ninelives/init/request", Kind::Fifo, 900, 901, 0o620),
            n("resolv", Kind::Dir, 1002, 1002, 0o755),
        ]
    );
    assert_eq!(node_step(&nodes(&c)[2]), "run /run/ninelives/init/request");
}

/// Without a network service `/run/resolv` is root's, so no service can
/// write it.
#[test]
fn without_a_network_service_resolv_is_roots() {
    let all = nodes(&valid());
    assert_eq!(all[3], n("resolv", Kind::Dir, 0, 0, 0o755));
}

/// Nothing leaves `/run`, and each parent comes before its children.
#[test]
fn parents_come_first_and_no_path_leaves_run() {
    let all = nodes(&valid());
    for (i, node) in all.iter().enumerate() {
        assert!(
            !node.path.starts_with('/') && !node.path.contains(".."),
            "{node:?}"
        );
        if let Some((parent, _)) = node.path.rsplit_once('/') {
            assert!(
                all[..i]
                    .iter()
                    .any(|p| p.path == parent && p.kind == Kind::Dir),
                "{node:?}"
            );
        }
    }
}

/// `/run/ninelives/network`, the parser's socket directory, is the
/// parser's, 0755, as `nl-tpm`'s is (network.md); without a parser it is
/// not made.
#[test]
fn the_network_parser_gets_its_socket_directory() {
    assert!(!nodes(&valid()).iter().any(|n| n.path == NETWORK_DIR));
    let text = format!(
        "{}{}",
        config::tests::VALID,
        config::tests::NETWORK_SERVICES
    );
    let c = match config::load(text.as_bytes()) {
        Ok(c) => c,
        Err(p) => panic!("{p:?}"),
    };
    let all = nodes(&c);
    assert!(
        all.contains(&n("resolv", Kind::Dir, 911, 911, 0o755)),
        "{all:?}"
    );
    assert_eq!(
        all.last(),
        Some(&n(NETWORK_DIR, Kind::Dir, 912, 912, 0o755))
    );
    assert_eq!(
        node_step(&n(NETWORK_DIR, Kind::Dir, 0, 0, 0)),
        "run /run/ninelives/network"
    );
}

/// A service's `run_dir` is `/run/ninelives/<name>`, the service's, with
/// the group and mode its config gives, after the init's own.
#[test]
fn a_services_run_dir_is_its_own_with_its_group() {
    let text = format!("{}{}", config::tests::VALID, config::tests::DIR_SERVICES);
    let c = match config::load(text.as_bytes()) {
        Ok(c) => c,
        Err(p) => panic!("{p:?}"),
    };
    let all = nodes(&c);
    assert_eq!(
        all.last(),
        Some(&n("ninelives/bridge", Kind::Dir, 950, 951, 0o750))
    );
    assert!(!all.iter().any(|n| n.path == "ninelives/store"));
}
