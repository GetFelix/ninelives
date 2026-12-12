use super::*;
use crate::config::tests::VALID;
use crate::config::{self, Kind};

fn valid() -> &'static Config {
    Box::leak(Box::new(
        config::load(VALID.as_bytes()).expect("VALID loads"),
    ))
}

fn names(specs: &[Spec]) -> Vec<&'static str> {
    specs.iter().map(|s| s.name).collect()
}

// ------------------------------------------------------------- the role file

#[test]
fn a_role_file_holds_one_role_name() {
    assert_eq!(parse_role(b"core"), Ok(Role::Core));
    assert_eq!(parse_role(b"storage\n"), Ok(Role::Storage));
    assert_eq!(parse_role(b"worker\n"), Ok(Role::Worker));
}

#[test]
fn anything_else_in_the_role_file_is_refused() {
    assert_eq!(parse_role(b""), Err("unknown role"));
    assert_eq!(parse_role(b"\n"), Err("unknown role"));
    assert_eq!(parse_role(b"edge"), Err("unknown role"));
    assert_eq!(parse_role(b"Core"), Err("unknown role"));
    assert_eq!(parse_role(b"core\n\n"), Err("role file not printable"));
    assert_eq!(parse_role(b" core"), Err("role file not printable"));
    assert_eq!(parse_role(b"core\0"), Err("role file not printable"));
    assert_eq!(parse_role(b"core\r\n"), Err("role file not printable"));
    assert_eq!(parse_role(&[0xff, b'c']), Err("role file not printable"));
    assert_eq!(
        parse_role(&[b'c'; ROLE_FILE_MAX + 1]),
        Err("role file too large")
    );
    assert_eq!(parse_role(&[b'c'; ROLE_FILE_MAX]), Err("unknown role"));
}

// ------------------------------------------------------------ the services

#[test]
fn first_boot_runs_the_join_and_holds_every_service_for_the_role() {
    let (specs, role) = services(valid(), RoleFile::Absent);
    assert_eq!(
        names(&specs),
        [
            "time",
            "join",
            "renew-felixd",
            "felix-controlplane",
            "felix-broker",
            "felixd"
        ]
    );
    assert_eq!(role, phases::Role::AfterJoin(2));
}

#[test]
fn phase_0_is_left_to_early_boot() {
    let (specs, _) = services(valid(), RoleFile::Read(Ok(Role::Core)));
    assert!(specs.iter().all(|s| s.phase > 0));
    assert!(!names(&specs).contains(&"firewall"));
}

#[test]
fn a_later_boot_runs_the_services_for_its_role_and_not_the_join() {
    let core = services(valid(), RoleFile::Read(Ok(Role::Core)));
    assert_eq!(
        names(&core.0),
        [
            "time",
            "renew-felixd",
            "felix-controlplane",
            "felix-broker",
            "felixd"
        ]
    );
    assert_eq!(core.1, phases::Role::Settled);
    let storage = services(valid(), RoleFile::Read(Ok(Role::Storage)));
    assert_eq!(
        names(&storage.0),
        ["time", "renew-felixd", "felix-broker", "felixd"]
    );
    let worker = services(valid(), RoleFile::Read(Ok(Role::Worker)));
    assert_eq!(names(&worker.0), ["time", "renew-felixd", "felixd"]);
}

#[test]
fn an_invalid_role_runs_no_role_gated_service_and_not_the_join() {
    let (specs, role) = services(valid(), RoleFile::Read(Err("unknown role")));
    assert_eq!(names(&specs), ["time", "renew-felixd", "felixd"]);
    assert_eq!(role, phases::Role::Missing("unknown role"));
}

#[test]
fn a_config_without_a_join_needs_no_role() {
    let mut config = config::load(VALID.as_bytes()).expect("VALID loads");
    config
        .services
        .retain(|s| !s.first_boot && !s.role_gated() && s.renews.is_none());
    let config: &'static Config = Box::leak(Box::new(config));
    let (specs, role) = services(config, RoleFile::Absent);
    assert_eq!(names(&specs), ["time", "felixd"]);
    assert_eq!(role, phases::Role::Settled);
}

#[test]
fn a_role_gated_service_without_a_join_never_starts() {
    let mut config = config::load(VALID.as_bytes()).expect("VALID loads");
    config.services.retain(|s| !s.first_boot);
    let config: &'static Config = Box::leak(Box::new(config));
    let (specs, role) = services(config, RoleFile::Absent);
    assert!(specs.iter().all(|s| !s.role_gated()));
    assert_eq!(role, phases::Role::Missing("no join to write the role"));
}

#[test]
fn a_spec_carries_what_the_config_gives() {
    let config = valid();
    let (specs, _) = services(config, RoleFile::Absent);
    let join = specs.iter().find(|s| s.name == "join").expect("the join");
    let from = config
        .services
        .iter()
        .find(|s| s.name == "join")
        .expect("the join");
    assert_eq!(join.kind, Kind::Once);
    assert_eq!(join.phase, from.phase);
    assert_eq!(join.stop_timeout_s, from.stop_timeout_s);
    assert_eq!(join.run_timeout_s, from.run_timeout_s);
    assert!(!join.role_gated());
}

// ------------------------------------------------------- without the data partition

#[test]
fn without_the_data_partition_only_time_and_network_run() {
    // The firewall is phase 0, left to early boot; the rest need the
    // partition, the role or both.
    assert_eq!(names(&without_data(valid())), ["time"]);
}

#[test]
fn a_service_with_join_env_is_held_until_the_env_is_read() {
    let (specs, role, held) = this_boot(valid(), Some(RoleFile::Read(Ok(Role::Core))));
    assert_eq!(role, phases::Role::Settled);
    assert_eq!(held, ["felixd"]);
    assert!(!names(&specs).contains(&"felixd"));
    assert!(names(&specs).contains(&"felix-controlplane"));
    let (specs, role, held) = this_boot(valid(), None);
    assert_eq!((names(&specs), role), (vec!["time"], phases::Role::Settled));
    assert!(held.is_empty());
}
