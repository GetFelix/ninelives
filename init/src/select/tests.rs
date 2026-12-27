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
    // The join never gives the issuer role; only the image can fix it.
    assert_eq!(parse_role(b"issuer"), Err("unknown role"));
    assert_eq!(parse_role(b"issuer\n"), Err("unknown role"));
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

/// An issuer's provisioning service runs on every boot, like any service
/// without a role, and its spec carries the `state_dir` its block is read
/// from; no other spec does.
#[test]
fn a_provisioning_service_runs_and_names_its_state_dir() {
    let text = config::tests::issuer(config::tests::PROVISION);
    let config: &'static Config = Box::leak(Box::new(
        config::load(text.as_bytes()).expect("the issuer's config loads"),
    ));
    let (specs, role) = services(config, RoleFile::Absent);
    assert_eq!(names(&specs), ["time", "issuer-provision"]);
    assert_eq!(role, phases::Role::Settled);
    let provisions: Vec<_> = specs.iter().map(|s| s.provisions).collect();
    assert_eq!(provisions, [None, Some(issuer_block())]);
    let (specs, _) = services(valid(), RoleFile::Absent);
    assert!(specs.iter().all(|s| s.provisions.is_none()));
}

// ------------------------------------------------------------ a fixed role

fn fixed_issuer() -> &'static Config {
    Box::leak(Box::new(
        config::load(config::tests::fixed_issuer().as_bytes()).expect("the issuer loads"),
    ))
}

/// The image fixes the role: the file is never read, whatever it would say.
#[test]
fn a_fixed_role_is_the_configs_and_the_file_is_not_read() {
    let read = || panic!("the role file was read");
    assert_eq!(
        role(Some(fixed_issuer()), read),
        RoleFile::Fixed(Role::Issuer)
    );
    assert_eq!(
        role(Some(valid()), || RoleFile::Read(Ok(Role::Core))),
        RoleFile::Read(Ok(Role::Core))
    );
    assert_eq!(role(None, || RoleFile::Absent), RoleFile::Absent);
}

#[test]
fn a_fixed_role_runs_its_services_from_the_start() {
    let (specs, role) = services(fixed_issuer(), RoleFile::Fixed(Role::Issuer));
    assert_eq!(names(&specs), ["time", "issuer-provision", "issuer-serve"]);
    assert_eq!(role, phases::Role::Settled);
    // The provisioning service still names the directory of its block.
    let provisions: Vec<_> = specs.iter().map(|s| s.provisions).collect();
    assert_eq!(provisions, [None, Some(issuer_block()), None]);
    // A joined role's config, if one were ever paired with a fixed role,
    // runs only what lists it: nothing here.
    let (specs, role) = services(valid(), RoleFile::Fixed(Role::Issuer));
    assert!(specs.is_empty());
    assert_eq!(role, phases::Role::Settled);
}

#[test]
fn a_fixed_role_machine_needs_no_join_env() {
    assert_eq!(
        parse_env(fixed_issuer(), Some(Role::Issuer), None),
        Ok(JoinEnv::new())
    );
}

// ------------------------------------------------------- without the data partition

#[test]
fn without_the_data_partition_only_time_and_network_run() {
    // The firewall is phase 0, left to early boot; the rest need the
    // partition, the role or both.
    assert_eq!(names(&without_data(valid())), ["time"]);
}

#[test]
fn net_bridge_holds_a_capability_but_needs_the_data_partition() {
    // It runs on joined workers only: its capability is no reason to run
    // on a machine whose role is unknown.
    let text = format!(
        "{}\n[[service]]\nname = \"net-bridge\"\nroles = [\"worker\"]\nphase = 4\n\
         kind = \"long-running\"\nexec = [\"/usr/lib/ninelives/nl-net-bridge\"]\n\
         uid = 1301\ngid = 1301\nambient = [\"CAP_NET_ADMIN\"]\n\
         seccomp = \"/usr/lib/ninelives/seccomp/net-bridge.bpf\"\n\
         landlock = {{ execute = [\"/usr\"], write = [\"/run/ninelives/net-bridge\"] }}\nstop_timeout_s = 10\n\
         cgroup = {{ cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", memory_max = \"64M\", \
         io_weight = 100, pids_max = 8 }}\n",
        crate::config::tests::guest_config()
    );
    let config = crate::config::load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let config: &'static Config = Box::leak(Box::new(config));
    assert_eq!(names(&without_data(config)), ["time"]);
}

#[test]
fn a_service_with_join_env_runs_and_waits_for_the_env() {
    let (specs, role) = this_boot(
        valid(),
        Some(RoleFile::Read(Ok(Role::Core))),
        ptp::Clock::Kvm,
    );
    assert_eq!(role, phases::Role::Settled);
    let felixd = specs
        .iter()
        .find(|s| s.name == "felixd")
        .expect("felixd runs");
    assert!(felixd.join_env);
    assert!(
        specs
            .iter()
            .filter(|s| s.name != "felixd")
            .all(|s| !s.join_env)
    );
    let (specs, role) = this_boot(valid(), None, ptp::Clock::Kvm);
    assert_eq!((names(&specs), role), (vec!["time"], phases::Role::Settled));
}

/// A machine with no hypervisor clock, a physical one or qemu under TCG,
/// runs every service but the one whose sandbox names it, with or without
/// the data partition.
#[test]
fn without_the_hypervisors_clock_the_service_that_needs_it_does_not_run() {
    let mut config = valid().clone();
    let time = config.services.iter_mut().find(|s| s.name == "time");
    let time = time.expect("a time service");
    let mut host = time.clone();
    host.name = ptp::HOST_SERVICE.to_owned();
    time.landlock.devices = vec![ptp::DEVICE.to_owned()];
    config.services.push(host);
    let config: &'static Config = Box::leak(Box::new(config));
    for data in [
        None,
        Some(RoleFile::Absent),
        Some(RoleFile::Read(Ok(Role::Core))),
    ] {
        let (with, role) = this_boot(config, data, ptp::Clock::Kvm);
        let (without, same) = this_boot(config, data, ptp::Clock::None);
        let (host, still) = this_boot(config, data, ptp::Clock::Host);
        assert_eq!((role, role), (same, still));
        assert!(names(&with).contains(&"time"));
        let rest: Vec<_> = names(&with).into_iter().filter(|n| *n != "time").collect();
        assert_eq!(names(&without), rest);
        let mut kept = names(&host);
        assert!(!kept.contains(&"time"));
        kept.retain(|n| *n != "time-host");
        assert_eq!(kept, rest);
    }
}

// --------------------------------------------------------------- the env file

const ENV: &[u8] = b"FELIX_BROKERS=b1:9092,b2:9092\n\
FELIX_AUTH_TENANT=t-1\n\
FELIX_CONTROLPLANE_URL=https://cp.example:8443\n\
FELIX_SERVER_NAME=node-7.cluster\n\
FELIXD_NODE_ID=7\n";

fn env(bytes: &[u8]) -> Result<JoinEnv, &'static str> {
    parse_env(valid(), Some(Role::Worker), Some(bytes))
}

#[test]
fn the_env_gives_each_listed_name_its_value() {
    let env = env(ENV).expect("the example parses");
    assert_eq!(env.len(), 5);
    assert_eq!(
        env.get("FELIX_BROKERS").map(String::as_str),
        Some("b1:9092,b2:9092")
    );
    assert_eq!(env.get("FELIXD_NODE_ID").map(String::as_str), Some("7"));
}

#[test]
fn a_value_may_be_empty_or_hold_an_equals_sign() {
    let bytes = [ENV, b"".as_slice()].concat();
    let bytes = String::from_utf8(bytes)
        .expect("ascii")
        .replace("FELIXD_NODE_ID=7", "FELIXD_NODE_ID=")
        .replace("t-1", "a=b");
    let env = env(bytes.as_bytes()).expect("parses");
    assert_eq!(env.get("FELIXD_NODE_ID").map(String::as_str), Some(""));
    assert_eq!(
        env.get("FELIX_AUTH_TENANT").map(String::as_str),
        Some("a=b")
    );
}

#[test]
fn a_hostile_env_is_refused_whole() {
    let with = |extra: &[u8]| [ENV, extra].concat();
    assert_eq!(
        env(&with(b"LD_PRELOAD=/x.so\n")),
        Err("join env names a variable glibc trusts")
    );
    assert_eq!(
        env(&with(b"GLIBC_TUNABLES=x\n")),
        Err("join env names a variable glibc trusts")
    );
    assert_eq!(
        env(&with(b"PATH=/tmp\n")),
        Err("join env names an unknown variable")
    );
    assert_eq!(
        env(&with(b"FELIXD_NODE_ID=8\n")),
        Err("join env names a variable twice")
    );
    assert_eq!(
        env(&with(b"FELIXD_NODE_ID\n")),
        Err("join env line is not NAME=value")
    );
    assert_eq!(env(&with(b"\n")), Err("join env line is not NAME=value"));
    assert_eq!(
        env(&with(b"=x\n")),
        Err("join env names an unknown variable")
    );
    assert_eq!(
        env(&with(b"\xff=x\n")),
        Err("join env names an unknown variable")
    );
    assert_eq!(
        env(&ENV[..ENV.len() - 1]),
        Err("join env does not end in a newline")
    );
    let tab = String::from_utf8(ENV.to_vec())
        .expect("ascii")
        .replace("t-1", "t\t1");
    assert_eq!(
        env(tab.as_bytes()),
        Err("join env value is not printable ASCII under 1 KiB")
    );
    let cr = String::from_utf8(ENV.to_vec())
        .expect("ascii")
        .replace("t-1", "t-1\r");
    assert_eq!(
        env(cr.as_bytes()),
        Err("join env value is not printable ASCII under 1 KiB")
    );
    let long = String::from_utf8(ENV.to_vec())
        .expect("ascii")
        .replace("t-1", &"t".repeat(launch::MAX_VALUE + 1));
    assert_eq!(
        env(long.as_bytes()),
        Err("join env value is not printable ASCII under 1 KiB")
    );
    let big = [ENV, &vec![b'#'; ENV_FILE_MAX]].concat();
    assert_eq!(env(&big), Err("join env too large"));
}

#[test]
fn a_value_up_to_the_bound_is_taken() {
    let long = String::from_utf8(ENV.to_vec())
        .expect("ascii")
        .replace("t-1", &"t".repeat(launch::MAX_VALUE));
    assert!(env(long.as_bytes()).is_ok());
}

#[test]
fn every_value_a_service_of_this_role_needs_must_be_there() {
    let without = String::from_utf8(ENV.to_vec())
        .expect("ascii")
        .replace("FELIXD_NODE_ID=7\n", "");
    assert_eq!(
        env(without.as_bytes()),
        Err("join env lacks a value a service needs")
    );
    assert_eq!(env(b""), Err("join env lacks a value a service needs"));
    assert_eq!(
        parse_env(valid(), Some(Role::Core), None),
        Err("join wrote no env")
    );
    // felixd runs on every role, so even without one it needs its values.
    assert_eq!(parse_env(valid(), None, None), Err("join wrote no env"));
}

#[test]
fn a_config_with_no_join_env_needs_no_file() {
    let config: &'static Config = Box::leak(Box::new(
        config::load(
            VALID
                .replace(
                    "join_env = [\"FELIX_BROKERS\", \"FELIX_AUTH_TENANT\", \"FELIX_CONTROLPLANE_URL\", \"FELIX_SERVER_NAME\", \"FELIXD_NODE_ID\"]\n",
                    "",
                )
                // With no names, the join takes no `--join-env`.
                .replace(
                    ", \"--join-env\", \"FELIXD_NODE_ID,FELIX_AUTH_TENANT,FELIX_BROKERS,FELIX_CONTROLPLANE_URL,FELIX_SERVER_NAME\"",
                    "",
                )
                .as_bytes(),
        )
        .expect("loads without join_env"),
    ));
    assert_eq!(
        parse_env(config, Some(Role::Core), None),
        Ok(JoinEnv::new())
    );
    assert_eq!(
        parse_env(config, Some(Role::Core), Some(b"")),
        Ok(JoinEnv::new())
    );
    assert_eq!(
        parse_env(config, Some(Role::Core), Some(b"FELIX_BROKERS=x\n")),
        Err("join env names an unknown variable")
    );
}

fn issuer_block() -> provisioning::Provisions {
    provisioning::Provisions {
        dir: "issuer",
        header: b"nl-issuer provisioning block v1",
    }
}

/// Two provisioning services: each spec names its own directory and its
/// own partition's header, so neither's block is read as the other's.
#[test]
fn each_provisioning_service_names_its_own_block() {
    let text = config::tests::issuer(&format!(
        "{}\n{}",
        config::tests::PROVISION,
        config::tests::PEOPLE
    ));
    let config: &'static Config = Box::leak(Box::new(
        config::load(text.as_bytes()).expect("the issuer's config loads"),
    ));
    let (specs, _) = services(config, RoleFile::Absent);
    assert_eq!(
        names(&specs),
        ["time", "issuer-provision", "people-provision"]
    );
    let provisions: Vec<_> = specs.iter().map(|s| s.provisions).collect();
    assert_eq!(
        provisions,
        [
            None,
            Some(issuer_block()),
            Some(provisioning::Provisions {
                dir: "people",
                header: b"nl-people provisioning block v1",
            }),
        ]
    );
}
