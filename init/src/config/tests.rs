//! Each rule of init.md's "The config" that `init check` enforces has a
//! test here that seeds one violation into a valid config and expects that
//! problem, so a check that stops working fails a test.

use super::*;

/// A whole machine's services, every role: valid.
pub(crate) const VALID: &str = r#"
version = 1

[machine]
init_uid = 900
init_gid = 900
data_partition = "ninelives-data"
data_fstype = "ext4"
data_mount = "/var/lib/ninelives"
data_wait_s = 60
hostname = "ninelives"
watchdog_s = 60
shutdown_budget_s = 0
metadata = ["169.254.169.254", "fd00:ec2::254"]

[[mount]]
target = "/tmp"
fstype = "tmpfs"
options = "nosuid,nodev,noexec,size=64m,mode=1777"

[[service]]
name = "firewall"
roles = ["core", "storage", "worker"]
phase = 0
kind = "once"
exec = ["/usr/lib/ninelives/nl-firewall"]
uid = 1001
gid = 1001
ambient = ["CAP_NET_ADMIN"]
seccomp = "/usr/lib/ninelives/seccomp/firewall.bpf"
landlock.read = ["/usr/lib/ninelives/firewall.nft"]
landlock.execute = ["/usr/lib/ninelives/nl-firewall"]
stop_timeout_s = 5
run_timeout_s = 30
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "64M", io_weight = 100, pids_max = 16 }

[[service]]
name = "time"
roles = ["core", "storage", "worker"]
phase = 1
kind = "long-running"
exec = ["/usr/sbin/chronyd", "-d", "-U", "-F", "1"]
uid = 1002
gid = 1002
state_dir = "time"
ambient = ["CAP_SYS_TIME"]
seccomp = "/usr/lib/ninelives/seccomp/time.bpf"
landlock.read = ["/etc/chrony"]
landlock.execute = ["/usr/sbin/chronyd"]
landlock.write = ["/var/lib/ninelives/time"]
connect = ["udp/123"]
stop_timeout_s = 5
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "64M", io_weight = 100, pids_max = 16 }
quota = "16M"

[[service]]
name = "join"
roles = ["core", "storage", "worker"]
phase = 2
kind = "once"
first_boot = true
exec = ["/usr/lib/ninelives/nl-join", "--data", "/var/lib/ninelives", "--join-env", "FELIXD_NODE_ID,FELIX_AUTH_TENANT,FELIX_BROKERS,FELIX_CONTROLPLANE_URL,FELIX_SERVER_NAME"]
uid = 1003
gid = 1003
connect = ["tcp/443"]
metadata = true
seccomp = "/usr/lib/ninelives/seccomp/join.bpf"
landlock.execute = ["/usr"]
landlock.write = ["/var/lib/ninelives/join", "/var/lib/ninelives/credentials", "/var/lib/ninelives/trust"]
stop_timeout_s = 5
run_timeout_s = 300
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "128M", io_weight = 100, pids_max = 16 }

[[service]]
name = "renew-felixd"
roles = ["core", "storage", "worker"]
phase = 3
kind = "long-running"
renews = "felixd"
on_launcher_loss = "reboot"
exec = ["/usr/lib/ninelives/nl-renew", "felixd"]
uid = 1105
gid = 1105
seccomp = "/usr/lib/ninelives/seccomp/renew.bpf"
landlock.execute = ["/usr"]
landlock.write = ["/var/lib/ninelives/credentials/felixd"]
connect = ["tcp/8443"]
stop_timeout_s = 5
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "64M", io_weight = 100, pids_max = 16 }

[[service]]
name = "felix-controlplane"
roles = ["core"]
phase = 3
kind = "long-running"
exec = ["/usr/lib/felix/felix-controlplane"]
uid = 1101
gid = 1101
state_dir = "felix-controlplane"
on_launcher_loss = "reboot"
seccomp = "/usr/lib/ninelives/seccomp/felix-controlplane.bpf"
landlock.execute = ["/usr"]
landlock.write = ["/var/lib/ninelives/felix-controlplane"]
listen = ["tcp/8443"]
stop_timeout_s = 30
cgroup = { cpu_weight = 1000, memory_min = "512M", memory_low = "512M", memory_max = "max", io_weight = 1000, pids_max = 1024 }
quota = "8G"

[[service]]
name = "felix-broker"
roles = ["core", "storage"]
phase = 4
kind = "long-running"
exec = ["/usr/lib/felix/felix-broker"]
uid = 1102
gid = 1102
state_dir = "felix-broker"
on_launcher_loss = "reboot"
seccomp = "/usr/lib/ninelives/seccomp/felix-broker.bpf"
landlock.execute = ["/usr"]
landlock.write = ["/var/lib/ninelives/felix-broker"]
listen = ["tcp/7000", "udp/7000"]
connect = ["tcp/8443"]
stop_timeout_s = 60
rlimits = { nofile = 65536, memlock = 0 }
cgroup = { cpu_weight = 1000, memory_min = "1G", memory_low = "1G", memory_max = "max", io_weight = 1000, pids_max = 4096 }
quota = "100G"

[[service]]
name = "felixd"
roles = ["core", "storage", "worker"]
phase = 5
kind = "long-running"
exec = ["/usr/lib/felixd/felixd", "agent"]
uid = 1105
gid = 1105
state_dir = "felixd"
on_launcher_loss = "reboot"
env = { FELIX_AUTH_TOKEN_FILE = "/var/lib/ninelives/credentials/felixd/token", FELIX_CA_FILE = "/var/lib/ninelives/trust/cluster.pem" }
join_env = ["FELIX_BROKERS", "FELIX_AUTH_TENANT", "FELIX_CONTROLPLANE_URL", "FELIX_SERVER_NAME", "FELIXD_NODE_ID"]
seccomp = "/usr/lib/ninelives/seccomp/felixd.bpf"
landlock.read = ["/usr/lib", "/proc", "/var/lib/ninelives/credentials/felixd"]
landlock.execute = ["/usr/lib/felixd/felixd"]
landlock.devices = ["/dev/null", "/dev/urandom"]
connect = ["udp/7000", "tcp/8443"]
connect_local = ["tcp/9095"]
stop_timeout_s = 135
rlimits = { nofile = 65536 }
oom_score_adj = 0
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "2G", io_weight = 100, pids_max = 1024 }
quota = "1G"
"#;

/// [`VALID`] on a machine that runs VMs.
pub(crate) fn guest_config() -> String {
    with(
        "[[mount]]",
        "[guest]\nsubnets = [\"10.20.0.0/16\", \"172.16.0.0/12\"]\n\
         machines = [\"10.77.0.0/20\", \"192.0.2.7/32\"]\nlease_s = 600\n\n[[mount]]",
    )
}

/// The table that every machine of a cluster with guests on the LAN has.
pub(crate) const LAN: &str = "[lan]\nguests = [\"10.77.12.0/22\", \"10.77.8.8/32\"]\n\n[[mount]]";

/// [`guest_config`] with guests on the machines' own network too.
pub(crate) fn lan_config() -> String {
    guest_config().replacen("[[mount]]", LAN, 1)
}

/// `VALID` with one exact substring replaced. Fails if it is not there
/// exactly once, so a test cannot silently stop seeding its violation.
fn with(from: &str, to: &str) -> String {
    assert_eq!(
        VALID.matches(from).count(),
        1,
        "`{from}` must occur once in VALID"
    );
    VALID.replacen(from, to, 1)
}

/// Loads `text` and expects a problem containing `want`.
fn refused(text: &str, want: &str) {
    match load(text.as_bytes()) {
        Ok(_) => panic!("accepted, expected a problem containing `{want}`"),
        Err(Problems(found)) => assert!(
            found.iter().any(|f| f.contains(want)),
            "no problem contains `{want}`; got {found:#?}"
        ),
    }
}

fn felixd_block() -> &'static str {
    let start = VALID.find("name = \"felixd\"").unwrap();
    &VALID[start..]
}

#[test]
fn the_valid_config_loads() {
    let c = load(VALID.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(c.services.len(), 7);
    assert_eq!(c.mounts.len(), 1);
    let felixd = c.services.iter().find(|s| s.name == "felixd").unwrap();
    assert_eq!(felixd.kind, Kind::LongRunning);
    assert_eq!(felixd.cgroup.memory_max, Memory::Bytes(2 << 30));
    assert_eq!(felixd.quota, Some(1 << 30));
    assert_eq!(felixd.rlimits.get("nofile"), Some(&65536));
    assert_eq!(felixd.landlock.devices, ["/dev/null", "/dev/urandom"]);
    assert!(!felixd.role_gated());
    let broker = c
        .services
        .iter()
        .find(|s| s.name == "felix-broker")
        .unwrap();
    assert!(broker.role_gated());
    assert_eq!(broker.cgroup.memory_max, Memory::Max);
}

/// `nl-tpm`, signing for VALID's one renewal helper, `renew-felixd`.
pub(crate) const NL_TPM: &str = r#"
[[service]]
name = "nl-tpm"
roles = ["core"]
phase = 3
kind = "long-running"
exec = ["/usr/lib/ninelives/nl-tpm", "--data", "/var/lib/ninelives", "--callers", "1105"]
uid = 1200
gid = 1200
seccomp = "/usr/lib/ninelives/seccomp/tpm.bpf"
landlock = { execute = ["/usr"] }
stop_timeout_s = 5
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "32M", io_weight = 100, pids_max = 16 }
"#;

#[test]
fn nl_tpm_signs_for_exactly_the_renewal_helpers() {
    let text = format!("{VALID}{NL_TPM}");
    load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let callers = |list: &str| text.replacen("\"--callers\", \"1105\"", list, 1);
    for list in [
        "\"--callers\", \"1104\"",
        "\"--callers\", \"1105,1106\"",
        "\"--callers\", \"\"",
        "\"--callers\", \"x\"",
        "\"--callers\"",
        "\"--other\", \"1105\"",
    ] {
        refused(&callers(list), "nl-tpm");
    }
    let worker = text.replacen(
        "roles = [\"core\"]\nphase = 3\nkind = \"long-running\"\nexec = [\"/usr/lib/ninelives/nl-tpm\"",
        "roles = [\"core\", \"worker\"]\nphase = 3\nkind = \"long-running\"\nexec = [\"/usr/lib/ninelives/nl-tpm\"",
        1,
    );
    refused(&worker, "core machines only");
    // With no renewal helper there is nothing to sign for.
    let alone = text.replacen("renews = \"felixd\"", "", 1);
    refused(&alone, "renewal helpers, ``");
    // Nor for one that runs on no core machine.
    let elsewhere = text.replacen(
        "name = \"renew-felixd\"\nroles = [\"core\", \"storage\", \"worker\"]",
        "name = \"renew-felixd\"\nroles = [\"worker\"]",
        1,
    );
    refused(&elsewhere, "renewal helpers, ``");
}

/// The network service's two halves (network.md): the applier, and the
/// parser answering it alone.
/// Two services with directories of their own: one in `/run` that a
/// group may enter, one on the volumes partition. Not net-bridge itself,
/// which needs `[guest]` beside it.
pub(crate) const DIR_SERVICES: &str = r#"
[[service]]
name = "bridge"
roles = ["worker"]
phase = 3
kind = "long-running"
exec = ["/usr/lib/ninelives/nl-bridge"]
uid = 950
gid = 950
seccomp = "/usr/lib/ninelives/seccomp/net-bridge.bpf"
landlock = { execute = ["/usr"], write = ["/run/ninelives/bridge"] }
stop_timeout_s = 5
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "32M", io_weight = 100, pids_max = 8 }
run_dir = { mode = 0o750, gid = 951 }

[[service]]
name = "store"
roles = ["worker"]
phase = 3
kind = "long-running"
exec = ["/usr/lib/ninelives/nl-storage-local"]
uid = 952
gid = 952
seccomp = "/usr/lib/ninelives/seccomp/storage-local.bpf"
landlock = { execute = ["/usr"], write = ["/var/lib/ninelives-volumes/store"] }
stop_timeout_s = 5
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "32M", io_weight = 100, pids_max = 8 }
volumes_dir = true
"#;

fn plus(extra: &str) -> Result<Config, Problems> {
    load(format!("{VALID}{extra}").as_bytes())
}

#[test]
fn a_services_own_directories() {
    let c = plus(DIR_SERVICES).unwrap_or_else(|p| panic!("{p:#?}"));
    let bridge = c.services.iter().find(|s| s.name == "bridge").unwrap();
    assert_eq!(
        bridge.run_dir,
        Some(RunDir {
            mode: 0o750,
            gid: 951
        })
    );
    assert!(!bridge.volumes_dir);
    let store = c.services.iter().find(|s| s.name == "store").unwrap();
    assert_eq!(store.run_dir, None);
    assert!(store.volumes_dir);
}

#[test]
fn a_run_dir_is_held_to_its_modes_groups_and_names() {
    for (from, to, why) in [
        ("mode = 0o750", "mode = 0o777", "run_dir.mode"),
        ("mode = 0o750", "mode = 0o2750", "run_dir.mode"),
        ("gid = 951", "gid = 0", "run_dir.gid"),
        ("gid = 951", "gid = 901", "run_dir.gid"),
        (
            "name = \"bridge\"",
            "name = \"network\"",
            "the init's own for this name",
        ),
    ] {
        let text = DIR_SERVICES.replacen(from, to, 1);
        let problems = plus(&text).expect_err(to);
        assert!(
            problems.0.iter().any(|p| p.contains(why)),
            "{to}: {problems:#?}"
        );
    }
    let text = DIR_SERVICES.replacen("mode = 0o750, ", "", 1);
    assert!(plus(&text).is_err());
    let text = DIR_SERVICES.replacen("gid = 951 }", "gid = 951, path = \"/x\" }", 1);
    assert!(plus(&text).is_err());
}

#[test]
fn supplementary_groups() {
    let text = DIR_SERVICES.replacen(
        "volumes_dir = true",
        "volumes_dir = true\ngroups = [951]",
        1,
    );
    let c = plus(&text).unwrap_or_else(|p| panic!("{p:#?}"));
    let store = c.services.iter().find(|s| s.name == "store").unwrap();
    assert_eq!(store.groups, [951]);
    let bridge = c.services.iter().find(|s| s.name == "bridge").unwrap();
    assert!(bridge.groups.is_empty());
    for (groups, why) in [
        ("[0]", "root's"),
        ("[900]", "the init's"),
        ("[901]", "the init's"),
        ("[951, 951]", "twice"),
        // bridge's own gid, not its run_dir's group
        ("[950]", "no other service's `run_dir`"),
        ("[953]", "no other service's `run_dir`"),
        ("[952]", "own gid"),
        ("[951, 953, 954, 955, 956]", "more than 4"),
        ("[-1]", "list of gids"),
        ("\"951\"", "list of gids"),
        ("[\"951\"]", "list of gids"),
    ] {
        let text = DIR_SERVICES.replacen(
            "volumes_dir = true",
            &format!("volumes_dir = true\ngroups = {groups}"),
            1,
        );
        let problems = plus(&text).expect_err(groups);
        assert!(
            problems.0.iter().any(|p| p.contains(why)),
            "{groups}: {problems:#?}"
        );
    }
}

pub(crate) const NETWORK_SERVICES: &str = r#"
[[service]]
name = "network"
roles = ["core", "storage", "worker"]
phase = 1
kind = "long-running"
exec = ["/usr/lib/ninelives/nl-network", "apply", "--nic", "any", "--parser", "/run/ninelives/network/parse", "--resolv", "/run/resolv/resolv.conf"]
uid = 911
gid = 911
ambient = ["CAP_NET_ADMIN", "CAP_NET_RAW"]
seccomp = "/usr/lib/ninelives/seccomp/network.bpf"
landlock = { execute = ["/usr"], write = ["/run/resolv"] }
stop_timeout_s = 5
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "32M", io_weight = 100, pids_max = 8 }

[[service]]
name = "network-parse"
roles = ["core", "storage", "worker"]
phase = 1
kind = "long-running"
exec = ["/usr/lib/ninelives/nl-network", "parse", "--listen", "/run/ninelives/network/parse", "--caller", "911"]
uid = 912
gid = 912
seccomp = "/usr/lib/ninelives/seccomp/network-parse.bpf"
landlock = { execute = ["/usr"], write = ["/run/ninelives/network"] }
stop_timeout_s = 5
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "32M", io_weight = 100, pids_max = 8 }
"#;

#[test]
fn the_network_parser_answers_exactly_the_applier() {
    let text = format!("{VALID}{NETWORK_SERVICES}");
    load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let caller = |args: &str| text.replacen("\"--caller\", \"911\"", args, 1);
    for args in [
        "\"--caller\", \"912\"",
        "\"--caller\", \"x\"",
        "\"--caller\"",
        "\"--other\", \"911\"",
        "\"--caller\", \"911\", \"--caller\", \"911\"",
    ] {
        refused(&caller(args), "network-parse's `--caller`");
    }
    // Sharing the applier's uid would let the parser's code act as it.
    let shared = text.replacen("uid = 912\ngid = 912", "uid = 911\ngid = 911", 1);
    refused(&shared, "a uid of its own");
    let once = text.replacen(
        "kind = \"long-running\"\nexec = [\"/usr/lib/ninelives/nl-network\", \"parse\"",
        "kind = \"once\"\nrun_timeout_s = 30\nexec = [\"/usr/lib/ninelives/nl-network\", \"parse\"",
        1,
    );
    refused(&once, "network-parse is a long-running service");
    // Without the applier there is no one to answer.
    let start = text.find("[[service]]\nname = \"network\"\n").unwrap();
    let end = text.find("[[service]]\nname = \"network-parse\"").unwrap();
    let alone = format!("{}{}", &text[..start], &text[end..]);
    refused(&alone, "needs the `network` service");
}

/// The parser holds no capability, and the applier none past
/// `CAP_NET_ADMIN` and `CAP_NET_RAW`: no port to bind (network.md).
#[test]
fn the_network_services_hold_only_their_capabilities() {
    let text = format!("{VALID}{NETWORK_SERVICES}");
    let bind = text.replacen(
        "ambient = [\"CAP_NET_ADMIN\", \"CAP_NET_RAW\"]",
        "ambient = [\"CAP_NET_ADMIN\", \"CAP_NET_RAW\", \"CAP_NET_BIND_SERVICE\"]",
        1,
    );
    refused(&bind, "CAP_NET_BIND_SERVICE");
    let parser = text.replacen(
        "uid = 912\ngid = 912\n",
        "uid = 912\ngid = 912\nambient = [\"CAP_NET_RAW\"]\n",
        1,
    );
    refused(
        &parser,
        "only the firewall, time, network and net-bridge services",
    );
}

/// The example in init.md is the design's own. It shows felixd alone, whose
/// `join_env` needs a join, so the test adds the smallest join.
const JOIN: &str = r#"
[[service]]
name = "join"
roles = ["core", "storage", "worker"]
phase = 2
kind = "once"
first_boot = true
exec = ["/usr/lib/ninelives/nl-join", "--data", "/var/lib/ninelives", "--join-env", "FELIXD_NODE_ID,FELIX_AUTH_TENANT,FELIX_BROKERS,FELIX_CONTROLPLANE_URL,FELIX_SERVER_NAME"]
uid = 1003
gid = 1003
seccomp = "/usr/lib/ninelives/seccomp/join.bpf"
landlock = { execute = ["/usr"] }
stop_timeout_s = 5
run_timeout_s = 300
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "128M", io_weight = 100, pids_max = 16 }
"#;

#[allow(clippy::arithmetic_side_effects)]
fn init_md_example() -> &'static str {
    let md = include_str!("../../../docs/components/init.md");
    let section = &md[md.find("### The config").unwrap()..];
    let start = section.find("```toml\n").unwrap() + "```toml\n".len();
    let end = start + section[start..].find("```").unwrap();
    &section[start..end]
}

#[test]
fn the_example_in_init_md_loads_with_a_join() {
    let text = format!("{}{JOIN}", init_md_example());
    let c = load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(c.services.len(), 2);
    // Alone, the example's felixd has nothing to take its join_env from.
    refused(init_md_example(), "no `first_boot` service runs the join");
}

#[test]
fn every_problem_is_reported_not_just_the_first() {
    let text = with("uid = 1003\ngid = 1003", "uid = 0\ngid = 1003").replacen(
        "hostname = \"ninelives\"",
        "hostname = \"Bad_Host\"",
        1,
    );
    let Err(Problems(found)) = load(text.as_bytes()) else {
        panic!("accepted")
    };
    assert!(
        found.iter().any(|f| f.contains("must not be 0")),
        "{found:#?}"
    );
    assert!(
        found.iter().any(|f| f.contains("machine.hostname")),
        "{found:#?}"
    );
}

// Shape: size, encoding, syntax, unknown keys.

#[test]
fn an_oversized_config_is_refused_before_parsing() {
    let mut text = VALID.to_string();
    text.push_str(&"#".repeat(MAX_BYTES));
    refused(&text, "larger than");
}

#[test]
fn non_utf8_is_refused() {
    let mut bytes = VALID.as_bytes().to_vec();
    bytes.push(0xff);
    let Err(Problems(found)) = load(&bytes) else {
        panic!("accepted")
    };
    assert!(found.iter().any(|f| f.contains("not UTF-8")), "{found:#?}");
}

#[test]
fn a_syntax_error_and_a_duplicate_key_are_refused() {
    refused(&with("version = 1", "version = "), "init.toml");
    refused(
        &with("watchdog_s = 60", "watchdog_s = 60\nwatchdog_s = 30"),
        "init.toml",
    );
}

#[test]
fn unknown_keys_are_refused_at_every_level() {
    refused(
        &with("version = 1", "version = 1\nverison = 1"),
        "unknown key `verison`",
    );
    refused(
        &with("watchdog_s = 60", "watchdog_s = 60\nwatchdogs = 1"),
        "unknown key `watchdogs`",
    );
    refused(
        &with("options = \"nosuid", "option = 1\noptions = \"nosuid"),
        "unknown key `option`",
    );
    refused(
        &with(
            "stop_timeout_s = 135",
            "stop_timeout_s = 135\nstop_timeout = 1",
        ),
        "unknown key `stop_timeout`",
    );
    refused(
        &with("landlock.devices", "landlock.device = []\nlandlock.devices"),
        "unknown key `device`",
    );
    refused(
        &with(
            "pids_max = 1024 }\nquota = \"1G\"",
            "pids_max = 1024, pid_max = 1 }\nquota = \"1G\"",
        ),
        "unknown key `pid_max`",
    );
    refused(
        &with(
            "rlimits = { nofile = 65536 }",
            "rlimits = { nofiles = 65536 }",
        ),
        "unknown key `nofiles`",
    );
}

#[test]
fn version_must_be_1() {
    refused(&with("version = 1", "version = 2"), "is not 1");
    refused(&with("version = 1\n", ""), "missing `version`");
}

#[test]
fn wrong_types_and_missing_keys_are_refused() {
    refused(&with("phase = 5", "phase = \"5\""), "must be an integer");
    refused(&with("phase = 5", "phase = 300"), "out of range");
    refused(
        &with(
            "uid = 1105\ngid = 1105\nstate_dir",
            "uid = -1\ngid = 1105\nstate_dir",
        ),
        "out of range",
    );
    refused(
        &with(
            "kind = \"once\"\nfirst_boot",
            "kind = \"oneshot\"\nfirst_boot",
        ),
        "not long-running or once",
    );
    refused(
        &with("seccomp = \"/usr/lib/ninelives/seccomp/felixd.bpf\"\n", ""),
        "missing `seccomp`",
    );
    refused(
        &with("first_boot = true", "first_boot = 1"),
        "true or false",
    );
}

// Machine.

#[test]
fn the_init_ids_must_match_the_privilege_drop() {
    refused(
        &with("init_uid = 900", "init_uid = 901"),
        "the uid the init drops to",
    );
    refused(
        &with("init_gid = 900", "init_gid = 0"),
        "the gid the init drops to",
    );
}

#[test]
fn machine_values_are_checked() {
    refused(
        &with(
            "data_mount = \"/var/lib/ninelives\"",
            "data_mount = \"var/lib\"",
        ),
        "not an absolute path",
    );
    refused(
        &with(
            "data_mount = \"/var/lib/ninelives\"",
            "data_mount = \"/run\"",
        ),
        "early mount",
    );
    refused(
        &with(
            "data_partition = \"ninelives-data\"",
            "data_partition = \"\"",
        ),
        "1 to 36",
    );
    refused(
        &with("hostname = \"ninelives\"", "hostname = \"-x\""),
        "machine.hostname",
    );
    for watchdog_s in ["0", "9", "3601"] {
        refused(
            &with("watchdog_s = 60", &format!("watchdog_s = {watchdog_s}")),
            "machine.watchdog_s",
        );
    }
}

#[test]
fn the_guests_networks_are_plain_and_apart_from_the_machines() {
    let text = guest_config();
    let guest = load(text.as_bytes()).unwrap().guest.unwrap();
    assert_eq!(guest.subnets[1].to_string(), "172.16.0.0/12");
    assert_eq!(guest.machines[0].mask(), 0xffff_f000);
    assert_eq!(guest.lease_s, 600);
    assert_eq!(load(VALID.as_bytes()).unwrap().guest, None);

    let refuse = |from: &str, to: &str, want: &str| {
        assert!(text.contains(from), "{from}");
        refused(&text.replacen(from, to, 1), want);
    };
    for bad in [
        "10.20.0.1/16",
        "10.20.0.0",
        "10.20.0.0/33",
        "10.20.0.0/016",
        "10.20.0.0/+16",
        "0.0.0.0/0",
        "0.0.0.0/7",
        "fd00::/64",
        "",
    ] {
        refuse("10.20.0.0/16", bad, "is not an IPv4 network");
        refuse("10.77.0.0/20", bad, "is not an IPv4 network");
    }
    refuse("172.16.0.0/12", "10.20.0.0/16", "listed twice");
    refuse(
        "[\"10.77.0.0/20\", \"192.0.2.7/32\"]",
        "[]",
        "names no network",
    );
    // Either way round, one inside the other.
    refuse("192.0.2.7/32", "172.31.255.255/32", "overlaps");
    refuse("10.77.0.0/20", "10.0.0.0/8", "overlaps");
    for (seconds, fits) in [(59, false), (60, true), (86_400, true), (86_401, false)] {
        let text = text.replacen("lease_s = 600", &format!("lease_s = {seconds}"), 1);
        if fits {
            assert!(load(text.as_bytes()).is_ok(), "{seconds}");
        } else {
            refused(&text, "60 to 86400");
        }
    }
    refuse("lease_s = 600\n", "", "lease_s");
    refuse("lease_s = 600", "lease_s = 600\nvlans = [1]", "vlans");

    let guest = "[guest]\nsubnets = [\"10.20.0.0/16\"]\n\
                 machines = [\"10.77.0.0/20\"]\nlease_s = 600\n\n[[mount]]";
    refused(
        &fixed_issuer().replacen("[[mount]]", guest, 1),
        "runs no guests",
    );
}

/// The guests' range on the LAN is a part of it, and a machine that runs none
/// names it too.
#[test]
fn the_lans_guests_have_a_part_of_the_machines_network() {
    let text = lan_config();
    let lan = load(text.as_bytes()).unwrap().lan.unwrap();
    assert_eq!(lan.guests.len(), 2);
    for (range, why) in [
        ("10.78.0.0/22", "is no part of"),
        // All of it, or more: no machine would hear another.
        ("10.77.0.0/20", "is no part of"),
        ("10.77.0.0/16", "is no part of"),
        ("192.0.2.7/32", "is no part of"),
        ("10.20.4.0/24", "is no part of"),
        ("10.77.12.1/22", "is not an IPv4 network"),
        ("10.77.8.8/32", "listed twice"),
    ] {
        refused(&text.replacen("10.77.12.0/22", range, 1), why);
    }
    refused(
        &text.replacen("guests = [\"10.77.12.0/22\", \"10.77.8.8/32\"]", "", 1),
        "guests",
    );
    // Without guests of its own, on a worker and on an issuer.
    for text in [VALID.to_owned(), fixed_issuer()] {
        let config = load(text.replacen("[[mount]]", LAN, 1).as_bytes()).unwrap();
        assert!(config.guest.is_none() && config.lan.is_some());
    }
}

#[test]
fn mounts_may_not_target_what_the_init_mounts() {
    refused(
        &with("target = \"/tmp\"", "target = \"/proc\""),
        "what the init mounts itself",
    );
    refused(
        &with("target = \"/tmp\"", "target = \"/var/lib/ninelives\""),
        "what the init mounts itself",
    );
    let twice = with(
        "[[service]]\nname = \"firewall\"",
        "[[mount]]\ntarget = \"/tmp\"\nfstype = \"tmpfs\"\noptions = \"\"\n\n[[service]]\nname = \"firewall\"",
    );
    refused(&twice, "mounted twice");
}

// Services: identity.

#[test]
fn names_are_unique_and_plain() {
    refused(
        &with("name = \"time\"", "name = \"firewall\""),
        "name used twice",
    );
    refused(&with("name = \"time\"", "name = \"Time\""), "name must be");
}

#[test]
fn uid_0_the_init_ids_and_shared_ids_are_refused() {
    refused(&with("uid = 1002", "uid = 0"), "must not be 0");
    refused(&with("gid = 1002", "gid = 900"), "must not be the init's");
    refused(
        &with("uid = 1002", "uid = 1001"),
        "uid 1001 is also firewall's",
    );
    refused(
        &with("gid = 1002", "gid = 1001"),
        "gid 1001 is also firewall's",
    );
}

// Services: phases, kinds and roles.

#[test]
fn phase_0_allows_only_once_services() {
    refused(
        &with(
            "phase = 1\nkind = \"long-running\"",
            "phase = 0\nkind = \"long-running\"",
        ),
        "phase 0 allows only",
    );
}

#[test]
fn once_services_need_a_run_timeout_and_only_they_have_one() {
    refused(&with("run_timeout_s = 30\n", ""), "needs `run_timeout_s`");
    refused(
        &with(
            "stop_timeout_s = 135",
            "stop_timeout_s = 135\nrun_timeout_s = 10",
        ),
        "only for `once`",
    );
}

#[test]
fn role_gated_services_start_after_the_join() {
    refused(
        &with(
            "roles = [\"core\"]\nphase = 3",
            "roles = [\"core\"]\nphase = 2",
        ),
        "after the join's (2)",
    );
    refused(
        &with(
            "roles = [\"core\"]\nphase = 3",
            "roles = [\"core\"]\nphase = 1",
        ),
        "after the join's (2)",
    );
    // Without a join nothing writes the role.
    refused(
        &with("first_boot = true\n", ""),
        "no `first_boot` service runs the join",
    );
}

/// The join's `--join-env` decides which names the issuer may set, so it
/// must be exactly the services' `join_env` names, and `--data` the mount.
#[test]
fn the_join_s_arguments_match_the_config() {
    const NAMES: &str =
        "FELIXD_NODE_ID,FELIX_AUTH_TENANT,FELIX_BROKERS,FELIX_CONTROLPLANE_URL,FELIX_SERVER_NAME";
    let args = format!("\"--data\", \"/var/lib/ninelives\", \"--join-env\", \"{NAMES}\"");
    let want = "the join's `exec` must end with";
    for wrong in [
        // Another mount, a name missing, an extra name, the wrong order,
        // a repeated name, no arguments, an extra argument.
        args.replace("/var/lib/ninelives", "/var/lib/other"),
        args.replace("FELIXD_NODE_ID,", ""),
        args.replace("FELIX_SERVER_NAME", "FELIX_SERVER_NAME,PATH_EXTRA"),
        args.replace(
            "FELIXD_NODE_ID,FELIX_AUTH_TENANT",
            "FELIX_AUTH_TENANT,FELIXD_NODE_ID",
        ),
        args.replace("FELIXD_NODE_ID,", "FELIXD_NODE_ID,FELIXD_NODE_ID,"),
        String::new(),
        format!("{args}, \"--verbose\""),
    ] {
        let exec = if wrong.is_empty() {
            "exec = [\"/usr/lib/ninelives/nl-join\"]".to_owned()
        } else {
            format!("exec = [\"/usr/lib/ninelives/nl-join\", {wrong}]")
        };
        refused(
            &with(
                &format!("exec = [\"/usr/lib/ninelives/nl-join\", {args}]"),
                &exec,
            ),
            want,
        );
    }
    // With no service taking values, `--join-env` is left out.
    refused(
        &with(
            "join_env = [\"FELIX_BROKERS\", \"FELIX_AUTH_TENANT\", \"FELIX_CONTROLPLANE_URL\", \"FELIX_SERVER_NAME\", \"FELIXD_NODE_ID\"]\n",
            "",
        ),
        "must end with `--data /var/lib/ninelives`",
    );
    // A name a second service adds joins the list.
    refused(
        &with(
            "landlock.write = [\"/var/lib/ninelives/credentials/felixd\"]",
            "landlock.write = [\"/var/lib/ninelives/credentials/felixd\"]\njoin_env = [\"FELIX_EXTRA\"]",
        ),
        want,
    );
}

#[test]
fn the_join_is_unique_once_and_on_every_role() {
    refused(
        &with(
            "run_timeout_s = 30\n",
            "run_timeout_s = 30\nfirst_boot = true\n",
        ),
        "more than one `first_boot`",
    );
    refused(
        &with(
            "roles = [\"core\", \"storage\", \"worker\"]\nphase = 2",
            "roles = [\"core\", \"storage\"]\nphase = 2",
        ),
        "the join runs on every role",
    );
}

#[test]
fn roles_are_known_and_listed_once() {
    refused(
        &with(
            "roles = [\"core\", \"storage\"]",
            "roles = [\"core\", \"edge\"]",
        ),
        "unknown role `edge`",
    );
    refused(
        &with(
            "roles = [\"core\", \"storage\"]",
            "roles = [\"core\", \"core\"]",
        ),
        "listed twice",
    );
    refused(
        &with("roles = [\"core\", \"storage\"]", "roles = []"),
        "names no role",
    );
}

// Services: environment.

#[test]
fn env_and_join_env_are_disjoint() {
    refused(
        &with("\"FELIX_BROKERS\", ", "\"FELIX_CA_FILE\", "),
        "in both `env` and `join_env`",
    );
}

#[test]
fn a_brokers_file_is_beside_the_credentials_the_service_reads() {
    let line = "join_env = [\"FELIX_BROKERS\", ";
    let file = |path: &str| with(line, &format!("brokers_file = \"{path}\"\n{line}"));
    let c = load(file("/var/lib/ninelives/credentials/felixd/brokers").as_bytes()).unwrap();
    let felixd = c.services.iter().find(|s| s.name == "felixd").unwrap();
    assert!(felixd.brokers_file.is_some());
    for path in [
        "/var/lib/ninelives/credentials/felixd/token.jwt",
        "/var/lib/ninelives/credentials/broker/brokers",
        "/var/lib/ninelives/credentials/felixd/../broker/brokers",
        "/etc/brokers",
        "brokers",
        "",
    ] {
        refused(&file(path), "`brokers_file` must be `brokers` in");
    }
    // A service that takes no list from the join.
    refused(
        &file("/var/lib/ninelives/credentials/felixd/brokers")
            .replace("\"FELIX_BROKERS\", ", "")
            .replace("FELIX_BROKERS,", ""),
        "which is not in `join_env`",
    );
}

/// `env_unless`: a file in a service's `state_dir`, and names the service
/// sets, each once, none an S10 setting; not on phase 0 or the join.
#[test]
fn env_unless_names_a_state_dir_file_and_the_services_own_names() {
    let line = "join_env = [\"FELIX_BROKERS\", ";
    let unless = |file: &str, drop: &str| {
        with(
            line,
            &format!("env_unless = {{ file = \"{file}\", drop = [{drop}] }}\n{line}"),
        )
    };
    let good = unless(
        "/var/lib/ninelives/time/off",
        "\"FELIX_CA_FILE\", \"FELIX_BROKERS\"",
    );
    let c = load(good.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let felixd = c.services.iter().find(|s| s.name == "felixd").unwrap();
    let got = felixd.env_unless.as_ref().unwrap();
    assert_eq!(got.drop, ["FELIX_CA_FILE", "FELIX_BROKERS"]);
    assert_eq!(got.beneath("/var/lib/ninelives"), Some("time/off"));
    for file in [
        "/var/lib/ninelives/off",
        "/var/lib/ninelives/nobody/off",
        "/var/lib/ninelives/time/../join/role",
        "/var/lib/ninelives/time/",
        "/var/lib/ninelives/time//off",
        "/var/lib/ninelivesx/time/off",
        "/etc/off",
        "time/off",
    ] {
        refused(
            &unless(file, "\"FELIX_CA_FILE\""),
            "is not a plain path in a service's `state_dir`",
        );
    }
    let file = "/var/lib/ninelives/time/off";
    refused(&unless(file, ""), "`env_unless.drop` is empty");
    refused(
        &unless(file, "\"FELIX_CA_FILE\", \"FELIX_CA_FILE\""),
        "lists `FELIX_CA_FILE` twice",
    );
    refused(
        &unless(file, "\"FELIX_OTHER\""),
        "which is in neither `env` nor `join_env`",
    );
    // An S10 setting stays, so a listener never loses its client CA.
    refused(
        &with(
            "FELIX_CA_FILE = ",
            "FELIX_CONTROLPLANE_METRICS_BIND = \"127.0.0.1:9101\", FELIX_CA_FILE = ",
        )
        .replacen(
            line,
            &format!(
                "env_unless = {{ file = \"{file}\", drop = [\"FELIX_CONTROLPLANE_METRICS_BIND\"] }}\n{line}"
            ),
            1,
        ),
        "an S10 setting the image always sets",
    );
    refused(
        &with(
            "landlock.read = [\"/usr/lib/ninelives/firewall.nft\"]",
            "landlock.read = [\"/usr/lib/ninelives/firewall.nft\"]\nenv = { A = \"1\" }\n\
             env_unless = { file = \"/var/lib/ninelives/time/off\", drop = [\"A\"] }",
        ),
        "`env_unless` is refused on phase 0 and on the join",
    );
    refused(
        &unless(file, "\"FELIX_CA_FILE\"").replacen(
            "env_unless = { file",
            "env_unless = { other = 1, file",
            1,
        ),
        "other",
    );
}

#[test]
fn loader_variables_are_refused_in_either_list() {
    refused(&with("FELIX_CA_FILE = ", "LD_PRELOAD = "), "LD_PRELOAD");
    refused(
        &with("\"FELIX_BROKERS\", ", "\"GLIBC_TUNABLES\", "),
        "GLIBC_TUNABLES",
    );
    refused(
        &with("\"FELIX_BROKERS\", ", "\"LD_LIBRARY_PATH\", "),
        "LD_LIBRARY_PATH",
    );
}

#[test]
fn join_env_is_refused_on_a_service_with_capabilities() {
    refused(
        &with(
            "ambient = [\"CAP_SYS_TIME\"]",
            "ambient = [\"CAP_SYS_TIME\"]\njoin_env = [\"FELIX_BROKERS\"]",
        ),
        "refused on a service with capabilities",
    );
}

/// Every `join_env` value travels in one `start` datagram to the launcher.
#[test]
fn join_env_must_fit_one_start() {
    let names: Vec<String> = (0..8).map(|i| format!("\"FELIX_EXTRA_{i}\", ")).collect();
    refused(
        &with(
            "\"FELIX_BROKERS\", ",
            &format!("\"FELIX_BROKERS\", {}", names.concat()),
        ),
        "`join_env` is too long",
    );
}

#[test]
fn env_names_are_plain() {
    refused(
        &with("\"FELIX_BROKERS\", ", "\"felix-brokers\", "),
        "not an environment variable name",
    );
    refused(
        &with("\"FELIX_BROKERS\", ", "\"FELIXD_NODE_ID\", "),
        "lists `FELIXD_NODE_ID` twice",
    );
}

// Services: privilege.

#[test]
fn capabilities_only_for_firewall_time_and_network_and_only_theirs() {
    refused(
        &with(
            "ambient = [\"CAP_SYS_TIME\"]",
            "ambient = [\"CAP_NET_ADMIN\"]",
        ),
        "`CAP_NET_ADMIN` is not allowed for time",
    );
    refused(
        &with(
            "ambient = [\"CAP_NET_ADMIN\"]",
            "ambient = [\"CAP_SYS_ADMIN\"]",
        ),
        "not allowed for firewall",
    );
    let felixd_with_cap = felixd_block().replacen(
        "oom_score_adj = 0",
        "oom_score_adj = 0\nambient = [\"CAP_KILL\"]",
        1,
    );
    refused(
        &VALID.replacen(felixd_block(), &felixd_with_cap, 1),
        "only the firewall, time, network and net-bridge",
    );
}

#[test]
fn oom_score_adj_minus_1000_is_refused() {
    refused(
        &with("oom_score_adj = 0", "oom_score_adj = -1000"),
        "-1000 is refused",
    );
    refused(
        &with("oom_score_adj = 0", "oom_score_adj = 1001"),
        "-999 to 1000",
    );
}

#[test]
fn landlock_paths_are_plain_and_writes_stay_out_of_proc() {
    refused(
        &with(
            "landlock.write = [\"/var/lib/ninelives/time\"]",
            "landlock.write = [\"/proc/sys\"]",
        ),
        "at, under or above /proc",
    );
    refused(
        &with(
            "landlock.write = [\"/var/lib/ninelives/time\"]",
            "landlock.write = [\"/proc\"]",
        ),
        "at, under or above /proc",
    );
    refused(
        &with(
            "landlock.read = [\"/etc/chrony\"]",
            "landlock.read = [\"/etc/../root\"]",
        ),
        "not a plain path",
    );
    refused(
        &with(
            "landlock.read = [\"/etc/chrony\"]",
            "landlock.read = [\"etc\"]",
        ),
        "not an absolute path",
    );
    refused(
        &with("\"/dev/null\", ", "\"/etc/passwd\", "),
        "is not a file under /dev",
    );
}

#[test]
fn no_write_rule_reaches_the_cgroup_tree() {
    for path in [
        "/sys",
        "/sys/fs",
        "/sys/fs/cgroup",
        "/sys/fs/cgroup/ninelives",
        "/sys/fs/cgroup/ninelives/felixd/run/cgroup.procs",
    ] {
        refused(
            &with(
                "landlock.write = [\"/var/lib/ninelives/time\"]",
                &format!("landlock.write = [\"{path}\"]"),
            ),
            "at, under or above /sys/fs/cgroup",
        );
    }
    // Reading is not moving: a read rule there is left to review.
    let read = with(
        "landlock.read = [\"/etc/chrony\"]",
        "landlock.read = [\"/etc/chrony\", \"/sys/fs/cgroup\"]",
    );
    assert!(load(read.as_bytes()).is_ok());
    let beside = with(
        "landlock.write = [\"/var/lib/ninelives/time\"]",
        "landlock.write = [\"/sys/fs/cgroupx\"]",
    );
    assert!(load(beside.as_bytes()).is_ok());
}

#[test]
fn a_write_rule_under_procfs_lookalike_is_allowed() {
    // `/process` is not under `/proc`.
    let text = with(
        "landlock.write = [\"/var/lib/ninelives/time\"]",
        "landlock.write = [\"/process\"]",
    );
    assert!(load(text.as_bytes()).is_ok());
}

#[test]
fn a_renewal_helper_shares_its_services_ids_and_writes_only_its_credentials() {
    refused(
        &with("renews = \"felixd\"", "renews = \"felixctl\""),
        "not a service",
    );
    refused(
        &with(
            "uid = 1105\ngid = 1105\nseccomp",
            "uid = 1106\ngid = 1105\nseccomp",
        ),
        "runs at felixd's uid and gid",
    );
    refused(
        &with(
            "landlock.write = [\"/var/lib/ninelives/credentials/felixd\"]",
            "landlock.write = [\"/var/lib/ninelives/credentials\"]",
        ),
        "must be exactly",
    );
    refused(
        &with(
            "landlock.write = [\"/var/lib/ninelives/credentials/felixd\"]",
            "landlock.write = [\"/var/lib/ninelives/credentials/felixd\", \"/var/lib/ninelives/trust\"]",
        ),
        "must be exactly",
    );
}

/// A service in `nl-stop` could write the request FIFO and stop the machine.
#[test]
fn no_service_is_in_nl_stop() {
    refused(&with("gid = 1003", "gid = 901"), "nl-stop's");
}

/// A service in `nl-inspect` sees every process in `/proc`: only the test
/// image's inspector, with no capabilities, may be.
#[test]
fn only_the_inspector_is_in_nl_inspect() {
    refused(
        &with("gid = 1003", "gid = 902"),
        "only a service named nl-inspect with no ambient capabilities",
    );
    let inspector =
        with("name = \"time\"", "name = \"nl-inspect\"").replacen("gid = 1002", "gid = 902", 1);
    refused(&inspector, "nl-inspect's");
    assert!(inspector.contains("ambient = [\"CAP_SYS_TIME\"]\n"));
    let inspector = inspector.replacen("ambient = [\"CAP_SYS_TIME\"]\n", "", 1);
    if let Err(Problems(found)) = load(inspector.as_bytes()) {
        assert!(
            !found.iter().any(|p| p.contains("nl-inspect's")),
            "{found:?}"
        );
    }
}

#[test]
fn a_renewal_helper_is_the_only_shared_uid() {
    // The helper shares felixd's ids without a uid problem.
    let Err(Problems(found)) = load(with("uid = 1003", "uid = 0").as_bytes()) else {
        panic!("accepted")
    };
    assert!(!found.iter().any(|f| f.contains("1105")), "{found:#?}");
}

// Services: state, exec, cgroup.

/// Two state directories whose paths hash to one project id would share a
/// quota; `glbvs` and `yacxa` are such a pair under FNV-1a.
#[test]
fn two_directories_never_share_a_project() {
    assert_eq!(
        crate::data::project_id("glbvs"),
        crate::data::project_id("yacxa")
    );
    let text = with("state_dir = \"time\"", "state_dir = \"glbvs\"").replacen(
        "state_dir = \"felixd\"",
        "state_dir = \"yacxa\"",
        1,
    );
    refused(&text, "directory yacxa: its project id is also glbvs's");
}

#[test]
fn state_dir_and_quota_come_together() {
    refused(&with("quota = \"16M\"\n", ""), "needs a `quota`");
    refused(&with("state_dir = \"time\"\n", ""), "which is not set");
    // A project quota of 0 is no limit at all.
    refused(&with("quota = \"16M\"", "quota = \"0\""), "at least 1M");
    refused(&with("quota = \"16M\"", "quota = \"512K\""), "at least 1M");
    refused(
        &with("state_dir = \"time\"", "state_dir = \"../etc\""),
        "one directory name",
    );
}

#[test]
fn sizes_parse_and_bad_ones_are_refused() {
    let mut p = Problems::default();
    assert_eq!(parse_size("0", "x", &mut p), Some(0));
    assert_eq!(parse_size("4096", "x", &mut p), Some(4096));
    assert_eq!(parse_size("64K", "x", &mut p), Some(64 << 10));
    assert_eq!(parse_size("1T", "x", &mut p), Some(1 << 40));
    assert!(p.0.is_empty());
    for bad in [
        "",
        "G",
        "1g",
        "1.5G",
        "-1",
        "1 G",
        "99999999999999999999",
        "20000000T",
    ] {
        let mut p = Problems::default();
        assert_eq!(parse_size(bad, "x", &mut p), None, "{bad}");
        assert_eq!(p.0.len(), 1, "{bad}");
    }
    refused(
        &with("quota = \"16M\"", "quota = \"16MB\""),
        "is not a size",
    );
    refused(
        &with("memory_max = \"2G\"", "memory_max = \"lots\""),
        "is not a size",
    );
}

#[test]
fn exec_and_seccomp_are_absolute() {
    refused(
        &with("exec = [\"/usr/sbin/chronyd\"", "exec = [\"chronyd\""),
        "not an absolute path",
    );
    refused(
        &with(
            "exec = [\"/usr/lib/ninelives/nl-join\", \"--data\", \"/var/lib/ninelives\", \"--join-env\", \"FELIXD_NODE_ID,FELIX_AUTH_TENANT,FELIX_BROKERS,FELIX_CONTROLPLANE_URL,FELIX_SERVER_NAME\"]",
            "exec = []",
        ),
        "`exec` is empty",
    );
    refused(
        &with(
            "seccomp = \"/usr/lib/ninelives/seccomp/join.bpf\"",
            "seccomp = \"join.bpf\"",
        ),
        "not an absolute path",
    );
}

#[test]
fn cgroup_values_are_in_range() {
    refused(
        &with(
            "cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", memory_max = \"2G\"",
            "cpu_weight = 0, memory_min = \"0\", memory_low = \"0\", memory_max = \"2G\"",
        ),
        "cpu_weight",
    );
    refused(
        &with(
            "io_weight = 100, pids_max = 1024 }\nquota = \"1G\"",
            "io_weight = 100, pids_max = 0 }\nquota = \"1G\"",
        ),
        "pids_max",
    );
}

#[test]
fn path_rules() {
    let ok = |s| {
        let mut p = Problems::default();
        check_path(s, "x", &mut p);
        p.0.is_empty()
    };
    assert!(ok("/"));
    assert!(ok("/usr/lib"));
    assert!(!ok("usr/lib"));
    assert!(!ok("/usr//lib"));
    assert!(!ok("/usr/lib/"));
    assert!(!ok("/usr/./lib"));
    assert!(!ok("/usr/../lib"));
    assert!(under("/proc", "/proc"));
    assert!(under("/proc/1", "/proc"));
    assert!(!under("/process", "/proc"));
}

// Holes found in review.

#[test]
fn ids_that_mean_unchanged_or_nobody_are_refused() {
    refused(&with("uid = 1002", "uid = 4294967295"), "at most 65533");
    refused(&with("gid = 1002", "gid = 65534"), "at most 65533");
}

#[test]
fn a_write_rule_above_proc_is_refused() {
    refused(
        &with(
            "landlock.write = [\"/var/lib/ninelives/time\"]",
            "landlock.write = [\"/\"]",
        ),
        "above /proc",
    );
}

#[test]
fn state_dirs_of_the_init_and_join_are_reserved() {
    for dir in ["init", "join", "credentials", "trust", "children", "tpm"] {
        refused(
            &with("state_dir = \"time\"", &format!("state_dir = \"{dir}\"")),
            "belongs to the init or the join",
        );
    }
}

#[test]
fn a_renewal_helper_cannot_renew_the_join_or_be_once() {
    let text = with("renews = \"felixd\"", "renews = \"join\"").replacen(
        "uid = 1105\ngid = 1105\nseccomp",
        "uid = 1003\ngid = 1003\nseccomp",
        1,
    );
    refused(&text, "not a long-running service");
}

#[test]
fn capabilities_are_tied_to_the_phase_and_kind() {
    refused(
        &with("phase = 0\nkind = \"once\"", "phase = 1\nkind = \"once\""),
        "only in phase 0",
    );
    refused(
        &with(
            "name = \"time\"\nroles = [\"core\", \"storage\", \"worker\"]\nphase = 1",
            "name = \"time\"\nroles = [\"core\", \"storage\", \"worker\"]\nphase = 3",
        ),
        "only in phase 1",
    );
}

#[test]
fn join_env_and_renewal_helpers_start_after_the_join() {
    refused(
        &with("renews = \"felixd\"", "renews = \"felixd\"\n").replacen(
            "name = \"renew-felixd\"\nroles = [\"core\", \"storage\", \"worker\"]\nphase = 3",
            "name = \"renew-felixd\"\nroles = [\"core\", \"storage\", \"worker\"]\nphase = 1",
            1,
        ),
        "renews a certificate the join writes, so its phase",
    );
    refused(
        &with(
            "roles = [\"core\", \"storage\", \"worker\"]\nphase = 5",
            "roles = [\"core\", \"storage\", \"worker\"]\nphase = 2",
        ),
        "takes values from the join",
    );
}

#[test]
fn only_services_like_felix_reboot_on_a_lost_launcher() {
    // I23: no `once` service, none with a capability, none before the join.
    refused(
        &with(
            "first_boot = true\n",
            "first_boot = true\non_launcher_loss = \"reboot\"\n",
        ),
        "is only for a long-running service",
    );
    let time = "state_dir = \"time\"\n";
    let text = with(time, &format!("{time}on_launcher_loss = \"reboot\"\n"));
    refused(
        &text,
        "`on_launcher_loss = \"reboot\"` is refused on a service with capabilities",
    );
    refused(
        &text,
        "reboots the machine when its launcher is lost, so its phase must be after the join's",
    );
    refused(
        &with(
            "state_dir = \"felixd\"\non_launcher_loss = \"reboot\"",
            "state_dir = \"felixd\"\non_launcher_loss = \"restart\"",
        ),
        "`restart` is not reboot or fail",
    );
    // `fail` is the default, and may be written out.
    let text = with(
        "state_dir = \"felixd\"\non_launcher_loss = \"reboot\"",
        "state_dir = \"felixd\"\non_launcher_loss = \"fail\"",
    );
    let config = load(text.as_bytes()).expect("loads");
    let felixd = config.services.iter().find(|s| s.name == "felixd");
    assert_eq!(felixd.map(|s| s.reboot_on_loss), Some(false));
    let config = load(VALID.as_bytes()).expect("loads");
    let rebooting: Vec<&str> = config
        .services
        .iter()
        .filter(|s| s.reboot_on_loss)
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(
        rebooting,
        [
            "renew-felixd",
            "felix-controlplane",
            "felix-broker",
            "felixd"
        ]
    );
}

#[test]
fn mounts_cannot_sit_above_under_or_over_protected_paths() {
    for target in [
        "/sys/fs",
        "/usr/lib/ninelives",
        "/proc/x",
        "/dev/shm",
        "/",
        "/var/lib",
        "/var/lib/ninelives/x",
    ] {
        refused(
            &with("target = \"/tmp\"", &format!("target = \"{target}\"")),
            "what the init mounts itself",
        );
    }
    refused(
        &with(
            "data_mount = \"/var/lib/ninelives\"",
            "data_mount = \"/proc/x\"",
        ),
        "machine.data_mount",
    );
    refused(
        &with(
            "data_mount = \"/var/lib/ninelives\"",
            "data_mount = \"/usr/data\"",
        ),
        "machine.data_mount",
    );
}

#[test]
fn mounts_must_be_nosuid_and_nodev() {
    refused(
        &with("options = \"nosuid,nodev,", "options = \"nodev,"),
        "must include `nosuid`",
    );
    refused(
        &with("options = \"nosuid,nodev,", "options = \"nosuid,"),
        "must include `nodev`",
    );
}

#[test]
fn mount_flags_the_init_does_not_set_are_refused() {
    for flag in ["ro", "noatime", "relatime", "bind", "exec"] {
        refused(
            &with(
                "options = \"nosuid,nodev,",
                &format!("options = \"nosuid,nodev,{flag},"),
            ),
            &format!("`{flag}` is a mount flag the init does not set"),
        );
    }
}

#[test]
fn the_images_config_passes() {
    let text = include_str!("../../../images/init.toml");
    let config = load(text.as_bytes()).expect("images/init.toml loads");
    assert_eq!(config.machine.init_uid, crate::privilege::INIT_UID);
    assert_eq!(config.machine.init_gid, crate::privilege::INIT_GID);
}

#[test]
fn glibcs_unsafe_variables_are_refused() {
    for name in ["GCONV_PATH", "LOCPATH", "NLSPATH", "MALLOC_TRACE", "TMPDIR"] {
        refused(&with("FELIX_CA_FILE = ", &format!("{name} = ")), name);
        refused(&with("\"FELIX_BROKERS\", ", &format!("\"{name}\", ")), name);
    }
}

#[test]
fn the_inits_own_names_are_reserved() {
    for name in ["init", "kernel"] {
        refused(
            &with("name = \"time\"", &format!("name = \"{name}\"")),
            "the init's own",
        );
    }
    // The kernel log's file sits beside the services' output.
    assert_eq!(crate::output::KERNEL, "kernel");
}

#[test]
fn core_dumps_stay_off_and_memory_limits_are_ordered() {
    refused(
        &with(
            "rlimits = { nofile = 65536 }",
            "rlimits = { nofile = 65536, core = 1 }",
        ),
        "`rlimits.core` must be 0",
    );
    refused(
        &with(
            "rlimits = { nofile = 65536 }",
            "rlimits = { nofile = 1048577 }",
        ),
        "`rlimits.nofile` must be at most 1048576",
    );
    refused(
        &with(
            "memory_low = \"0\", memory_max = \"2G\"",
            "memory_low = \"4G\", memory_max = \"2G\"",
        ),
        "memory_min <= memory_low <= memory_max",
    );
}

#[test]
fn two_services_cannot_share_a_state_dir() {
    let text = with("state_dir = \"felixd\"", "state_dir = \"time\"");
    refused(&text, "`state_dir` `time` is used by another service");
}

#[test]
fn ports_are_tcp_or_udp_with_a_plain_number() {
    for bad in [
        "tcp/0",
        "tcp/65536",
        "tcp/080",
        "tcp/+80",
        "tcp/ 80",
        "sctp/80",
        "TCP/80",
        "tcp80",
        "tcp/",
    ] {
        refused(
            &with("connect = [\"udp/123\"]", &format!("connect = [\"{bad}\"]")),
            "is not tcp/N or udp/N with N 1 to 65535",
        );
    }
    refused(
        &with(
            "connect = [\"udp/123\"]",
            "connect = [\"udp/123\", \"udp/123\"]",
        ),
        "`udp/123` listed twice",
    );
    let c = load(
        with(
            "connect = [\"udp/123\"]",
            "connect = [\"udp/1\", \"tcp/65535\"]",
        )
        .as_bytes(),
    )
    .unwrap_or_else(|p| panic!("{p:#?}"));
    let time = c.services.iter().find(|s| s.name == "time").unwrap();
    assert_eq!(
        time.connect,
        [
            Port {
                proto: Proto::Udp,
                number: 1
            },
            Port {
                proto: Proto::Tcp,
                number: 65535
            }
        ]
    );
}

#[test]
fn phase_0_has_no_network_rules() {
    refused(
        &with(
            "run_timeout_s = 30\n",
            "run_timeout_s = 30\nconnect = [\"tcp/443\"]\n",
        ),
        "a phase 0 service has no `connect`, `connect_local`, `listen`, `listen_local`, `metadata` or `nts`",
    );
    refused(
        &with(
            "run_timeout_s = 30\n",
            "run_timeout_s = 30\nconnect_local = [\"tcp/9095\"]\n",
        ),
        "a phase 0 service has no `connect`, `connect_local`, `listen`, `listen_local`, `metadata` or `nts`",
    );
}

#[test]
fn nts_servers_and_time_service_nts_flag_validate_strictly() {
    // Valid bare-metal NTS configuration: unicast IPv4 + IPv6, time sets nts = true,
    // without wildcard udp/123 in connect.
    let valid_nts = VALID
        .replacen(
            "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\n",
            "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\nnts_servers = [\"162.159.200.1\", \"2606:4700:f1::1\"]\n",
            1,
        )
        .replacen("connect = [\"udp/123\"]\n", "nts = true\n", 1);
    let c = load(valid_nts.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(c.machine.nts_servers.len(), 2);
    assert!(c.services.iter().any(|s| s.name == "time" && s.nts));

    // Loopback / multicast / duplicate NTS addresses are refused.
    for bad in ["127.0.0.1", "0.0.0.0", "224.0.0.1", "::ffff:162.159.200.1"] {
        let text = VALID.replacen(
            "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\n",
            &format!(
                "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\nnts_servers = [\"{bad}\"]\n"
            ),
            1,
        );
        refused(&text, "not a unicast address on the network");
    }

    // `nts = true` without `machine.nts_servers` is refused.
    let no_servers = VALID.replacen("connect = [\"udp/123\"]\n", "nts = true\n", 1);
    refused(
        &no_servers,
        "`nts` is true but `machine.nts_servers` lists no address",
    );

    // `nts = true` on a non-time service is refused.
    let wrong_service = VALID
        .replacen(
            "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\n",
            "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\nnts_servers = [\"162.159.200.1\"]\n",
            1,
        )
        .replacen("metadata = true\n", "metadata = true\nnts = true\n", 1);
    refused(&wrong_service, "only the `time` service may enable `nts`");

    // Listing wildcard udp/123 alongside `nts = true` is refused (S15).
    let wildcard_ntp = VALID
        .replacen(
            "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\n",
            "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\nnts_servers = [\"162.159.200.1\"]\n",
            1,
        )
        .replacen(
            "connect = [\"udp/123\"]\n",
            "connect = [\"udp/123\"]\nnts = true\n",
            1,
        );
    refused(&wildcard_ntp, "`nts` pins udp/123 to `machine.nts_servers`");
}

#[test]
fn only_long_running_services_listen_and_never_two_on_one_port() {
    refused(
        &with(
            "connect = [\"tcp/443\"]",
            "connect = [\"tcp/443\"]\nlisten = [\"tcp/9000\"]",
        ),
        "only a long-running service may `listen` or `listen_local`",
    );
    refused(
        &with("listen = [\"tcp/8443\"]", "listen = [\"tcp/7000\"]"),
        "listens on tcp/7000 as service felix-controlplane does",
    );
}

#[test]
fn a_local_listen_is_a_listener_like_any_other() {
    let local = with(
        "listen = [\"tcp/8443\"]",
        "listen = [\"tcp/8443\"]\nlisten_local = [\"tcp/8080\"]",
    );
    let c = load(local.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let cp = c
        .services
        .iter()
        .find(|s| s.name == "felix-controlplane")
        .unwrap();
    assert_eq!(
        cp.listen_local,
        [Port {
            proto: Proto::Tcp,
            number: 8080
        }]
    );
    refused(
        &with(
            "listen = [\"tcp/8443\"]",
            "listen = [\"tcp/8443\"]\nlisten_local = [\"tcp/8443\"]",
        ),
        "listens on tcp/8443 in both `listen` and `listen_local`",
    );
    refused(
        &with(
            "listen = [\"tcp/8443\"]",
            "listen = [\"tcp/8443\"]\nlisten_local = [\"tcp/7000\"]",
        ),
        "listens on tcp/7000 as service felix-controlplane does",
    );
    refused(
        &with(
            "connect = [\"tcp/443\"]",
            "connect = [\"tcp/443\"]\nlisten_local = [\"tcp/9000\"]",
        ),
        "only a long-running service may `listen` or `listen_local`",
    );
}

#[test]
fn a_local_connect_is_tcp_on_loopback_alone() {
    let local = with(
        "connect = [\"tcp/443\"]",
        "connect = [\"tcp/443\"]\nconnect_local = [\"tcp/9095\"]",
    );
    let c = load(local.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let s = c.services.iter().find(|s| s.name == "join").unwrap();
    assert_eq!(
        s.connect_local,
        [Port {
            proto: Proto::Tcp,
            number: 9095
        }]
    );
    // Landlock has no UDP right, and the packet filter accepts loopback.
    refused(
        &with(
            "connect = [\"tcp/443\"]",
            "connect = [\"tcp/443\"]\nconnect_local = [\"udp/9095\"]",
        ),
        "`connect_local` takes TCP ports only",
    );
    refused(
        &with(
            "connect = [\"tcp/443\"]",
            "connect = [\"tcp/443\"]\nconnect_local = [\"tcp/443\"]",
        ),
        "connects to tcp/443 in both `connect` and `connect_local`",
    );
}

#[test]
fn only_the_join_reaches_metadata_and_only_where_there_is_one() {
    refused(
        &with(
            "connect = [\"udp/123\"]",
            "connect = [\"udp/123\"]\nmetadata = true",
        ),
        "only the `first_boot` service (the join) may reach `metadata`",
    );
    refused(
        &with("metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]\n", ""),
        "`metadata` is true but `machine.metadata` lists no address",
    );
}

#[test]
fn metadata_addresses_are_unicast_and_listed_once() {
    let line = "metadata = [\"169.254.169.254\", \"fd00:ec2::254\"]";
    for bad in [
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "::",
        "224.0.0.1",
        "ff02::1",
        "::ffff:169.254.169.254",
    ] {
        refused(
            &with(line, &format!("metadata = [\"{bad}\"]")),
            &format!("`{bad}` is not a unicast address on the network"),
        );
    }
    refused(
        &with(
            line,
            "metadata = [\"169.254.169.254\", \"169.254.169.254\"]",
        ),
        "listed twice",
    );
    refused(
        &with(line, "metadata = [\"metadata.google.internal\"]"),
        "is not an IPv4 or IPv6 address",
    );
}

/// The development image's serial shell, as images/development/init.toml
/// will have it: valid on its own after `VALID`.
const SHELL: &str = r#"
[[service]]
name = "nl-shell"
roles = ["core", "storage", "worker"]
phase = 9
kind = "long-running"
exec = ["/usr/bin/dash", "-i"]
uid = 1950
gid = 1950
console = true
seccomp = "/usr/lib/ninelives/seccomp/dev-shell.bpf"
landlock.read = ["/"]
landlock.execute = ["/usr"]
stop_timeout_s = 5
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "64M", io_weight = 100, pids_max = 64 }
"#;

#[test]
fn one_console_service_loads() {
    let config = load(format!("{VALID}{SHELL}").as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let consoles: Vec<&str> = config
        .services
        .iter()
        .filter(|s| s.console)
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(consoles, ["nl-shell"]);
    // No service in VALID has one: it is off unless written.
    let config = load(VALID.as_bytes()).expect("loads");
    assert!(config.services.iter().all(|s| !s.console));
}

#[test]
fn the_console_service_is_one_plain_long_running_service() {
    let second = SHELL
        .replace("\"nl-shell\"", "\"nl-shell-2\"")
        .replace("1950", "1951");
    refused(
        &format!("{VALID}{SHELL}{second}"),
        "more than one `console` service",
    );
    refused(
        &format!(
            "{VALID}{}",
            SHELL.replace(
                "kind = \"long-running\"",
                "kind = \"once\"\nrun_timeout_s = 30"
            )
        ),
        "`console` is only for a long-running service",
    );
    refused(
        &format!(
            "{VALID}{}",
            SHELL.replace(
                "console = true",
                "console = true\nambient = [\"CAP_SYS_TIME\"]"
            )
        ),
        "`console` is refused with `ambient` or `join_env`",
    );
    refused(
        &format!(
            "{VALID}{}",
            SHELL.replace(
                "console = true",
                "console = true\njoin_env = [\"FELIX_BROKERS\"]"
            )
        ),
        "`console` is refused with `ambient` or `join_env`",
    );
    refused(
        &format!(
            "{VALID}{}",
            SHELL.replace(
                "console = true",
                "console = true\non_launcher_loss = \"reboot\""
            )
        ),
        "`console` is refused with `on_launcher_loss = \"reboot\"`",
    );
    refused(
        &format!("{VALID}{}", SHELL.replace("phase = 9", "phase = 0")),
        "`console` is refused on phase 0 and the join",
    );
    refused(
        &format!(
            "{VALID}{}",
            SHELL.replace("console = true", "console = \"yes\"")
        ),
        "console",
    );
}

#[test]
fn only_the_console_service_may_be_in_nl_stop() {
    let stop = SHELL.replace("gid = 1950", "gid = 901");
    load(format!("{VALID}{stop}").as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    refused(
        &format!("{VALID}{}", stop.replace("console = true\n", "")),
        "gid 901 is nl-stop's",
    );
}

/// The development image's own config, as the image build appends it.
#[test]
fn the_development_shell_loads() {
    let base = include_str!("../../../images/init.toml");
    let shell = include_str!("../../../images/development/init.toml");
    let config = load(format!("{base}\n{shell}").as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let s = config
        .services
        .iter()
        .find(|s| s.console)
        .expect("a console service");
    assert_eq!((s.name.as_str(), s.gid), ("nl-shell", STOP_GID));
}

/// The test image's sysctl probe, as images/test/init.toml has it.
const SYSCTL_PROBE_SERVICE: &str = r#"
[[service]]
name = "probe-sysctl"
roles = ["core", "storage", "worker"]
phase = 9
kind = "once"
run_timeout_s = 60
exec = ["/usr/lib/ninelives/init", "probe", "sysctl"]
uid = 1907
gid = 1907
ambient = ["CAP_NET_ADMIN"]
seccomp = "/usr/lib/ninelives/seccomp/test-allow.bpf"
landlock = { read = ["/usr", "/proc"], execute = ["/usr"] }
stop_timeout_s = 5
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "64M", io_weight = 100, pids_max = 16 }
"#;

/// Only a test-image init lets the sysctl probe hold `CAP_NET_ADMIN`.
#[cfg(not(feature = "test-image"))]
#[test]
fn a_production_init_refuses_the_sysctl_probe() {
    refused(
        &format!("{VALID}{SYSCTL_PROBE_SERVICE}"),
        "only the firewall, time, network and net-bridge services may hold capabilities",
    );
}

/// A test-image init takes exactly the sysctl probe, and nothing near it:
/// another program, another capability, another name or a long-running
/// service still holds capabilities against the usual rule.
#[cfg(feature = "test-image")]
#[test]
fn a_test_image_init_takes_exactly_the_sysctl_probe() {
    let text = format!("{VALID}{SYSCTL_PROBE_SERVICE}");
    load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let near = [
        ("\"probe\", \"sysctl\"]", "\"probe\", \"inspect\"]"),
        (
            "ambient = [\"CAP_NET_ADMIN\"]",
            "ambient = [\"CAP_NET_ADMIN\", \"CAP_NET_RAW\"]",
        ),
        (
            "ambient = [\"CAP_NET_ADMIN\"]",
            "ambient = [\"CAP_SYS_ADMIN\"]",
        ),
        ("name = \"probe-sysctl\"", "name = \"probe-sysctl2\""),
        (
            "kind = \"once\"\nrun_timeout_s = 60\n",
            "kind = \"long-running\"\n",
        ),
    ];
    for (from, to) in near {
        assert_eq!(SYSCTL_PROBE_SERVICE.matches(from).count(), 1, "{from}");
        let service = SYSCTL_PROBE_SERVICE.replacen(from, to, 1);
        refused(
            &format!("{VALID}{service}"),
            "only the firewall, time, network and net-bridge services may hold capabilities",
        );
    }
}

// The config partition for provisioning.

/// An issuer's services (issuer.md, "Where it runs"): VALID's machine,
/// firewall and time, then `nl-issuer provision` with the config
/// partition, and no join.
pub(crate) fn issuer(provision: &str) -> String {
    let join = VALID.find("[[service]]\nname = \"join\"").unwrap();
    format!("{}{provision}", VALID.get(..join).unwrap())
}

pub(crate) const PROVISION: &str = r#"[[service]]
name = "issuer-provision"
roles = ["core", "storage", "worker"]
phase = 2
kind = "once"
config_partition = "issuer/registry"
exec = ["/usr/lib/ninelives/nl-issuer", "provision", "--data", "/var/lib/ninelives"]
uid = 1010
gid = 1010
state_dir = "issuer"
quota = "64M"
seccomp = "/usr/lib/ninelives/seccomp/issuer.bpf"
landlock.execute = ["/usr"]
landlock.write = ["/var/lib/ninelives/issuer"]
stop_timeout_s = 5
run_timeout_s = 300
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "128M", io_weight = 100, pids_max = 16 }
"#;

/// `PROVISION` with one exact substring replaced.
fn provision_with(from: &str, to: &str) -> String {
    assert_eq!(PROVISION.matches(from).count(), 1, "`{from}` in PROVISION");
    issuer(&PROVISION.replacen(from, to, 1))
}

/// A second provisioning service, `nl-people`'s, on its own partition
/// label, uid and `state_dir`.
pub(crate) const PEOPLE: &str = r#"[[service]]
name = "people-provision"
roles = ["core", "storage", "worker"]
phase = 2
kind = "once"
config_partition = "people/config"
partition_label = "ninelives-people"
exec = ["/usr/lib/ninelives/nl-people", "provision", "--data", "/var/lib/ninelives"]
uid = 1011
gid = 1011
state_dir = "people"
quota = "16M"
seccomp = "/usr/lib/ninelives/seccomp/issuer.bpf"
landlock.execute = ["/usr"]
landlock.write = ["/var/lib/ninelives/people"]
stop_timeout_s = 5
run_timeout_s = 300
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "128M", io_weight = 100, pids_max = 16 }
"#;

fn gates(c: &Config) -> Vec<(&str, &str, &str)> {
    c.config_partition_gates()
        .into_iter()
        .map(|g| (g.service, g.label, g.file))
        .collect()
}

#[test]
fn a_provisioning_service_holds_the_config_partition_until_its_file() {
    let c = load(issuer(PROVISION).as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let provision = c.services.last().unwrap();
    assert_eq!(
        provision.config_partition.as_deref(),
        Some("issuer/registry")
    );
    assert_eq!(
        provision.config_label(),
        Some(crate::config_partition::LABEL)
    );
    assert!(
        c.services
            .iter()
            .filter(|s| s.config_label().is_some())
            .count()
            == 1
    );
    assert_eq!(
        gates(&c),
        [("issuer-provision", "ninelives-config", "issuer/registry")]
    );
    assert!(!c.config_partition_gates()[0].first_boot);
    // On a cluster machine, the join holds it until its role.
    let c = load(VALID.as_bytes()).unwrap();
    assert_eq!(gates(&c), [("join", "ninelives-config", ROLE_FILE)]);
    assert!(c.config_partition_gates()[0].first_boot);
    let holders: Vec<&str> = c
        .services
        .iter()
        .filter(|s| s.config_label().is_some())
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(holders, ["join"]);
    // Without either, nothing opens it.
    let c = load(issuer("").as_bytes()).unwrap();
    assert!(c.config_partition_gates().is_empty());
}

#[test]
fn two_provisioning_services_each_hold_their_own_partition() {
    let c = load(issuer(&format!("{PROVISION}\n{PEOPLE}")).as_bytes())
        .unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(
        gates(&c),
        [
            ("issuer-provision", "ninelives-config", "issuer/registry"),
            ("people-provision", "ninelives-people", "people/config"),
        ]
    );
    // Naming the default label is the same as leaving it out.
    let explicit = PROVISION.replace(
        "config_partition = \"issuer/registry\"\n",
        "config_partition = \"issuer/registry\"\npartition_label = \"ninelives-config\"\n",
    );
    let c = load(issuer(&format!("{explicit}\n{PEOPLE}")).as_bytes())
        .unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(gates(&c).len(), 2);
}

#[test]
fn one_holder_a_partition_and_never_beside_the_join() {
    // Two services on one label, by default or by name.
    let second = PROVISION
        .replace("issuer-provision", "issuer-provision-2")
        .replace("1010", "1011")
        .replace("issuer/registry", "issuer2/registry")
        .replace("state_dir = \"issuer\"", "state_dir = \"issuer2\"")
        .replace("ninelives/issuer\"", "ninelives/issuer2\"");
    refused(
        &issuer(&format!("{PROVISION}\n{second}")),
        "two `config_partition` services would hold one partition label",
    );
    let people_on_config = PEOPLE.replace("\"ninelives-people\"", "\"ninelives-config\"");
    refused(
        &issuer(&format!("{PROVISION}\n{people_on_config}")),
        "two `config_partition` services would hold one partition label",
    );
    let two_people = PEOPLE
        .replace("people-provision", "people-provision-2")
        .replace("1011", "1012")
        .replace("people/config", "people2/config")
        .replace("state_dir = \"people\"", "state_dir = \"people2\"")
        .replace("ninelives/people\"", "ninelives/people2\"");
    refused(
        &issuer(&format!("{PROVISION}\n{PEOPLE}\n{two_people}")),
        "two `config_partition` services would hold one partition label",
    );
    // The join holds the config partition, so no provisioning service
    // runs beside it, whatever its label.
    refused(
        &format!("{VALID}\n{PROVISION}"),
        "a `config_partition` service and a `first_boot` service would share one partition",
    );
    refused(
        &format!("{VALID}\n{PEOPLE}"),
        "a `config_partition` service and a `first_boot` service would share one partition",
    );
}

#[test]
fn a_partition_label_is_a_provisioning_partition_s_and_only_with_one() {
    for label in [
        "ninelives-data",
        "ninelives-root-a",
        "ninelives-verity-b",
        "esp",
        "ninelives-volumes",
        "ninelives-volumes-sums",
        "",
        "ninelives-people2",
        "NINELIVES-PEOPLE",
    ] {
        refused(
            &issuer(&PEOPLE.replace("\"ninelives-people\"", &format!("\"{label}\""))),
            &format!("`partition_label` `{label}` is not a provisioning partition"),
        );
    }
    refused(
        &issuer(&PEOPLE.replace("config_partition = \"people/config\"\n", "")),
        "`partition_label` is only for a `config_partition` service",
    );
}

#[test]
fn the_config_partition_service_is_a_plain_once_service() {
    refused(
        &provision_with("kind = \"once\"", "kind = \"long-running\"")
            .replace("run_timeout_s = 300\n", ""),
        "`config_partition` is only for a `once` service",
    );
    refused(
        &provision_with("phase = 2", "phase = 0"),
        "`config_partition` is refused on phase 0",
    );
    refused(
        &provision_with("kind = \"once\"", "kind = \"once\"\nfirst_boot = true"),
        "`config_partition` is refused on the join",
    );
    for extra in [
        "ambient = [\"CAP_NET_ADMIN\"]",
        "join_env = [\"FELIX_BROKERS\"]",
        "console = true",
    ] {
        refused(
            &provision_with("kind = \"once\"", &format!("kind = \"once\"\n{extra}")),
            "`config_partition` is refused with `ambient`, `join_env` or `console`",
        );
    }
}

#[test]
fn the_config_partition_file_is_in_the_services_state_dir() {
    refused(
        &provision_with("state_dir = \"issuer\"\nquota = \"64M\"\n", ""),
        "`config_partition` needs a `state_dir` for its file",
    );
    for file in [
        "/var/lib/ninelives/issuer/registry",
        "/issuer/registry",
        "../issuer/registry",
        "issuer/../join/role",
        "issuer/./registry",
        "issuer/../issuer/registry",
        "issuer",
        "issuer/",
        "issuer//registry",
        "issuer/registry/",
        "issuerx/registry",
        "time/registry",
        "join/role",
        "",
    ] {
        refused(
            &provision_with(
                "config_partition = \"issuer/registry\"",
                &format!("config_partition = \"{file}\""),
            ),
            &format!("`config_partition` `{file}` is not a plain relative path under `issuer/`"),
        );
    }
    // Deeper is fine.
    let deeper = provision_with(
        "config_partition = \"issuer/registry\"",
        "config_partition = \"issuer/done/registry\"",
    );
    assert!(load(deeper.as_bytes()).is_ok());
}

// ------------------------------------------------------- a fixed role

/// The issuer's long-running service, beside `PROVISION`.
pub(crate) const SERVE: &str = r#"[[service]]
name = "issuer-serve"
roles = ["core", "storage", "worker"]
phase = 3
kind = "long-running"
exec = ["/usr/lib/ninelives/nl-issuer", "serve", "--data", "/var/lib/ninelives"]
uid = 1010
gid = 1010
state_of = "issuer-provision"
listen = ["tcp/7443"]
seccomp = "/usr/lib/ninelives/seccomp/issuer.bpf"
landlock.execute = ["/usr"]
landlock.write = ["/var/lib/ninelives/issuer"]
stop_timeout_s = 10
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "256M", io_weight = 100, pids_max = 64 }
"#;

const JOINED_ROLES: &str = r#"roles = ["core", "storage", "worker"]"#;

/// An issuer machine: `machine.role = "issuer"`, its firewall and time,
/// provisioning and the issuer, each on the issuer role alone, no join.
pub(crate) fn fixed_issuer() -> String {
    issuer(&format!("{PROVISION}\n{SERVE}"))
        .replace(JOINED_ROLES, r#"roles = ["issuer"]"#)
        .replacen(
            "shutdown_budget_s = 0\n",
            "shutdown_budget_s = 0\nrole = \"issuer\"\n",
            1,
        )
}

#[test]
fn an_issuer_machine_fixes_its_role_and_needs_no_join() {
    let c = load(fixed_issuer().as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(c.machine.role, Some(Role::Issuer));
    assert!(c.services.iter().all(|s| s.roles == [Role::Issuer]));
    assert!(c.services.iter().all(|s| !s.first_boot));
    // Its provisioning still gets the partition until the registry exists.
    assert_eq!(
        c.config_partition_gates()
            .iter()
            .map(|g| g.file)
            .collect::<Vec<_>>(),
        ["issuer/registry"]
    );
    // A machine the join gives its role has none fixed.
    assert_eq!(load(VALID.as_bytes()).unwrap().machine.role, None);
}

#[test]
fn only_the_issuer_role_can_be_fixed() {
    for role in ["core", "storage", "worker", "core-dev", "Issuer", ""] {
        refused(
            &fixed_issuer().replace("role = \"issuer\"", &format!("role = \"{role}\"")),
            &format!("`{role}` cannot be fixed: only `issuer`"),
        );
    }
    refused(
        &fixed_issuer().replace("role = \"issuer\"", "role = 1"),
        "machine.role: must be a string",
    );
}

#[test]
fn every_service_of_a_fixed_role_machine_runs_on_that_role_alone() {
    let want = "`machine.role` is `issuer`, so every service runs on exactly that role";
    let both = fixed_issuer().replacen(r#"roles = ["issuer"]"#, r#"roles = ["core", "issuer"]"#, 1);
    refused(&both, want);
    let joined = fixed_issuer().replacen(r#"roles = ["issuer"]"#, JOINED_ROLES, 1);
    refused(&joined, want);
}

#[test]
fn a_fixed_role_machine_has_nothing_that_waits_on_a_join() {
    let fixed = fixed_issuer();
    // The join itself, on the issuer role.
    let at = VALID.find("[[service]]\nname = \"join\"").unwrap();
    let join = &VALID[at..];
    let join = &join[..join.find("\n[[service]]").unwrap()];
    refused(
        &format!(
            "{fixed}\n{}",
            join.replace(JOINED_ROLES, r#"roles = ["issuer"]"#)
        ),
        "`first_boot` is refused: a fixed-role machine has no join",
    );
    // Values from the join.
    let with = |extra: &str| {
        fixed.replacen(
            "listen = [\"tcp/7443\"]",
            &format!("listen = [\"tcp/7443\"]\n{extra}"),
            1,
        )
    };
    refused(
        &with("join_env = [\"FELIX_BROKERS\"]"),
        "`join_env` is refused: a fixed-role machine has no join to write it",
    );
    // A certificate the join writes.
    refused(
        &with("renews = \"issuer-provision\""),
        "`renews` is refused: a fixed-role machine has no join to write the certificate",
    );
}

#[test]
fn the_issuer_role_needs_the_machine_to_fix_it() {
    let text = fixed_issuer().replace("role = \"issuer\"\n", "");
    refused(
        &text,
        "`issuer` is never given by the join; it needs `machine.role = \"issuer\"`",
    );
    // Beside the join's roles too.
    refused(
        &VALID.replacen(
            JOINED_ROLES,
            r#"roles = ["core", "storage", "worker", "issuer"]"#,
            1,
        ),
        "`issuer` is never given by the join",
    );
}

// ------------------------------------------- serving the provisioned state

/// `fixed_issuer()` with one exact substring of its serving service
/// replaced.
fn serve_with(from: &str, to: &str) -> String {
    assert_eq!(SERVE.matches(from).count(), 1, "`{from}` in SERVE");
    fixed_issuer().replacen(
        &SERVE.replace(JOINED_ROLES, r#"roles = ["issuer"]"#),
        &SERVE
            .replacen(from, to, 1)
            .replace(JOINED_ROLES, r#"roles = ["issuer"]"#),
        1,
    )
}

#[test]
fn the_issuer_serves_provisionings_state_at_its_uid() {
    let c = load(fixed_issuer().as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let serve = c
        .services
        .iter()
        .find(|s| s.name == "issuer-serve")
        .unwrap();
    let provision = c
        .services
        .iter()
        .find(|s| s.name == "issuer-provision")
        .unwrap();
    assert_eq!(serve.state_of.as_deref(), Some("issuer-provision"));
    assert_eq!((serve.uid, serve.gid), (provision.uid, provision.gid));
    assert_eq!(serve.state_dir, None);
    // Without `state_of` the shared uid is another service's.
    refused(
        &serve_with("state_of = \"issuer-provision\"\n", ""),
        "uid 1010 is also issuer-provision's",
    );
}

#[test]
fn state_of_names_the_provisioning_service_and_takes_its_ids_and_roles() {
    refused(
        &serve_with("state_of = \"issuer-provision\"", "state_of = \"time\""),
        "`state_of` `time` is not the `config_partition` service",
    );
    refused(
        &serve_with("state_of = \"issuer-provision\"", "state_of = \"nobody\""),
        "`state_of` `nobody` is not a service",
    );
    refused(
        &serve_with(
            "state_of = \"issuer-provision\"",
            "state_of = \"issuer-serve\"",
        ),
        "`state_of` `issuer-serve` is not the `config_partition` service",
    );
    refused(
        &serve_with("uid = 1010", "uid = 1011"),
        "a `state_of` service runs at issuer-provision's uid and gid",
    );
    refused(
        &serve_with("gid = 1010", "gid = 1011"),
        "a `state_of` service runs at issuer-provision's uid and gid",
    );
    refused(
        &serve_with("phase = 3", "phase = 2"),
        "a `state_of` service starts in a later phase than issuer-provision (2)",
    );
}

#[test]
fn state_of_is_one_long_running_service_with_nothing_of_its_own() {
    refused(
        &serve_with(
            "kind = \"long-running\"",
            "kind = \"once\"\nrun_timeout_s = 5",
        ),
        "a `state_of` service is long-running",
    );
    refused(
        &serve_with(
            "listen = [\"tcp/7443\"]",
            "listen = [\"tcp/7443\"]\nstate_dir = \"serve\"\nquota = \"1M\"",
        ),
        "a `state_of` service has no `state_dir` of its own",
    );
    refused(
        &serve_with(
            "listen = [\"tcp/7443\"]",
            "listen = [\"tcp/7443\"]\nambient = [\"CAP_NET_BIND_SERVICE\"]",
        ),
        "`state_of` is refused with",
    );
    let second = SERVE
        .replace("issuer-serve", "issuer-serve-2")
        .replace("listen = [\"tcp/7443\"]\n", "")
        .replace(JOINED_ROLES, r#"roles = ["issuer"]"#);
    refused(
        &format!("{}\n{second}", fixed_issuer()),
        "more than one service takes `issuer-provision`'s state",
    );
}

// Role variants (init.md, "Role variants").

/// `felix-broker` on core alone, and its role variant on storage, with a
/// renewal helper for both.
const BROKER_STORAGE: &str = r#"
[[service]]
name = "felix-broker-storage"
roles = ["storage"]
role_variant_of = "felix-broker"
phase = 4
kind = "long-running"
exec = ["/usr/lib/felix/felix-broker"]
uid = 1102
gid = 1102
state_dir = "felix-broker-storage"
on_launcher_loss = "reboot"
seccomp = "/usr/lib/ninelives/seccomp/felix-broker.bpf"
landlock.execute = ["/usr"]
landlock.write = ["/var/lib/ninelives/felix-broker-storage", "/var/lib/ninelives/credentials/felix-broker"]
listen = ["tcp/7000", "udp/7000", "udp/7001"]
connect = ["tcp/8443"]
stop_timeout_s = 60
cgroup = { cpu_weight = 1000, memory_min = "1G", memory_low = "1G", memory_max = "max", io_weight = 1000, pids_max = 4096 }
quota = "100G"

[[service]]
name = "renew-felix-broker"
roles = ["core", "storage"]
phase = 3
kind = "long-running"
renews = "felix-broker"
exec = ["/usr/lib/ninelives/nl-renew", "broker"]
uid = 1102
gid = 1102
seccomp = "/usr/lib/ninelives/seccomp/renew.bpf"
landlock.execute = ["/usr"]
landlock.write = ["/var/lib/ninelives/credentials/felix-broker"]
connect = ["tcp/8443"]
stop_timeout_s = 5
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "64M", io_weight = 100, pids_max = 16 }
"#;

/// `VALID` with the broker on core alone and [`BROKER_STORAGE`] after it.
pub(crate) fn with_role_variant() -> String {
    let core = with(
        "name = \"felix-broker\"\nroles = [\"core\", \"storage\"]",
        "name = \"felix-broker\"\nroles = [\"core\"]",
    );
    format!("{core}{BROKER_STORAGE}")
}

/// One substring of [`with_role_variant`]'s config replaced, exactly once.
fn variant_with(from: &str, to: &str) -> String {
    let text = with_role_variant();
    assert_eq!(text.matches(from).count(), 1, "`{from}` must occur once");
    text.replacen(from, to, 1)
}

#[test]
fn a_role_variant_shares_its_services_account_and_credentials_on_other_roles() {
    let c = load(with_role_variant().as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    // One uid, two services, never on one machine: no uid problem, and
    // each role's ruleset has the one broker that runs there, with its own
    // ports.
    for (role, name, ports) in [
        (Role::Core, "felix-broker", 2),
        (Role::Storage, "felix-broker-storage", 3),
    ] {
        let running = crate::firewall::services(&c, crate::firewall::Scope::Role(role));
        let brokers: Vec<&str> = running
            .iter()
            .filter(|s| s.uid == 1102 && s.renews.is_none())
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(brokers, [name], "{role:?}");
        let listen = running
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.listen.len());
        assert_eq!(listen, Some(ports));
    }
    // The init makes the service's credential directory and none for the
    // variant, which uses the service's: the join writes it by that name.
    let dirs: Vec<String> = crate::data::dirs(&c).into_iter().map(|d| d.path).collect();
    assert!(dirs.iter().any(|d| d == "credentials/felix-broker"));
    assert!(!dirs.iter().any(|d| d == "credentials/felix-broker-storage"));
    assert!(dirs.iter().any(|d| d == "felix-broker-storage"));
}

/// Without the rule the program never starts on a machine, and only a joined
/// one would show it.
#[test]
fn a_program_no_execute_rule_covers_is_refused() {
    let program = "/usr/lib/felix/felix-controlplane";
    let exec = format!("exec = [\"{program}\"]");
    refused(
        &with(&exec, "exec = [\"/srv/felix-controlplane\"]"),
        "no Landlock `execute` rule covers its program `/srv/felix-controlplane`",
    );
    let end = "landlock.write = [\"/var/lib/ninelives/felix-controlplane\"]";
    for (rule, passes) in [
        ("/usr/lib/felix", true),
        (program, true),
        ("/usr/lib/fel", false),
        ("/usr/lib/ninelives", false),
    ] {
        let toml = with(
            &format!("landlock.execute = [\"/usr\"]\n{end}"),
            &format!("landlock.execute = [\"{rule}\"]\n{end}"),
        );
        assert_eq!(load(toml.as_bytes()).is_ok(), passes, "{rule}");
    }
}

#[test]
fn a_role_variant_is_its_service_on_roles_no_other_form_runs_on() {
    for (from, to, want) in [
        (
            "role_variant_of = \"felix-broker\"",
            "role_variant_of = \"felix-brokers\"",
            "is not a service",
        ),
        (
            "role_variant_of = \"felix-broker\"",
            "role_variant_of = \"felix-broker-storage\"",
            "not a service a role variant can vary",
        ),
        (
            "role_variant_of = \"felix-broker\"",
            "role_variant_of = \"renew-felix-broker\"",
            "not a service a role variant can vary",
        ),
        (
            "role_variant_of = \"felix-broker\"",
            "role_variant_of = \"join\"",
            "not a service a role variant can vary",
        ),
        // Its own roles: none the service, or another variant, runs on.
        (
            "roles = [\"storage\"]\nrole_variant_of",
            "roles = [\"core\", \"storage\"]\nrole_variant_of",
            "runs on no role felix-broker",
        ),
        // The service's account, program, filter, kind and phase.
        (
            "uid = 1102\ngid = 1102\nstate_dir = \"felix-broker-storage\"",
            "uid = 1103\ngid = 1102\nstate_dir = \"felix-broker-storage\"",
            "runs at felix-broker's uid and gid",
        ),
        (
            "exec = [\"/usr/lib/felix/felix-broker\"]\nuid = 1102\ngid = 1102\nstate_dir = \"felix-broker-storage\"",
            "exec = [\"/usr/lib/felix/felix-broker\", \"x\"]\nuid = 1102\ngid = 1102\nstate_dir = \"felix-broker-storage\"",
            "runs felix-broker's `exec` under its `seccomp`",
        ),
        (
            "seccomp = \"/usr/lib/ninelives/seccomp/felix-broker.bpf\"\nlandlock.execute = [\"/usr\"]\nlandlock.write = [\"/var/lib/ninelives/felix-broker-storage\"",
            "seccomp = \"/usr/lib/ninelives/seccomp/felixd.bpf\"\nlandlock.execute = [\"/usr\"]\nlandlock.write = [\"/var/lib/ninelives/felix-broker-storage\"",
            "runs felix-broker's `exec` under its `seccomp`",
        ),
        (
            "phase = 4\nkind = \"long-running\"\nexec = [\"/usr/lib/felix/felix-broker\"]\nuid = 1102\ngid = 1102\nstate_dir = \"felix-broker-storage\"",
            "phase = 5\nkind = \"long-running\"\nexec = [\"/usr/lib/felix/felix-broker\"]\nuid = 1102\ngid = 1102\nstate_dir = \"felix-broker-storage\"",
            "has felix-broker's `kind` and `phase`",
        ),
        // Nothing one machine's service may not share.
        (
            "role_variant_of = \"felix-broker\"",
            "role_variant_of = \"felix-broker\"\nambient = [\"CAP_NET_ADMIN\"]",
            "`role_variant_of` is refused with",
        ),
        // A helper renews the service, on every role a form of it runs on.
        (
            "renews = \"felix-broker\"",
            "renews = \"felix-broker-storage\"",
            "a role variant",
        ),
        (
            "roles = [\"core\", \"storage\"]\nphase = 3\nkind = \"long-running\"\nrenews = \"felix-broker\"",
            "roles = [\"core\"]\nphase = 3\nkind = \"long-running\"\nrenews = \"felix-broker\"",
            "its role variants' included",
        ),
    ] {
        refused(&variant_with(from, to), want);
    }
    // Without `role_variant_of`, the same uid and ports are another
    // service's.
    let unrelated = variant_with("role_variant_of = \"felix-broker\"\n", "");
    refused(&unrelated, "uid 1102 is also");
    refused(
        &unrelated,
        "listens on tcp/7000 as service felix-broker does",
    );
    // A variant still lists a port once.
    refused(
        &variant_with(
            "listen = [\"tcp/7000\", \"udp/7000\", \"udp/7001\"]",
            "listen = [\"tcp/7000\", \"udp/7000\", \"udp/7001\"]\nlisten_local = [\"udp/7001\"]",
        ),
        "in both `listen` and `listen_local`",
    );
}

/// N8: net-bridge makes the devices guests' frames cross, which only the
/// `[guest]` rules hold; an image with it and without them is refused, by
/// its name or by the program it runs.
#[test]
fn net_bridge_needs_the_guest_rules() {
    let service = |name: &str| {
        format!(
            "\n[[service]]\n\
             name = \"{name}\"\n\
             roles = [\"worker\"]\n\
             phase = 4\n\
             kind = \"long-running\"\n\
             exec = [\"/usr/lib/ninelives/nl-net-bridge\"]\n\
             uid = 1301\n\
             gid = 1301\n\
             seccomp = \"/usr/lib/ninelives/seccomp/net-bridge.bpf\"\n\
             landlock.execute = [\"/usr/lib/ninelives/nl-net-bridge\"]\n\
             stop_timeout_s = 10\n\
             cgroup = {{ cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", \
             memory_max = \"64M\", io_weight = 100, pids_max = 16 }}\n"
        )
    };
    for name in ["net-bridge", "bridges"] {
        refused(
            &format!("{VALID}{}", service(name)),
            "net-bridge makes guests' devices",
        );
        let with_rules = format!("{}{}", guest_config(), service(name));
        if let Err(Problems(found)) = load(with_rules.as_bytes()) {
            assert!(
                !found.iter().any(|f| f.contains("net-bridge makes")),
                "{found:#?}"
            );
        }
    }
}

// Restart FIFOs (renew.md, "The service's restart").

/// [`with_role_variant`] with a restart FIFO on the broker and its
/// variant: one FIFO for both, named after the broker.
fn with_restart_fifos() -> String {
    with_role_variant()
        .replace(
            "state_dir = \"felix-broker\"\n",
            "state_dir = \"felix-broker\"\nrestart_fifo = true\n",
        )
        .replace(
            "state_dir = \"felix-broker-storage\"\n",
            "state_dir = \"felix-broker-storage\"\nrestart_fifo = true\n",
        )
}

#[test]
fn a_role_variant_shares_its_services_restart_fifo() {
    let text = with_restart_fifos();
    let c = load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let families: Vec<(&str, Option<&str>)> = c
        .services
        .iter()
        .filter(|s| s.restart_fifo)
        .map(|s| (s.name.as_str(), s.restart_family()))
        .collect();
    assert_eq!(
        families,
        [
            ("felix-broker", Some("felix-broker")),
            ("felix-broker-storage", Some("felix-broker"))
        ]
    );
    // One FIFO, the broker's group, 0620, the init's.
    let fifos: Vec<_> = crate::runtime::nodes(&c)
        .into_iter()
        .filter(|n| n.path.contains("restart-"))
        .collect();
    assert_eq!(
        fifos,
        [crate::runtime::Node {
            path: "ninelives/init/restart-felix-broker",
            kind: crate::runtime::Kind::Fifo,
            uid: c.machine.init_uid,
            gid: 1102,
            mode: 0o620,
        }]
    );
}

#[test]
fn a_restart_fifo_is_for_a_long_running_service_and_all_its_forms() {
    // On the broker alone, not its variant.
    let split = with_role_variant().replace(
        "state_dir = \"felix-broker\"\n",
        "state_dir = \"felix-broker\"\nrestart_fifo = true\n",
    );
    refused(
        &split,
        "`restart_fifo` is the same for felix-broker and each of its role variants",
    );
    // On a renewal helper.
    refused(
        &with_restart_fifos().replace(
            "renews = \"felix-broker\"\n",
            "renews = \"felix-broker\"\nrestart_fifo = true\n",
        ),
        "`restart_fifo` is only for a long-running service",
    );
    // On a `once` service: the join.
    refused(
        &with(
            "first_boot = true\n",
            "first_boot = true\nrestart_fifo = true\n",
        ),
        "`restart_fifo` is only for a long-running service",
    );
    refused(
        &with_restart_fifos().replace("restart_fifo = true", "restart_fifo = \"yes\""),
        "must be true or false",
    );
}

#[test]
fn a_renewal_helper_may_write_its_services_restart_fifo_and_no_other() {
    let helper = "landlock.write = [\"/var/lib/ninelives/credentials/felix-broker\"]\nconnect";
    let fifo = |path: &str| {
        format!(
            "landlock.write = [\"/var/lib/ninelives/credentials/felix-broker\", \"{path}\"]\nconnect"
        )
    };
    let own = fifo("/run/ninelives/init/restart-felix-broker");
    load(with_restart_fifos().replace(helper, &own).as_bytes())
        .unwrap_or_else(|p| panic!("{p:#?}"));
    refused(
        &with_restart_fifos().replace(helper, &fifo("/run/ninelives/init/restart-felixd")),
        "or that and \"/run/ninelives/init/restart-felix-broker\"",
    );
    refused(
        &with_restart_fifos().replace(helper, &fifo("/run/ninelives/init/request")),
        "a renewal helper's Landlock write list must be exactly",
    );
    // Without a FIFO on its service, there is none to write.
    refused(
        &with_role_variant().replace(helper, &own),
        "a renewal helper's Landlock write list must be exactly [\"/var/lib/ninelives/credentials/felix-broker\"]",
    );
}

#[test]
fn data_encryption_policy_is_strictly_validated() {
    let with_machine =
        |extra: &str| VALID.replace("data_wait_s = 60\n", &format!("data_wait_s = 60\n{extra}"));

    // Default (omitted) is Off with default measured-boot PCRs.
    let default = load(VALID.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(default.machine.data_encryption, DataEncryption::Off);
    assert_eq!(default.machine.data_encryption_pcrs, vec![7, 11, 12, 13]);
    assert_eq!(default.machine.data_encryption_dev_keyfile, None);
    assert!(!default.machine.data_encryption_integrity);

    // Production TPM mode with default PCRs and optional integrity.
    let tpm = load(
        with_machine("data_encryption = \"tpm\"\ndata_encryption_integrity = true\n").as_bytes(),
    )
    .unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(tpm.machine.data_encryption, DataEncryption::Tpm);
    assert!(tpm.machine.data_encryption_integrity);
    assert!(tpm.machine.encryption_policy().is_ok());

    // Custom PCRs accepted under tpm mode.
    let custom = load(
        with_machine("data_encryption = \"tpm\"\ndata_encryption_pcrs = [7, 11]\n").as_bytes(),
    )
    .unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(custom.machine.data_encryption_pcrs, vec![7, 11]);

    // Explicit dev-fallback requires an explicit keyfile outside data_mount.
    let dev = load(
        with_machine(
            "data_encryption = \"dev-fallback\"\n\
             data_encryption_dev_keyfile = \"/run/dev-data.key\"\n",
        )
        .as_bytes(),
    )
    .unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(dev.machine.data_encryption, DataEncryption::DevFallback);
    assert!(dev.machine.encryption_policy().is_ok());

    // Invalid mode refused.
    refused(
        &with_machine("data_encryption = \"plaintext\"\n"),
        "expected `off`, `tpm`, or `dev-fallback`",
    );
    // dev_keyfile refused under production `tpm` and under `off`.
    refused(
        &with_machine(
            "data_encryption = \"tpm\"\n\
             data_encryption_dev_keyfile = \"/run/dev-data.key\"\n",
        ),
        "allowed only when `machine.data_encryption` is `dev-fallback`",
    );
    refused(
        &with_machine("data_encryption_dev_keyfile = \"/run/dev-data.key\"\n"),
        "allowed only when `machine.data_encryption` is `dev-fallback`",
    );
    // dev-fallback without a keyfile is refused.
    refused(
        &with_machine("data_encryption = \"dev-fallback\"\n"),
        "required when `machine.data_encryption` is `dev-fallback`",
    );
    // dev-fallback keyfile inside data_mount is refused.
    refused(
        &with_machine(
            "data_encryption = \"dev-fallback\"\n\
             data_encryption_dev_keyfile = \"/var/lib/ninelives/dev.key\"\n",
        ),
        "must not lie inside `machine.data_mount`",
    );
    // PCRs / integrity set while encryption is off are refused.
    refused(
        &with_machine("data_encryption_pcrs = [7, 11]\n"),
        "set while `machine.data_encryption` is off",
    );
    refused(
        &with_machine("data_encryption_integrity = true\n"),
        "set while `machine.data_encryption` is off",
    );
    // Invalid PCR values (empty, out of range, duplicate) are refused.
    refused(
        &with_machine("data_encryption = \"tpm\"\ndata_encryption_pcrs = []\n"),
        "must list at least one PCR",
    );
    refused(
        &with_machine("data_encryption = \"tpm\"\ndata_encryption_pcrs = [24]\n"),
        "every entry must be an integer 0..=23",
    );
    refused(
        &with_machine("data_encryption = \"tpm\"\ndata_encryption_pcrs = [7, 7]\n"),
        "duplicate PCR 7",
    );
}
