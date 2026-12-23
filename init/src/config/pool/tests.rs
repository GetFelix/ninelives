//! Each rule a pool is held to has a test that seeds one violation into a
//! valid pool on `VALID`'s last service, felixd, and expects that problem.

use super::super::tests::VALID;
use super::super::{Problems, load};
use super::*;

/// A pool of four slots for felixd's workers, as 0017's test plan has.
pub(crate) const POOL: &str = r#"
[service.children]
uids = { first = 200000, count = 4 }
gid = 2100
exec = "/usr/lib/felixd/felixd"
args_max = 8
fds = ["unix"]
seccomp = "/usr/lib/ninelives/seccomp/felixd-worker.bpf"
landlock = { read = ["/usr/lib", "/etc/ld.so.cache"], execute = ["/usr/lib/felixd/felixd"] }
rlimits = { nofile = 64, core = 0 }
oom_score_adj = 500
ceiling = { memory_max = "1G", cpu_weight = 100, pids_max = 64 }
"#;

pub(crate) fn with_pool(pool: &str) -> String {
    // felixd is VALID's last service, so the table lands on it.
    assert!(VALID.trim_end().ends_with("quota = \"1G\""));
    format!("{VALID}{pool}")
}

/// `POOL` with one exact substring replaced, on felixd.
fn pool_with(from: &str, to: &str) -> String {
    assert_eq!(
        POOL.matches(from).count(),
        1,
        "`{from}` must occur once in POOL"
    );
    with_pool(&POOL.replacen(from, to, 1))
}

fn refused(text: &str, want: &str) {
    match load(text.as_bytes()) {
        Ok(_) => panic!("accepted, expected a problem containing `{want}`"),
        Err(Problems(found)) => assert!(
            found.iter().any(|f| f.contains(want)),
            "no problem contains `{want}`; got {found:#?}"
        ),
    }
}

fn pool_of(text: &str) -> Pool {
    let c = load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let s = c.services.iter().find(|s| s.name == "felixd").unwrap();
    s.children.clone().expect("felixd has a pool")
}

#[test]
fn a_valid_pool_loads_with_every_value() {
    let pool = pool_of(&with_pool(POOL));
    assert_eq!((pool.first_uid, pool.count, pool.gid), (200_000, 4, 2100));
    assert_eq!(pool.uids(), 200_000..200_004);
    assert_eq!(pool.exec, "/usr/lib/felixd/felixd");
    assert_eq!(pool.args_max, 8);
    assert_eq!(pool.fds, vec![FdKind::Unix]);
    assert_eq!(pool.landlock.execute, vec!["/usr/lib/felixd/felixd"]);
    assert_eq!(pool.rlimits.get("nofile"), Some(&64));
    assert_eq!(pool.oom_score_adj, 500);
    assert_eq!(
        pool.ceiling,
        Ceiling {
            memory_max: 1 << 30,
            cpu_weight: 100,
            pids_max: 64
        }
    );
    assert_eq!(pool.state_quota, None);
    assert!(pool.env.is_empty());
}

#[test]
fn a_service_without_a_pool_has_none() {
    let c = load(VALID.as_bytes()).unwrap();
    assert!(c.services.iter().all(|s| s.children.is_none()));
}

#[test]
fn every_fd_kind_parses_and_each_is_listed_once() {
    let pool = pool_of(&pool_with(
        r#"fds = ["unix"]"#,
        r#"fds = ["block", "char 10:232", "unix", "tun", "file"]"#,
    ));
    assert_eq!(
        pool.fds,
        vec![
            FdKind::Block,
            FdKind::Char {
                major: 10,
                minor: 232
            },
            FdKind::Unix,
            FdKind::Tun,
            FdKind::File
        ]
    );
    refused(
        &pool_with(r#"fds = ["unix"]"#, r#"fds = ["unix", "unix"]"#),
        "`unix` is listed twice",
    );
    for bad in [
        "regular",
        "File",
        "char 10",
        "char :1",
        "char 10:x",
        "char -1:2",
        "char 12345678:1",
        "Unix",
    ] {
        refused(
            &pool_with(r#"fds = ["unix"]"#, &format!(r#"fds = ["{bad}"]"#)),
            &format!("`{bad}` is not block"),
        );
    }
    let many: Vec<String> = (0..17).map(|m| format!("\"char 1:{m}\"")).collect();
    refused(
        &pool_with(r#"fds = ["unix"]"#, &format!("fds = [{}]", many.join(", "))),
        "more than 16 kinds",
    );
}

#[test]
fn unknown_keys_and_ambient_are_refused() {
    refused(
        &pool_with("args_max = 8", "args_max = 8\nambient = [\"CAP_SETUID\"]"),
        "unknown key `ambient`",
    );
    refused(
        &pool_with("args_max = 8", "args_max = 8\nuser = \"x\""),
        "unknown key `user`",
    );
    refused(
        &pool_with(
            "uids = { first = 200000, count = 4 }",
            "uids = { first = 200000, count = 4, last = 9 }",
        ),
        "unknown key `last`",
    );
    refused(
        &pool_with("pids_max = 64 }", "pids_max = 64, io_weight = 1 }"),
        "unknown key `io_weight`",
    );
}

#[test]
fn required_keys_are_required() {
    for (from, key) in [
        ("gid = 2100\n", "gid"),
        ("exec = \"/usr/lib/felixd/felixd\"\n", "exec"),
        ("args_max = 8\n", "args_max"),
        (
            "seccomp = \"/usr/lib/ninelives/seccomp/felixd-worker.bpf\"\n",
            "seccomp",
        ),
        (
            "ceiling = { memory_max = \"1G\", cpu_weight = 100, pids_max = 64 }\n",
            "ceiling",
        ),
        ("uids = { first = 200000, count = 4 }\n", "uids"),
    ] {
        refused(&pool_with(from, ""), &format!("missing `{key}`"));
    }
}

#[test]
fn slots_are_one_to_256_in_the_pool_range() {
    refused(
        &pool_with("count = 4", "count = 0"),
        "`uids.count` must be 1 to 256",
    );
    refused(
        &pool_with("count = 4", "count = 257"),
        "`uids.count` must be 1 to 256",
    );
    pool_of(
        &pool_with("count = 4 }", "count = 256 }\n").replace("pids_max = 64", "pids_max = 512"),
    );
    // Below the pool range: a named user's, or nobody's.
    refused(
        &pool_with("first = 200000", "first = 1105"),
        "`uids` must lie within 65536",
    );
    refused(
        &pool_with("first = 200000", "first = 65534"),
        "`uids` must lie within 65536",
    );
    pool_of(&pool_with("first = 200000", "first = 65536"));
    // Past 2^31 - 1, -1 to setresuid included.
    refused(
        &pool_with("first = 200000", "first = 2147483646"),
        "`uids` must lie within 65536",
    );
    refused(
        &pool_with("first = 200000", "first = 4294967295"),
        "`uids` must lie within 65536",
    );
    pool_of(&pool_with(
        "first = 200000, count = 4",
        "first = 2147483644, count = 4",
    ));
}

#[test]
fn the_pool_group_is_its_own() {
    refused(
        &pool_with("gid = 2100", "gid = 0"),
        "`gid` must be 1 to 65533",
    );
    refused(
        &pool_with("gid = 2100", "gid = 70000"),
        "`gid` must be 1 to 65533",
    );
    refused(
        &pool_with("gid = 2100", "gid = 1105"),
        "`gid` is the service's own",
    );
    // Another service's group, or one of the init's.
    refused(
        &pool_with("gid = 2100", "gid = 1003"),
        "is a service's or the init's group",
    );
    refused(
        &pool_with("gid = 2100", "gid = 900"),
        "is a service's or the init's group",
    );
    refused(
        &pool_with("gid = 2100", "gid = 901"),
        "is a service's or the init's group",
    );
}

#[test]
fn two_pools_share_no_uid_and_no_group() {
    let base = with_pool(POOL);
    let twin = |first: u32, gid: u32| {
        let block = {
            let start = base.find("name = \"felixd\"").unwrap();
            base[start..].to_string()
        };
        let block = block
            .replace("name = \"felixd\"", "name = \"felixd-two\"")
            .replace("uid = 1105", "uid = 1106")
            .replace("gid = 1105", "gid = 1106")
            .replace("state_dir = \"felixd\"", "state_dir = \"felixd-two\"")
            .replace("on_launcher_loss = \"reboot\"\n", "")
            .replace("first = 200000", &format!("first = {first}"))
            .replace("gid = 2100", &format!("gid = {gid}"));
        format!("{base}\n[[service]]\n{block}")
    };
    // Apart and with groups of their own: both load.
    let c = load(twin(200_004, 2101).as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(
        c.services.iter().filter(|s| s.children.is_some()).count(),
        2
    );
    refused(&twin(200_003, 2101), "`uids` overlap felixd's pool");
    refused(&twin(199_997, 2101), "`uids` overlap felixd's pool");
    refused(&twin(200_100, 2100), "`gid` 2100 is another pool's too");
}

#[test]
fn only_a_long_running_service_without_capabilities_holds_a_pool() {
    // The firewall: a `once` step with a capability.
    let firewall_pool = POOL.replace("[service.children]", "children");
    let text = VALID.replacen(
        "run_timeout_s = 30\n",
        &format!(
            "run_timeout_s = 30\n{}\n",
            firewall_pool
                .lines()
                .skip(2)
                .map(|l| format!("children.{l}"))
                .collect::<Vec<_>>()
                .join("\n")
        ),
        1,
    );
    refused(&text, "a pool is only for a long-running service");
    refused(&text, "a pool is refused on a service with capabilities");
}

#[test]
fn paths_must_be_absolute_and_plain() {
    refused(
        &pool_with("exec = \"/usr/lib/felixd/felixd\"", "exec = \"felixd\""),
        "is not an absolute path",
    );
    refused(
        &pool_with(
            "seccomp = \"/usr/lib/ninelives/seccomp/felixd-worker.bpf\"",
            "seccomp = \"/usr/lib/../x.bpf\"",
        ),
        "is not a plain path",
    );
}

#[test]
fn landlock_keeps_children_off_the_cgroup_tree_and_proc() {
    for list in ["read", "execute", "write", "devices"] {
        for path in ["/sys/fs/cgroup", "/sys/fs/cgroup/felixd", "/sys", "/"] {
            let landlock = format!("landlock = {{ {list} = [\"{path}\"] }}");
            refused(
                &pool_with(
                    "landlock = { read = [\"/usr/lib\", \"/etc/ld.so.cache\"], execute = [\"/usr/lib/felixd/felixd\"] }",
                    &landlock,
                ),
                &format!("Landlock {list} rule `{path}` is at, under or above /sys/fs/cgroup"),
            );
        }
    }
    refused(
        &pool_with(
            "landlock = { read = [\"/usr/lib\", \"/etc/ld.so.cache\"], execute = [\"/usr/lib/felixd/felixd\"] }",
            "landlock = { write = [\"/proc/self\"] }",
        ),
        "Landlock write rule `/proc/self` is at, under or above /proc",
    );
    refused(
        &pool_with(
            "landlock = { read = [\"/usr/lib\", \"/etc/ld.so.cache\"], execute = [\"/usr/lib/felixd/felixd\"] }",
            "landlock = { devices = [\"/etc/kvm\"] }",
        ),
        "Landlock device `/etc/kvm` is not a file under /dev",
    );
}

#[test]
fn env_is_plain_and_never_a_loader_variable() {
    pool_of(&pool_with(
        "args_max = 8",
        "args_max = 8\nenv = { RUST_LOG = \"warn\" }",
    ));
    refused(
        &pool_with(
            "args_max = 8",
            "args_max = 8\nenv = { LD_PRELOAD = \"/x\" }",
        ),
        "`LD_PRELOAD` changes how programs load",
    );
    refused(
        &pool_with("args_max = 8", "args_max = 8\nenv = { rust_log = \"x\" }"),
        "`rust_log` is not an environment variable name",
    );
}

#[test]
fn limits_are_in_range() {
    refused(
        &pool_with("args_max = 8", "args_max = 0"),
        "`args_max` must be 1 to 512",
    );
    refused(
        &pool_with("args_max = 8", "args_max = 513"),
        "`args_max` must be 1 to 512",
    );
    refused(
        &pool_with("core = 0", "core = 1"),
        "`rlimits.core` must be 0",
    );
    refused(
        &pool_with("nofile = 64", "nofile = 1048577"),
        "`rlimits.nofile` must be at most 1048576",
    );
    refused(
        &pool_with("oom_score_adj = 500", "oom_score_adj = -1000"),
        "`oom_score_adj` must be -999 to 1000",
    );
    refused(
        &pool_with("memory_max = \"1G\"", "memory_max = \"max\""),
        "must be a size, not `max`",
    );
    refused(
        &pool_with("memory_max = \"1G\"", "memory_max = \"0\""),
        "`ceiling.memory_max` must be above 0",
    );
    refused(
        &pool_with("cpu_weight = 100", "cpu_weight = 0"),
        "`ceiling.cpu_weight` must be 1 to 10000",
    );
    refused(
        &pool_with("pids_max = 64", "pids_max = 7"),
        "`ceiling.pids_max` must be at least twice the number of slots: each slot's launcher counts too",
    );
}

#[test]
fn slot_state_has_a_quota_of_at_least_1m() {
    let pool = pool_of(&pool_with(
        "args_max = 8",
        "args_max = 8\nstate_quota = \"64M\"",
    ));
    assert_eq!(pool.state_quota, Some(64 << 20));
    refused(
        &pool_with("args_max = 8", "args_max = 8\nstate_quota = \"512K\""),
        "`state_quota` must be at least 1M",
    );
    refused(
        &pool_with("args_max = 8", "args_max = 8\nstate_quota = \"lots\""),
        "is not a size",
    );
    refused(
        &pool_with("args_max = 8", "args_max = 8\nstate = true"),
        "unknown key `state`",
    );
}

#[test]
fn a_pool_s_service_may_write_its_own_children_group_and_nothing_else_there() {
    let rule = "landlock.write = [\"/sys/fs/cgroup/ninelives/felixd/children\"]";
    let text = with_pool(POOL).replacen(
        "landlock.devices = [\"/dev/null\", \"/dev/urandom\"]",
        &format!("landlock.devices = [\"/dev/null\", \"/dev/urandom\"]\n{rule}"),
        1,
    );
    pool_of(&text);
    // Without a pool, or anywhere else in the tree, it is refused.
    let no_pool = VALID.replacen(
        "landlock.devices = [\"/dev/null\", \"/dev/urandom\"]",
        &format!("landlock.devices = [\"/dev/null\", \"/dev/urandom\"]\n{rule}"),
        1,
    );
    refused(&no_pool, "is at, under or above /sys/fs/cgroup");
    for other in [
        "/sys/fs/cgroup/ninelives/felixd",
        "/sys/fs/cgroup/ninelives/felixd/children/0",
        "/sys/fs/cgroup/ninelives/felix/broker/children",
    ] {
        let text = with_pool(POOL).replacen(
            "landlock.devices = [\"/dev/null\", \"/dev/urandom\"]",
            &format!("landlock.devices = [\"/dev/null\", \"/dev/urandom\"]\nlandlock.write = [\"{other}\"]"),
            1,
        );
        refused(&text, "is at, under or above /sys/fs/cgroup");
    }
}
