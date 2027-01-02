//! `init check` as CI runs it: the binary, not as PID 1, on a file
//! (init.md, "The config"). Exit 0 for a valid config, 1 for an invalid
//! one, 2 for usage or a file it cannot read.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::process::Command;

const INIT: &str = env!("CARGO_BIN_EXE_init");

fn example() -> String {
    let md = include_str!("../../docs/components/init.md");
    let section = &md[md.find("### The config").unwrap()..];
    let start = section.find("```toml\n").unwrap() + "```toml\n".len();
    let end = start + section[start..].find("```").unwrap();
    section[start..end].to_string()
}

fn write(dir: &std::path::Path, name: &str, text: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// A directory for one test, removed when it ends.
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for TempDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

fn tempdir(test: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("nl-init-check-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    TempDir(dir)
}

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

#[test]
fn a_valid_config_passes() {
    let dir = tempdir("a_valid_config_passes");
    let path = write(&dir, "ok.toml", &format!("{}{JOIN}", example()));
    let out = Command::new(INIT).arg("check").arg(&path).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok, 2 services"));
}

/// The config every image ships passes, so a change the init would refuse
/// at boot fails here instead.
#[test]
fn the_images_config_passes() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../images/init.toml");
    let out = Command::new(INIT).arg("check").arg(path).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The test image's config, images/test/init.toml's services after the
/// image's own (scripts/image_common.py, `variant_init_config`), passes
/// too, in the test image's own init.
#[cfg(feature = "test-image")]
#[test]
fn the_test_images_config_passes() {
    let dir = tempdir("the_test_images_config_passes");
    let base = include_str!("../../images/init.toml");
    let test = include_str!("../../images/test/init.toml");
    let path = write(
        &dir,
        "test.toml",
        &format!("{}\n\n{test}", base.trim_end_matches('\n')),
    );
    let out = Command::new(INIT).arg("check").arg(&path).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok, 30 services"));
}

/// A production init refuses the test image's config, and only for the
/// sysctl probe's capability, which only a test-image init allows.
#[cfg(not(feature = "test-image"))]
#[test]
fn a_production_init_refuses_the_test_images_config() {
    let dir = tempdir("a_production_init_refuses_the_test_images_config");
    let path = write(&dir, "test.toml", &variant_config(Some("test")));
    let out = Command::new(INIT).arg("check").arg(&path).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    let problems: Vec<&str> = err.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(problems.iter().all(|l| l.contains("probe-sysctl")), "{err}");
    assert!(
        err.contains(
            "only the firewall, time, network and net-bridge services may hold capabilities"
        ),
        "{err}"
    );
}

/// `/etc/passwd` and `/etc/group` as `scripts/image_stage.py` writes them
/// from `images/users.toml` and, for a variant, its own `users.toml`
/// after it (`scripts/image_common.py`, `variant_users`).
fn accounts(variant: Option<&str>) -> (String, String) {
    let mut passwd = String::new();
    let mut group = String::new();
    let mut files = vec![include_str!("../../images/users.toml")];
    match variant {
        Some("test") => files.push(include_str!("../../images/test/users.toml")),
        Some("development") => files.push(include_str!("../../images/development/users.toml")),
        Some("issuer") => files.push(include_str!("../../images/issuer/users.toml")),
        _ => files.push(include_str!("../../images/production/users.toml")),
    }
    for text in files {
        let table: toml::Table = text.parse().unwrap();
        for u in table
            .get("user")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let field = |k: &str| show(u.get(k).unwrap());
            passwd.push_str(&format!(
                "{0}:x:{1}:{2}:{0}:{3}:{4}\n",
                field("name"),
                field("uid"),
                field("gid"),
                field("home"),
                field("shell")
            ));
        }
        for g in table
            .get("group")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let field = |k: &str| show(g.get(k).unwrap());
            group.push_str(&format!("{}:x:{}:\n", field("name"), field("gid")));
        }
    }
    (passwd, group)
}

/// A string or a number from users.toml, as the build writes it.
fn show(v: &toml::Value) -> String {
    v.as_str()
        .map(str::to_string)
        .or_else(|| v.as_integer().map(|n| n.to_string()))
        .unwrap()
}

/// A variant's config, its own services after the image's, as
/// `variant_init_config` builds it; the issuer's machine also gets its
/// fixed role, as the first key of `[machine]` (`fix_issuer_role`).
fn variant_config(variant: Option<&str>) -> String {
    let base = include_str!("../../images/init.toml");
    let extra = match variant {
        Some("test") => include_str!("../../images/test/init.toml"),
        Some("development") => include_str!("../../images/development/init.toml"),
        Some("issuer") => include_str!("../../images/issuer/init.toml"),
        _ => include_str!("../../images/production/init.toml"),
    };
    let base = if variant == Some("issuer") {
        assert_eq!(base.matches("\n[machine]\n").count(), 1);
        // As scripts/image_common.py's fix_issuer_role: the base config's
        // services run on every machine, so on the issuer's on its role.
        base.replacen("\n[machine]\n", "\n[machine]\nrole = \"issuer\"\n", 1)
            .replace(
                "\nroles = [\"core\", \"storage\", \"worker\"]\n",
                "\nroles = [\"issuer\"]\n",
            )
    } else {
        base.to_string()
    };
    format!("{}\n\n{extra}", base.trim_end_matches('\n'))
}

/// The issuer image's config passes in the production init: nl-issuer
/// provisions with the config partition and nl-people with its own, each
/// serves its state as its own provisioning service's user, and only the
/// issuer's port and nl-people's are open.
#[test]
fn the_issuer_images_config_passes_and_opens_only_the_issuer_port() {
    let dir = tempdir("the_issuer_images_config_passes_and_opens_only_the_issuer_port");
    let path = write(&dir, "issuer.toml", &variant_config(Some("issuer")));
    let out = Command::new(INIT).arg("check").arg(&path).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok, 8 services"));
    let out = Command::new(INIT)
        .args([
            "firewall".as_ref(),
            "print".as_ref(),
            path.as_os_str(),
            "issuer".as_ref(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.matches("dport").count(), 2, "{text}");
    assert!(text.contains("tcp dport 7443 accept"), "{text}");
    assert!(text.contains("tcp dport 7444 accept"), "{text}");
}

/// The issuer image's config with nl-people's provisioning moved onto
/// the config partition, or onto a partition no image lays out for
/// provisioning, or a second holder of either label, is refused: one
/// partition, one holder.
#[test]
fn the_issuer_images_partitions_each_have_one_holder() {
    let dir = tempdir("the_issuer_images_partitions_each_have_one_holder");
    let image = variant_config(Some("issuer"));
    let people = "partition_label = \"ninelives-people\"\n";
    assert_eq!(image.matches(people).count(), 1);
    let cases = [
        (
            image.replace(people, "partition_label = \"ninelives-config\"\n"),
            "two `config_partition` services would hold one partition label",
        ),
        (
            image.replace(people, ""),
            "two `config_partition` services would hold one partition label",
        ),
        (
            image.replace(people, "partition_label = \"ninelives-data\"\n"),
            "`partition_label` `ninelives-data` is not a provisioning partition",
        ),
        (
            image.replace(
                "partition_label = \"ninelives-config\"\n",
                "partition_label = \"ninelives-people\"\n",
            ),
            "two `config_partition` services would hold one partition label",
        ),
    ];
    for (i, (text, want)) in cases.iter().enumerate() {
        let path = write(&dir, &format!("case{i}.toml"), text);
        let out = Command::new(INIT).arg("check").arg(&path).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "case {i}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(want), "case {i}: {err}");
    }
}

/// Every image's users and groups match its config, so a service added
/// without its account, or an account left behind, fails here as well as
/// in the image build's check of the sealed root.
#[test]
fn every_images_users_match_its_config() {
    let dir = tempdir("every_images_users_match_its_config");
    // Only the test image's own init takes the test image's config.
    let variants = if cfg!(feature = "test-image") {
        vec![None, Some("test"), Some("development"), Some("issuer")]
    } else {
        vec![None, Some("development"), Some("issuer")]
    };
    for variant in variants {
        let (passwd, group) = accounts(variant);
        let config = write(&dir, "init.toml", &variant_config(variant));
        let passwd = write(&dir, "passwd", &passwd);
        let group = write(&dir, "group", &group);
        let out = Command::new(INIT)
            .arg("check")
            .args([&config, &passwd, &group])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{variant:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains(" users"));
    }
}

#[cfg(feature = "test-image")]
#[test]
fn users_that_do_not_match_fail_and_unreadable_files_exit_2() {
    let dir = tempdir("users_that_do_not_match_fail_and_unreadable_files_exit_2");
    let (passwd, group) = accounts(Some("test"));
    let config = write(&dir, "init.toml", &variant_config(Some("test")));
    let passwd = write(
        &dir,
        "passwd",
        &passwd.replacen(":1901:1901:", ":1901:1902:", 1),
    );
    let group = write(&dir, "group", &group);
    let out = Command::new(INIT)
        .arg("check")
        .args([&config, &passwd, &group])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(
            "service probe-crash: runs as 1901:1901, but passwd's probe-crash is 1901:1902"
        ),
        "{err}"
    );
    assert!(out.stdout.is_empty());

    let out = Command::new(INIT)
        .arg("check")
        .args([&config, &dir.join("missing"), &group])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn an_invalid_config_fails_and_names_each_problem() {
    let dir = tempdir("an_invalid_config_fails_and_names_each_problem");
    let text = example().replacen("uid = 1105", "uid = 0", 1).replacen(
        "version = 1",
        "version = 1\ntypo = 1",
        1,
    );
    let path = write(&dir, "bad.toml", &text);
    let out = Command::new(INIT).arg("check").arg(&path).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown key `typo`"), "{err}");
    assert!(err.contains("must not be 0"), "{err}");
    assert!(out.stdout.is_empty());
}

#[test]
fn a_missing_file_a_directory_and_bad_usage_exit_2() {
    let dir = tempdir("a_missing_file_a_directory_and_bad_usage_exit_2");
    for args in [
        vec!["check".into(), dir.join("missing.toml").into_os_string()],
        vec!["check".into(), dir.to_path_buf().into_os_string()],
        vec!["check".into()],
        vec!["check".into(), "a.toml".into(), "passwd".into()],
        vec!["mount".into(), "/".into()],
    ] {
        let out = Command::new(INIT).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_fifo_is_refused_without_blocking() {
    let dir = tempdir("a_fifo_is_refused_without_blocking");
    let fifo = dir.join("fifo.toml");
    let _ = std::fs::remove_file(&fifo);
    let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(status.success());
    let out = Command::new(INIT).arg("check").arg(&fifo).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a regular file"));
}

#[test]
fn firewall_print_shows_the_ruleset_for_a_scope() {
    let dir = tempdir("firewall_print_shows_the_ruleset_for_a_scope");
    let path = write(&dir, "ok.toml", &format!("{}{JOIN}", example()));
    for scope in ["first-boot", "core", "storage", "worker"] {
        let out = Command::new(INIT)
            .args([
                "firewall".as_ref(),
                "print".as_ref(),
                path.as_os_str(),
                scope.as_ref(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.starts_with("table inet ninelives {\n"), "{text}");
        assert_eq!(text.matches("policy drop;").count(), 3, "{text}");
    }
}

/// An issuer machine (issuer.md, "Where it runs"): the image fixes its
/// role, and it runs provisioning and the issuer, and no join.
const ISSUER: &str = r#"
version = 1

[machine]
init_uid = 900
init_gid = 900
data_partition = "ninelives-data"
data_fstype = "ext4"
data_mount = "/var/lib/ninelives"
data_wait_s = 60
hostname = "issuer"
watchdog_s = 60
shutdown_budget_s = 0
metadata = []
role = "issuer"

[[service]]
name = "issuer-provision"
roles = ["issuer"]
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

[[service]]
name = "issuer-serve"
roles = ["issuer"]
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

#[test]
fn an_issuer_config_passes_and_opens_only_the_issuer_port() {
    let dir = tempdir("an_issuer_config_passes_and_opens_only_the_issuer_port");
    let path = write(&dir, "issuer.toml", ISSUER);
    let out = Command::new(INIT).arg("check").arg(&path).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok, 2 services"));
    let out = Command::new(INIT)
        .args([
            "firewall".as_ref(),
            "print".as_ref(),
            path.as_os_str(),
            "issuer".as_ref(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.matches("dport").count(), 1, "{text}");
    assert!(text.contains("tcp dport 7443 accept"), "{text}");

    // Without the fixed role the issuer's services name a role no join
    // gives, and nothing would ever start them.
    let unfixed = write(
        &dir,
        "unfixed.toml",
        &ISSUER.replace("role = \"issuer\"\n", ""),
    );
    let out = Command::new(INIT)
        .arg("check")
        .arg(&unfixed)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("is never given by the join"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn firewall_refuses_an_invalid_config_and_bad_usage() {
    let dir = tempdir("firewall_refuses_an_invalid_config_and_bad_usage");
    let bad = write(
        &dir,
        "bad.toml",
        &example().replacen("uid = 1105", "uid = 0", 1),
    );
    let out = Command::new(INIT)
        .args([
            "firewall".as_ref(),
            "print".as_ref(),
            bad.as_os_str(),
            "core".as_ref(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());

    let ok = write(&dir, "ok.toml", &format!("{}{JOIN}", example()));
    for args in [
        vec!["firewall", "print", "core"],
        vec!["firewall", "print", "ok.toml", "admin"],
        vec!["firewall", "flush", "ok.toml", "core"],
        vec!["firewall", "print", "ok.toml", "core", "extra"],
    ] {
        let args: Vec<std::ffi::OsString> = args
            .iter()
            .map(|a| {
                if *a == "ok.toml" {
                    ok.clone().into_os_string()
                } else {
                    a.into()
                }
            })
            .collect();
        let out = Command::new(INIT).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn init_filters_writes_every_filter_once() {
    let dir = tempdir("init_filters_writes_every_filter_once");
    let config = write(&dir, "ok.toml", &format!("{}{JOIN}", example()));
    let out_dir = dir.join("filters");
    std::fs::create_dir(&out_dir).unwrap();
    let run = || {
        Command::new(INIT)
            .arg("filters")
            .args([&config, &out_dir])
            .output()
            .unwrap()
    };
    let out = run();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut names: Vec<String> = std::fs::read_dir(&out_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "firewall-core.batch",
            "firewall-first-boot.batch",
            "firewall-storage.batch",
            "firewall-worker.batch",
            "launcher.bpf",
            "own.bpf",
            "service.bpf",
        ]
    );
    for name in &names {
        let len = std::fs::metadata(out_dir.join(name)).unwrap().len();
        assert!(len > 0 && len.is_multiple_of(4), "{name}: {len} bytes");
    }
    // The same run again: nothing is replaced.
    assert_eq!(run().status.code(), Some(2));

    let bad = write(
        &dir,
        "bad.toml",
        &example().replacen("uid = 1105", "uid = 0", 1),
    );
    let empty = dir.join("empty");
    std::fs::create_dir(&empty).unwrap();
    let out = Command::new(INIT)
        .arg("filters")
        .args([&bad, &empty])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
}

/// The loader checks the file before it opens a socket, so this needs no
/// root: a batch it did not write is refused (1), a missing one is an I/O
/// error (2).
#[test]
fn firewall_load_refuses_what_init_filters_did_not_write() {
    let dir = tempdir("firewall_load_refuses_what_init_filters_did_not_write");
    let load = |scope: &str| {
        Command::new(INIT)
            .args([
                "firewall".as_ref(),
                "load".as_ref(),
                dir.as_os_str(),
                scope.as_ref(),
            ])
            .output()
            .unwrap()
    };
    assert_eq!(load("core").status.code(), Some(2));
    write(&dir, "firewall-core.batch", "not a batch");
    let out = load("core");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not a batch `init filters` wrote"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn wipe_data_requires_confirmation_and_plain_device_name() {
    let missing_confirm = Command::new(INIT)
        .args(["wipe-data", "vda7"])
        .output()
        .unwrap();
    assert_eq!(missing_confirm.status.code(), Some(2));

    let bad_dev = Command::new(INIT)
        .args(["wipe-data", "../vda7", "--confirm-wipe"])
        .output()
        .unwrap();
    assert_eq!(bad_dev.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_dev.stderr).contains("plain /dev entry"),
        "{}",
        String::from_utf8_lossy(&bad_dev.stderr)
    );
}
