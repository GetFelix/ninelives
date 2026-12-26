//! Each rule of image.md's "Only allowed users and groups" that `init
//! check` enforces has a test that seeds one violation into files that
//! match `config::tests::VALID` and expects that problem.

use super::*;
use crate::config::{self, tests::VALID};

/// The files the image build would write for `VALID`: the fixed accounts,
/// then one user and group per service. The renewal helper runs as
/// felixd, so it has none of its own.
const PASSWD: &str = "root:x:0:0:root:/nonexistent:/usr/sbin/nologin
init:x:900:900:init:/nonexistent:/usr/sbin/nologin
firewall:x:1001:1001:firewall:/nonexistent:/usr/sbin/nologin
time:x:1002:1002:time:/nonexistent:/usr/sbin/nologin
join:x:1003:1003:join:/nonexistent:/usr/sbin/nologin
felix-controlplane:x:1101:1101:felix-controlplane:/nonexistent:/usr/sbin/nologin
felix-broker:x:1102:1102:felix-broker:/nonexistent:/usr/sbin/nologin
felixd:x:1105:1105:felixd:/nonexistent:/usr/sbin/nologin
";

const GROUP: &str = "root:x:0:
init:x:900:
nl-stop:x:901:
nl-inspect:x:902:
firewall:x:1001:
time:x:1002:
join:x:1003:
felix-controlplane:x:1101:
felix-broker:x:1102:
felixd:x:1105:
";

fn config() -> Config {
    config::load(VALID.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"))
}

/// One exact substring of `text` replaced; it must be there exactly once.
fn with(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "`{from}` must occur once");
    text.replacen(from, to, 1)
}

/// The problems `init check` would report for these files and `VALID`.
fn problems(passwd: &str, group: &str) -> Vec<String> {
    match parse(passwd.as_bytes(), group.as_bytes()) {
        Ok(a) => compare(&config(), &a).0,
        Err(p) => p.0,
    }
}

fn refused(passwd: &str, group: &str, want: &str) {
    let found = problems(passwd, group);
    assert!(
        found.iter().any(|f| f.contains(want)),
        "no problem contains `{want}`; got {found:#?}"
    );
}

#[test]
fn files_that_match_the_config_pass() {
    assert_eq!(problems(PASSWD, GROUP), Vec::<String>::new());
    let a = parse(PASSWD.as_bytes(), GROUP.as_bytes()).unwrap();
    assert_eq!(a.users.len(), 8);
    assert_eq!(a.groups.len(), 10);
    assert_eq!(
        a.users.get(7),
        Some(&User {
            name: "felixd".into(),
            uid: 1105,
            gid: 1105
        })
    );
}

#[test]
fn a_config_with_no_services_needs_only_the_fixed_accounts() {
    let text = &VALID[..VALID.find("[[service]]").unwrap()];
    let c = config::load(text.as_bytes()).unwrap();
    let passwd = "root:x:0:0:root:/nonexistent:/usr/sbin/nologin\n\
                  init:x:900:900:init:/nonexistent:/usr/sbin/nologin\n";
    let group = "root:x:0:\ninit:x:900:\nnl-stop:x:901:\nnl-inspect:x:902:\n";
    let a = parse(passwd.as_bytes(), group.as_bytes()).unwrap();
    assert_eq!(compare(&c, &a).0, Vec::<String>::new());
    let a = parse(PASSWD.as_bytes(), GROUP.as_bytes()).unwrap();
    let found = compare(&c, &a).0;
    assert_eq!(found.len(), 12, "{found:#?}");
    assert!(found.contains(&"passwd: felixd is no service's user; remove it".to_string()));
    assert!(found.contains(&"group: felixd (1105) is no service's group; remove it".to_string()));
}

// The fixed accounts.

#[test]
fn root_and_init_must_have_their_numbers() {
    refused(
        &with(PASSWD, "init:x:900:900", "init:x:900:901"),
        GROUP,
        "passwd: init is 900:901, not 900:900",
    );
    refused(
        &with(
            PASSWD,
            "root:x:0:0:root:/nonexistent:/usr/sbin/nologin\n",
            "",
        ),
        GROUP,
        "passwd: root (0:0) is missing",
    );
    refused(
        PASSWD,
        &with(GROUP, "nl-stop:x:901:", "nl-stop:x:903:"),
        "group: nl-stop has gid 903, not 901",
    );
    refused(
        PASSWD,
        &with(GROUP, "nl-inspect:x:902:\n", ""),
        "group: nl-inspect (902) is missing",
    );
}

// Each service.

#[test]
fn a_service_needs_a_user_with_its_numbers() {
    refused(
        &with(PASSWD, "time:x:1002:1002", "time:x:1002:1001"),
        GROUP,
        "service time: runs as 1002:1002, but passwd's time is 1002:1001",
    );
    refused(
        &with(PASSWD, "\nfirewall:", "\nfire:"),
        GROUP,
        "service firewall: passwd has no user firewall",
    );
}

#[test]
fn a_renewal_helper_runs_as_its_services_user() {
    let passwd = format!("{PASSWD}renew-felixd:x:1106:1106:x:/nonexistent:/usr/sbin/nologin\n");
    let found = problems(&passwd, GROUP);
    assert_eq!(
        found,
        ["passwd: renew-felixd is no service's user; remove it"],
        "the helper's own name is not an account"
    );
}

#[test]
fn a_services_gid_is_its_own_group_or_a_fixed_one() {
    refused(
        PASSWD,
        &with(GROUP, "time:x:1002:", "clock:x:1002:"),
        "service time: gid 1002 is group clock, not time",
    );
    refused(
        PASSWD,
        &with(GROUP, "join:x:1003:\n", ""),
        "service join: group has no gid 1003",
    );
    // The development image's shell is in nl-stop and the test image's
    // inspector in nl-inspect: their gid's group is the fixed one.
    let text = with(VALID, "gid = 1101", "gid = 902").replacen(
        "name = \"felix-controlplane\"",
        "name = \"nl-inspect\"",
        1,
    );
    let c = config::load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let passwd = with(
        PASSWD,
        "felix-controlplane:x:1101:1101",
        "nl-inspect:x:1101:902",
    );
    let group = with(GROUP, "felix-controlplane:x:1101:\n", "");
    let a = parse(passwd.as_bytes(), group.as_bytes()).unwrap();
    assert_eq!(compare(&c, &a).0, Vec::<String>::new());
}

#[test]
fn an_account_no_service_uses_is_refused() {
    refused(
        &format!("{PASSWD}operator:x:2000:2000:x:/nonexistent:/usr/sbin/nologin\n"),
        GROUP,
        "passwd: operator is no service's user; remove it",
    );
    refused(
        PASSWD,
        &format!("{GROUP}wheel:x:10:\n"),
        "group: wheel (10) is no service's group; remove it",
    );
}

// The form of the files.

#[test]
fn names_and_numbers_appear_once() {
    refused(
        &with(PASSWD, "\ntime:x:1002:", "\nfirewall:x:1002:"),
        GROUP,
        "passwd: firewall appears twice",
    );
    refused(
        &with(PASSWD, "time:x:1002:", "time:x:1001:"),
        GROUP,
        "passwd: uid 1001 is both firewall's and time's",
    );
    refused(
        PASSWD,
        &with(GROUP, "time:x:1002:", "time:x:1001:"),
        "group: gid 1001 is both firewall's and time's",
    );
}

#[test]
fn lines_in_any_other_form_are_refused() {
    for (passwd, want) in [
        (
            with(PASSWD, "time:x:1002:1002:time:", "time:x:1002:1002:"),
            "passwd line 4: must have 7 fields",
        ),
        (
            with(PASSWD, "time:x:", "time::"),
            "passwd line 4: the password field must be x",
        ),
        (
            with(PASSWD, "\ntime:", "\nTime:"),
            "passwd line 4: name \"Time\" is not a plain name",
        ),
        (with(PASSWD, "\ntime:", "\n-time:"), "is not a plain name"),
        (
            with(PASSWD, "\ntime:", "\n:"),
            "name \"\" is not a plain name",
        ),
        (
            with(PASSWD, "time:x:1002", "time:x:+1002"),
            "uid \"+1002\" is not a number",
        ),
        (
            with(PASSWD, "time:x:1002", "time:x:01002"),
            "uid \"01002\" is not a number",
        ),
        (
            with(PASSWD, "time:x:1002", "time:x:4294967295"),
            "is not a number",
        ),
        (
            with(PASSWD, "time:x:1002", "time:x:4294967296"),
            "is not a number",
        ),
        (
            with(PASSWD, "time:x:1002:1002", "time:x:1002:"),
            "gid \"\" is not a number",
        ),
        (format!("{PASSWD}\n"), "passwd line 9: must have 7 fields"),
        (
            PASSWD.trim_end().to_string(),
            "passwd: must end with a newline",
        ),
    ] {
        refused(&passwd, GROUP, want);
    }
    refused(
        PASSWD,
        &with(GROUP, "time:x:1002:", "time:x:1002:felixd"),
        "group line 6: must list no members",
    );
    refused(
        PASSWD,
        &with(GROUP, "time:x:1002:", "time:x:1002"),
        "group line 6: must have 4 fields",
    );
}

#[test]
fn non_utf8_and_oversized_files_are_refused() {
    let found = parse(b"root:x:0:0:\xff:/:/\n", GROUP.as_bytes()).unwrap_err();
    assert_eq!(found.0, ["passwd: not UTF-8"]);
    let big = "a".repeat(MAX_BYTES.saturating_add(1));
    let found = parse(PASSWD.as_bytes(), big.as_bytes()).unwrap_err();
    assert_eq!(found.0, [format!("group: larger than {MAX_BYTES} bytes")]);
}

#[test]
fn empty_files_parse_and_then_miss_everything() {
    let a = parse(b"", b"").unwrap();
    assert_eq!(a, Accounts::default());
    let found = compare(&config(), &a).0;
    assert!(found.contains(&"passwd: root (0:0) is missing".to_string()));
    assert!(found.contains(&"service felixd: passwd has no user felixd".to_string()));
}

#[test]
fn a_state_of_service_runs_as_its_provisioning_services_user() {
    // `fixed_issuer()`'s firewall, time, provisioning and serving services:
    // the serving one shares `issuer-provision`'s account.
    let c =
        config::load(config::tests::fixed_issuer().as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let passwd = "root:x:0:0:root:/nonexistent:/usr/sbin/nologin
init:x:900:900:init:/nonexistent:/usr/sbin/nologin
firewall:x:1001:1001:firewall:/nonexistent:/usr/sbin/nologin
time:x:1002:1002:time:/nonexistent:/usr/sbin/nologin
issuer-provision:x:1010:1010:issuer-provision:/nonexistent:/usr/sbin/nologin
";
    let group = "root:x:0:
init:x:900:
nl-stop:x:901:
nl-inspect:x:902:
firewall:x:1001:
time:x:1002:
issuer-provision:x:1010:
";
    let found = |passwd: &str| match parse(passwd.as_bytes(), group.as_bytes()) {
        Ok(a) => compare(&c, &a).0,
        Err(p) => p.0,
    };
    assert_eq!(found(passwd), Vec::<String>::new());
    // Its own name is not an account: the uid would be two users'.
    let serve = format!("{passwd}issuer-serve:x:1010:1010:x:/nonexistent:/usr/sbin/nologin\n");
    assert_eq!(
        found(&serve),
        ["passwd: uid 1010 is both issuer-provision's and issuer-serve's"]
    );
}

#[test]
fn a_pool_has_its_own_group_and_no_named_user_in_its_uids() {
    use crate::config::pool::tests::{POOL, with_pool};
    let c = config::load(with_pool(POOL).as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let check = |passwd: &str, group: &str| match parse(passwd.as_bytes(), group.as_bytes()) {
        Ok(a) => compare(&c, &a).0,
        Err(p) => p.0,
    };
    let group = format!("{GROUP}felixd-pool:x:2100:\n");
    assert_eq!(check(PASSWD, &group), Vec::<String>::new());

    let found = check(PASSWD, GROUP);
    assert!(
        found
            .iter()
            .any(|f| f.contains("group has no gid 2100 for its pool")),
        "{found:#?}"
    );
    let found = check(PASSWD, &format!("{GROUP}workers:x:2100:\n"));
    assert!(
        found
            .iter()
            .any(|f| f.contains("pool gid 2100 is group workers, not felixd-pool")),
        "{found:#?}"
    );
    // Without the pool, its group is no one's.
    let found = problems(PASSWD, &group);
    assert!(
        found
            .iter()
            .any(|f| f.contains("felixd-pool (2100) is no service's group")),
        "{found:#?}"
    );
    let passwd = format!("{PASSWD}worker:x:200001:2100:worker:/nonexistent:/usr/sbin/nologin\n");
    let found = check(&passwd, &group);
    assert!(
        found
            .iter()
            .any(|f| f.contains("passwd's worker is inside its pool's uids")),
        "{found:#?}"
    );
}

#[test]
fn a_role_variant_runs_as_its_services_user() {
    // The broker's storage variant and their renewal helper all run as
    // felix-broker: the same files pass, and no account is the variant's.
    let c = config::load(config::tests::with_role_variant().as_bytes())
        .unwrap_or_else(|p| panic!("{p:#?}"));
    let found = |passwd: &str| match parse(passwd.as_bytes(), GROUP.as_bytes()) {
        Ok(a) => compare(&c, &a).0,
        Err(p) => p.0,
    };
    assert_eq!(found(PASSWD), Vec::<String>::new());
    let own =
        format!("{PASSWD}felix-broker-storage:x:1102:1102:x:/nonexistent:/usr/sbin/nologin\n");
    assert_eq!(
        found(&own),
        ["passwd: uid 1102 is both felix-broker's and felix-broker-storage's"]
    );
}

/// A `run_dir`'s own group is a needed group, and must be in /etc/group.
#[test]
fn a_run_dirs_group_is_needed_and_must_exist() {
    let with = |group: &str| {
        let text = format!(
            "{}\nrun_dir = {{ mode = 0o750, gid = 1150 }}\n",
            VALID.trim_end()
        );
        let c = config::load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
        let a = parse(PASSWD.as_bytes(), format!("{GROUP}{group}").as_bytes()).unwrap();
        compare(&c, &a).0
    };
    let found = with("peers:x:1150:\n");
    assert!(!found.iter().any(|f| f.contains("peers")), "{found:#?}");
    let found = with("");
    assert!(
        found
            .iter()
            .any(|f| f.contains("group has no gid 1150 for its `run_dir`")),
        "{found:#?}"
    );
}
