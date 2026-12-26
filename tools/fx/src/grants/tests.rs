use std::path::PathBuf;
use std::time::Duration;

use super::*;
use crate::controlplane::Policy;

/// A person's principal, as `fx login` prints it.
const ANA: &str = "1f5a0a2b4c6d8e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081";
const BEN: &str = "2e6b1b3c5d7e9f102b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192";

fn cp() -> CpConn {
    CpConn {
        address: "cp.cluster.example:8443".to_owned(),
        tenant: "cluster".to_owned(),
        token_file: Some(PathBuf::from("/home/op/token")),
        ca_file: PathBuf::from("/home/op/ca.pem"),
        identity: None,
        timeout: Duration::from_secs(30),
    }
}

fn grants(ask: Ask, json: bool) -> Grants {
    Grants {
        ask,
        yes: true,
        json,
        control_plane: cp(),
    }
}

fn policy(subject: &str, object: &str, action: &str) -> Policy {
    Policy {
        subject: subject.to_owned(),
        object: object.to_owned(),
        action: action.to_owned(),
    }
}

fn grouping(user: &str, role: &str) -> Grouping {
    Grouping {
        user: user.to_owned(),
        role: role.to_owned(),
    }
}

/// The control plane, in memory: what it holds, and every call fx made.
#[derive(Default)]
struct Fake {
    rules: Vec<Policy>,
    groupings: Vec<Grouping>,
    calls: Vec<String>,
    /// Refuse writes as Felix refuses a person's own token.
    refuse: bool,
    /// Writes that go through before the next fails, as a dropped
    /// connection would.
    writes_left: Option<usize>,
}

impl Fake {
    fn write(&mut self) -> Result<(), String> {
        match &mut self.writes_left {
            Some(0) => Err("the control plane went away".to_owned()),
            Some(n) => {
                *n = n.saturating_sub(1);
                Ok(())
            }
            None => Ok(()),
        }
    }
}

impl Rbac for Fake {
    fn rules(&mut self) -> Result<Vec<Policy>, String> {
        self.calls.push("GET rules".to_owned());
        Ok(self.rules.clone())
    }

    fn groupings(&mut self) -> Result<Vec<Grouping>, String> {
        self.calls.push("GET groupings".to_owned());
        Ok(self.groupings.clone())
    }

    fn add(&mut self, rule: &Policy) -> Result<(), String> {
        if self.refuse {
            return crate::controlplane::rbac_answer(403, b"", "add a rule").map(drop);
        }
        self.write()?;
        self.calls.push(format!(
            "POST {} {} {}",
            rule.subject, rule.object, rule.action
        ));
        self.rules.push(rule.clone());
        Ok(())
    }

    fn remove(&mut self, rule: &Policy) -> Result<(), String> {
        if self.refuse {
            return crate::controlplane::rbac_answer(403, b"", "remove a rule").map(drop);
        }
        self.write()?;
        self.calls.push(format!(
            "DELETE {} {} {}",
            rule.subject, rule.object, rule.action
        ));
        // Felix removes every copy of it.
        self.rules.retain(|r| r != rule);
        Ok(())
    }
}

/// Felix's `keyMatch2` as felixd-core's `rules::object_matches` reads it,
/// for the check that what fx writes reaches the keys it says: `.` any one
/// byte, `.*` any run, `x*` any run of `x`, `/*` a slash and any run,
/// `:name` one segment, anything else as written.
fn object_matches(object: &[u8], pattern: &[u8]) -> bool {
    let Some(&first) = pattern.first() else {
        return object.is_empty();
    };
    let second = pattern.get(1).copied();
    match (first, second) {
        (b'/', Some(b'*')) => {
            object.first() == Some(&b'/')
                && (1..=object.len()).any(|skip| object_matches(&object[skip..], &pattern[2..]))
        }
        (b':', Some(b)) if b != b'/' => {
            let end = pattern
                .iter()
                .position(|b| *b == b'/')
                .unwrap_or(pattern.len());
            let run = object.iter().take_while(|b| **b != b'/').count();
            (1..=run).any(|take| object_matches(&object[take..], &pattern[end..]))
        }
        (b'.', Some(b'*')) => {
            (0..=object.len()).any(|skip| object_matches(&object[skip..], &pattern[2..]))
        }
        (b'.', _) => !object.is_empty() && object_matches(&object[1..], &pattern[1..]),
        (byte, Some(b'*')) => {
            let run = object.iter().take_while(|b| **b == byte).count();
            (0..=run).any(|take| object_matches(&object[take..], &pattern[2..]))
        }
        (byte, _) => object.first() == Some(&byte) && object_matches(&object[1..], &pattern[1..]),
    }
}

/// The object admission asks about for `grant` on `key` in tenant
/// `cluster`, as felixd-core's `admission::typed::ask_object` builds it for
/// a copy of `system`'s rules: `stream:{tenant}/{system_namespace}/ask.{grant}={key}`.
fn asked(grant: &str, key: &str) -> String {
    format!("stream:cluster/system.sys/ask.{grant}={key}")
}

#[test]
fn a_grant_on_one_name_is_one_rule_on_that_name() {
    let line = line(ANA, "vm.create", "web-1").unwrap();
    assert_eq!(
        rule("cluster", &line),
        policy(
            ANA,
            "stream:cluster/system.sys/ask.vm.create=web-1",
            "stream.publish"
        )
    );
}

#[test]
fn a_grant_on_a_pattern_is_one_rule_on_that_pattern() {
    let line = line(ANA, "volume.attach", "web-.*").unwrap();
    assert_eq!(
        rule("cluster", &line),
        policy(
            ANA,
            "stream:cluster/system.sys/ask.volume.attach=web-.*",
            "stream.publish"
        )
    );
    let every = line_of("role:ops", "node.view", ".*");
    assert_eq!(
        rule("cluster", &every),
        policy(
            "role:ops",
            "stream:cluster/system.sys/ask.node.view=.*",
            "stream.publish"
        )
    );
    let image = line_of(ANA, "image.read", "default_debian-13");
    assert_eq!(
        rule("cluster", &image).object,
        "stream:cluster/system.sys/ask.image.read=default_debian-13"
    );
    let program = line_of(ANA, "workload.run", "default.shop-.*");
    assert_eq!(
        rule("cluster", &program).object,
        "stream:cluster/system.sys/ask.workload.run=default.shop-.*"
    );
}

/// The one rule a grant admission reads is written as.
fn rule(tenant: &str, line: &Line) -> Policy {
    let mut all = rules(tenant, line);
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

fn line_of(who: &str, grant: &str, pattern: &str) -> Line {
    line(who, grant, pattern).unwrap()
}

#[test]
fn a_grant_to_a_role_is_one_rule_for_the_role() {
    let line = line_of("role:team-web", "vm.start", "web-.*");
    assert_eq!(
        rule("cluster", &line),
        policy(
            "role:team-web",
            "stream:cluster/system.sys/ask.vm.start=web-.*",
            "stream.publish"
        )
    );
}

#[test]
fn what_fx_writes_reaches_exactly_the_keys_admission_asks_about() {
    let reaches = |grant: &str, pattern: &str, asked_grant: &str, key: &str| {
        let written = rule("cluster", &line_of(ANA, grant, pattern)).object;
        object_matches(asked(asked_grant, key).as_bytes(), written.as_bytes())
    };
    assert!(reaches("vm.create", "web-1", "vm.create", "web-1"));
    assert!(!reaches("vm.create", "web-1", "vm.create", "web-10"));
    assert!(reaches("vm.create", "web-.*", "vm.create", "web-10"));
    assert!(reaches("vm.create", "web-.*", "vm.create", "web-"));
    assert!(!reaches("vm.create", "web-.*", "vm.create", "db-1"));
    assert!(!reaches("vm.create", "web-.*", "vm.create", "xweb-1"));
    assert!(reaches("vm.create", ".*", "vm.create", "anything"));
    // Another grant on the same name is not reached, even one whose name
    // begins with this one's.
    assert!(!reaches("vm.create", ".*", "vm.reconfigure", "web-1"));
    assert!(!reaches("vm.start", ".*", "vm.stop", "web-1"));
    assert!(!reaches("volume.create", ".*", "volume.attach", "pgdata"));
    // A grant on every machine reaches the key admission asks for an alert
    // about all of them, which no machine is called.
    assert!(reaches("node.view", ".*", "node.view", "_every"));
    assert!(!reaches("node.view", "core-.*", "node.view", "_every"));
    // An image is `<namespace>_<name>`, a program `<namespace>.<id>`.
    assert!(reaches(
        "image.read",
        "default_.*",
        "image.read",
        "default_debian-13"
    ));
    assert!(!reaches(
        "image.read",
        "default_.*",
        "image.read",
        "system_debian-13"
    ));
    assert!(reaches(
        "workload.run",
        "system..*",
        "workload.run",
        "system.nl-names"
    ));
    assert!(!reaches(
        "workload.run",
        "default.shop-.*",
        "workload.run",
        "system.shop-1"
    ));
    // Another namespace's ask is not reached. (`:cluster` is a segment to
    // keyMatch2, but a tenant's rules are only ever held against its own
    // objects: Felix keeps them per tenant, and admission's copy is one
    // tenant's.)
    let written = rule("cluster", &line_of(ANA, "vm.create", ".*")).object;
    assert!(!object_matches(
        b"stream:cluster/default.sys/ask.vm.create=web-1",
        written.as_bytes()
    ));
}

#[test]
fn every_grant_is_named_as_admission_asks_for_it() {
    // admission.md's table and 0036: each type's grant and the grants on
    // what a body names.
    let names: Vec<&str> = ACTIONS.iter().map(|a| a.name).collect();
    for grant in [
        "vm.create",
        "vm.reconfigure",
        "vm.start",
        "vm.stop",
        "vm.delete",
        "volume.create",
        "volume.grow",
        "volume.delete",
        "volume.attach",
        "network.create",
        "network.change",
        "network.delete",
        "network.attach",
        "network.lan",
        "network.vlan",
        "image.read",
        "image.upload",
        "image.delete",
        "node.reboot",
        "node.poweroff",
        "node.view",
        "library.offer",
        "app.start",
        "app.stop",
        "app.update",
        "alert.set",
        "alert.delete",
        "workload.run",
    ] {
        assert!(names.contains(&grant), "{grant}");
    }
    assert_eq!(names.len(), 28);
    // A7: no grant's rule on every key reaches another grant's.
    for a in ACTIONS {
        for b in ACTIONS.iter().filter(|b| b.name != a.name) {
            let every = rule(
                "cluster",
                &Line {
                    who: ANA.to_owned(),
                    action: *a,
                    pattern: ".*".to_owned(),
                },
            )
            .object;
            assert!(
                !object_matches(asked(b.name, "k").as_bytes(), every.as_bytes()),
                "{} reaches {}",
                a.name,
                b.name
            );
        }
    }
}

#[test]
fn unknown_grants_are_refused_with_the_known_ones() {
    let no = action_named("vm.snapshot").unwrap_err();
    assert!(no.contains("vm.create, vm.reconfigure, vm.start, vm.stop, vm.delete, vm.console"));
    assert!(!no.contains("volume.create"));
    let no = action_named("vm.*").unwrap_err();
    assert!(no.contains("vm.create"));
    let no = action_named("stream.publish").unwrap_err();
    assert!(no.contains("workload.run"));
    assert!(action_named("").is_err());
}

#[test]
fn patterns_admission_would_read_otherwise_are_refused() {
    let vm = action_named("vm.create").unwrap();
    for ok in ["web-1", "web-.*", ".*", "db_2", "a.b", "web-..*"] {
        assert_eq!(name_pattern(vm, ok), Ok(ok.to_owned()), "{ok}");
    }
    let star = name_pattern(vm, "web-*").unwrap_err();
    assert!(star.contains("\"web-.*\""), "{star}");
    assert!(name_pattern(vm, "*").unwrap_err().contains("\".*\""));
    assert!(
        name_pattern(vm, "web-**")
            .unwrap_err()
            .contains("\"web-.*\"")
    );
    assert!(name_pattern(vm, ".**").is_err());
    for bad in [
        "",
        "Web-1",
        "web/1",
        "web:1",
        ":id",
        "/*",
        "web-[0-9]+",
        "web|db",
        "^web",
        "web-1$",
        "a b",
        "w\u{e9}b",
        "web\\.1",
        "(web)",
        "web?",
    ] {
        assert!(name_pattern(vm, bad).is_err(), "{bad}");
    }
    assert!(name_pattern(vm, &"a".repeat(128)).is_ok());
    assert!(name_pattern(vm, &"a".repeat(129)).is_err());
    // An image's key is `<namespace>_<name>` and a program's `<namespace>.<id>`:
    // a pattern without that reaches none.
    let image = action_named("image.read").unwrap();
    for bad in ["debian-13", "default.debian-13"] {
        assert!(
            name_pattern(image, bad)
                .unwrap_err()
                .contains("<namespace>_<name>")
        );
    }
    for good in ["default_debian-13", "public_.*", ".*", "def.*"] {
        assert!(name_pattern(image, good).is_ok(), "{good}");
    }
    let run = action_named("workload.run").unwrap();
    assert!(name_pattern(run, "shop-1").is_err());
    // A dot that is a wildcard may stand for a namespace's: kept.
    assert!(name_pattern(run, "shop-.*").is_ok());
    assert!(name_pattern(run, ".*").is_ok());
}

#[test]
fn who_is_a_principal_or_a_role_and_never_a_group() {
    assert_eq!(subject(ANA), Ok(ANA.to_owned()));
    assert_eq!(subject("role:team-web"), Ok("role:team-web".to_owned()));
    assert_eq!(
        subject("role:ninelives.operator"),
        Ok("role:ninelives.operator".to_owned())
    );
    let group = subject("group:https://idp.example#eng").unwrap_err();
    assert!(group.contains("choice 5"), "{group}");
    for bad in [
        "",
        "ana",
        "op/ana",
        &ANA.to_uppercase(),
        &ANA[..63],
        &format!("{ANA}0"),
        "role:",
        "role:Team",
        "role:a/b",
        "*",
        "user:ana",
    ] {
        assert!(subject(bad).is_err(), "{bad}");
    }
}

fn parsed(words: &[&str]) -> Result<Grants, String> {
    let args: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let env = |var: &str| match var {
        "FX_CONTROL_PLANE" => Some("cp.cluster.example:8443".to_owned()),
        "FX_TENANT" => Some("cluster".to_owned()),
        "FX_TOKEN_FILE" => Some("/home/op/token".to_owned()),
        "FX_CA_FILE" => Some("/home/op/ca.pem".to_owned()),
        _ => None,
    };
    match crate::config::parse(&args, &env)? {
        crate::config::Command::Grant(g) => Ok(*g),
        other => Err(format!("parsed as {other:?}")),
    }
}

#[test]
fn the_three_commands_parse() {
    let g = parsed(&["grant", ANA, "vm.create", "web-.*", "--yes"]).unwrap();
    assert_eq!(g.ask, Ask::Grant(line_of(ANA, "vm.create", "web-.*")));
    assert!(g.yes && !g.json);
    assert_eq!(g.control_plane.tenant, "cluster");
    let g = parsed(&["revoke", "role:web", "vm.stop", "web-1", "--json"]).unwrap();
    assert_eq!(g.ask, Ask::Revoke(line_of("role:web", "vm.stop", "web-1")));
    assert!(!g.yes && g.json);
    assert_eq!(parsed(&["grant", "list"]).unwrap().ask, Ask::List(None));
    assert_eq!(
        parsed(&["grant", "list", ANA]).unwrap().ask,
        Ask::List(Some(ANA.to_owned()))
    );
    let g = parsed(&["grant", ANA, "vm.create", "web-1", "--tenant", "other"]).unwrap();
    assert_eq!(g.control_plane.tenant, "other");
}

#[test]
fn the_commands_refuse_what_they_cannot_do() {
    assert!(parsed(&["grant"]).is_err());
    assert!(parsed(&["grant", ANA, "vm.create"]).is_err());
    assert!(parsed(&["revoke", "list"]).is_err());
    assert!(parsed(&["revoke", "list", ANA]).is_err());
    assert!(
        parsed(&["grant", "list", "--yes"])
            .unwrap_err()
            .contains("--yes")
    );
    assert!(parsed(&["grant", ANA, "vm.create", "web-1", "--force"]).is_err());
    assert!(
        parsed(&[
            "grant",
            ANA,
            "vm.create",
            "web-1",
            "--tenant",
            "a",
            "--tenant",
            "b"
        ])
        .is_err()
    );
    assert!(parsed(&["grant", "group:https://idp#eng", "vm.create", "web-1"]).is_err());
    assert!(parsed(&["grant", ANA, "vm.make", "web-1"]).is_err());
    assert!(parsed(&["grant", ANA, "vm.create", "web-*"]).is_err());
    // No control plane, no command.
    let args: Vec<String> = ["grant", ANA, "vm.create", "web-1"]
        .iter()
        .map(|w| (*w).to_owned())
        .collect();
    let none = crate::config::parse(&args, &|_| None).unwrap_err();
    assert!(none.contains("control plane settings"), "{none}");
}

#[test]
fn a_preview_names_the_rule_and_sends_nothing() {
    let mut g = grants(Ask::Grant(line_of(ANA, "vm.create", "web-.*")), false);
    g.yes = false;
    let text = preview(&g);
    assert!(text.contains(&format!(
        "the rule {ANA}, stream:cluster/system.sys/ask.vm.create=web-.*, stream.publish"
    )));
    assert!(text.contains("VMs whose name matches web-.*"));
    assert!(text.ends_with("Nothing was sent. Run it again with --yes to do it.\n"));
    let mut r = grants(Ask::Revoke(line_of("role:web", "vm.stop", "web-1")), true);
    r.yes = false;
    let j: serde_json::Value = serde_json::from_str(&preview(&r)).unwrap();
    assert_eq!(j["done"], "preview");
    assert_eq!(j["would"], "remove");
    assert_eq!(
        j["rules"][0]["object"],
        "stream:cluster/system.sys/ask.vm.stop=web-1"
    );
    assert_eq!(j["rules"].as_array().unwrap().len(), 1);
}

#[test]
fn a_grant_adds_its_rule_once_and_says_what_is_held() {
    let mut fake = Fake {
        rules: vec![policy(
            ANA,
            "stream:cluster/system.sys/ask.vm.create=db-1",
            "stream.publish",
        )],
        ..Fake::default()
    };
    let g = grants(Ask::Grant(line_of(ANA, "vm.create", "web-.*")), false);
    let (ended, text) = run(&mut fake, &g).unwrap();
    assert_eq!(ended, Ended::Done);
    assert_eq!(
        fake.calls,
        [
            "GET rules".to_owned(),
            format!("POST {ANA} stream:cluster/system.sys/ask.vm.create=web-.* stream.publish"),
            "GET groupings".to_owned(),
        ]
    );
    assert!(text.starts_with(&format!(
        "granted: {ANA} may vm.create VMs whose name matches web-.* ('.' is any one character)."
    )));
    assert!(text.contains(&format!(
        "rule: {ANA}, stream:cluster/system.sys/ask.vm.create=web-.*, stream.publish\n"
    )));
    assert!(text.contains(&format!("{ANA} now holds vm.create on: db-1, web-.*\n")));
    // Again: it is there, so nothing is written.
    fake.calls.clear();
    let (_, text) = run(&mut fake, &g).unwrap();
    assert_eq!(fake.calls, ["GET rules", "GET groupings"]);
    assert!(text.starts_with("already held:"));
    assert_eq!(fake.rules.len(), 2);
}

#[test]
fn a_grant_to_a_role_says_who_holds_the_role() {
    let mut fake = Fake {
        groupings: vec![
            grouping(ANA, "role:team-web"),
            grouping("group:https://idp.example#web", "role:team-web"),
            grouping(BEN, "role:other"),
        ],
        ..Fake::default()
    };
    let g = grants(Ask::Grant(line_of("role:team-web", "vm.stop", ".*")), false);
    let (_, text) = run(&mut fake, &g).unwrap();
    assert!(text.contains("granted: role:team-web may vm.stop every VM."));
    assert!(text.contains(&format!(
        "role:team-web is assigned to: {ANA}, group:https://idp.example#web (a group: admission doesn't count it)\n"
    )));
    assert!(!text.contains(BEN));
}

#[test]
fn an_ordinary_person_s_token_is_told_only_operators_may() {
    let mut fake = Fake {
        refuse: true,
        ..Fake::default()
    };
    let g = grants(Ask::Grant(line_of(ANA, "vm.create", "web-1")), false);
    let no = run(&mut fake, &g).unwrap_err();
    assert!(
        no.contains("403") && no.contains("only an operator may"),
        "{no}"
    );
    let g = grants(Ask::Revoke(line_of(ANA, "vm.create", "web-1")), false);
    fake.rules
        .push(rule("cluster", &line_of(ANA, "vm.create", "web-1")));
    let no = run(&mut fake, &g).unwrap_err();
    assert!(no.contains("only an operator may"), "{no}");
}

/// A tenant with Ana's grant, rules beside it that differ from it in one part
/// each, and rules that aren't grants.
fn tenant() -> Vec<Policy> {
    vec![
        policy(
            ANA,
            "stream:cluster/system.sys/ask.vm.create=web-.*",
            "stream.publish",
        ),
        policy(
            ANA,
            "stream:cluster/system.sys/ask.vm.create=web-1",
            "stream.publish",
        ),
        policy(
            ANA,
            "stream:cluster/system.sys/ask.vm.start=web-.*",
            "stream.publish",
        ),
        policy(
            BEN,
            "stream:cluster/system.sys/ask.vm.create=web-.*",
            "stream.publish",
        ),
        policy(
            ANA,
            "stream:cluster/system.sys/ask.vm.create=web-.*",
            "stream.subscribe",
        ),
        policy(
            ANA,
            "stream:cluster/default.sys/ask.vm.create=web-.*",
            "stream.publish",
        ),
        policy(
            ANA,
            "stream:other/system.sys/ask.vm.create=web-.*",
            "stream.publish",
        ),
        policy(
            "role:team-web",
            "stream:cluster/system.sys/ask.vm.create=api-.*",
            "stream.publish",
        ),
        policy("role:ninelives.operator", "cluster:*", "rbac.policy.manage"),
    ]
}

#[test]
fn a_revoke_removes_that_rule_and_no_other() {
    let mut fake = Fake {
        rules: tenant(),
        groupings: vec![grouping(ANA, "role:team-web")],
        ..Fake::default()
    };
    let gone = policy(
        ANA,
        "stream:cluster/system.sys/ask.vm.create=web-.*",
        "stream.publish",
    );
    let g = grants(Ask::Revoke(line_of(ANA, "vm.create", "web-.*")), false);
    let (ended, text) = run(&mut fake, &g).unwrap();
    assert_eq!(ended, Ended::Done);
    assert_eq!(
        fake.calls,
        [
            "GET rules".to_owned(),
            "GET groupings".to_owned(),
            format!("DELETE {ANA} {} stream.publish", gone.object),
        ]
    );
    let mut left = tenant();
    left.retain(|r| *r != gone);
    assert_eq!(fake.rules, left);
    assert!(text.starts_with(&format!(
        "revoked: {ANA} no longer holds vm.create VMs whose name matches web-.* ('.' is any one character) by this rule.\n"
    )));
    assert!(text.contains(&format!(
        "Felix ended the sessions of {ANA}: they sign in again."
    )));
    // What is still held, by its own rule and its role's.
    assert!(text.contains(&format!(
        "{ANA} now holds vm.create on: api-.* (through role:team-web), web-1\n"
    )));
}

#[test]
fn a_revoke_of_a_rule_not_held_sends_nothing() {
    let mut fake = Fake {
        rules: tenant(),
        ..Fake::default()
    };
    let g = grants(Ask::Revoke(line_of(BEN, "vm.create", "web-1")), false);
    let (ended, text) = run(&mut fake, &g).unwrap();
    assert_eq!(ended, Ended::NotHeld);
    assert_eq!(fake.calls, ["GET rules"]);
    assert_eq!(fake.rules, tenant());
    assert!(text.contains("nothing was sent"));
}

#[test]
fn a_revoke_a_group_reaches_is_refused_since_felix_would_end_every_session() {
    let mut fake = Fake {
        rules: tenant(),
        groupings: vec![
            grouping("role:team-web", "role:apis"),
            grouping("group:https://idp.example#web", "role:team-web"),
        ],
        ..Fake::default()
    };
    let g = grants(
        Ask::Revoke(line_of("role:team-web", "vm.create", "api-.*")),
        false,
    );
    let no = run(&mut fake, &g).unwrap_err();
    assert!(no.contains("group:https://idp.example#web"), "{no}");
    assert!(no.contains("Nothing was sent"));
    assert!(no.contains("DELETE /v1/tenants/cluster/rbac/policies"));
    assert!(!fake.calls.iter().any(|c| c.starts_with("DELETE")));
    assert_eq!(fake.rules, tenant());
}

#[test]
fn a_revoke_from_a_role_names_whose_sessions_end() {
    let mut fake = Fake {
        rules: tenant(),
        groupings: vec![
            grouping(ANA, "role:team-web"),
            grouping(BEN, "role:leads"),
            grouping("role:leads", "role:team-web"),
        ],
        ..Fake::default()
    };
    let g = grants(
        Ask::Revoke(line_of("role:team-web", "vm.create", "api-.*")),
        true,
    );
    let (_, text) = run(&mut fake, &g).unwrap();
    let j: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(j["done"], "revoked");
    let mut ended = vec![ANA, BEN, "role:leads", "role:team-web"];
    ended.sort_unstable();
    assert_eq!(j["sessions_ended"], serde_json::json!(ended));
    assert_eq!(j["holds"], serde_json::json!([]));
}

#[test]
fn reaching_is_felix_s_and_holding_is_admission_s() {
    let groupings = vec![
        grouping(ANA, "role:a"),
        grouping("role:a", "role:b"),
        grouping(BEN, "role:b"),
        grouping("role:b", "role:a"),
    ];
    // Felix revokes whoever reaches the subject.
    assert_eq!(
        reached_by(&groupings, "role:b")
            .into_iter()
            .collect::<Vec<_>>(),
        [ANA, BEN, "role:a", "role:b"]
    );
    assert_eq!(
        reached_by(&groupings, ANA).into_iter().collect::<Vec<_>>(),
        [ANA]
    );
    // Admission follows a principal's roles, and theirs.
    assert_eq!(roles_of(&groupings, ANA), ["role:a", "role:b"]);
    assert!(roles_of(&groupings, "role:c").is_empty());
}

#[test]
fn a_list_shows_every_grant_and_only_grants() {
    let mut rules = tenant();
    rules.push(policy(
        "group:https://idp.example#web",
        "stream:cluster/system.sys/ask.vm.stop=.*",
        "stream.publish",
    ));
    rules.push(policy(
        BEN,
        "stream:cluster/system.sys/ask.vm.stop=web-*",
        "stream.publish",
    ));
    rules.push(policy(
        BEN,
        "stream:cluster/system.sys/ask.\u{1b}[2J=.*",
        "stream.publish",
    ));
    let mut fake = Fake {
        rules,
        ..Fake::default()
    };
    let (_, text) = run(&mut fake, &grants(Ask::List(None), false)).unwrap();
    assert_eq!(fake.calls, ["GET rules", "GET groupings"]);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        [
            format!("{ANA} may vm.create VMs whose name matches web-.* ('.' is any one character)"),
            format!("{ANA} may vm.create the VM web-1"),
            format!("{ANA} may vm.start VMs whose name matches web-.* ('.' is any one character)"),
            format!("{BEN} holds \\x1b[2J on .*, which admission doesn't read as fx writes a grant"),
            format!("{BEN} may vm.create VMs whose name matches web-.* ('.' is any one character)"),
            format!("{BEN} holds vm.stop on web-*, which admission doesn't read as fx writes a grant"),
            "group:https://idp.example#web holds vm.stop on .*, which admission doesn't count: it is a group's".to_owned(),
            "role:team-web may vm.create VMs whose name matches api-.* ('.' is any one character)".to_owned(),
        ]
    );
    assert!(text.is_ascii() && !text.contains('\u{1b}'));
}

#[test]
fn a_list_for_one_shows_theirs_and_their_roles() {
    let mut fake = Fake {
        rules: tenant(),
        groupings: vec![grouping(ANA, "role:team-web")],
        ..Fake::default()
    };
    let (_, text) = run(&mut fake, &grants(Ask::List(Some(ANA.to_owned())), false)).unwrap();
    assert!(!text.contains(BEN));
    assert!(text.contains("may vm.create VMs whose name matches api-.* ('.' is any one character) (through role:team-web)"));
    assert_eq!(text.lines().count(), 4);
    let (_, j) = run(
        &mut fake,
        &grants(Ask::List(Some("role:team-web".to_owned())), true),
    )
    .unwrap();
    let j: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert_eq!(j["tenant"], "cluster");
    assert_eq!(
        j["grants"],
        serde_json::json!([{
            "subject": "role:team-web",
            "grant": "vm.create",
            "pattern": "api-.*",
            "through": null,
            "counted": true,
            "missing": [],
        }])
    );
    assert_eq!(j["held_by"], serde_json::json!([ANA]));
    let (_, nobody) = run(&mut fake, &grants(Ask::List(Some(BEN.to_owned())), false)).unwrap();
    assert!(nobody.contains(&format!("{BEN} may vm.create")));
    let mut empty = Fake::default();
    let (_, none) = run(&mut empty, &grants(Ask::List(None), false)).unwrap();
    assert_eq!(none, "Nobody holds a grant fx writes.\n");
}

#[test]
fn reach_says_what_a_pattern_is_on() {
    let vm = action_named("vm.create").unwrap();
    assert_eq!(reach(vm, ".*"), "every VM");
    assert_eq!(reach(vm, "web-1"), "the VM web-1");
    let node = action_named("node.reboot").unwrap();
    assert_eq!(
        reach(node, "core-.*"),
        "machines whose name matches core-.* ('.' is any one character)"
    );
}

/// felix-authz's `wildcard_match` (felix `crates/server/felix-authz/src/
/// matcher.rs`), which Felix's brokers match a token's stream grants with:
/// `*` any run of bytes, every other byte itself. Kept as Felix has it.
#[allow(clippy::arithmetic_side_effects)]
fn wildcard_match(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let (mut p_idx, mut v_idx) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    let pattern_bytes = pattern.as_bytes();
    let value_bytes = value.as_bytes();
    while v_idx < value_bytes.len() {
        if p_idx < pattern_bytes.len() && pattern_bytes[p_idx] == b'*' {
            star_idx = Some(p_idx);
            match_idx = v_idx;
            p_idx += 1;
            continue;
        }
        if p_idx < pattern_bytes.len() && pattern_bytes[p_idx] == value_bytes[v_idx] {
            p_idx += 1;
            v_idx += 1;
            continue;
        }
        if let Some(star) = star_idx {
            p_idx = star + 1;
            match_idx += 1;
            v_idx = match_idx;
            continue;
        }
        return false;
    }
    while p_idx < pattern_bytes.len() && pattern_bytes[p_idx] == b'*' {
        p_idx += 1;
    }
    p_idx == pattern_bytes.len()
}

/// The keys a cache request touches (felix-authz `CacheKeys`).
#[derive(Clone, Copy)]
enum CacheKeys<'a> {
    /// A get, put or watch of one key.
    Key(&'a str),
    /// A watch of every key that starts with this.
    Prefix(&'a str),
}

/// Whether a rule on `pattern` lets its holder at `keys` of `cache` in
/// `namespace` of `tenant`, as felix-authz's `allows_cache_keys` decides:
/// the whole cache by `wildcard_match`, or a key grant,
/// `cache:{tenant}/{ns}/{cache}/{key}`, whose key part is an exact key or a
/// literal start followed by one `*`, matched part by part. Kept as Felix
/// has it.
fn allows_cache_keys(
    pattern: &str,
    tenant: &str,
    namespace: &str,
    cache: &str,
    keys: CacheKeys<'_>,
) -> bool {
    if wildcard_match(pattern, &format!("cache:{tenant}/{namespace}/{cache}")) {
        return true;
    }
    let Some(rest) = pattern.strip_prefix("cache:") else {
        return false;
    };
    let mut parts = rest.splitn(4, '/');
    let (Some(t), Some(n), Some(c), Some(key)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let granted = match key.strip_suffix('*') {
        Some(prefix) if !prefix.contains('*') => CacheKeys::Prefix(prefix),
        None if !key.is_empty() && !key.contains('*') => CacheKeys::Key(key),
        _ => return false,
    };
    let covers = match (granted, keys) {
        (CacheKeys::Key(granted), CacheKeys::Key(key)) => granted == key,
        (CacheKeys::Prefix(granted), CacheKeys::Key(key) | CacheKeys::Prefix(key)) => {
            key.starts_with(granted)
        }
        (CacheKeys::Key(_), CacheKeys::Prefix(_)) => false,
    };
    wildcard_match(t, tenant) && wildcard_match(n, namespace) && wildcard_match(c, cache) && covers
}

/// A VM's console stream on `host` as a broker names it when someone
/// publishes on or subscribes to it (felix-authz `stream_resource`), in
/// tenant `cluster`, by nl-vm-console's `session::in_stream` and
/// `out_stream` on the branch console/per-machine.
fn console_stream(host: &str, vm: &str, end: &str) -> String {
    format!("stream:cluster/system-consoles/plg.vm.console.{host}.{vm}.{end}")
}

/// vm-placement's record of `vm`, the key `fx vm console` reads
/// (felixd-core `views::entry_key("vm-placement", "out", "vm/<vm>")`).
fn placement(vm: &str) -> String {
    format!("vm-placement/out/vm/{vm}")
}

fn console_rules(who: &str, pattern: &str) -> [Policy; 3] {
    rules("cluster", &line_of(who, "vm.console", pattern))
        .try_into()
        .unwrap()
}

#[test]
fn a_console_grant_is_its_vms_streams_on_any_machine_and_its_record() {
    assert_eq!(
        console_rules(ANA, "web-1"),
        [
            policy(
                ANA,
                "stream:cluster/system-consoles/plg.vm.console.*.web-1.in",
                "stream.publish"
            ),
            policy(
                ANA,
                "stream:cluster/system-consoles/plg.vm.console.*.web-1.out",
                "stream.subscribe"
            ),
            policy(
                ANA,
                "cache:cluster/system/views/vm-placement/out/vm/web-1",
                "cache.read"
            ),
        ]
    );
    let written = |pattern: &str| {
        console_rules("role:ops", pattern)
            .iter()
            .map(|r| r.object.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        written("web-.*"),
        [
            "stream:cluster/system-consoles/plg.vm.console.*.web-*.in",
            "stream:cluster/system-consoles/plg.vm.console.*.web-*.out",
            "cache:cluster/system/views/vm-placement/out/vm/web-*",
        ]
    );
    assert_eq!(
        written(".*"),
        [
            "stream:cluster/system-consoles/plg.vm.console.*.*.in",
            "stream:cluster/system-consoles/plg.vm.console.*.*.out",
            "cache:cluster/system/views/vm-placement/out/vm/*",
        ]
    );
    // The subject is the grant's, on all three.
    let role = console_rules("role:ops", ".*");
    assert!(role.iter().all(|r| r.subject == "role:ops"));
    // Each is read back as the part it is, and as nothing else.
    for (i, r) in console_rules(ANA, "web-.*").iter().enumerate() {
        for (j, part) in Part::ALL.into_iter().enumerate() {
            let vm = part.of("cluster", r);
            assert_eq!(vm.as_deref(), (i == j).then_some("web-*"), "{r:?} {part:?}");
        }
    }
}

/// VM names, some of them made to look like the streams' other parts, and
/// machines' names, some of them VMs' names too.
const VMS: &[&str] = &[
    "web-1", "web-10", "web-", "xweb-1", "db-1", "web-in", "web-out", "in", "out", "sessions",
    "in-1", "out-in", "web-1-in", "a", "vm",
];
const HOSTS: &[&str] = &[
    "compute-1",
    "compute-10",
    "web-1",
    "in",
    "sessions",
    "a",
    "vm",
];

#[test]
fn a_console_grant_reaches_its_vms_streams_and_record_and_no_other() {
    for pattern in [
        "web-1", "web-.*", ".*", "in", "out", "sessions", "in.*", "a", "web-1.*", "vm",
    ] {
        let [on_in, on_out, on_record] = console_rules(ANA, pattern);
        assert_eq!(on_in.action, "stream.publish");
        assert_eq!(on_out.action, "stream.subscribe");
        assert_eq!(on_record.action, "cache.read");
        let stream = |r: &Policy, s: &str| wildcard_match(&r.object, s);
        let record = |key: CacheKeys<'_>| {
            allows_cache_keys(&on_record.object, "cluster", "system", "views", key)
        };
        for vm in VMS {
            // The VMs admission would read the same pattern as reaching.
            let meant = object_matches(vm.as_bytes(), pattern.as_bytes());
            for host in HOSTS {
                let s = |end| console_stream(host, vm, end);
                assert_eq!(stream(&on_in, &s("in")), meant, "{pattern} in {host} {vm}");
                assert_eq!(
                    stream(&on_out, &s("out")),
                    meant,
                    "{pattern} out {host} {vm}"
                );
                // Never the other direction's stream of any VM.
                assert!(
                    !stream(&on_in, &s("out")),
                    "{pattern} in on {host} {vm}'s out"
                );
                assert!(
                    !stream(&on_out, &s("in")),
                    "{pattern} out on {host} {vm}'s in"
                );
                // Never the same names in another namespace or tenant.
                for other in [
                    format!("stream:cluster/system/plg.vm.console.{host}.{vm}.in"),
                    format!("stream:cluster/system/plg.vm.console.{host}.{vm}.out"),
                    format!("stream:other/system-consoles/plg.vm.console.{host}.{vm}.in"),
                    format!("stream:other/system-consoles/plg.vm.console.{host}.{vm}.out"),
                    format!("stream:cluster/default/plg.vm.console.{host}.{vm}.in"),
                    format!("stream:cluster/system-consoles/plg.vm-console.{host}.{vm}.in"),
                    format!("group:cluster/system-consoles/plg.vm.console.{host}.{vm}.out/g"),
                ] {
                    assert!(!stream(&on_in, &other), "{pattern} {other}");
                    assert!(!stream(&on_out, &other), "{pattern} {other}");
                    assert!(!stream(&on_record, &other), "{pattern} {other}");
                }
            }
            assert_eq!(
                record(CacheKeys::Key(&placement(vm))),
                meant,
                "{pattern} record {vm}"
            );
            // Not its cards, its volumes, its machine's entry or another
            // view's key of the same name.
            for key in [
                format!("vm-placement/out/nics/{vm}"),
                format!("vm-placement/out/volume/{vm}"),
                format!("vm-placement/desired/vm-qemu.vm.{vm}"),
                format!("vm-placement/answers/vm/{vm}"),
                format!("ipam/out/vm/{vm}"),
            ] {
                assert!(!record(CacheKeys::Key(&key)), "{pattern} {key}");
            }
            // Not in another namespace, tenant or cache.
            for (tenant, namespace, cache) in [
                ("other", "system", "views"),
                ("cluster", "default", "views"),
                ("cluster", "system-consoles", "views"),
                ("cluster", "system", "leases"),
            ] {
                let key = placement(vm);
                assert!(
                    !allows_cache_keys(
                        &on_record.object,
                        tenant,
                        namespace,
                        cache,
                        CacheKeys::Key(&key)
                    ),
                    "{pattern} {tenant}/{namespace}/{cache} {vm}"
                );
            }
        }
        for host in HOSTS {
            let sessions = format!("stream:cluster/system-consoles/plg.vm.console.{host}.sessions");
            for r in [&on_in, &on_out, &on_record] {
                assert!(!stream(r, &sessions), "{pattern} {sessions}");
            }
        }
        // The view's cursor and the cache whole, never; a watch of every
        // VM's record only by a grant on every VM.
        assert!(!record(CacheKeys::Key("vm-placement/out")));
        assert!(!record(CacheKeys::Prefix("vm-placement/")));
        assert!(!record(CacheKeys::Prefix("")));
        assert_eq!(
            record(CacheKeys::Prefix("vm-placement/out/vm/")),
            pattern == ".*"
        );
        for r in [&on_in, &on_out] {
            assert!(!wildcard_match(
                &r.object,
                "stream:cluster/system/wl.vm-placement.out"
            ));
            assert!(!wildcard_match(
                &r.object,
                "stream:cluster/system.sys/ask.vm.console=web-1"
            ));
        }
    }
}

#[test]
fn console_patterns_felix_would_read_otherwise_are_refused() {
    for (pattern, says) in [
        ("web.1", "whole name, or the start of one"),
        ("..*", "whole name, or the start of one"),
        (".", "whole name, or the start of one"),
        ("web.*.1", "whole name, or the start of one"),
        (".*-db", "whole name, or the start of one"),
        ("web-.*-db", "whole name, or the start of one"),
        (".*.*", "whole name, or the start of one"),
        ("web_1", "'_'"),
        ("web_.*", "'_'"),
        ("web-*", "'.*' is any run"),
        ("web/1", "holds"),
        ("Web-1", "holds"),
        ("", "1 to 128"),
    ] {
        let no = line(ANA, "vm.console", pattern).unwrap_err();
        assert!(no.contains(says), "{pattern}: {no}");
    }
    let long = "a".repeat(65);
    let no = line(ANA, "vm.console", &long).unwrap_err();
    assert!(no.contains("longer than a VM's name"), "{no}");
    assert!(line(ANA, "vm.console", &format!("{long}.*")).is_err());
    assert!(line(ANA, "vm.console", &"a".repeat(64)).is_ok());
    let no = line("group:https://idp.example#ops", "vm.console", "web-1").unwrap_err();
    assert!(no.contains("end every session"), "{no}");
    // What admission's grants take stays theirs.
    assert!(line(ANA, "vm.start", "web.1").is_ok());
    assert!(line(ANA, "vm.start", "web-.*-db").is_ok());
}

#[test]
fn a_console_grant_writes_all_three_rules_once_and_fills_a_part() {
    let mut fake = Fake::default();
    let g = grants(Ask::Grant(line_of(ANA, "vm.console", "web-.*")), false);
    let (ended, text) = run(&mut fake, &g).unwrap();
    assert_eq!(ended, Ended::Done);
    assert_eq!(
        fake.calls,
        [
            "GET rules".to_owned(),
            format!(
                "POST {ANA} stream:cluster/system-consoles/plg.vm.console.*.web-*.in stream.publish"
            ),
            format!(
                "POST {ANA} stream:cluster/system-consoles/plg.vm.console.*.web-*.out \
                 stream.subscribe"
            ),
            format!("POST {ANA} cache:cluster/system/views/vm-placement/out/vm/web-* cache.read"),
            "GET groupings".to_owned(),
        ]
    );
    assert!(text.starts_with(&format!(
        "granted: {ANA} may vm.console VMs whose name matches web-.*"
    )));
    assert!(text.contains("Felix reads it from the holder's token"));
    assert!(text.contains(&format!("{ANA} now holds vm.console on: web-.*\n")));
    // Again: all three are there.
    fake.calls.clear();
    let (_, text) = run(&mut fake, &g).unwrap();
    assert_eq!(fake.calls, ["GET rules", "GET groupings"]);
    assert!(text.starts_with("already held:"));
    // A part: only the out rule is there, so the other two are written.
    let [on_in, on_out, on_record] = console_rules(BEN, "db-1");
    let mut part = Fake {
        rules: vec![on_out.clone()],
        ..Fake::default()
    };
    let g = grants(Ask::Grant(line_of(BEN, "vm.console", "db-1")), true);
    let (_, j) = run(&mut part, &g).unwrap();
    let posted = |r: &Policy| format!("POST {} {} {}", r.subject, r.object, r.action);
    assert_eq!(
        part.calls,
        [
            "GET rules".to_owned(),
            posted(&on_in),
            posted(&on_record),
            "GET groupings".to_owned()
        ]
    );
    let j: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert_eq!(j["done"], "granted");
    assert_eq!(j["rules"].as_array().unwrap().len(), 3);
    assert_eq!(j["added"].as_array().unwrap().len(), 2);
    assert_eq!(
        j["holds"],
        serde_json::json!([{"pattern": "db-1", "through": null, "missing": []}])
    );
    let mut part = Fake {
        rules: vec![on_out],
        ..Fake::default()
    };
    let g = grants(Ask::Grant(line_of(BEN, "vm.console", "db-1")), false);
    let (_, text) = run(&mut part, &g).unwrap();
    assert!(text.contains(&format!(
        "rule: {BEN}, stream:cluster/system-consoles/plg.vm.console.*.db-1.out, stream.subscribe \
         (there already)\n"
    )));
}

#[test]
fn a_console_grant_cut_short_says_it_is_partly_there() {
    let mut fake = Fake {
        writes_left: Some(2),
        ..Fake::default()
    };
    let g = grants(Ask::Grant(line_of(ANA, "vm.console", "web-1")), false);
    let no = run(&mut fake, &g).unwrap_err();
    assert!(no.contains("the control plane went away"), "{no}");
    assert!(no.contains("partly there"), "{no}");
    assert!(no.contains("run the same fx grant again"), "{no}");
    assert_eq!(fake.rules.len(), 2);
    // The list says what it lacks.
    fake.writes_left = None;
    let (_, list) = run(&mut fake, &grants(Ask::List(None), false)).unwrap();
    assert!(
        list.contains("without its placement rule: fx vm console can't find"),
        "{list}"
    );
    // Run again: the missing rule is written.
    run(&mut fake, &g).unwrap();
    assert_eq!(fake.rules.len(), 3);
}

#[test]
fn a_console_revoke_removes_all_three_rules_or_those_there() {
    let three = console_rules(ANA, "web-1").to_vec();
    let mut fake = Fake {
        rules: [
            three.clone(),
            vec![
                // Not this grant: another VM, another person, the proxy's
                // own rights on its machine's streams.
                policy(
                    ANA,
                    "stream:cluster/system-consoles/plg.vm.console.*.web-10.in",
                    "stream.publish",
                ),
                policy(
                    ANA,
                    "cache:cluster/system/views/vm-placement/out/vm/web-10",
                    "cache.read",
                ),
                policy(
                    BEN,
                    "stream:cluster/system-consoles/plg.vm.console.*.web-1.out",
                    "stream.subscribe",
                ),
                policy(
                    "role:ninelives.vm-console",
                    "stream:cluster/system-consoles/plg.vm.console.compute-1.*.in",
                    "stream.subscribe",
                ),
            ],
        ]
        .concat(),
        ..Fake::default()
    };
    let others: Vec<Policy> = fake.rules[3..].to_vec();
    let g = grants(Ask::Revoke(line_of(ANA, "vm.console", "web-1")), false);
    let (ended, text) = run(&mut fake, &g).unwrap();
    assert_eq!(ended, Ended::Done);
    let deleted = |r: &Policy| format!("DELETE {} {} {}", r.subject, r.object, r.action);
    assert_eq!(
        fake.calls,
        [
            "GET rules".to_owned(),
            "GET groupings".to_owned(),
            deleted(&three[0]),
            deleted(&three[1]),
            deleted(&three[2]),
        ]
    );
    assert_eq!(fake.rules, others);
    assert!(text.starts_with(&format!(
        "revoked: {ANA} no longer holds vm.console the VM web-1 by these rules."
    )));
    // Only the in rule left: it goes, and the others are said not there.
    let mut part = Fake {
        rules: vec![three[0].clone()],
        ..Fake::default()
    };
    let (_, text) = run(&mut part, &g).unwrap();
    assert!(part.rules.is_empty());
    assert_eq!(text.matches("not there: ").count(), 2, "{text}");
    // None: nothing sent.
    let mut none = Fake::default();
    let (ended, text) = run(&mut none, &g).unwrap();
    assert_eq!(ended, Ended::NotHeld);
    assert_eq!(none.calls, ["GET rules"]);
    assert!(text.contains("holds none of the rules"), "{text}");
    // A group reaches it: nothing sent, and each call named.
    let mut group = Fake {
        rules: rules("cluster", &line_of("role:ops", "vm.console", "web-1")),
        groupings: vec![grouping("group:https://idp.example#ops", "role:ops")],
        ..Fake::default()
    };
    let g = grants(
        Ask::Revoke(line_of("role:ops", "vm.console", "web-1")),
        false,
    );
    let no = run(&mut group, &g).unwrap_err();
    assert!(no.contains("Nothing was sent"), "{no}");
    assert!(
        no.contains(".in") && no.contains(".out") && no.contains("vm/web-1"),
        "{no}"
    );
    assert_eq!(no.matches("then with").count(), 2, "{no}");
    assert!(!group.calls.iter().any(|c| c.starts_with("DELETE")));
}

#[test]
fn a_list_shows_a_console_grant_as_one_and_a_part_as_such() {
    let [ben_in, _, _] = console_rules(BEN, "db-1");
    let [_, audit_out, audit_record] = console_rules("role:audit", ".*");
    let [_, _, cy_record] = console_rules("role:cy", "api-.*");
    let mut fake = Fake {
        rules: [
            console_rules(ANA, "web-.*").to_vec(),
            vec![
                ben_in,
                audit_out,
                audit_record,
                cy_record,
                // By hand, with a '.': not a pattern fx writes.
                policy(
                    BEN,
                    "stream:cluster/system-consoles/plg.vm.console.*.web.1.in",
                    "stream.publish",
                ),
                // The old names, in system: not a grant.
                policy(
                    BEN,
                    "stream:cluster/system/plg.vm.console.web-1.in",
                    "stream.publish",
                ),
                // The proxy's own rights: not a grant.
                policy(
                    "role:ninelives.vm-console",
                    "stream:cluster/system-consoles/plg.vm.console.compute-1.*.in",
                    "stream.subscribe",
                ),
                policy(
                    "role:ninelives.vm-console",
                    "stream:cluster/system-consoles/plg.vm.console.compute-1.*.out",
                    "stream.publish",
                ),
                policy(
                    "role:ninelives.vm-console",
                    "stream:cluster/system-consoles/plg.vm.console.compute-1.sessions",
                    "stream.publish",
                ),
            ],
        ]
        .concat(),
        ..Fake::default()
    };
    let (_, text) = run(&mut fake, &grants(Ask::List(None), false)).unwrap();
    assert!(!text.contains("ninelives.vm-console"), "{text}");
    assert!(text.contains(&format!(
        "{ANA} may vm.console VMs whose name matches web-.* ('.' is any one character)\n"
    )));
    assert!(text.contains(&format!(
        "{BEN} may vm.console the VM db-1, but without its out and placement rules: it may open \
         and type into those consoles and can't read them"
    )));
    assert!(text.contains(
        "role:audit may vm.console every VM, but without its in rule: it reads what every \
         session of those consoles shows"
    ));
    assert!(text.contains(
        "role:cy may vm.console VMs whose name matches api-.* ('.' is any one character), but \
         without its in and out rules: it reads which machine those VMs are on"
    ));
    assert!(text.contains(&format!(
        "{BEN} holds vm.console on the console streams web.1, which fx doesn't write"
    )));
    assert_eq!(text.lines().count(), 5, "{text}");
    let (_, j) = run(&mut fake, &grants(Ask::List(Some(BEN.to_owned())), true)).unwrap();
    let j: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert_eq!(
        j["grants"],
        serde_json::json!([
            {"subject": BEN, "grant": "vm.console", "pattern": "db-1", "through": null, "counted": true, "missing": ["out", "placement"]},
            {"subject": BEN, "grant": "vm.console", "pattern": "web.1", "through": null, "counted": false, "missing": ["out", "placement"]},
        ])
    );
}

#[test]
fn a_console_preview_names_all_three_rules() {
    let mut g = grants(Ask::Grant(line_of(ANA, "vm.console", "web-1")), false);
    g.yes = false;
    let text = preview(&g);
    assert!(text.contains(&format!(
        "the rules {ANA}, stream:cluster/system-consoles/plg.vm.console.*.web-1.in, \
         stream.publish, {ANA}, stream:cluster/system-consoles/plg.vm.console.*.web-1.out, \
         stream.subscribe and {ANA}, cache:cluster/system/views/vm-placement/out/vm/web-1, \
         cache.read"
    )));
    assert!(text.contains("vm.console is all three rules"));
    assert!(text.ends_with("Nothing was sent. Run it again with --yes to do it.\n"));
    let mut r = grants(Ask::Revoke(line_of(ANA, "vm.console", ".*")), true);
    r.yes = false;
    let j: serde_json::Value = serde_json::from_str(&preview(&r)).unwrap();
    assert_eq!(j["would"], "remove");
    assert_eq!(
        j["rules"][2]["object"],
        "cache:cluster/system/views/vm-placement/out/vm/*"
    );
}

#[test]
fn the_console_names_are_vm_consoles() {
    // As nl-vm-console's session::NAMESPACE, in_stream and out_stream, and
    // fx's console::machine, on the branch console/per-machine.
    assert_eq!(console::NAMESPACE, "system-consoles");
    let [on_in, on_out, on_record] = console_rules(ANA, "web-1");
    assert!(on_in.object.ends_with("/plg.vm.console.*.web-1.in"));
    assert!(on_out.object.ends_with("/plg.vm.console.*.web-1.out"));
    assert_eq!(
        on_record.object,
        format!("cache:cluster/system/views/{}", placement("web-1"))
    );
}
