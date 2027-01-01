#![allow(clippy::indexing_slicing)]

use std::net::IpAddr;

use super::*;
use crate::testutil::seed_key;

fn founder(node: &str, member: u64, address: &str) -> Founder {
    Founder {
        node: node.into(),
        member,
        address: address.parse::<IpAddr>().unwrap(),
    }
}

fn founders() -> Vec<Founder> {
    vec![
        founder("core-a", 1, "10.0.0.11"),
        founder("core-b", 2, "fd00::12"),
    ]
}

fn inputs<'a>(keys: &'a [SeedKey], founders: &'a [Founder]) -> Inputs<'a> {
    Inputs {
        display_name: "lab",
        tenant: "cluster",
        issuer: "issuer.lab.example",
        audience: "cp.lab.example",
        keys,
        founders,
    }
}

/// The whole seed, byte for byte, in Felix 0.8.1's field names.
const EXPECTED: &str = concat!(
    r#"{"display_name":"lab","idp_issuers":[{"issuer":"issuer.lab.example","#,
    r#""audiences":["cp.lab.example"],"jwks":{"keys":["#,
    r#"{"kty":"EC","crv":"P-256","x":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","#,
    r#""y":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","kid":"AQEBAQEBAQEBAQEBAQEBAQ","#,
    r#""use":"sig","alg":"ES256"},"#,
    r#"{"kty":"EC","crv":"P-256","x":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI","#,
    r#""y":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI","kid":"AgICAgICAgICAgICAgICAg","#,
    r#""use":"sig","alg":"ES256"}]},"single_use_jti":true,"#,
    r#""max_token_lifetime_seconds":60,"#,
    r#""claim_mappings":{"subject_claim":"sub","groups_claim":"groups"}}],"#,
    r#""initial_admin_principals":["group:issuer.lab.example#operators"],"#,
    r#""policies":["#,
    r#"{"subject":"role:ninelives.broker","object":"cluster:*","action":"node.view"},"#,
    r#"{"subject":"role:ninelives.felixd-system","object":"cluster:*","action":"node.view"},"#,
    r#"{"subject":"role:ninelives.operator","object":"cluster:*","action":"tenant.manage"},"#,
    r#"{"subject":"role:ninelives.operator","object":"cluster:*","action":"node.view"},"#,
    r#"{"subject":"role:ninelives.operator","object":"cluster:*","action":"node.manage"},"#,
    r#"{"subject":"role:ninelives.operator","object":"cluster:*","action":"rbac.policy.manage"},"#,
    r#"{"subject":"role:ninelives.operator","object":"cluster:*","action":"rbac.assignment.manage"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"stream:cluster/system/wl.admission.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"stream:cluster/system/plg.credentials.says","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"stream:cluster/system/plg.credentials.says","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"stream:cluster/system/plg.credentials.ask","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"stream:cluster/system/plg.credentials.answer","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"stream:cluster/system/plg.credentials.out","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"cache:cluster/system/credentials","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"cache:cluster/system/credentials","action":"cache.write"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"cache:cluster/system/views/vm-placement/desired/storage-box.volume.*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"stream:cluster/system/wl.vm-placement.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.figures","object":"stream:cluster/system/inputs.figures","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.tunnel","object":"stream:cluster/system/inputs.tunnel","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.tunnel","object":"stream:cluster/system/wl.tunnel.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.tunnel","object":"cache:cluster/system/views/tunnel/out/machines","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.vm-qemu","object":"cache:cluster/system/views/vm-placement/desired/vm-qemu.*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.vm-qemu","object":"stream:cluster/system/wl.vm-placement.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.vm-qemu","object":"stream:cluster/system/obs.vm-qemu","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"cache:cluster/system/views/vm-placement/desired/storage-local.*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"stream:cluster/system/wl.vm-placement.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"stream:cluster/system/obs.storage-local","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"cache:cluster/system/views/images/out/entry/*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"stream:cluster/system/wl.images.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"stream:cluster/system/plg.vm.images.links.read","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"stream:cluster/system/plg.vm.images.links.reply","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"cache:cluster/system/views/vm-backup/desired/vm-backup.*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"stream:cluster/system/wl.vm-backup.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"stream:cluster/system/obs.vm-backup","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"stream:cluster/system/plg.vm-backup.links.ask","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.storage-local","object":"stream:cluster/system/plg.vm-backup.links.reply","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.storage-replicated","object":"cache:cluster/system/views/volume-copies/desired/storage-replicated.*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.storage-replicated","object":"stream:cluster/system/wl.volume-copies.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.storage-replicated","object":"stream:cluster/system/obs.storage-replicated","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.storage-box","object":"cache:cluster/system/views/vm-placement/desired/storage-box.*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.storage-box","object":"stream:cluster/system/wl.vm-placement.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.storage-box","object":"stream:cluster/system/obs.storage-box","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.storage-box","object":"stream:cluster/system/plg.credentials.ask","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.storage-box","object":"stream:cluster/system/plg.credentials.answer","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.storage-box","object":"cache:cluster/system/credentials/state/*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.guest-dhcp","object":"cache:cluster/system/views/vm-placement/desired/vm-qemu.*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.guest-dhcp","object":"stream:cluster/system/wl.vm-placement.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.guest-dhcp","object":"cache:cluster/system/views/ipam/out/*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.guest-dhcp","object":"stream:cluster/system/wl.ipam.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.guest-dhcp","object":"stream:cluster/system/inputs.guest-dhcp","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.felixd-system","object":"stream:cluster/system/wl.admission.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.vm-console","object":"stream:cluster/system-consoles/*","action":"stream.create"},"#,
    r#"{"subject":"role:ninelives.links","object":"stream:cluster/system/wl.admission.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.links","object":"cache:cluster/system/views/images/out/*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.links","object":"stream:cluster/system/wl.images.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.links","object":"stream:cluster/system/plg.vm.images.links.read","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.links","object":"stream:cluster/system/plg.vm.images.links.reply","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.links","object":"stream:cluster/system/plg.vm-backup.links.ask","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.links","object":"stream:cluster/system/plg.vm-backup.links.reply","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.links","object":"cache:cluster/system/views/vm-backup/desired/vm-backup.step.*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.links","object":"stream:cluster/system/wl.vm-backup.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.links","object":"cache:cluster/system/views/vm-placement/desired/storage-local.volume.*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.links","object":"stream:cluster/system/wl.vm-placement.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.links","object":"stream:cluster/system/plg.credentials.ask","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.links","object":"stream:cluster/system/plg.credentials.answer","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.links","object":"cache:cluster/system/credentials/state/*","action":"cache.read"},"#,
    r#"{"subject":"role:ninelives.apps","object":"stream:cluster/system/wl.admission.out","action":"stream.subscribe"},"#,
    r#"{"subject":"role:ninelives.vm-guest","object":"stream:cluster/system/plg.vm.app.*.state","action":"stream.create"},"#,
    r#"{"subject":"role:ninelives.vm-guest","object":"stream:cluster/system/plg.vm.app.*.state","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.vm-guest","object":"stream:cluster/system/plg.vm.app.*.log","action":"stream.create"},"#,
    r#"{"subject":"role:ninelives.vm-guest","object":"stream:cluster/system/plg.vm.app.*.log","action":"stream.publish"},"#,
    r#"{"subject":"role:ninelives.credentials","object":"tenant:cluster","action":"rbac.view"},"#,
    r#"{"subject":"role:node-core-a","object":"node:core-a","action":"node.manage"},"#,
    r#"{"subject":"role:ninelives.machines","object":"stream:cluster/system.sys/ask.machine.core=core-a","action":"stream.publish"},"#,
    r#"{"subject":"role:node-core-b","object":"node:core-b","action":"node.manage"},"#,
    r#"{"subject":"role:ninelives.machines","object":"stream:cluster/system.sys/ask.machine.core=core-b","action":"stream.publish"}],"#,
    r#""groupings":["#,
    r#"{"user":"group:issuer.lab.example#felixd","role":"role:felixd.default.node"},"#,
    r#"{"user":"group:issuer.lab.example#broker","role":"role:ninelives.broker"},"#,
    r#"{"user":"group:issuer.lab.example#operators","role":"role:ninelives.operator"},"#,
    r#"{"user":"group:issuer.lab.example#felixd-core","role":"role:felixd.system.node"},"#,
    r#"{"user":"group:issuer.lab.example#felixd-system","role":"role:felixd.system.admission"},"#,
    r#"{"user":"group:issuer.lab.example#credentials","role":"role:ninelives.credentials"},"#,
    r#"{"user":"group:issuer.lab.example#figures","role":"role:ninelives.figures"},"#,
    r#"{"user":"group:issuer.lab.example#tunnel","role":"role:ninelives.tunnel"},"#,
    r#"{"user":"group:issuer.lab.example#vm-qemu","role":"role:ninelives.vm-qemu"},"#,
    r#"{"user":"group:issuer.lab.example#vm-qemu","role":"role:felixd.default.driver-vm-qemu"},"#,
    r#"{"user":"group:issuer.lab.example#storage-local","role":"role:ninelives.storage-local"},"#,
    r#"{"user":"group:issuer.lab.example#storage-local","role":"role:felixd.default.driver-storage-local"},"#,
    r#"{"user":"group:issuer.lab.example#storage-local","role":"role:felixd.default.driver-vm-backup"},"#,
    r#"{"user":"group:issuer.lab.example#storage-replicated","role":"role:ninelives.storage-replicated"},"#,
    r#"{"user":"group:issuer.lab.example#storage-replicated","role":"role:felixd.default.driver-storage-replicated"},"#,
    r#"{"user":"group:issuer.lab.example#storage-box","role":"role:ninelives.storage-box"},"#,
    r#"{"user":"group:issuer.lab.example#storage-box","role":"role:felixd.default.driver-storage-box"},"#,
    r#"{"user":"group:issuer.lab.example#guest-dhcp","role":"role:ninelives.guest-dhcp"},"#,
    r#"{"user":"group:issuer.lab.example#felixd-system","role":"role:ninelives.felixd-system"},"#,
    r#"{"user":"group:issuer.lab.example#vm-console","role":"role:ninelives.vm-console"},"#,
    r#"{"user":"group:issuer.lab.example#links","role":"role:ninelives.links"},"#,
    r#"{"user":"group:issuer.lab.example#apps","role":"role:ninelives.apps"},"#,
    r#"{"user":"group:issuer.lab.example#apps","role":"role:felixd.system.viewer"},"#,
    r#"{"user":"group:issuer.lab.example#apps","role":"role:felixd.default.viewer"},"#,
    r#"{"user":"group:issuer.lab.example#vm-guest","role":"role:ninelives.vm-guest"},"#,
    r#"{"user":"group:issuer.lab.example#node-core-a","role":"role:node-core-a"},"#,
    r#"{"user":"group:issuer.lab.example#node-core-b","role":"role:node-core-b"}]}"#,
);

#[test]
fn the_seed_is_exactly_these_bytes() {
    let keys = [seed_key(1), seed_key(2)];
    let founders = founders();
    let seed = build(&inputs(&keys, &founders)).unwrap();
    assert_eq!(String::from_utf8(seed).unwrap(), EXPECTED);
}

#[test]
fn one_key_is_one_jwk() {
    let keys = [seed_key(3)];
    let founders = founders();
    let seed = String::from_utf8(build(&inputs(&keys, &founders)).unwrap()).unwrap();
    assert_eq!(seed.matches(r#""kty":"EC""#).count(), 1);
    assert!(seed.contains(r#""kid":"AwMDAwMDAwMDAwMDAwMDAw""#));
}

#[test]
fn a_value_that_would_need_escaping_is_refused() {
    let keys = [seed_key(1)];
    let founders = founders();
    for bad in ["", "a\"b", "a\\b", "a\nb", "é"] {
        let mut i = inputs(&keys, &founders);
        i.display_name = bad;
        assert_eq!(build(&i), Err(SeedError::Value), "{bad:?}");
        let mut i = inputs(&keys, &founders);
        i.issuer = bad;
        assert_eq!(build(&i), Err(SeedError::Value), "{bad:?}");
        let mut i = inputs(&keys, &founders);
        i.audience = bad;
        assert_eq!(build(&i), Err(SeedError::Value), "{bad:?}");
    }
    // A wildcard or another level would widen every rule.
    for bad in ["", "*", "a/b", "A", "a\"b"] {
        let mut i = inputs(&keys, &founders);
        i.tenant = bad;
        assert_eq!(build(&i), Err(SeedError::Value), "{bad:?}");
    }
    let odd = vec![founder("Core\"A", 1, "10.0.0.11")];
    assert_eq!(build(&inputs(&keys, &odd)), Err(SeedError::Value));
    let odd = vec![founder("core.a", 1, "10.0.0.11")];
    assert_eq!(build(&inputs(&keys, &odd)), Err(SeedError::Value));
}

#[test]
fn keys_and_founders_must_be_there() {
    let founders = founders();
    assert_eq!(build(&inputs(&[], &founders)), Err(SeedError::Keys));
    let three = [seed_key(1), seed_key(2), seed_key(3)];
    assert_eq!(build(&inputs(&three, &founders)), Err(SeedError::Keys));
    // A compressed point is no key this seed writes.
    let mut k = seed_key(1);
    k.spki[SPKI_PREFIX.len()] = 2;
    assert_eq!(build(&inputs(&[k], &founders)), Err(SeedError::Keys));
    assert_eq!(
        build(&inputs(&[seed_key(1)], &[])),
        Err(SeedError::Founders)
    );
}

#[test]
fn a_seed_too_long_for_issued_is_refused() {
    let keys = [seed_key(1)];
    let long = format!("{}.example", "a".repeat(240));
    let mut many = Vec::new();
    for n in 0..40u8 {
        many.push(founder(
            &format!("core-{n}-{}", "x".repeat(50)),
            u64::from(n) + 1,
            "10.0.0.1",
        ));
    }
    let mut i = inputs(&keys, &many);
    i.issuer = &long;
    assert_eq!(build(&i), Err(SeedError::TooLong));
    // Five founders with the longest names fit.
    let five: Vec<Founder> = (0..5u8)
        .map(|n| {
            founder(
                &format!("{n}{}", "x".repeat(62)),
                u64::from(n) + 1,
                "10.0.0.1",
            )
        })
        .collect();
    let two = [seed_key(1), seed_key(2)];
    let mut i = inputs(&two, &five);
    i.issuer = &long;
    i.audience = &long;
    assert!(build(&i).is_ok());
}

/// The `"name":"value"` strings of one JSON object the seed writes, in
/// order: the seed has no escapes and no nesting inside a rule.
fn fields(object: &str) -> Vec<&str> {
    object.split('"').skip(1).step_by(2).collect()
}

/// A rule: (subject, object, action).
type Rule = (String, String, String);
/// A grouping: (user, role).
type Assignment = (String, String);

/// The seed's rules and its groupings.
fn role_table(seed: &str) -> (Vec<Rule>, Vec<Assignment>) {
    let (_, policies) = seed.split_once(r#""policies":["#).unwrap();
    let (policies, groupings) = policies.split_once(r#"],"groupings":["#).unwrap();
    let rules = policies
        .split("},{")
        .map(|p| {
            let f = fields(p);
            assert_eq!((f[0], f[2], f[4]), ("subject", "object", "action"));
            (f[1].to_owned(), f[3].to_owned(), f[5].to_owned())
        })
        .collect();
    let groupings = groupings
        .trim_end_matches("]}")
        .split("},{")
        .map(|g| {
            let f = fields(g);
            assert_eq!((f[0], f[2]), ("user", "role"));
            (f[1].to_owned(), f[3].to_owned())
        })
        .collect();
    (rules, groupings)
}

/// What a token for `group` holds through the seed: (action, object).
fn held(rules: &[Rule], groupings: &[Assignment], group: &str) -> Vec<(String, String)> {
    let roles: Vec<&str> = groupings
        .iter()
        .filter(|(user, _)| user == group)
        .map(|(_, role)| role.as_str())
        .chain([group])
        .collect();
    rules
        .iter()
        .filter(|(subject, _, _)| roles.contains(&subject.as_str()))
        .map(|(_, object, action)| (action.clone(), object.clone()))
        .collect()
}

/// The rules that name the core machines allow nobody anything.
#[test]
fn the_machines_role_has_no_members() {
    let (keys, founders) = ([seed_key(1)], founders());
    let seed = String::from_utf8(build(&inputs(&keys, &founders)).unwrap()).unwrap();
    let (rules, groupings) = role_table(&seed);
    assert!(groupings.iter().all(|(_, role)| role != MACHINES_ROLE));
    let of = rules
        .iter()
        .filter(|(subject, _, _)| subject == MACHINES_ROLE);
    assert_eq!(of.count(), founders.len());
}

#[test]
fn only_operators_may_write_rules_or_groupings() {
    let keys = [seed_key(1)];
    let founders = founders();
    let seed = String::from_utf8(build(&inputs(&keys, &founders)).unwrap()).unwrap();
    let (rules, groupings) = role_table(&seed);
    let group = |name: &str| format!("group:issuer.lab.example#{name}");
    let cluster = |action: &str| (action.to_owned(), "cluster:*".to_owned());

    // Operators: the two rights a storage machine's node grant needs after
    // formation, beside the three they had, all over cluster:*, and nothing
    // over a tenant or a node from the seed (tenant admin is Felix's own
    // rule for the initial admins).
    let mut operators = held(&rules, &groupings, &group("operators"));
    operators.sort();
    assert_eq!(
        operators,
        vec![
            cluster("node.manage"),
            cluster("node.view"),
            cluster("rbac.assignment.manage"),
            cluster("rbac.policy.manage"),
            cluster("tenant.manage"),
        ]
    );
    assert!(seed.contains(r#""initial_admin_principals":["group:issuer.lab.example#operators"]"#));

    // felixd's system service reads the cluster's feed of revoked principals,
    // with node.view over cluster:* and no other cluster-scope rule.
    let felixd_system = held(&rules, &groupings, &group("felixd-system"));
    assert!(felixd_system.contains(&cluster("node.view")));
    assert_eq!(
        felixd_system
            .iter()
            .filter(|(_, object)| object == "cluster:*")
            .count(),
        1
    );

    // A machine's groups: a broker reads the catalog, a founder's node
    // manages that node alone, felixd's role has no rule until `felixd init`.
    // None can write a rule or a grouping, or manage a tenant.
    for (name, expected) in [
        ("broker", vec![cluster("node.view")]),
        ("felixd", vec![]),
        (
            "node-core-a",
            vec![("node.manage".to_owned(), "node:core-a".to_owned())],
        ),
        (
            "node-core-b",
            vec![("node.manage".to_owned(), "node:core-b".to_owned())],
        ),
        ("node-storage-1", vec![]),
    ] {
        let got = held(&rules, &groupings, &group(name));
        assert_eq!(got, expected, "{name}");
        assert!(
            got.iter()
                .all(|(action, _)| !action.starts_with("rbac.") && action != "tenant.manage"),
            "{name}"
        );
    }

    // And no rule in the seed lets any role but the operators' change an RBAC
    // rule. `nl-credentials` reads them.
    for (subject, object, action) in &rules {
        if action == "rbac.view" {
            assert_eq!(
                (subject.as_str(), object.as_str()),
                ("role:ninelives.credentials", "tenant:cluster")
            );
        } else if action.starts_with("rbac.") || action == "tenant.manage" {
            assert_eq!(
                (subject.as_str(), object.as_str()),
                (OPERATOR_ROLE, "cluster:*")
            );
        }
    }
}

/// Felix's `wildcard_match`, which a broker holds a token's rules to: `*` is
/// any run of bytes, and every other byte is itself.
fn broker_matches(pattern: &str, value: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == value,
        Some((start, rest)) => value.strip_prefix(start).is_some_and(|left| {
            (0..=left.len()).any(|n| left.get(n..).is_some_and(|v| broker_matches(rest, v)))
        }),
    }
}

/// The keys each of a machine's services reads from the views in `system`, as
/// the program itself writes them: nl-guest-dhcp's `source`, and nl-driver-host's
/// `placement` for the drivers.
#[test]
fn a_service_may_read_the_view_keys_it_asks_for() {
    let keys = [seed_key(1)];
    let founders = founders();
    let seed = build(&inputs(&keys, &founders)).unwrap();
    let (rules, _) = role_table(std::str::from_utf8(&seed).unwrap());
    let may = |service: &str, key: &str| {
        let object = format!("cache:cluster/system/views/{key}");
        rules.iter().any(|(subject, pattern, action)| {
            *subject == format!("role:ninelives.{service}")
                && action == "cache.read"
                && broker_matches(pattern, &object)
        })
    };
    for (service, key) in [
        ("guest-dhcp", "vm-placement/desired/vm-qemu.host.w1"),
        ("guest-dhcp", "vm-placement/desired/vm-qemu.vm.web"),
        ("guest-dhcp", "ipam/out/lease/web/0"),
        ("guest-dhcp", "ipam/out/network/office"),
        ("vm-qemu", "vm-placement/desired/vm-qemu.host.w1"),
        ("vm-qemu", "vm-placement/desired/vm-qemu.vm.web"),
        (
            "storage-local",
            "vm-placement/desired/storage-local.host.w1",
        ),
        (
            "storage-local",
            "vm-placement/desired/storage-local.volume.v8",
        ),
    ] {
        assert!(may(service, key), "{service} may not read {key}");
    }
    for (service, key) in [
        ("guest-dhcp", "vm-placement/desired/storage-local.host.w1"),
        ("storage-local", "ipam/out/lease/web/0"),
        ("vm-qemu", "vm-placement/desired/storage-local.volume.v8"),
    ] {
        assert!(!may(service, key), "{service} may read {key}");
    }
}

/// 0019 (#273): only core machines' `felixd-system` principal joins `system`
/// as a node (`role:felixd.system.node`) or admission (`role:felixd.system.admission`).
/// Worker and storage principals (including their `felixd` tenant agent and
/// every driver/service) cannot write `leases`, `epochs`, `nodes` or `wl.*.out`
/// in `system` or `system.sys`.
#[test]
fn workers_cannot_claim_leases_or_write_outputs_in_system_namespace() {
    use ninelives_join::answer::kinds_for;
    use ninelives_join::state::Role;
    use ninelives_join::wire::Kind;

    let keys = [seed_key(1)];
    let founders = founders();
    let seed = String::from_utf8(build(&inputs(&keys, &founders)).unwrap()).unwrap();
    let (rules, groupings) = role_table(&seed);
    let group = |name: &str| format!("group:issuer.lab.example#{name}");

    // Only core machines receive the felixd-system certificate, and only
    // Service::FelixdSystem carries the felixd-core / felixd-system groups.
    assert!(kinds_for(Role::Core).contains(&Kind::FelixdSystemClient));
    assert!(!kinds_for(Role::Storage).contains(&Kind::FelixdSystemClient));
    assert!(!kinds_for(Role::Worker).contains(&Kind::FelixdSystemClient));

    // Only group:<iss>#felixd-core holds role:felixd.system.node, and only
    // group:<iss>#felixd-system holds role:felixd.system.admission.
    let system_nodes: Vec<&str> = groupings
        .iter()
        .filter(|(_, role)| role == SYSTEM_NODE_ROLE)
        .map(|(user, _)| user.as_str())
        .collect();
    assert_eq!(system_nodes, vec![group(FELIXD_CORE_GROUP).as_str()]);

    let system_admissions: Vec<&str> = groupings
        .iter()
        .filter(|(_, role)| role == SYSTEM_ADMISSION_ROLE)
        .map(|(user, _)| user.as_str())
        .collect();
    assert_eq!(
        system_admissions,
        vec![group(Service::FelixdSystem.name()).as_str()]
    );

    // Every service principal a worker or storage machine can authenticate as
    // (plus core's tenant felixd agent) has no node/admission role in `system`
    // and no write/publish grant on `leases`, `epochs`, `nodes`, or `wl.*.out`.
    let protected = [
        ("cache.write", "cache:cluster/system/leases"),
        ("cache.write", "cache:cluster/system/epochs"),
        ("cache.write", "cache:cluster/system/nodes"),
        ("cache.write", "cache:cluster/system.sys/leases"),
        ("cache.write", "cache:cluster/system.sys/epochs"),
        ("cache.write", "cache:cluster/system.sys/nodes"),
        ("stream.publish", "stream:cluster/system/wl.admission.out"),
        (
            "stream.publish",
            "stream:cluster/system/wl.vm-placement.out",
        ),
        ("stream.publish", "stream:cluster/system/wl.ipam.out"),
        ("stream.publish", "stream:cluster/system/wl.tunnel.out"),
        ("stream.publish", "stream:cluster/system/wl.images.out"),
        ("stream.publish", "stream:cluster/system/wl.vm-backup.out"),
        (
            "stream.publish",
            "stream:cluster/system/wl.volume-copies.out",
        ),
    ];

    for role in [Role::Worker, Role::Storage] {
        for &kind in kinds_for(role) {
            let Some(service) = Service::principal(kind) else {
                continue;
            };
            for grp in service.groups("worker-1") {
                let principal = group(&grp);
                let assigned_roles: Vec<&str> = groupings
                    .iter()
                    .filter(|(u, _)| u == &principal)
                    .map(|(_, r)| r.as_str())
                    .collect();
                assert!(
                    !assigned_roles.contains(&SYSTEM_NODE_ROLE),
                    "{role:?} {service:?} ({grp}) holds {SYSTEM_NODE_ROLE}"
                );
                assert!(
                    !assigned_roles.contains(&SYSTEM_ADMISSION_ROLE),
                    "{role:?} {service:?} ({grp}) holds {SYSTEM_ADMISSION_ROLE}"
                );
                let grants = held(&rules, &groupings, &principal);
                for (want_action, want_object) in protected {
                    assert!(
                        !grants.iter().any(|(action, pattern)| {
                            (action == want_action || action == "*")
                                && broker_matches(pattern, want_object)
                        }),
                        "{role:?} {service:?} ({grp}) may {want_action} on {want_object}"
                    );
                }
            }
        }
    }
}
