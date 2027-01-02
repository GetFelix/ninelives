#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use super::*;

fn env(_: &str) -> Option<String> {
    None
}

fn settings() -> Vec<String> {
    [
        "--brokers",
        "felix.lab:5000",
        "--server-name",
        "felix.lab",
        "--ca-file",
        "/ca.pem",
        "--tenant",
        "t",
        "--namespace",
        "ns",
        "--token-file",
        "/token",
    ]
    .map(str::to_owned)
    .to_vec()
}

fn parsed(words: &[&str]) -> Result<Command, String> {
    let mut args: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    args.extend(settings());
    parse(&args, &env)
}

fn given(words: &[&str]) -> Result<Given, String> {
    match parsed(words)? {
        Command::Typed(given) => Ok(*given),
        other => panic!("{other:?}"),
    }
}

fn ask(words: &[&str]) -> Ask {
    given(words).unwrap().ask
}

fn created(words: &[&str]) -> Value {
    match ask(words) {
        Ask::VmCreate { body, .. } => body,
        other => panic!("{other:?}"),
    }
}

/// A file of this test's own, with `text` in it.
fn file(name: &str, text: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fx-vm-tests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// The description in system/admission/tests/rules.rs (`vm()`), which
/// NineLives' admission grants as `vm/create@1` and `vm/reconfigure@1`.
fn admissions() -> Value {
    json!({
        "vcpus": 2,
        "memory_mib": 2048,
        "disks": [
            {"size_gib": 20, "image": "public/debian-13", "boot": true},
            {"volume": "pgdata"},
        ],
        "nics": [{"network": "office"}],
    })
}

/// The description in plugins/vm-placement/src/body/tests.rs (`web()`),
/// which vm-placement's `body::vm` reads.
fn placements() -> Value {
    json!({"vcpus": 2, "memory_mib": 2048,
           "disks": [{"size_gib": 20, "boot": true, "image": "library/debian-13"}, {"size_gib": 100}],
           "nics": [{"network": "prod"}],
           "cloud_init": {"user": "ops", "ssh_keys": ["ssh-ed25519 AAAA ops"]},
           "on": ["ssd"]})
}

/// `words` as owned strings, for lists of command lines.
fn line(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_owned()).collect()
}

#[test]
fn create_by_flags_is_the_description_admission_and_vm_placement_read() {
    let body = created(&[
        "create",
        "db",
        "--vcpus",
        "2",
        "--memory",
        "2GiB",
        "--image",
        "public/debian-13",
        "--disk",
        "new:20GiB",
        "--disk",
        "pgdata",
        "--network",
        "office",
    ]);
    assert_eq!(body, admissions());
    let keys = file("ops.pub", "# ops\nssh-ed25519 AAAA ops\n\n");
    let body = created(&[
        "create",
        "web",
        "--vcpus",
        "2",
        "--memory",
        "2048",
        "--disk",
        "new:20,image=library/debian-13",
        "--disk",
        "new:100G",
        "--network",
        "prod",
        "--label",
        "ssd",
        "--user",
        "ops",
        "--ssh-key",
        keys.to_str().unwrap(),
    ]);
    assert_eq!(body, placements());
    assert!(check(&admissions()).is_ok());
    assert!(check(&placements()).is_ok());
}

#[test]
fn a_disk_on_a_storage_box() {
    let body = created(&[
        "create",
        "db",
        "--vcpus",
        "1",
        "--memory",
        "512M",
        "--disk",
        "new:20GiB,storage=nas",
        "--disk",
        "new:200GiB,name=data,storage=san,lun=3",
    ]);
    assert_eq!(
        body["disks"],
        json!([{"size_gib": 20, "boot": true, "storage": {"name": "nas"}},
            {"size_gib": 200, "name": "data", "storage": {"name": "san", "lun": 3}}])
    );
}

#[test]
fn a_disk_says_what_it_is_and_which_boots() {
    let body = created(&[
        "create",
        "db",
        "--vcpus",
        "1",
        "--memory",
        "512M",
        "--disk",
        "pgdata,serial=pg,ro",
        "--disk",
        "new:8GiB,name=db-root,serial=root,boot,image=lib/alpine",
    ]);
    assert_eq!(
        body,
        json!({"vcpus": 1, "memory_mib": 512, "disks": [
            {"volume": "pgdata", "serial": "pg", "read_only": true},
            {"size_gib": 8, "name": "db-root", "serial": "root", "boot": true,
             "image": "lib/alpine"}]})
    );
    // A VM made again around an old one's disk boots from that volume.
    let again = created(&[
        "create", "db2", "--vcpus", "1", "--memory", "1GiB", "--disk", "db-disk0",
    ]);
    assert_eq!(
        again["disks"],
        json!([{"volume": "db-disk0", "boot": true}])
    );
}

#[test]
fn create_from_a_file_sends_it_whole() {
    let path = file("web.json", &placements().to_string());
    let path = path.to_str().unwrap();
    assert_eq!(created(&["create", "web", "-f", path]), placements());
    // The file or the flags, not both.
    assert!(given(&["create", "web", "-f", path, "--vcpus", "2"]).is_err());
    // What vm-placement would refuse is refused before sending.
    let mut unknown = placements();
    unknown["host"] = json!("pve-2");
    let unknown = file("unknown.json", &unknown.to_string());
    let why = given(&["create", "web", "-f", unknown.to_str().unwrap()]).unwrap_err();
    assert!(why.contains("\"host\""), "{why}");
    let not_json = file("not.json", "vcpus = 2");
    assert!(given(&["create", "web", "-f", not_json.to_str().unwrap()]).is_err());
    assert!(given(&["create", "web", "-f", "/no/such/file.json"]).is_err());
}

/// The bodies vm-placement's body tests refuse (body/tests.rs,
/// `vm_qemus_limits_and_unknown_fields_are_refused`), each refused here too.
#[test]
fn what_vm_placement_refuses_is_refused_here() {
    let with = |f: &dyn Fn(&mut Value)| {
        let mut v = placements();
        f(&mut v);
        check(&v)
    };
    type Edit = Box<dyn Fn(&mut Value)>;
    let edits: Vec<Edit> = vec![
        Box::new(|v| v["vcpus"] = json!(65)),
        Box::new(|v| v["memory_mib"] = json!(129)),
        Box::new(|v| v["disks"][1]["boot"] = json!(true)),
        Box::new(|v| v["disks"][0]["size_gib"] = json!(0)),
        Box::new(|v| v["disks"][0]["image"] = json!("debian")),
        Box::new(|v| v["nics"][0]["network"] = json!("Prod")),
        Box::new(|v| {
            v["disks"] = json!([{"size_gib": 1, "boot": true}, {"size_gib": 1}, {"size_gib": 1},
            {"size_gib": 1}, {"size_gib": 1}, {"size_gib": 1}, {"size_gib": 1}, {"size_gib": 1}]);
        }),
        Box::new(|v| v["nics"][0]["vlan"] = json!(120)),
        Box::new(|v| v["host"] = json!("pve-2")),
        Box::new(|v| v["cloud_init"]["networks"] = json!([{"dhcp": true}])),
    ];
    for (i, edit) in edits.iter().enumerate() {
        assert!(with(edit.as_ref()).is_err(), "edit {i}");
    }
    for disks in [
        json!([{"size_gib": 1, "volume": "pgdata", "boot": true}]),
        json!([{"boot": true}]),
        json!([{"volume": "pgdata", "image": "library/debian", "boot": true}]),
        json!([{"volume": "PG", "boot": true}]),
        json!([{"size_gib": 1, "boot": true}, {"volume": "pg"}, {"volume": "pg"}]),
        json!([{"size_gib": 1, "name": "pg", "boot": true}, {"volume": "pg"}]),
        json!([{"size_gib": 1, "boot": true, "serial": "cloud_init"}]),
    ] {
        assert!(with(&|v| v["disks"] = disks.clone()).is_err(), "{disks}");
    }
}

/// The cards of vm-placement's body test of fixed addresses (body/tests.rs,
/// "A fixed address is one card's, and is one"): `a` and `b` for the second.
fn cards(a: &str, b: &str) -> Value {
    let mut v = placements();
    v["nics"] = json!([{"network": "prod", "address": "10.20.0.40"},
        {"network": a, "address": b}, {"network": "prod"}, {"network": "prod"}]);
    v
}

#[test]
fn a_card_asks_for_a_fixed_address_as_vm_placement_reads_it() {
    // By flags, the same cards as vm-placement's test.
    let mut words = vec![
        "create",
        "web",
        "--vcpus",
        "2",
        "--memory",
        "2048",
        "--disk",
        "new:20,image=library/debian-13",
        "--disk",
        "new:100G",
        "--label",
        "ssd",
    ];
    for n in ["prod=10.20.0.40", "prod=10.20.0.41", "prod", "prod"] {
        words.extend(["--network", n]);
    }
    let body = created(&words);
    let mut expected = cards("prod", "10.20.0.41");
    if let Value::Object(fields) = &mut expected {
        fields.remove("cloud_init");
    }
    assert_eq!(body, expected);
    // What vm-placement takes, fx takes; what it refuses, fx refuses.
    assert!(check(&cards("prod", "10.20.0.41")).is_ok());
    assert!(check(&cards("lab", "10.20.0.40")).is_ok());
    let twice = check(&cards("prod", "10.20.0.40")).unwrap_err();
    assert!(twice.contains("10.20.0.40 on prod"), "{twice}");
    for bad in ["10.20.0", "10.20.0.40/24", "", "fd00::1", "010.20.0.40"] {
        assert!(check(&cards("prod", bad)).is_err(), "{bad}");
    }
    let mut number = cards("prod", "10.20.0.41");
    number["nics"][1]["address"] = json!(169_082_920);
    assert!(check(&number).is_err());
    // serde reads a null `Option` as none, as a description vm-placement
    // wrote itself has it.
    let mut null = cards("prod", "10.20.0.41");
    null["nics"][1]["address"] = Value::Null;
    assert!(check(&null).is_ok());
    // A bad one by flags is said before anything is sent.
    for n in ["prod=10.20.0", "prod=", "Prod=10.20.0.40", "=10.20.0.40"] {
        let mut words = vec![
            "create", "db", "--vcpus", "1", "--memory", "512", "--disk", "new:1",
        ];
        words.extend(["--network", n]);
        assert!(parsed(&words).is_err(), "{n}");
    }
    let mut twice = vec![
        "create", "db", "--vcpus", "1", "--memory", "512", "--disk", "new:1",
    ];
    twice.extend([
        "--network",
        "prod=10.20.0.40",
        "--network",
        "prod=10.20.0.40",
    ]);
    assert!(parsed(&twice).is_err());
}

#[test]
fn start_stop_and_delete_carry_the_bodies_admission_takes() {
    // As in system/admission/tests/rules.rs, `every_type_needs_its_own_grant`.
    for (words, kind, body) in [
        (vec!["start", "db"], "ninelives:vm/start@1", json!({})),
        (
            vec!["stop", "db"],
            "ninelives:vm/stop@1",
            json!({"how": "clean"}),
        ),
        (
            vec!["stop", "db", "--force"],
            "ninelives:vm/stop@1",
            json!({"how": "forced"}),
        ),
        (
            vec!["stop", "db", "--within", "30"],
            "ninelives:vm/stop@1",
            json!({"how": "clean", "within_s": 30}),
        ),
        (
            vec!["restart", "db"],
            "ninelives:vm/restart@1",
            json!({"how": "clean"}),
        ),
        (
            vec!["restart", "db", "--within", "30"],
            "ninelives:vm/restart@1",
            json!({"how": "clean", "within_s": 30}),
        ),
        (
            vec!["delete", "db", "--volumes", "keep"],
            "ninelives:vm/delete@1",
            json!({"volumes": "keep"}),
        ),
        (
            vec!["delete", "db", "--volumes", "delete"],
            "ninelives:vm/delete@1",
            json!({"volumes": "delete"}),
        ),
    ] {
        let ask = ask(&words);
        let request = ask.request().unwrap();
        assert_eq!((request.kind.as_str(), &request.body), (kind, &body));
        assert_eq!((request.key.as_str(), request.seen), ("db", None));
        assert_eq!(ask.command(), format!("vm {}", words[0]));
    }
}

#[test]
fn reconfigure_is_another_size_or_the_description_whole() {
    assert_eq!(
        ask(&["reconfigure", "db", "--vcpus", "4", "--memory", "8GiB"]),
        Ask::Vm {
            vm: "db".to_owned(),
            change: Change::Size {
                vcpus: Some(4),
                memory_mib: Some(8192),
            },
        }
    );
    let path = file("db.json", &admissions().to_string());
    let path = path.to_str().unwrap();
    assert_eq!(
        ask(&["reconfigure", "db", "-f", path, "--if", "41"]),
        Ask::VmWhole {
            vm: "db".to_owned(),
            body: admissions(),
            seen: Some(41),
        }
    );
    let whole = ask(&["reconfigure", "db", "-f", path]);
    assert!(whole.request().is_none());
    assert_eq!(whole.command(), "vm reconfigure");
}

#[test]
fn a_vm_names_its_machine_and_its_spread_as_vm_placement_reads_them() {
    // vm-placement.md, "Where a VM goes": `machine` and `spread` beside the
    // rest of the description, as vm-placement's own tests write them.
    let body = created(&[
        "create",
        "web-1",
        "--vcpus",
        "1",
        "--memory",
        "512",
        "--disk",
        "new:8",
        "--machine",
        "pve-1",
        "--spread",
        "web",
    ]);
    assert_eq!(
        body,
        json!({"vcpus": 1, "memory_mib": 512, "disks": [{"size_gib": 8, "boot": true}],
            "machine": "pve-1", "spread": "web"})
    );
    // In a file too, and given back whole by a reconfigure, as describe
    // prints it. Null is none, as vm-placement reads it.
    let mut whole = placements();
    whole["machine"] = json!("pve-1");
    whole["spread"] = json!("web");
    check(&whole).unwrap();
    let path = file("pinned.json", &whole.to_string());
    let path = path.to_str().unwrap();
    assert_eq!(
        ask(&["reconfigure", "web-1", "-f", path]),
        Ask::VmWhole {
            vm: "web-1".to_owned(),
            body: whole.clone(),
            seen: None,
        }
    );
    whole["machine"] = Value::Null;
    check(&whole).unwrap();
    for (field, value) in [
        ("machine", json!("PVE")),
        ("machine", json!(1)),
        ("spread", json!("x".repeat(33))),
        ("spread", json!("Web")),
    ] {
        let mut v = placements();
        v[field] = value.clone();
        assert!(check(&v).is_err(), "{field} {value}");
    }
    let long = "x".repeat(33);
    let base = [
        "create", "w", "--vcpus", "1", "--memory", "512", "--disk", "new:8",
    ];
    for (flag, value) in [("--spread", long.as_str()), ("--machine", "Pve-1")] {
        let mut words = base.to_vec();
        words.extend([flag, value]);
        assert!(given(&words).is_err(), "{flag} {value}");
    }
}

#[test]
fn reconfigure_pins_a_vm_or_spreads_it_one_change_at_a_time() {
    assert_eq!(
        ask(&["reconfigure", "db", "--machine", "pve-2", "--spread", "db"]),
        Ask::Vm {
            vm: "db".to_owned(),
            change: Change::Place {
                machine: Some("pve-2".to_owned()),
                spread: Some("db".to_owned()),
            },
        }
    );
    assert_eq!(
        ask(&["reconfigure", "db", "--spread", "db"]),
        Ask::Vm {
            vm: "db".to_owned(),
            change: Change::Place {
                machine: None,
                spread: Some("db".to_owned()),
            },
        }
    );
    let error = given(&["reconfigure", "db", "--vcpus", "2", "--machine", "pve-2"]).unwrap_err();
    assert!(error.contains("one at a time"), "{error}");
    let path = file("db2.json", &admissions().to_string());
    let path = path.to_str().unwrap();
    let error = given(&["reconfigure", "db", "-f", path, "--spread", "db"]).unwrap_err();
    assert!(error.contains("not both"), "{error}");
    for word in ["start", "stop", "describe"] {
        assert!(
            given(&[word, "db", "--machine", "pve-2"]).is_err(),
            "{word}"
        );
    }
}

#[test]
fn priority_and_grace_flags_work_on_create_and_reconfigure() {
    let Ask::VmCreate { body, .. } = ask(&[
        "create",
        "db",
        "--vcpus",
        "2",
        "--memory",
        "1GiB",
        "--disk",
        "new:10",
        "--priority",
        "critical",
        "--grace",
        "5",
    ]) else {
        panic!()
    };
    assert_eq!(body["priority"], "critical");
    assert_eq!(body["grace_s"], 5);
    assert_eq!(
        ask(&["reconfigure", "db", "--priority", "high", "--grace", "20"]),
        Ask::Vm {
            vm: "db".to_owned(),
            change: Change::Ha {
                priority: Some("high".to_owned()),
                grace_s: Some(20),
            },
        }
    );
    assert!(
        given(&[
            "create",
            "db",
            "--vcpus",
            "1",
            "--memory",
            "512",
            "--disk",
            "new:8",
            "--machine",
            "pve-1",
            "--grace",
            "10",
        ])
        .is_err()
    );
    assert!(given(&["reconfigure", "db", "--priority", "urgent"]).is_err());
    assert!(given(&["reconfigure", "db", "--grace", "999999"]).is_err());
}

#[test]
fn describe_reads_and_sends_nothing() {
    let Command::VmDescribe(describe) = parsed(&["describe", "db", "--json"]).unwrap() else {
        panic!()
    };
    assert_eq!((describe.name.as_str(), describe.json), ("db", true));
    assert!(parsed(&["describe", "db", "--wait-secs", "5"]).is_err());
    let body = json!({"vcpus": 2, "memory_mib": 2048,
        "disks": [{"volume": "db-disk0", "boot": true}], "cloud_init": {"user": "a\u{1b}"}});
    let shown = described("db", &body, 7, 12, true);
    let shown: Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(
        (shown["decision"].clone(), shown["if"].clone()),
        (json!(7), json!(12))
    );
    assert_eq!(shown["body"]["cloud_init"]["user"], "a\\x1b");
    let text = described("db", &body, 7, 12, false);
    assert!(text.starts_with("{\n"), "{text}");
}

#[test]
fn what_nobody_would_take_is_refused_before_connecting() {
    let create = |more: &[&str]| {
        let mut words = line(&["create", "db", "--vcpus", "1", "--memory", "1GiB"]);
        words.extend(line(more));
        words
    };
    let refused: Vec<Vec<String>> = vec![
        line(&["create", "db", "--disk", "new:1"]),
        line(&["create", "db", "--vcpus", "1", "--disk", "new:1"]),
        create(&[]),
        create(&["--disk", "new:0"]),
        create(&["--disk", "new:1TiB"]),
        create(&["--disk", "PG"]),
        create(&["--disk", "pg,image=lib/x"]),
        create(&["--disk", "new:1,boot", "--disk", "new:1,boot"]),
        create(&["--disk", "new:1,boot,boot"]),
        create(&["--disk", "pg,storage=nas"]),
        create(&["--disk", "new:1,lun=3"]),
        create(&["--disk", "new:1,storage=san,lun=x"]),
        create(&["--disk", "new:1,storage=NAS"]),
        create(&["--disk", "new:1,storage=nas,storage=nas"]),
        create(&["--disk", "new:1,storage=nas,image=lib/x"]),
        create(&["--disk", "new:1,size=2"]),
        create(&["--disk", "pg", "--image", "lib/x"]),
        create(&["--disk", "new:1,image=lib/y", "--image", "lib/x"]),
        create(&["--disk", "new:1", "--image", "x"]),
        create(&["--disk", "new:1", "--network", "Office"]),
        create(&["--disk", "new:1", "--host-name", "db"]),
        create(&["--disk", "new:1", "--volumes", "keep"]),
        create(&["--disk", "new:1", "--vcpus", "2"]),
        line(&[
            "create", "db", "--vcpus", "65", "--memory", "1GiB", "--disk", "new:1",
        ]),
        line(&[
            "create", "db", "--vcpus", "1", "--memory", "127", "--disk", "new:1",
        ]),
        line(&[
            "create", "db", "--vcpus", "1", "--memory", "129", "--disk", "new:1",
        ]),
        line(&[
            "create", "db", "--vcpus", "1", "--memory", "1025GiB", "--disk", "new:1",
        ]),
        line(&[
            "create", "db", "--vcpus", "01", "--memory", "1GiB", "--disk", "new:1",
        ]),
        line(&["delete", "db"]),
        line(&["delete", "db", "--volumes", "some"]),
        line(&["start", "db", "--vcpus", "1"]),
        line(&["stop", "DB"]),
        line(&["stop", "db", "--force", "--within", "30"]),
        line(&["stop", "db", "--force", "--force"]),
        line(&["stop", "db", "--within", "0"]),
        line(&["stop", "db", "--within", "3601"]),
        line(&["stop", "db", "--within", "1m"]),
        line(&["start", "db", "--force"]),
        line(&["delete", "db", "--volumes", "keep", "--within", "5"]),
        line(&["reconfigure", "db"]),
        line(&["reconfigure", "db", "--if", "3", "--vcpus", "2"]),
        line(&["reboot", "db"]),
        line(&["start"]),
        line(&["start", "db", "--wait-secs", "0"]),
    ];
    for words in refused {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        assert!(parsed(&words).is_err(), "{words:?}");
    }
    let bare = line(&["start", "db"]);
    assert!(parse(&bare, &env).is_err(), "the settings are required");
    assert!(matches!(parse(&line(&["--help"]), &env), Ok(Command::Help)));
}

#[test]
fn migrate_parses_optional_target_and_rejects_bad_flags() {
    assert_eq!(
        ask(&["migrate", "db"]),
        Ask::VmMigrate {
            name: "db".to_owned(),
            to: None,
        }
    );
    assert_eq!(
        ask(&["migrate", "db", "--to", "pve-2"]),
        Ask::VmMigrate {
            name: "db".to_owned(),
            to: Some("pve-2".to_owned()),
        }
    );
    assert!(parsed(&["migrate", "db", "--to", "BAD_HOST"]).is_err());
    assert!(parsed(&["migrate", "db", "--force"]).is_err());
    assert!(parsed(&["start", "db", "--to", "pve-2"]).is_err());
}

#[test]
fn exclusive_trust_and_tenant_labels_are_accepted_and_conflicts_refused() {
    let body = created(&[
        "create",
        "web",
        "--vcpus",
        "2",
        "--memory",
        "1024",
        "--disk",
        "new:10",
        "--label",
        "trust=untrusted",
        "--label",
        "tenant=acme",
        "--label",
        "ssd",
    ]);
    assert_eq!(body["on"], json!(["trust=untrusted", "tenant=acme", "ssd"]));
    nl_vm_placement::body::vm(&body).unwrap();

    // Conflicting trust labels are refused locally.
    assert!(
        parsed(&[
            "create",
            "web",
            "--vcpus",
            "2",
            "--memory",
            "1024",
            "--disk",
            "new:10",
            "--label",
            "trust=trusted",
            "--label",
            "trust=untrusted",
        ])
        .is_err()
    );
}

#[test]
fn import_fields_are_checked_by_fx_vm() {
    let mut body = placements();
    body["firmware"] = json!("bios");
    body["start"] = json!(false);
    body["disks"][0]["bus"] = json!("scsi");
    body["nics"][0]["mac"] = json!("bc:24:11:0a:33:01");
    body["from"] = json!({
        "kind": "proxmox",
        "id": "104",
        "name": "shop",
        "file": "vzdump-qemu-104.vma.zst"
    });
    assert!(check(&body).is_ok());

    let mut bad_mac = body.clone();
    bad_mac["nics"][0]["mac"] = json!("00:00:00:00:00:00");
    assert!(check(&bad_mac).is_err());

    let mut dup_mac = body.clone();
    dup_mac["nics"] = json!([
        {"network": "prod", "mac": "bc:24:11:0a:33:01"},
        {"network": "lab", "mac": "bc:24:11:0a:33:01"}
    ]);
    assert!(check(&dup_mac).is_err());

    let mut bad_bus = body.clone();
    bad_bus["disks"][0]["bus"] = json!("ide");
    assert!(check(&bad_bus).is_err());

    let mut bad_from = body;
    bad_from["from"]["file"] = json!("../escape");
    assert!(check(&bad_from).is_err());
}

#[test]
fn vm_snapshot_command_and_undo_field_are_parsed_and_checked() {
    let g = given(&["snapshot", "db", "before-upgrade"]).unwrap();
    assert_eq!(
        g.ask,
        Ask::VmSnapshot {
            vm: "db".to_owned(),
            name: "before-upgrade".to_owned(),
        }
    );
    let req = g.ask.request().unwrap();
    assert_eq!(req.kind, "ninelives:vm/snapshot@1");
    assert_eq!(req.key, "db");
    assert_eq!(req.body, json!({"name": "before-upgrade"}));

    assert!(given(&["snapshot", "db"]).is_err());
    assert!(given(&["snapshot", "db", "bad/snap"]).is_err());
    assert!(given(&["snapshot", "db", "ok", "--force"]).is_err());

    let mut body = placements();
    body["undo"] = json!({"to": 42});
    assert!(check(&body).is_ok());
    body["undo"] = json!({});
    assert!(check(&body).is_err());
}

#[test]
fn vm_firewall_commands_parse_validate_and_render() {
    use crate::typed::{FirewallOp, FirewallRuleSpec, NicSelector};

    // `fx vm firewall list web-1 --nic 0 --json`
    let Command::VmFirewallList(list) =
        parsed(&["firewall", "list", "web-1", "--nic", "0", "--json"]).unwrap()
    else {
        panic!("expected VmFirewallList");
    };
    assert_eq!(list.name, "web-1");
    assert_eq!(list.nic, Some(NicSelector::Index(0)));
    assert!(list.json);

    // `fx vm firewall deny web-1 --direction ingress --proto tcp --port 22 --cidr 10.0.0.0/8 --comment "block ssh" --if 42`
    let g = given(&[
        "firewall",
        "deny",
        "web-1",
        "--nic",
        "office",
        "--direction",
        "ingress",
        "--proto",
        "tcp",
        "--port",
        "22",
        "--cidr",
        "10.0.0.0/8",
        "--comment",
        "block ssh",
        "--if",
        "42",
    ])
    .unwrap();
    assert_eq!(
        g.ask,
        Ask::VmFirewall {
            vm: "web-1".to_owned(),
            nic: NicSelector::Network("office".to_owned()),
            op: FirewallOp::AddRule(FirewallRuleSpec {
                direction: "ingress".to_owned(),
                action: "drop".to_owned(),
                protocol: "tcp".to_owned(),
                ports: Some("22".to_owned()),
                cidr: Some("10.0.0.0/8".to_owned()),
                comment: Some("block ssh".to_owned()),
            }),
            seen: Some(42),
        }
    );

    // `fx vm firewall allow web-1 --port 443` defaults to ingress + tcp.
    let g = given(&["firewall", "allow", "web-1", "--port", "443"]).unwrap();
    assert_eq!(
        g.ask,
        Ask::VmFirewall {
            vm: "web-1".to_owned(),
            nic: NicSelector::Index(0),
            op: FirewallOp::AddRule(FirewallRuleSpec {
                direction: "ingress".to_owned(),
                action: "allow".to_owned(),
                protocol: "tcp".to_owned(),
                ports: Some("443".to_owned()),
                cidr: None,
                comment: None,
            }),
            seen: None,
        }
    );

    // `fx vm firewall clear web-1 --all --if 7`
    let g = given(&["firewall", "clear", "web-1", "--all", "--if", "7"]).unwrap();
    assert_eq!(
        g.ask,
        Ask::VmFirewall {
            vm: "web-1".to_owned(),
            nic: NicSelector::Index(0),
            op: FirewallOp::Clear { all_nics: true },
            seen: Some(7),
        }
    );

    // `fx vm firewall group web-1 --add web`
    let g = given(&["firewall", "group", "web-1", "--add", "web"]).unwrap();
    assert_eq!(
        g.ask,
        Ask::VmFirewall {
            vm: "web-1".to_owned(),
            nic: NicSelector::Index(0),
            op: FirewallOp::AddGroup("web".to_owned()),
            seen: None,
        }
    );

    // Invalid invocations are rejected before sending.
    for bad in [
        &["firewall", "allow", "web-1", "--cidr", "10.0.0.5/24"][..],
        &[
            "firewall", "allow", "web-1", "--proto", "icmp", "--port", "80",
        ],
        &["firewall", "deny", "web-1", "--port", "9000-8000"],
        &["firewall", "clear", "web-1", "--nic", "0", "--all"],
        &["firewall", "group", "web-1", "--add", "Bad_Group"],
        &["firewall", "group", "web-1"],
    ] {
        assert!(parsed(bad).is_err(), "expected error for {bad:?}");
    }

    // `check()` accepts valid per-NIC firewall rules & security groups in JSON files.
    let mut body = placements();
    body["nics"] = json!([{
        "network": "prod",
        "security_groups": ["web"],
        "firewall": [{
            "direction": "ingress",
            "action": "drop",
            "protocol": "tcp",
            "ports": "22",
            "cidr": "10.0.0.0/8",
            "comment": "block ssh"
        }]
    }]);
    assert!(check(&body).is_ok());

    // Rendering lists NIC security groups, rules, and `fx why` provenance.
    let text = firewall_listed("web-1", &body, 55, 54, None, false);
    assert!(text.contains("fx why /proc/admission@55"));
    assert!(text.contains("security groups: web"));
    assert!(text.contains("ingress"));
    assert!(text.contains("drop"));
    assert!(text.contains("ports=22"));

    let js: Value =
        serde_json::from_str(&firewall_listed("web-1", &body, 55, 54, None, true)).unwrap();
    assert_eq!(js["why"], json!("/proc/admission@55"));
    assert_eq!(js["nics"][0]["security_groups"], json!(["web"]));
    assert_eq!(js["nics"][0]["firewall"][0]["ports"], json!("22"));
}
