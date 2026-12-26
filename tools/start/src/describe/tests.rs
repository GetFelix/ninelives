#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

/// The description in plugins/vm-placement/src/body/tests.rs (`web()`),
/// which vm-placement's `body::vm` reads.
fn placements() -> Value {
    json!({"vcpus": 2, "memory_mib": 2048,
           "disks": [{"size_gib": 20, "boot": true, "image": "library/debian-13"}, {"size_gib": 100}],
           "nics": [{"network": "prod"}],
           "cloud_init": {"user": "ops", "ssh_keys": ["ssh-ed25519 AAAA ops"]},
           "on": ["ssd"]})
}

fn flags() -> Flags {
    let all = |texts: &[&str]| texts.iter().map(|t| (*t).to_owned()).collect();
    Flags {
        vcpus: Some("2".to_owned()),
        memory: Some("2GiB".to_owned()),
        user: Some("ops".to_owned()),
        disks: all(&["new:20,image=library/debian-13", "new:100G"]),
        networks: all(&["prod"]),
        labels: all(&["ssd"]),
        ssh_keys: all(&["ops.pub"]),
        ..Flags::default()
    }
}

/// `ops.pub` stands for one key.
fn keys(given: &str) -> Result<Vec<String>, String> {
    assert_eq!(given, "ops.pub");
    Ok(vec!["ssh-ed25519 AAAA ops".to_owned()])
}

/// What `fx vm create` sends for the same flags is held by its own tests
/// (tools/fx/src/vm/tests.rs), against the same description.
#[test]
fn flags_become_the_description_vm_placement_reads() {
    let body = described("web", &flags(), keys).unwrap();
    assert_eq!(body, placements());
    assert_eq!(check(&body), Ok(()));
}

#[test]
fn the_image_fills_the_boot_disk() {
    let mut given = flags();
    given.disks = vec!["pgdata".to_owned(), "new:8,boot".to_owned()];
    given.image = Some("lib/alpine".to_owned());
    let body = described("web", &given, keys).unwrap();
    assert_eq!(
        body["disks"],
        json!([{"volume": "pgdata"}, {"size_gib": 8, "boot": true, "image": "lib/alpine"}])
    );
    given.disks = vec!["pgdata".to_owned()];
    assert!(described("web", &given, keys).is_err());
}

#[test]
fn what_is_missing_is_said_and_nothing_is_guessed() {
    for (what, take) in [
        ("--vcpus", (|f| f.vcpus = None) as fn(&mut Flags)),
        ("--memory", |f| f.memory = None),
        ("--disk", |f| f.disks.clear()),
        ("--user", |f| f.user = None),
    ] {
        let mut given = flags();
        take(&mut given);
        let why = described("web", &given, keys).unwrap_err();
        assert!(why.contains(what), "{why}");
    }
}

#[test]
fn a_message_names_what_was_given() {
    assert_eq!(vcpus("--vcpus", "65").unwrap_err(), "--vcpus is 1 to 64");
    assert_eq!(
        memory("--memory", "1").unwrap_err(),
        "--memory 1 is not 128MiB to 1024GiB, a whole number of MiB that is even, such as 2GiB"
    );
    assert_eq!(
        disk("new:0").unwrap_err(),
        "--disk new:0 is not 1 to 65536 GiB, such as new:20GiB"
    );
    assert_eq!(
        nic("--network", "Prod").unwrap_err(),
        "--network Prod: Prod is not a network's name: 1 to 64 of a-z, 0-9 and '-'"
    );
    assert!(disk("PG").unwrap_err().starts_with("--disk PG: not new:"));
    assert_eq!(memory("--memory", "2GiB"), Ok(2048));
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
