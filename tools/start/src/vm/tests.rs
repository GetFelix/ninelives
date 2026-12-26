#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::json;

use super::*;

fn described() -> Described {
    Described {
        body: json!({"vcpus": 2, "memory_mib": 2048, "cloud_init": {"user": "ann"},
            "disks": [{"size_gib": 20, "image": "lib/debian-13", "boot": true},
                      {"volume": "pgdata", "serial": "pg"}],
            "nics": [{"network": "office"}]}),
        decision: 26,
        seen: 30,
    }
}

fn disks() -> Vec<Disk> {
    let disk = |volume: &str, serial: Option<&str>, boot| Disk {
        volume: volume.to_owned(),
        serial: serial.map(str::to_owned),
        boot,
        read_only: false,
    };
    vec![
        disk("db-disk0", None, true),
        disk("pgdata", Some("pg"), false),
    ]
}

fn change(c: Change) -> Result<Request, String> {
    reconfigure("db", &described(), &disks(), &c)
}

#[test]
fn attaching_a_volume_sends_the_description_whole_with_one_disk_more() {
    let attach = Change::AttachVolume {
        volume: "logs".to_owned(),
        serial: Some("logs".to_owned()),
    };
    let request = change(attach).unwrap();
    assert_eq!(request.kind, "ninelives:vm/reconfigure@1");
    assert_eq!((request.key.as_str(), request.seen), ("db", Some(30)));
    // The new disk the create made is named by its volume now, and nothing
    // else of the description changes.
    assert_eq!(
        request.body,
        json!({"vcpus": 2, "memory_mib": 2048, "cloud_init": {"user": "ann"},
            "disks": [{"volume": "db-disk0", "boot": true},
                      {"volume": "pgdata", "serial": "pg"},
                      {"volume": "logs", "serial": "logs"}],
            "nics": [{"network": "office"}]})
    );
}

#[test]
fn detaching_a_volume_leaves_it_out() {
    let request = change(Change::DetachVolume("pgdata".to_owned())).unwrap();
    assert_eq!(
        request.body["disks"],
        json!([{"volume": "db-disk0", "boot": true}])
    );
}

#[test]
fn what_is_there_or_isnt_and_the_boot_disk_are_said() {
    let again = Change::AttachVolume {
        volume: "pgdata".to_owned(),
        serial: None,
    };
    assert!(change(again).unwrap_err().contains("already"));
    let none = change(Change::DetachVolume("logs".to_owned())).unwrap_err();
    assert!(none.contains("no disk on logs"), "{none}");
    let boot = change(Change::DetachVolume("db-disk0".to_owned())).unwrap_err();
    assert!(boot.contains("boot disk"), "{boot}");
    let twice = change(Change::AttachNetwork("office".to_owned())).unwrap_err();
    assert!(twice.contains("already"), "{twice}");
    let no_card = change(Change::DetachNetwork("lab".to_owned())).unwrap_err();
    assert!(no_card.contains("no card on lab"), "{no_card}");
}

#[test]
fn a_card_is_added_or_taken_out_by_its_network() {
    let request = change(Change::AttachNetwork("lab".to_owned())).unwrap();
    assert_eq!(
        request.body["nics"],
        json!([{"network": "office"}, {"network": "lab"}])
    );
    let request = change(Change::DetachNetwork("office".to_owned())).unwrap();
    assert!(request.body.get("nics").is_none());
    assert_eq!(
        request.body["disks"][1],
        json!({"volume": "pgdata", "serial": "pg"})
    );
}
