use serde_json::json;

use super::*;

fn parsed(words: &[&str]) -> Result<Command, String> {
    let settings = [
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
    ];
    let words = words.iter().chain(&settings);
    let words: Vec<String> = words.map(|w| (*w).to_owned()).collect();
    parse(&words, &|_| None)
}

fn sent(words: &[&str]) -> Value {
    let Ok(Command::Typed(given)) = parsed(words) else {
        panic!("{words:?}: {:?}", parsed(words));
    };
    let request = given.ask.request().unwrap();
    json!([request.kind, request.key, request.body])
}

#[test]
fn a_box_as_admission_reads_it() {
    let add = "ninelives:storage/add@1";
    assert_eq!(
        sent(&[
            "add",
            "nas",
            "--nfs",
            "10.0.0.5:/volume1/vms",
            "--user",
            "1000"
        ]),
        json!([add, "nas", {"kind": "nfs", "address": "10.0.0.5", "path": "/volume1/vms",
            "user": 1000}])
    );
    assert_eq!(
        sent(&["add", "nas", "--nfs", "[fd00::5]:/a:/b"]),
        json!([add, "nas", {"kind": "nfs", "address": "fd00::5", "path": "/a:/b"}])
    );
    assert_eq!(
        sent(&[
            "add",
            "san",
            "--iscsi",
            "10.0.0.6:3261",
            "--target",
            "iqn.2026-12.org.example:vms",
            "--user",
            "nl",
            "--credential",
            "san-login"
        ]),
        json!([add, "san", {"kind": "iscsi", "address": "10.0.0.6", "port": 3261,
            "target": "iqn.2026-12.org.example:vms", "user": "nl", "credential": "san-login"}])
    );
    assert_eq!(
        sent(&[
            "add",
            "san-kind",
            "--kind",
            "iscsi",
            "--portal",
            "10.0.0.8:3260",
            "--target-iqn",
            "iqn.2026-12.com.storage:prod-luns",
            "--initiator-iqn",
            "iqn.2026-12.io.github.getfelix:cluster-a",
            "--user",
            "nl-san",
            "--chap-secret",
            "san-chap"
        ]),
        json!([add, "san-kind", {
            "kind": "iscsi",
            "address": "10.0.0.8",
            "port": 3260,
            "target": "iqn.2026-12.com.storage:prod-luns",
            "initiator": "iqn.2026-12.io.github.getfelix:cluster-a",
            "user": "nl-san",
            "credential": "san-chap"
        }])
    );
    assert_eq!(
        sent(&[
            "add",
            "nas-kind",
            "--kind",
            "nfs",
            "--server",
            "10.0.0.9",
            "--export",
            "/export/vms",
            "--nfs-version",
            "3",
            "--user",
            "1000",
            "--group",
            "100"
        ]),
        json!([add, "nas-kind", {
            "kind": "nfs",
            "address": "10.0.0.9",
            "path": "/export/vms",
            "user": 1000,
            "group": 100
        }])
    );
    for v6 in ["fd00::6", "[fd00::6]"] {
        assert_eq!(
            sent(&[
                "add",
                "san",
                "--iscsi",
                v6,
                "--target",
                "iqn.2026-12.org.example:vms"
            ]),
            json!([add, "san", {"kind": "iscsi", "address": "fd00::6",
                "target": "iqn.2026-12.org.example:vms"}])
        );
    }
    assert_eq!(
        sent(&["remove", "nas"]),
        json!(["ninelives:storage/remove@1", "nas", {}])
    );
    assert_eq!(
        sent(&[
            "add",
            "ceph-prod",
            "--ceph",
            "10.10.0.11,10.10.0.12:3300",
            "--osd-cidr",
            "10.10.0.0/24",
            "--osd-cidr",
            "10.10.1.0/24",
            "--osd-ports",
            "6800-7400",
            "--pool",
            "vms",
            "--rados-namespace",
            "prod",
            "--user",
            "nl-vms",
            "--credential",
            "ceph-vms",
            "--encryption",
            "secure",
        ]),
        json!([add, "ceph-prod", {
            "kind": "ceph",
            "monitors": ["10.10.0.11:3300", "10.10.0.12:3300"],
            "osd_cidrs": ["10.10.0.0/24", "10.10.1.0/24"],
            "osd_ports": {"min": 6800, "max": 7400},
            "pool": "vms",
            "rados_namespace": "prod",
            "user": "nl-vms",
            "credential": "ceph-vms",
            "encryption": "secure"
        }])
    );
    assert_eq!(
        sent(&[
            "add",
            "ceph-v6",
            "--ceph",
            "[fd00:10::11]",
            "--osd-cidr",
            "fd00:10::/48",
            "--pool",
            "vms",
            "--user",
            "nl-vms",
            "--credential",
            "ceph-v6",
            "--encryption",
            "crc",
        ]),
        json!([add, "ceph-v6", {
            "kind": "ceph",
            "monitors": ["[fd00:10::11]:3300"],
            "osd_cidrs": ["fd00:10::/48"],
            "pool": "vms",
            "user": "nl-vms",
            "credential": "ceph-v6",
            "encryption": "crc"
        }])
    );
    assert!(matches!(parsed(&["list", "--json"]), Ok(Command::StorageList(l)) if l.json));
    assert!(matches!(parsed(&["ls", "--json"]), Ok(Command::StorageList(l)) if l.json));
}

#[test]
fn what_is_said_before_anything_is_sent() {
    for (words, why) in [
        (&["add", "nas"][..], "--nfs, --iscsi or --ceph"),
        (
            &["add", "nas", "--nfs", "nas.lan:/vms"],
            "an address is numbers",
        ),
        (
            &["add", "nas", "--nfs", "127.0.0.1:/vms"],
            "not one that a box can have",
        ),
        (
            &["add", "nas", "--nfs", "10.0.0.5:/volume1/../etc"],
            "no ..",
        ),
        (
            &[
                "add",
                "nas",
                "--kind",
                "nfs",
                "--server",
                "10.0.0.5",
                "--export",
                "/v",
                "--nfs-version",
                "4",
            ],
            "NFS version 3",
        ),
        (
            &["add", "nas", "--kind", "nfs", "--server", "10.0.0.5"],
            "--export",
        ),
        (&["add", "nas", "--nfs", "10.0.0.5"], "<address>:<path>"),
        (
            &["add", "nas", "--nfs", "10.0.0.5:/v", "--user", "me"],
            "a number",
        ),
        (
            &[
                "add",
                "nas",
                "--nfs",
                "10.0.0.5:/v",
                "--target",
                "iqn.2026-12.org.example:vms",
            ],
            "a box with --iscsi",
        ),
        (
            &["add", "nas", "--nfs", "10.0.0.5:/v", "--pool", "vms"],
            "a Ceph backend with --ceph",
        ),
        (
            &[
                "add",
                "nas",
                "--nfs",
                "10.0.0.5:/v",
                "--osd-cidr",
                "10.10.0.0/24",
            ],
            "--osd-cidr is for a Ceph backend with --ceph",
        ),
        (
            &[
                "add",
                "san",
                "--iscsi",
                "san.lan",
                "--target",
                "iqn.2026-12.org.example:vms",
            ],
            "an address is numbers",
        ),
        (&["add", "san", "--iscsi", "10.0.0.6"], "--target"),
        (
            &[
                "add",
                "san",
                "--iscsi",
                "10.0.0.6",
                "--target",
                "not-an-iqn",
            ],
            "valid iSCSI IQN",
        ),
        (
            &[
                "add",
                "san",
                "--iscsi",
                "10.0.0.6:0",
                "--target",
                "iqn.2026-12.org.example:vms",
            ],
            "port must be 1 to 65535",
        ),
        (
            &[
                "add",
                "san",
                "--kind",
                "iscsi",
                "--portal",
                "10.0.0.6:3260",
                "--target-iqn",
                "iqn.2026-12.org.example:vms",
                "--lun",
                "2",
            ],
            "fx volume create",
        ),
        (
            &[
                "add",
                "san",
                "--iscsi",
                "10.0.0.6",
                "--target",
                "iqn.2026-12.org.example:vms",
                "--user",
                "nl",
            ],
            "--credential",
        ),
        (
            &[
                "add",
                "san",
                "--iscsi",
                "10.0.0.6",
                "--target",
                "iqn.2026-12.org.example:vms",
                "--group",
                "1",
            ],
            "with --nfs",
        ),
        (
            &[
                "add",
                "san",
                "--kind",
                "iscsi",
                "--iscsi",
                "10.0.0.6",
                "--target",
                "iqn.2026-12.org.example:vms",
            ],
            "not both",
        ),
        (
            &[
                "add",
                "ceph-prod",
                "--ceph",
                "10.10.0.11:3300",
                "--pool",
                "vms",
                "--user",
                "nl-vms",
                "--credential",
                "ceph-vms",
            ],
            "--osd-cidr",
        ),
        (
            &[
                "add",
                "ceph-prod",
                "--ceph",
                "10.10.0.11:6789",
                "--osd-cidr",
                "10.10.0.0/24",
                "--pool",
                "vms",
                "--user",
                "nl-vms",
                "--credential",
                "ceph-vms",
            ],
            "3300",
        ),
        (
            &[
                "add",
                "ceph-prod",
                "--ceph",
                "mon1.lan:3300",
                "--osd-cidr",
                "10.10.0.0/24",
                "--pool",
                "vms",
                "--user",
                "nl-vms",
                "--credential",
                "ceph-vms",
            ],
            "an address is numbers",
        ),
        (
            &[
                "add",
                "ceph-prod",
                "--ceph",
                "10.10.0.11:3300",
                "--osd-cidr",
                "10.10.0.0/24",
                "--pool",
                "vms",
                "--user",
                "nl-vms",
                "--credential",
                "ceph-vms",
                "--key",
                "AQAB==",
            ],
            "unknown flag",
        ),
        (
            &["add", "NAS", "--nfs", "10.0.0.5:/v"],
            "storage box's name",
        ),
        (&["remove", "nas", "--nfs", "10.0.0.5:/v"], "fx storage add"),
        (&["list", "--wait-secs", "3"], "sends nothing"),
        (&["ls", "--wait-secs", "3"], "sends nothing"),
        (&["drop", "nas"], "give fx storage add"),
        (&["list", "--password", "x"], "unknown flag"),
    ] {
        let said = parsed(words).unwrap_err();
        assert!(said.contains(why), "{words:?}: {said}");
    }
}

#[test]
fn the_list() {
    let mut found = Boxes {
        whole: true,
        ..Boxes::default()
    };
    assert_eq!(text(&found), "no storage box is on record\n");
    let nas = json!({"format": 1, "kind": "nfs", "address": "10.0.0.5", "path": "/v\u{1b}[31m",
        "user": 0, "group": 0, "owner": "ann", "made": 7});
    let san = json!({"format": 1, "kind": "iscsi", "address": "10.0.0.6", "port": 3260,
        "target": "iqn.2026-12.org.example:vms", "initiator": "iqn.2026-12.io.github.getfelix:lab",
        "user": "nl", "credential": "san-login", "owner": "ann"});
    let ceph = json!({
        "format": 1,
        "kind": "ceph",
        "monitors": ["10.10.0.11:3300", "10.10.0.12:3300"],
        "osd_cidrs": ["10.10.0.0/24"],
        "osd_ports": {"min": 6800, "max": 7300},
        "pool": "vms",
        "rados_namespace": "prod",
        "user": "nl-vms",
        "credential": "ceph-vms",
        "encryption": "secure",
        "owner": "ann"
    });
    found.boxes.insert("ceph-prod".to_owned(), ceph);
    found.boxes.insert("nas".to_owned(), nas);
    found.boxes.insert("san".to_owned(), san);
    assert_eq!(
        text(&found),
        "ceph-prod  Ceph 10.10.0.11:3300,10.10.0.12:3300, pool vms (namespace prod), osds 10.10.0.0/24:6800..=7300, as nl-vms with ceph-vms (secure); added by ann\n\
         nas  NFS 10.0.0.5:/v\\x1b[31m as user 0, group 0; added by ann\n\
         san  iSCSI 10.0.0.6 port 3260, target iqn.2026-12.org.example:vms, initiator iqn.2026-12.io.github.getfelix:lab, as nl with san-login; added by ann\n"
    );
    found.whole = false;
    assert!(text(&found).contains("a box may be missing"));
    let all: Value = serde_json::from_str(&json(&found)).unwrap();
    assert_eq!(all["storage"]["san"]["port"], 3260);
    assert_eq!(all["storage"]["ceph-prod"]["pool"], "vms");
    assert_eq!(all["complete"], false);
}
