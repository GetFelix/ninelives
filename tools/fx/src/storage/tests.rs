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
            "iqn.x:vms",
            "--user",
            "nl",
            "--credential",
            "san-login"
        ]),
        json!([add, "san", {"kind": "iscsi", "address": "10.0.0.6", "port": 3261,
            "target": "iqn.x:vms", "user": "nl", "credential": "san-login"}])
    );
    for v6 in ["fd00::6", "[fd00::6]"] {
        assert_eq!(
            sent(&["add", "san", "--iscsi", v6, "--target", "iqn.x:vms"]),
            json!([add, "san", {"kind": "iscsi", "address": "fd00::6", "target": "iqn.x:vms"}])
        );
    }
    assert_eq!(
        sent(&["remove", "nas"]),
        json!(["ninelives:storage/remove@1", "nas", {}])
    );
    assert!(matches!(parsed(&["list", "--json"]), Ok(Command::StorageList(l)) if l.json));
}

#[test]
fn what_is_said_before_anything_is_sent() {
    for (words, why) in [
        (&["add", "nas"][..], "--nfs or --iscsi"),
        (
            &["add", "nas", "--nfs", "nas.lan:/vms"],
            "an address is numbers",
        ),
        (
            &["add", "nas", "--nfs", "127.0.0.1:/vms"],
            "not one that a box can have",
        ),
        (&["add", "nas", "--nfs", "10.0.0.5"], "<address>:<path>"),
        (
            &["add", "nas", "--nfs", "10.0.0.5:/v", "--user", "me"],
            "a number",
        ),
        (
            &["add", "nas", "--nfs", "10.0.0.5:/v", "--target", "x"],
            "a box with --iscsi",
        ),
        (
            &["add", "san", "--iscsi", "san.lan", "--target", "x"],
            "an address is numbers",
        ),
        (&["add", "san", "--iscsi", "10.0.0.6"], "--target"),
        (
            &[
                "add", "san", "--iscsi", "10.0.0.6", "--target", "x", "--user", "nl",
            ],
            "--credential",
        ),
        (
            &[
                "add", "san", "--iscsi", "10.0.0.6", "--target", "x", "--group", "1",
            ],
            "with --nfs",
        ),
        (
            &["add", "NAS", "--nfs", "10.0.0.5:/v"],
            "storage box's name",
        ),
        (&["remove", "nas", "--nfs", "10.0.0.5:/v"], "fx storage add"),
        (&["list", "--wait-secs", "3"], "sends nothing"),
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
        "target": "iqn.x:vms", "user": "nl", "credential": "san-login", "owner": "ann"});
    found.boxes.insert("nas".to_owned(), nas);
    found.boxes.insert("san".to_owned(), san);
    assert_eq!(
        text(&found),
        "nas  NFS 10.0.0.5:/v\\x1b[31m as user 0, group 0; added by ann\n\
         san  iSCSI 10.0.0.6 port 3260, target iqn.x:vms, as nl with san-login; added by ann\n"
    );
    found.whole = false;
    assert!(text(&found).contains("a box may be missing"));
    let all: Value = serde_json::from_str(&json(&found)).unwrap();
    assert_eq!(all["storage"]["san"]["port"], 3260);
    assert_eq!(all["complete"], false);
}
