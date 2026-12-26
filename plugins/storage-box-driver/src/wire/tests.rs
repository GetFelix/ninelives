#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use serde_json::{Value, json};

use super::*;

pub(crate) fn nfs(length: u64) -> Value {
    json!({"format": 1, "host": "a", "length": length,
        "at": {"kind": "nfs", "address": "10.0.0.5", "path": "/volume1/vms", "user": 1000,
            "group": 100, "file": "nl-0a1b2c3d-v1f.raw"},
        "for": {"vm": "web", "start": 7}})
}

fn read(v: &Value) -> Result<Wanted> {
    wanted(v.to_string().as_bytes())
}

#[test]
fn a_volumes_entry() {
    let w = read(&nfs(4096)).unwrap();
    assert_eq!((w.host.as_str(), w.length, w.deleting), ("a", 4096, false));
    assert_eq!(
        w.at.user(),
        User {
            uid: 1000,
            gid: 100
        }
    );
    assert_eq!(
        w.for_,
        Some(For {
            vm: "web".to_owned(),
            start: 7
        })
    );
    let iscsi = json!({"format": 1, "host": "a", "length": 512, "deleting": true,
        "at": {"kind": "iscsi", "address": "[fd00::5]:3260", "target": "iqn.2005-10.org.x:vms",
            "lun": 3, "sign_in": {"user": "nl", "credential": "san-login"}}});
    let w = read(&iscsi).unwrap();
    assert!(w.deleting && w.for_.is_none());
    assert!(matches!(w.at, Where::Iscsi { lun: 3, .. }));
}

#[test]
fn entries_that_are_left_alone() {
    let with = |at: &str, v: Value| {
        let mut e = nfs(4096);
        *e.pointer_mut(at).unwrap() = v;
        e
    };
    let mut more = nfs(4096);
    more["at"]["password"] = json!("x");
    for bad in [
        with("/format", json!(2)),
        with("/length", json!(0)),
        with("/length", json!(1000)),
        // A box by name, which whoever answers for the name could move.
        with("/at/address", json!("nas.lan")),
        with("/at/kind", json!("ceph")),
        with("/at/path", json!("vms")),
        // Out of the share's folder.
        with("/at/file", json!("../x")),
        with("/at/file", json!("..")),
        with("/at/file", json!("a/b")),
        with("/at/file", json!("")),
        with("/at/path", json!("/a\nb")),
        more,
    ] {
        assert!(read(&bad).is_err(), "{bad}");
    }
}

#[test]
fn a_machines_list() {
    let list = |v: &Value| host_volumes(v.to_string().as_bytes());
    let ok = json!({"format": 1, "volumes": ["v1f", "v2-d0"]});
    assert_eq!(list(&ok).unwrap(), ["v1f", "v2-d0"]);
    for bad in [
        json!({"format": 2, "volumes": []}),
        json!({"format": 1, "volumes": ["../v"]}),
        json!({"format": 1, "volumes": [], "x": 1}),
    ] {
        assert!(list(&bad).is_err(), "{bad}");
    }
    assert_eq!(volume_of("storage-box.volume.v1f"), Some("v1f"));
    assert_eq!(volume_of("storage-box.host.a"), None);
    assert_eq!(volume_of("storage-box.volume."), None);
}
