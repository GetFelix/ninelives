#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use serde_json::{Value, json};

use super::*;

pub(crate) fn nfs(length: u64) -> Value {
    json!({"format": 1, "host": "a", "length": length,
        "at": {"kind": "nfs", "address": "10.0.0.5", "path": "/volume1/vms", "user": 1000,
            "group": 100, "file": "nl-0a1b2c3d-v1f.raw"},
        "vm": "web", "start": 7})
}

fn read(v: &Value) -> Result<Wanted> {
    wanted("v12", v.to_string().as_bytes())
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
    assert_eq!((w.vm.as_deref(), w.start), (Some("web"), 7));
    let iscsi = json!({"format": 1, "host": "a", "length": 512, "deleting": true, "start": 8,
        "at": {"kind": "iscsi", "address": "[fd00::5]:3260", "target": "iqn.2005-10.org.x:vms",
            "lun": 3, "initiator": "iqn.2026-12.io.github.getfelix:custom-init",
            "sign_in": {"user": "nl", "credential": "san-login"}}});
    let w = read(&iscsi).unwrap();
    assert!(w.deleting && w.vm.is_none() && w.start == 8);
    assert!(matches!(
        &w.at,
        Where::Iscsi {
            lun: 3,
            initiator: Some(init),
            sign_in: Some(by),
            ..
        } if init == "iqn.2026-12.io.github.getfelix:custom-init" && by.volume == "v12"
    ));

    let ceph = ceph(4096);
    let w = read(&ceph).unwrap();
    assert_eq!((w.host.as_str(), w.length, w.start), ("a", 4096, 9));
    assert!(matches!(
        &w.at,
        Where::Ceph { pool, sign_in, .. } if pool == "vms" && sign_in.volume == "v12"
    ));
    assert!(w.at.ceph_cluster().unwrap().is_some());
}

pub(crate) fn ceph(length: u64) -> Value {
    json!({
        "format": 1,
        "host": "a",
        "length": length,
        "at": {
            "kind": "ceph",
            "monitors": ["10.10.0.11:3300", "10.10.0.12:3300"],
            "osd_cidrs": ["10.10.0.0/24"],
            "osd_ports": {"min": 6800, "max": 7300},
            "pool": "vms",
            "rados_namespace": "prod",
            "image": "nl-0a1b2c3d-v12",
            "sign_in": {"user": "nl-vms", "credential": "ceph-vms"},
            "encryption": "secure"
        },
        "vm": "pg",
        "start": 9
    })
}

pub(crate) fn iscsi(length: u64) -> Value {
    json!({
        "format": 1,
        "host": "a",
        "length": length,
        "at": {
            "kind": "iscsi",
            "address": "10.0.0.6:3260",
            "target": "iqn.2026-12.org.example:vms",
            "lun": 3,
            "sign_in": {"user": "nl", "credential": "san-login"}
        },
        "vm": "db",
        "start": 8
    })
}

#[test]
fn entries_that_are_left_alone() {
    let with = |at: &str, v: Value| {
        let mut e = nfs(4096);
        *e.pointer_mut(at).unwrap() = v;
        e
    };
    let with_iscsi = |at: &str, v: Value| {
        let mut e = iscsi(4096);
        *e.pointer_mut(at).unwrap() = v;
        e
    };
    let with_ceph = |at: &str, v: Value| {
        let mut e = ceph(4096);
        *e.pointer_mut(at).unwrap() = v;
        e
    };
    let mut more = nfs(4096);
    more["at"]["password"] = json!("x");
    let mut iscsi_secret = iscsi(4096);
    iscsi_secret["at"]["password"] = json!("plaintext-chap");
    let mut ceph_secret = ceph(4096);
    ceph_secret["at"]["key"] = json!("AQAB==");
    for bad in [
        with("/format", json!(2)),
        with("/length", json!(0)),
        with("/length", json!(1000)),
        // A box by name, which whoever answers for the name could move.
        with("/at/address", json!("nas.lan")),
        with("/at/kind", json!("gluster")),
        with("/at/path", json!("vms")),
        // Path traversal / whitespace / double slash on NFS share.
        with("/at/path", json!("/volume1/../etc")),
        with("/at/path", json!("/volume1/./vms")),
        with("/at/path", json!("/volume1//vms")),
        with("/at/path", json!("/volume1/my vms")),
        // Out of the share's folder.
        with("/at/file", json!("../x")),
        with("/at/file", json!("..")),
        with("/at/file", json!("a/b")),
        with("/at/file", json!("")),
        with("/at/path", json!("/a\nb")),
        more,
        // Invalid iSCSI entries.
        with_iscsi("/at/address", json!("10.0.0.6:0")),
        with_iscsi("/at/target", json!("not-an-iqn")),
        with_iscsi("/at/target", json!("iqn.2026-13.org.example:vms")),
        with_iscsi("/at/lun", json!(16384)),
        with_iscsi("/at/sign_in/credential", json!("BAD_CRED")),
        {
            let mut e = iscsi(4096);
            e["at"]["initiator"] = json!("not-an-iqn");
            e
        },
        iscsi_secret,
        // Invalid Ceph entries.
        with_ceph("/at/monitors", json!(["10.10.0.11:6789"])),
        with_ceph("/at/monitors", json!(["127.0.0.1:3300"])),
        with_ceph("/at/osd_cidrs", json!(["0.0.0.0/0"])),
        with_ceph("/at/osd_ports", json!({"min": 80, "max": 7300})),
        with_ceph("/at/sign_in/user", json!("client.nl-vms")),
        with_ceph("/at/sign_in/credential", json!("BAD_CRED")),
        ceph_secret,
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
