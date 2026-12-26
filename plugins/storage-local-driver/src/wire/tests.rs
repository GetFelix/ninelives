#![allow(clippy::unwrap_used)]

use nl_storage_local::Record;

use super::*;

/// A live volume's record of `length` bytes for the VM `owner`.
pub(crate) fn record(length: u64, owner: &str) -> Record {
    Record {
        epoch: 1,
        length,
        deleted: false,
        owner: Some(VolumeId::new(owner).unwrap()),
        of_try: None,
        attach: 0,
        version: 0,
        attached: false,
        snapshots: Vec::new(),
        rolling: None,
        rolled: 0,
        keys: std::collections::VecDeque::new(),
    }
}

#[test]
fn keys() {
    let id = VolumeId::new("v1a-d0").unwrap();
    assert_eq!(volume_key(&id), "storage-local.volume.v1a-d0");
    assert_eq!(volume_of("storage-local.volume.v1a-d0"), Some(id));
    assert_eq!(volume_of("vm-qemu.vm.web-1"), None);
    assert_eq!(volume_of("storage-local.volume.A"), None);
    assert_eq!(host_key("pve-2"), "storage-local.host.pve-2");
}

#[test]
fn a_machines_list_and_a_volumes_entry_read_strictly() {
    let ids = host_volumes(br#"{"format":1,"volumes":["v1a-vars","v1a-d0","v1a-d0"]}"#).unwrap();
    assert_eq!(
        ids.iter().map(VolumeId::as_str).collect::<Vec<_>>(),
        ["v1a-d0", "v1a-vars"]
    );
    assert!(host_volumes(br#"{"format":2,"volumes":[]}"#).is_err());
    assert!(host_volumes(br#"{"format":1,"volumes":["../x"]}"#).is_err());
    assert!(host_volumes(br#"{"format":1,"volumes":[],"vms":[]}"#).is_err());
    let w = volume_wanted(br#"{"format":1,"host":"pve-2","owner":"web-1","length":4096}"#).unwrap();
    assert_eq!(
        (w.host.as_str(), w.owner, w.length, w.image),
        ("pve-2", Some(VolumeId::new("web-1").unwrap()), 4096, None)
    );
    assert!(volume_wanted(br#"{"format":1,"host":"pve-2","owner":"Web","length":4096}"#).is_err());
    assert!(
        volume_wanted(br#"{"format":1,"host":"pve-2","owner":"web-1","length":4096,"x":1}"#)
            .is_err()
    );
}

#[test]
fn an_entrys_snapshots_read_strictly() {
    let entry = |more: &str| {
        volume_wanted(format!(r#"{{"format":1,"host":"pve-2","length":4096{more}}}"#).as_bytes())
    };
    let id = |s: &str| VolumeId::new(s).unwrap();
    // No owner only for one that a snapshot fills, which nobody has had yet.
    assert!(entry("").is_err());
    let from = r#","from":{"volume":"v1","snapshot":"snap-9"}"#;
    let w = entry(from).unwrap();
    assert_eq!((w.owner, w.from), (None, Some((id("v1"), id("snap-9")))));
    let image = r#","image":"library/ab""#;
    assert!(entry(&format!("{from}{image}")).is_err());
    assert!(entry(r#","from":{"volume":"v1"}"#).is_err());
    let w = entry(
        r#","owner":"web-1","snapshots":["snap-9","snap-a"],"roll_back":{"to":"snap-9","number":12}"#,
    )
    .unwrap();
    assert_eq!(w.snapshots, Some(vec![id("snap-9"), id("snap-a")]));
    assert_eq!(w.roll_back, Some((id("snap-9"), 12)));
    assert!(entry(r#","owner":"web-1","snapshots":["../x"]"#).is_err());
    assert!(entry(r#","owner":"web-1","roll_back":{"to":"snap-9"}"#).is_err());
}

#[test]
fn status_says_present_absent_or_deleted() {
    let mut seen = Observed {
        volume: VolumeId::new("v1a-d0").unwrap(),
        record: None,
        file_length: None,
    };
    assert_eq!(
        status(&seen, "pve-2"),
        json!({"state": "absent", "hosts": ["pve-2"]})
    );
    let mut r = record(8192, "web-1");
    r.attach = 7;
    r.attached = true;
    seen.record = Some(r.clone());
    // Half of it is not a volume, whichever half.
    assert_eq!(status(&seen, "pve-2")["state"], "lost");
    seen.file_length = Some(8192);
    assert_eq!(
        status(&seen, "pve-2"),
        json!({"state": "present", "length": 8192, "owner": "web-1", "attached": 7, "hosts": ["pve-2"]})
    );
    r.snapshots = vec![(VolumeId::new("snap-9").unwrap(), 4096)];
    r.rolled = 12;
    seen.record = Some(r.clone());
    let said = status(&seen, "pve-2");
    assert_eq!(said["snapshots"], json!(["snap-9"]));
    assert_eq!(said["rolled"], 12);
    r.snapshots.clear();
    r.deleted = true;
    seen.record = Some(r);
    assert_eq!(status(&seen, "pve-2")["state"], "deleted");
    seen.record = None;
    assert_eq!(status(&seen, "pve-2")["state"], "lost");
}

#[test]
fn a_volume_of_a_try_says_whose_and_whether_it_is_a_disk() {
    let mut r = record(8192, "web-1");
    let of = |ended| {
        Some(nl_storage_local::OfTry {
            copy: VolumeId::new("shop-try").unwrap(),
            ends: 9,
            ended,
        })
    };
    r.of_try = of(false);
    let mut seen = Observed {
        volume: VolumeId::new("v1a-d0").unwrap(),
        record: Some(r),
        file_length: Some(8192),
    };
    let says = |seen: &Observed| {
        let s = status(seen, "a");
        (s["state"].clone(), s["try"].clone())
    };
    assert_eq!(says(&seen), (json!("present"), json!("shop-try")));
    seen.file_length = Some(0);
    assert_eq!(says(&seen), (json!("unmade"), json!("shop-try")));
    if let Some(r) = &mut seen.record {
        r.of_try = of(true);
    }
    assert_eq!(says(&seen), (json!("ended"), json!("shop-try")));
}
