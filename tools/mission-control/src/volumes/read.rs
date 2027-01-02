//! What a cluster's records say of its volumes, as the pages take it.

use ninelives_reader::storage::{StorageBox as ReaderBox, StorageKind};
use ninelives_reader::volumes::{Volume, Volumes};

use super::kept::{Entry, Kept, Record, StorageBox};
use crate::follow::clean;

/// The volumes found, by name.
pub(crate) fn kept(found: &Volumes) -> Kept {
    let volumes = found.volumes.iter().map(|(name, found)| Entry {
        name: name.clone(),
        record: match &found.volume {
            Ok(volume) => Ok(record(volume)),
            Err(why) => Err(clean(why)),
        },
    });
    let boxes = found.storage_boxes().iter().map(storage_box).collect();
    Kept {
        volumes: volumes.collect(),
        boxes,
        from: (!found.whole).then_some(found.from),
        unnamed: found.unnamed(),
    }
}

fn storage_box(b: &ReaderBox) -> StorageBox {
    let (kind, needs_lun, endpoint, access) = match &b.kind {
        StorageKind::Nfs {
            address,
            path,
            user,
            group,
        } => (
            "NFS".to_string(),
            false,
            format!("{}:{}", clean(address), clean(path)),
            format!("NFSv3 · uid {user}, gid {group}"),
        ),
        StorageKind::Iscsi {
            address,
            port,
            target,
            initiator,
            user,
            credential,
        } => {
            let mut ep = format!("{}:{port} · {}", clean(address), clean(target));
            if let Some(init) = initiator {
                ep.push_str(&format!(" (init {})", clean(init)));
            }
            let auth = match (user, credential) {
                (Some(u), Some(c)) => format!("CHAP {} · cred {}", clean(u), clean(c)),
                _ => "No CHAP".to_string(),
            };
            ("iSCSI".to_string(), true, ep, auth)
        }
        StorageKind::Ceph {
            monitors,
            pool,
            rados_namespace,
            user,
            credential,
            encryption,
            ..
        } => {
            let mons = monitors
                .iter()
                .map(|m| clean(m))
                .collect::<Vec<_>>()
                .join(", ");
            let ns = match rados_namespace {
                Some(ns) => format!("/{}", clean(ns)),
                None => String::new(),
            };
            (
                "Ceph".to_string(),
                false,
                format!("{mons} · pool {}{ns}", clean(pool)),
                format!(
                    "user {} · cred {} ({})",
                    clean(user),
                    clean(credential),
                    clean(encryption)
                ),
            )
        }
        StorageKind::Other(other) => (clean(other), false, "–".to_string(), "–".to_string()),
    };
    StorageBox {
        name: clean(&b.name),
        kind,
        needs_lun,
        endpoint,
        access,
        owner: clean(&b.owner),
    }
}

fn record(volume: &Volume) -> Record {
    let cleaned = |text: &Option<String>| text.as_deref().map(clean);
    Record {
        id: clean(&volume.id),
        length: volume.length,
        owner: clean(&volume.owner),
        made: volume.made,
        image: cleaned(&volume.image),
        host: cleaned(&volume.host),
        twice: volume.copies > 1,
        storage: cleaned(&volume.storage),
        vm: cleaned(&volume.vm),
        deleting: volume.deleting,
        refused: cleaned(&volume.refused),
    }
}

#[cfg(test)]
mod tests {
    use ninelives_reader::testing::{MemLog, run};
    use ninelives_reader::volumes::{Found, NAMESPACE, decode, stream};

    use super::*;
    use crate::volumes::kept;

    fn found(records: &[(&str, &str)]) -> Volumes {
        let mut found = Volumes::default();
        found.whole = true;
        for (at, (name, bytes)) in (0..).zip(records) {
            let volume = decode(bytes.as_bytes());
            found.volumes.insert(name.to_string(), Found { at, volume });
        }
        found
    }

    #[test]
    fn a_volume_is_what_its_record_says() {
        let kept = super::kept(&found(&[
            (
                "db-disk0",
                r#"{"format":1,"host":"pve-2","id":"v8-d0","image":"lib/debian","length":5,
                    "made":8,"owner":"ann","refused":"no\u001b room","vm":"db"}"#,
            ),
            (
                "pg",
                r#"{"format":1,"deleting":true,"id":"v7","length":1,"made":7,"owner":"ann"}"#,
            ),
        ]));
        let of = |n: usize| kept.volumes[n].record.clone().unwrap();
        let disk = of(0);
        assert_eq!((disk.id.as_str(), disk.length, disk.made), ("v8-d0", 5, 8));
        assert_eq!(disk.image.as_deref(), Some("lib/debian"));
        assert_eq!(disk.host.as_deref(), Some("pve-2"));
        assert_eq!(disk.vm.as_deref(), Some("db"));
        assert_eq!(disk.refused.as_deref(), Some("no\u{fffd} room"));
        assert!(!disk.deleting);
        let pg = of(1);
        assert!(pg.deleting);
        assert_eq!(
            (pg.host, pg.vm, pg.image, pg.refused),
            (None, None, None, None)
        );
    }

    #[test]
    fn a_volume_of_two_copies_is_known_as_one() {
        let kept = super::kept(&found(&[(
            "vault",
            r#"{"format":1,"copies":2,"id":"v9","length":1,"made":9,"owner":"ann"}"#,
        )]));
        let vault = kept.volumes[0].record.clone().unwrap();
        assert_eq!(vault.storage, None);
        assert_eq!((vault.twice, vault.host), (true, None));
    }

    #[test]
    fn a_volume_on_a_storage_box_names_it() {
        let kept = super::kept(&found(&[(
            "scans",
            r#"{"format":1,"id":"v9","length":1,"made":9,"owner":"ann","storage":"nas"}"#,
        )]));
        let scans = kept.volumes[0].record.clone().unwrap();
        assert_eq!(scans.storage.as_deref(), Some("nas"));
    }

    #[test]
    fn storage_boxes_read_nfs_iscsi_and_ceph_cleanly() {
        let nfs = super::storage_box(&ReaderBox {
            name: "nas".to_string(),
            kind: StorageKind::Nfs {
                address: "10.0.0.5".to_string(),
                path: "/volume1/vms".to_string(),
                user: 1000,
                group: 100,
            },
            owner: "ann".to_string(),
            made: Some(10),
        });
        assert_eq!(nfs.name, "nas");
        assert_eq!(nfs.kind, "NFS");
        assert!(!nfs.needs_lun);
        assert_eq!(nfs.endpoint, "10.0.0.5:/volume1/vms");
        assert_eq!(nfs.access, "NFSv3 · uid 1000, gid 100");

        let iscsi = super::storage_box(&ReaderBox {
            name: "san".to_string(),
            kind: StorageKind::Iscsi {
                address: "10.0.0.6".to_string(),
                port: 3261,
                target: "iqn.2026-12.org.example:vms".to_string(),
                initiator: Some("iqn.2026-12.io.github.getfelix:lab".to_string()),
                user: Some("nl".to_string()),
                credential: Some("san-login".to_string()),
            },
            owner: "ben".to_string(),
            made: Some(12),
        });
        assert_eq!(iscsi.name, "san");
        assert_eq!(iscsi.kind, "iSCSI");
        assert!(iscsi.needs_lun);
        assert!(iscsi.endpoint.contains("10.0.0.6:3261"));
        assert!(iscsi.endpoint.contains("iqn.2026-12.org.example:vms"));
        assert!(iscsi.access.contains("san-login"));

        let ceph = super::storage_box(&ReaderBox {
            name: "ceph-prod".to_string(),
            kind: StorageKind::Ceph {
                monitors: vec!["10.10.0.11:3300".to_string()],
                osd_cidrs: vec!["10.10.0.0/24".to_string()],
                osd_ports: Some((6800, 7300)),
                pool: "vms".to_string(),
                rados_namespace: Some("prod".to_string()),
                user: "nl-vms".to_string(),
                credential: "ceph-vms".to_string(),
                encryption: "secure".to_string(),
            },
            owner: "ann".to_string(),
            made: Some(14),
        });
        assert_eq!(ceph.name, "ceph-prod");
        assert_eq!(ceph.kind, "Ceph");
        assert!(!ceph.needs_lun);
        assert!(ceph.endpoint.contains("pool vms/prod"));
        assert!(ceph.access.contains("ceph-vms"));
    }

    #[test]
    fn a_record_that_does_not_decode_keeps_its_name_and_says_why() {
        let kept = super::kept(&found(&[("mail", r#"{"format":2}"#)]));
        assert_eq!(kept.volumes[0].name, "mail");
        let why = kept.volumes[0].record.clone().unwrap_err();
        assert!(why.starts_with("format 2, not 1"), "{why}");
    }

    #[test]
    fn a_read_in_part_says_from_where() {
        let mut part = found(&[]);
        assert_eq!(super::kept(&part), Kept::default());
        part.whole = false;
        part.from = 4_096;
        assert_eq!(super::kept(&part).from, Some(4_096));
    }

    #[test]
    fn a_cluster_with_no_such_stream_has_no_volumes() {
        let none = run(Volumes::read(&MemLog::default())).unwrap();
        assert_eq!(super::kept(&none), Kept::default());
    }

    #[test]
    fn the_grant_and_the_namespace_are_where_the_reader_reads() {
        assert_eq!(kept::NAMESPACE, NAMESPACE);
        assert!(kept::GRANT.contains(&stream()));
        assert!(kept::GRANT.ends_with(NAMESPACE));
    }
}
