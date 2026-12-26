//! What a cluster's records say of its volumes, as the pages take it.

use ninelives_reader::volumes::{Volume, Volumes};

use super::kept::{Entry, Kept, Record};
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
    Kept {
        volumes: volumes.collect(),
        from: (!found.whole).then_some(found.from),
        unnamed: found.unnamed(),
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
