#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::sync::Mutex as StdMutex;

use super::*;
use crate::wire::tests::record;

const RES: &str = "storage-local.volume.v1a-d0";

fn id() -> VolumeId {
    VolumeId::new("v1a-d0").unwrap()
}

fn seen(record: Option<nl_storage_local::Record>) -> Observed {
    let file_length = record.as_ref().filter(|r| !r.deleted).map(|r| r.length);
    Observed {
        volume: id(),
        record,
        file_length,
    }
}

fn set(version: u64, host: &str, owner: &str, length: u64) -> Desired {
    Desired::Set {
        version,
        value: format!(r#"{{"format":1,"host":"{host}","owner":"{owner}","length":{length}}}"#)
            .into_bytes(),
    }
}

fn d(desired: Option<&Desired>, seen: &Observed) -> Next {
    decide(RES, desired, seen, &State::Held, "pve-2", true)
}

fn step(s: &str) -> Next {
    Next::Step(s.to_owned())
}

#[test]
fn decisions() {
    let want = set(3, "pve-2", "web-1", 8192);
    assert_eq!(d(Some(&want), &seen(None)), step("create"));
    assert_eq!(
        d(Some(&want), &seen(Some(record(4096, "web-1")))),
        step("grow")
    );
    assert_eq!(
        d(Some(&want), &seen(Some(record(8192, "web-1")))),
        Next::Settled
    );
    // Never shrunk: longer than wanted is as wanted.
    assert_eq!(
        d(Some(&want), &seen(Some(record(16_384, "web-1")))),
        Next::Settled
    );
    // A file a crash left longer than its record: grown to its length.
    let mut s = seen(Some(record(8192, "web-1")));
    s.file_length = Some(12_288);
    assert_eq!(d(Some(&want), &s), step("grow"));
    // Another VM's: handed to the one it is attached to now.
    assert_eq!(
        d(Some(&want), &seen(Some(record(8192, "db")))),
        step("hand")
    );
    // Another machine's, or deleted: left as it is.
    assert_eq!(
        d(Some(&set(3, "pve-1", "web-1", 8192)), &seen(None)),
        Next::Wait
    );
    let mut gone = record(0, "web-1");
    gone.deleted = true;
    assert_eq!(d(Some(&want), &seen(Some(gone.clone()))), Next::Wait);
    // A deleted entry deletes it once.
    assert_eq!(
        d(
            Some(&Desired::Deleted { version: None }),
            &seen(Some(record(8192, "web-1")))
        ),
        step("delete")
    );
    assert_eq!(
        d(
            Some(&Desired::Deleted { version: None }),
            &seen(Some(gone.clone()))
        ),
        Next::Wait
    );
    // Unless a crash kept its file.
    let mut kept = seen(Some(gone));
    kept.file_length = Some(8192);
    assert_eq!(
        d(Some(&Desired::Deleted { version: None }), &kept),
        step("delete")
    );
    assert_eq!(
        d(Some(&Desired::Deleted { version: None }), &seen(None)),
        Next::Wait
    );
    // The controller's word uses up the id of one that was never made: a clone
    // of it may be on its way.
    assert_eq!(
        d(Some(&Desired::Deleted { version: Some(4) }), &seen(None)),
        step("delete")
    );
    // Off the list: let go, never deleted.
    assert_eq!(
        decide(
            RES,
            Some(&Desired::Deleted { version: None }),
            &seen(Some(record(8192, "web-1"))),
            &State::Held,
            "pve-2",
            false
        ),
        Next::Release
    );
    // Not held, or nothing read yet: nothing.
    assert_eq!(
        decide(
            RES,
            Some(&want),
            &seen(None),
            &State::InDoubt,
            "pve-2",
            true
        ),
        Next::Wait
    );
    assert_eq!(d(None, &seen(None)), Next::Wait);
    // An image this build cannot fill: no empty disk in its place.
    let image = Desired::Set {
        version: 3,
        value:
            br#"{"format":1,"host":"pve-2","owner":"web-1","length":8192,"image":"library/debian"}"#
                .to_vec(),
    };
    assert_eq!(d(Some(&image), &seen(None)), Next::Wait);
    // One that names its namespace and id is made from it.
    let named = Desired::Set {
        version: 3,
        value: format!(
            r#"{{"format":1,"host":"pve-2","owner":"web-1","length":8192,"image":"acme/{}"}}"#,
            "ab".repeat(32)
        )
        .into_bytes(),
    };
    assert_eq!(d(Some(&named), &seen(None)), step("create"));
}

/// A machine that was installed anew has none of its volumes, and what it did
/// for them is still on the log. None of them is made again.
#[test]
fn a_volume_that_was_made_before_is_never_made_again_empty() {
    let want = set(9, "pve-2", "web-1", 8192);
    let plugin = VolumePlugin::new(NoStore, "pve-2".to_owned());
    let next = |desired: &Desired, seen: &Observed, acted_on: u64| {
        plugin.next(RES, Some(desired), seen, &State::Held, acted_on, true)
    };
    let state = |seen: &Observed| plugin.status(seen)["state"].clone();
    // Never made: made.
    assert_eq!(next(&want, &seen(None), 0), step("create"));
    assert_eq!(state(&seen(None)), "absent");
    // Made before, by this entry or an older one: said to be lost, at once.
    for acted_on in [9, 3] {
        assert!(matches!(
            next(&want, &seen(None), acted_on),
            Next::WaitFor(_)
        ));
        assert_eq!(state(&seen(None)), "lost");
        assert_eq!(next(&want, &seen(None), acted_on), Next::Wait);
        // Deleted by a person, that is written down, and then it is gone.
        let deleted = Desired::Deleted { version: Some(10) };
        assert_eq!(next(&deleted, &seen(None), acted_on), step("delete"));
        assert_eq!(state(&seen(None)), "absent");
    }
    // Its file without its record, and its record without its file.
    let mut file = seen(None);
    file.file_length = Some(8192);
    let mut only_record = seen(Some(record(8192, "web-1")));
    only_record.file_length = None;
    for half in [file, only_record] {
        assert_eq!(next(&want, &half, 9), Next::Wait);
        assert_eq!(next(&want, &half, 0), Next::Wait);
        assert_eq!(state(&half), "lost");
        let deleted = Desired::Deleted { version: None };
        assert_eq!(next(&deleted, &half, 9), step("delete"));
    }
}

/// For tests that ask a plugin nothing of its store.
struct NoStore;

impl Volumes for NoStore {
    async fn capacity(&self) -> Result<u64> {
        Ok(0)
    }

    async fn see(&self, volume: &VolumeId) -> Result<Observed> {
        bail!("{volume}: no store")
    }

    async fn step(&self, step: Step) -> Result<Result<(), StepError>> {
        bail!("{}: no store", step.volume)
    }
}

/// A try's volume is cloned while its copy is made, and nothing else makes it.
#[test]
fn a_volume_of_a_try_is_never_made_empty_and_stays_when_it_is_kept() {
    let with = |of: &str| Desired::Set {
        version: 3,
        value: format!(r#"{{"format":1,"host":"pve-2","owner":"web-1","length":8192{of}}}"#)
            .into_bytes(),
    };
    let of_try = with(r#","try":"shop-try""#);
    assert_eq!(d(Some(&of_try), &seen(None)), Next::Settled);
    let mut clone = record(8192, "web-1");
    clone.of_try = Some(nl_storage_local::OfTry {
        copy: VolumeId::new("shop-try").unwrap(),
        ends: 9,
        ended: false,
    });
    let made = seen(Some(clone));
    assert_eq!(d(Some(&of_try), &made), Next::Settled);
    let gone = Desired::Deleted { version: None };
    assert_eq!(d(Some(&gone), &made), step("delete"));
    // The entry of an ordinary volume.
    assert_eq!(d(Some(&with("")), &made), step("keep"));
    assert_eq!(d(Some(&with(r#","try":"No Name""#)), &made), Next::Wait);
}

#[test]
fn a_store_key_is_from_the_log_alone() {
    let key = |step: &str, v, i| ActionKey {
        resource: RES.to_owned(),
        desired_version: v,
        step: step.to_owned(),
        intent: i,
    };
    let a = store_key(&key("create", 3, 9)).unwrap();
    assert_eq!(a, store_key(&key("create", 3, 9)).unwrap());
    assert_ne!(a, store_key(&key("grow", 3, 9)).unwrap());
    assert_ne!(a, store_key(&key("create", 3, 10)).unwrap());
    assert_eq!(a.hex().len(), 34);
    assert!(store_key(&key("snapshot", 3, 9)).is_err());
}

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-sl-driver-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn key(step: &str, version: u64, intent: u64) -> ActionKey {
    ActionKey {
        resource: RES.to_owned(),
        desired_version: version,
        step: step.to_owned(),
        intent,
    }
}

#[tokio::test]
async fn steps_on_a_real_store() {
    let dir = temp("store");
    let store = Store::open(&dir, 1 << 30).unwrap();
    let plugin = VolumePlugin::new(
        StoreVolumes(Arc::new(Mutex::new(store))),
        "pve-2".to_owned(),
    );
    let want = set(3, "pve-2", "web-1", 8192);
    let k = key("create", 3, 10);
    assert_eq!(
        plugin
            .act(RES, "create", Some(&want), 3, 5, &k)
            .await
            .unwrap(),
        Verdict::Done
    );
    let s = plugin.see(RES).await.unwrap();
    assert_eq!(s.record.as_ref().unwrap().length, 8192);
    assert_eq!(d(Some(&want), &s), Next::Settled);
    assert_eq!(plugin.status(&s)["state"], "present");
    // The probe finds the step by its key; another key it does not.
    let intent = Intent {
        resource: RES.to_owned(),
        desired_version: 3,
        step: "create".to_owned(),
        epoch: 5,
    };
    assert_eq!(plugin.probe(&intent, &k).await.unwrap(), Verdict::Done);
    assert_eq!(
        plugin.probe(&intent, &key("create", 3, 11)).await.unwrap(),
        Verdict::Failed
    );
    // Grown for a newer entry.
    let bigger = set(4, "pve-2", "web-1", 16_384);
    assert_eq!(
        d(Some(&bigger), &plugin.see(RES).await.unwrap()),
        step("grow")
    );
    assert_eq!(
        plugin
            .act(RES, "grow", Some(&bigger), 4, 5, &key("grow", 4, 12))
            .await
            .unwrap(),
        Verdict::Done
    );
    // Attached to db-1 now: handed, then settled.
    let moved = set(5, "pve-2", "db-1", 16_384);
    assert_eq!(
        d(Some(&moved), &plugin.see(RES).await.unwrap()),
        step("hand")
    );
    assert_eq!(
        plugin
            .act(RES, "hand", Some(&moved), 5, 6, &key("hand", 5, 13))
            .await
            .unwrap(),
        Verdict::Done
    );
    let s = plugin.see(RES).await.unwrap();
    assert_eq!(plugin.status(&s)["owner"], "db-1");
    assert_eq!(d(Some(&moved), &s), Next::Settled);
    // An older epoch is refused: a later holder has acted.
    assert_eq!(
        plugin
            .act(
                RES,
                "delete",
                Some(&Desired::Deleted { version: None }),
                5,
                4,
                &key("delete", 6, 16)
            )
            .await
            .unwrap(),
        Verdict::Failed
    );
    assert_eq!(
        plugin
            .act(
                RES,
                "delete",
                Some(&Desired::Deleted { version: None }),
                5,
                6,
                &key("delete", 5, 14)
            )
            .await
            .unwrap(),
        Verdict::Done
    );
    let s = plugin.see(RES).await.unwrap();
    assert_eq!(plugin.status(&s)["state"], "deleted");
    assert!(plugin.destructive("delete") && !plugin.destructive("grow"));
    // A step with no entry at its version is an error, not a guess.
    assert!(
        plugin
            .act(RES, "create", Some(&want), 9, 6, &key("create", 9, 15))
            .await
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A store that fails with a system call's error, so whether it acted is
/// not known.
struct Broken(StdMutex<u32>);

impl Volumes for Broken {
    async fn capacity(&self) -> Result<u64> {
        Ok(0)
    }

    async fn see(&self, volume: &VolumeId) -> Result<Observed> {
        Ok(Observed {
            volume: volume.clone(),
            record: None,
            file_length: None,
        })
    }
    async fn step(&self, _: Step) -> Result<Result<(), StepError>> {
        *self.0.lock().unwrap() += 1;
        Err(anyhow!("EIO"))
    }
}

#[tokio::test]
async fn a_step_that_may_have_acted_is_an_error_for_the_loop_to_probe() {
    let plugin = VolumePlugin::new(Broken(StdMutex::new(0)), "pve-2".to_owned());
    let want = set(3, "pve-2", "web-1", 8192);
    assert!(
        plugin
            .act(RES, "create", Some(&want), 3, 5, &key("create", 3, 1))
            .await
            .is_err()
    );
    assert_eq!(*plugin.volumes.0.lock().unwrap(), 1);
}

/// A store whose image is missing until it is fetched.
struct Fetching {
    fetched: StdMutex<Vec<(ImageId, VolumeId)>>,
    steps: StdMutex<Vec<Action>>,
    fetch_ok: bool,
}

impl Volumes for Fetching {
    async fn capacity(&self) -> Result<u64> {
        Ok(0)
    }

    async fn see(&self, volume: &VolumeId) -> Result<Observed> {
        Ok(Observed {
            volume: volume.clone(),
            record: None,
            file_length: None,
        })
    }
    async fn step(&self, step: Step) -> Result<Result<(), StepError>> {
        self.steps.lock().unwrap().push(step.action);
        if self.fetched.lock().unwrap().is_empty() || !self.fetch_ok {
            return Ok(Err(StepError::Image(ImageError::Missing)));
        }
        Ok(Ok(()))
    }
    async fn fetch(&self, image: &ImageId, namespace: &VolumeId) -> Result<(), FetchError> {
        self.fetched
            .lock()
            .unwrap()
            .push((*image, namespace.clone()));
        if self.fetch_ok {
            Ok(())
        } else {
            Err(FetchError::Refused("grant".into()))
        }
    }
}

#[tokio::test]
async fn a_volume_from_an_image_the_cache_lacks_fetches_it_first() {
    let id = "cd".repeat(32);
    let want = Desired::Set {
        version: 3,
        value: format!(
            r#"{{"format":1,"host":"pve-2","owner":"web-1","length":8192,"image":"acme/{id}"}}"#
        )
        .into_bytes(),
    };
    for ok in [true, false] {
        let plugin = VolumePlugin::new(
            Fetching {
                fetched: StdMutex::new(Vec::new()),
                steps: StdMutex::new(Vec::new()),
                fetch_ok: ok,
            },
            "pve-2".to_owned(),
        );
        let verdict = plugin
            .act(RES, "create", Some(&want), 3, 5, &key("create", 3, 1))
            .await
            .unwrap();
        assert_eq!(verdict, if ok { Verdict::Done } else { Verdict::Failed });
        let fetched = plugin.volumes.fetched.lock().unwrap().clone();
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].0, ImageId::parse(&id).unwrap());
        assert_eq!(fetched[0].1.as_str(), "acme");
        let steps = plugin.volumes.steps.lock().unwrap().clone();
        assert!(matches!(steps[0], Action::CreateFromImage { .. }));
        // Taken again only once the image is here.
        assert_eq!(steps.len(), if ok { 2 } else { 1 });
    }
}

/// A store that restores as told.
struct Restoring {
    restored: StdMutex<Vec<(VolumeId, u64, BackupSource)>>,
    steps: StdMutex<Vec<Action>>,
    ok: bool,
}

impl Volumes for Restoring {
    async fn capacity(&self) -> Result<u64> {
        Ok(0)
    }

    async fn see(&self, volume: &VolumeId) -> Result<Observed> {
        Ok(Observed {
            volume: volume.clone(),
            record: None,
            file_length: None,
        })
    }
    async fn step(&self, step: Step) -> Result<Result<(), StepError>> {
        self.steps.lock().unwrap().push(step.action);
        Ok(Ok(()))
    }
    async fn restore(
        &self,
        volume: &VolumeId,
        length: u64,
        from: &BackupSource,
    ) -> Result<(), String> {
        self.restored
            .lock()
            .unwrap()
            .push((volume.clone(), length, from.clone()));
        if self.ok {
            Ok(())
        } else {
            Err("no such backup".to_owned())
        }
    }
}

/// A volume from a backup: the disk restored first, then the create that
/// makes that file the volume; a restore that fails takes no step, and
/// says why.
#[tokio::test]
async fn a_volume_from_a_backup_is_restored_before_its_create() {
    let want = Desired::Set {
        version: 3,
        value: br#"{"format":1,"host":"pve-2","owner":"web-1","length":8192,"backup":{"vm":"db","id":"b-1","disk":1}}"#
            .to_vec(),
    };
    assert_eq!(d(Some(&want), &seen(None)), step("create"));
    for ok in [true, false] {
        let plugin = VolumePlugin::new(
            Restoring {
                restored: StdMutex::new(Vec::new()),
                steps: StdMutex::new(Vec::new()),
                ok,
            },
            "pve-2".to_owned(),
        );
        let verdict = plugin
            .act(RES, "create", Some(&want), 3, 5, &key("create", 3, 1))
            .await
            .unwrap();
        assert_eq!(verdict, if ok { Verdict::Done } else { Verdict::Failed });
        let restored = plugin.volumes.restored.lock().unwrap().clone();
        assert_eq!(restored.len(), 1);
        assert_eq!((restored[0].0.as_str(), restored[0].1), ("v1a-d0", 8192));
        assert_eq!(
            restored[0].2,
            BackupSource {
                vm: "db".into(),
                id: "b-1".into(),
                disk: 1
            }
        );
        let steps = plugin.volumes.steps.lock().unwrap().clone();
        if ok {
            assert!(matches!(
                steps[..],
                [Action::CreateRestored { length: 8192, .. }]
            ));
        } else {
            assert!(steps.is_empty());
            let status = plugin.status(&seen(None));
            assert!(status.to_string().contains("no such backup"), "{status}");
        }
    }
    // A backup and an image both: no entry, so nothing is made.
    let both = Desired::Set {
        version: 4,
        value: br#"{"format":1,"host":"pve-2","owner":"web-1","length":8192,"image":"acme/x","backup":{"vm":"db","id":"b-1","disk":0}}"#
            .to_vec(),
    };
    assert_eq!(d(Some(&both), &seen(None)), Next::Wait);
}
