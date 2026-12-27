#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::json;

use super::*;

fn entry(version: u64, record: serde_json::Value) -> Desired {
    let mut full = json!({"length": 4096, "epoch": 0, "holder": null, "start": null,
        "newest": null, "generation": 1, "current": [], "copies": {}, "placed": ["a", "b"],
        "clean": false, "labels": [], "replacing": {}});
    for (k, v) in record.as_object().unwrap() {
        full[k] = v.clone();
    }
    Desired::Set {
        version,
        value: json!({"format": 1, "hosts": [], "record": full})
            .to_string()
            .into_bytes(),
    }
}

fn seen(copy: Option<&str>, kept: bool, failed: bool) -> Seen {
    Seen {
        copy: copy.map(str::to_owned),
        kept,
        failed,
    }
}

fn step(s: &str) -> Next {
    Next::Step(s.to_owned())
}

#[test]
fn what_is_done_for_each_record_and_copy() {
    let held = State::Held;
    let placed_here = entry(5, json!({}));
    let mine = entry(6, json!({"copies": {"cb": "b"}, "current": ["cb"]}));
    let mine_dropped = entry(
        7,
        json!({"copies": {"cb": "b", "ca": "a"}, "current": ["ca"]}),
    );
    let elsewhere = entry(8, json!({"placed": ["a", "c"], "copies": {"ca": "a"}}));
    let unreadable = Desired::Set {
        version: 9,
        value: b"{}".to_vec(),
    };
    let deleted = Desired::Deleted { version: Some(9) };
    let d = |desired: Option<&Desired>, seen: &Seen, acted_on: u64, placed: bool| {
        decide("b", desired, seen, &held, acted_on, placed)
    };
    let none = seen(None, false, false);
    let kept = seen(Some("cb"), true, false);
    // Not read yet, or not held: nothing.
    assert_eq!(d(None, &none, 0, true), Next::Wait);
    assert_eq!(
        decide("b", Some(&placed_here), &none, &State::InDoubt, 0, true),
        Next::Wait
    );
    // Placed here: made, then told; once more for each version only.
    assert_eq!(d(Some(&placed_here), &none, 0, true), step("make"));
    let unknown = seen(Some("cx"), false, false);
    assert_eq!(d(Some(&placed_here), &unknown, 4, true), step("made"));
    assert_eq!(d(Some(&placed_here), &unknown, 5, true), Next::Wait);
    // Named: kept, then settled; let go of once off the list.
    assert_eq!(
        d(Some(&mine), &seen(Some("cb"), false, false), 6, true),
        step("keep")
    );
    assert_eq!(d(Some(&mine), &kept, 6, true), Next::Settled);
    assert_eq!(d(Some(&mine), &kept, 6, false), Next::Release);
    // A copy that failed goes once it no longer counts, never while it does.
    assert_eq!(
        d(Some(&mine), &seen(Some("cb"), true, true), 6, true),
        Next::Settled
    );
    assert_eq!(
        d(Some(&mine_dropped), &seen(Some("cb"), true, true), 7, true),
        step("delete")
    );
    // Not placed here and not named, or a failed one the record lacks: deleted.
    assert_eq!(d(Some(&elsewhere), &kept, 8, true), step("delete"));
    assert_eq!(
        d(Some(&placed_here), &seen(Some("cx"), true, true), 5, true),
        step("delete")
    );
    // Off the list with nothing here: let go of. Placed here but off the list:
    // nothing is made.
    assert_eq!(d(Some(&elsewhere), &none, 8, false), Next::Release);
    assert_eq!(d(Some(&placed_here), &none, 5, false), Next::Release);
    // A deleted volume's copy goes.
    assert_eq!(d(Some(&deleted), &kept, 9, true), step("delete"));
    assert_eq!(d(Some(&deleted), &none, 9, false), Next::Release);
    // An entry this build can't read changes nothing.
    assert_eq!(d(Some(&unreadable), &kept, 9, true), Next::Wait);
}

#[derive(Default)]
struct Fake {
    copies: Mutex<BTreeMap<String, (String, u64, bool)>>,
    asked: Mutex<Vec<(String, Ask, u64)>>,
}

impl Copies for &Fake {
    fn copy_id(&self, volume: &str) -> Result<Option<String>> {
        Ok(self.copies.lock().unwrap().get(volume).map(|c| c.0.clone()))
    }
    fn kept(&self, volume: &str) -> bool {
        self.copies.lock().unwrap().get(volume).is_some_and(|c| c.2)
    }
    fn failed(&self, _volume: &str) -> bool {
        false
    }
    fn make(&self, volume: &str, length: u64) -> Result<String> {
        let id = format!("c-{volume}");
        let old = self
            .copies
            .lock()
            .unwrap()
            .insert(volume.to_owned(), (id.clone(), length, true));
        assert!(old.is_none());
        Ok(id)
    }
    fn adopt(&self, volume: &str, length: u64) -> Result<()> {
        let mut copies = self.copies.lock().unwrap();
        let c = copies.get_mut(volume).unwrap();
        anyhow::ensure!(c.1 == length, "length");
        c.2 = true;
        Ok(())
    }
    fn delete(&self, volume: &str) -> Result<()> {
        self.copies.lock().unwrap().remove(volume);
        Ok(())
    }
    fn room(&self) -> Result<u64> {
        Ok(1 << 40)
    }
}

impl Asks for &Fake {
    async fn ask(&self, volume: &str, ask: &Ask, epoch: u64) -> Result<()> {
        self.asked
            .lock()
            .unwrap()
            .push((volume.to_owned(), ask.clone(), epoch));
        Ok(())
    }
}

fn key() -> ActionKey {
    ActionKey {
        resource: "storage-replicated.volume.v1.b".to_owned(),
        desired_version: 5,
        step: "make".to_owned(),
        intent: 1,
    }
}

#[tokio::test]
async fn copies_are_made_told_kept_and_deleted() {
    let fake = Fake::default();
    let plugin = CopiesPlugin {
        copies: &fake,
        asks: &fake,
        host: "b".to_owned(),
        labels: vec!["rack=1".to_owned()],
        peer: Peer::At("10.0.0.2:7439".parse().unwrap()),
        book: std::sync::Arc::default(),
    };
    let r = "storage-replicated.volume.v1.b";
    let placed = entry(5, json!({}));

    assert_eq!(
        plugin
            .act(r, "make", Some(&placed), 5, 3, &key())
            .await
            .unwrap(),
        Verdict::Done
    );
    assert_eq!(
        *fake.asked.lock().unwrap(),
        [(
            "v1".to_owned(),
            Ask::Made {
                copy: "c-v1".to_owned()
            },
            3
        )]
    );
    // After a crash before the request: the same copy, told again.
    assert_eq!(
        plugin
            .act(r, "make", Some(&placed), 5, 3, &key())
            .await
            .unwrap(),
        Verdict::Done
    );
    assert_eq!(fake.asked.lock().unwrap().len(), 2);
    assert_eq!(
        plugin.see(r).await.unwrap(),
        seen(Some("c-v1"), true, false)
    );
    plugin
        .act(r, "made", Some(&placed), 6, 3, &key())
        .await
        .unwrap();
    assert_eq!(fake.asked.lock().unwrap().len(), 3);
    // Found at start: kept at the record's length only.
    fake.copies.lock().unwrap().get_mut("v1").unwrap().2 = false;
    let wrong = entry(6, json!({"length": 8192}));
    assert!(
        plugin
            .act(r, "keep", Some(&wrong), 6, 3, &key())
            .await
            .is_err()
    );
    plugin
        .act(r, "keep", Some(&placed), 6, 3, &key())
        .await
        .unwrap();
    assert!(plugin.see(r).await.unwrap().kept);
    let intent = |step: &str| Intent {
        resource: r.to_owned(),
        epoch: 3,
        desired_version: 6,
        step: step.to_owned(),
    };
    assert_eq!(
        plugin.probe(&intent("make"), &key()).await.unwrap(),
        Verdict::Done
    );
    assert_eq!(
        plugin.probe(&intent("delete"), &key()).await.unwrap(),
        Verdict::Failed
    );
    assert!(plugin.destructive("delete") && !plugin.destructive("make"));
    plugin.act(r, "delete", None, 7, 3, &key()).await.unwrap();
    assert_eq!(plugin.see(r).await.unwrap(), seen(None, false, false));
    assert_eq!(
        plugin.probe(&intent("delete"), &key()).await.unwrap(),
        Verdict::Done
    );
    assert!(
        plugin
            .act(r, "made", Some(&placed), 7, 3, &key())
            .await
            .is_err()
    );
    assert!(
        plugin
            .act(
                "storage-local.volume.v1",
                "make",
                Some(&placed),
                7,
                3,
                &key()
            )
            .await
            .is_err()
    );
    assert_eq!(
        plugin.status(&seen(Some("c"), true, false)),
        json!({"copy": "c", "failed": false})
    );
}

#[tokio::test]
async fn the_machine_says_its_room_labels_and_plugin() {
    use nl_driver_host::HostPlugin as _;
    // The host loop's plugin lives as long as the program.
    let fake: &'static Fake = Box::leak(Box::default());
    let plugin = CopiesPlugin {
        copies: fake,
        asks: fake,
        host: "b".to_owned(),
        labels: vec!["rack=1".to_owned()],
        peer: Peer::At("10.0.0.2:7439".parse().unwrap()),
        book: std::sync::Arc::default(),
    };
    let has = serde_json::Value::from(plugin.has().await.unwrap());
    assert_eq!(
        has,
        json!({"room_bytes": 1u64 << 40, "labels": ["rack=1"], "plugins": ["storage-replicated"],
            "peer": "10.0.0.2:7439"})
    );
    assert_eq!(
        plugin.list(br#"{"format": 1, "volumes": ["v1"]}"#).unwrap(),
        std::collections::BTreeSet::from(["storage-replicated.volume.v1.b".to_owned()])
    );
    assert_eq!(
        plugin.desired_key("storage-replicated.volume.v1.b"),
        "storage-replicated.volume.v1"
    );
    assert!(plugin.here().await.unwrap().is_empty());
}
