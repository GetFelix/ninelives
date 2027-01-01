#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use serde_json::{Value, json};

use super::*;
use crate::boxes::tests::Shelf;
use crate::wire::tests::nfs;

const LENGTH: u64 = 1 << 20;
const KEY: &str = "storage-box.volume.v1f";
const FILE: &str = "nl-0a1b2c3d-v1f.raw";

struct Bench {
    plugin: BoxPlugin<Arc<Shelf>>,
    shelf: Arc<Shelf>,
    entry: Value,
    version: u64,
    acted_on: u64,
    placed: bool,
    claim: State,
}

impl Bench {
    fn new() -> Self {
        let shelf = Arc::new(Shelf::default());
        let (book, boxes) = (Arc::new(Book::default()), Arc::new(shelf.clone()));
        let dir = std::env::temp_dir().join(format!("nl-box-plugin-{}", std::process::id()));
        let disks = Disks::new("a".to_owned(), book.clone(), boxes.clone(), dir);
        Self {
            plugin: BoxPlugin {
                disks: Arc::new(disks),
                book,
                boxes,
                host: "a".to_owned(),
                reasons: Reasons::default(),
            },
            shelf,
            entry: nfs(LENGTH),
            version: 1,
            acted_on: 0,
            placed: true,
            claim: State::Held,
        }
    }

    fn change(&mut self, change: impl FnOnce(&mut Value)) {
        change(&mut self.entry);
        self.version += 1;
    }

    /// One round, as the loop has it: what was next, and the status then. A
    /// round that only read a new entry is followed by another at once.
    async fn round(&mut self) -> (Next, Value) {
        match self.one_round().await {
            (Next::WaitFor(Duration::ZERO), _) => self.one_round().await,
            other => other,
        }
    }

    async fn one_round(&mut self) -> (Next, Value) {
        let desired = Desired::Set {
            version: self.version,
            value: self.entry.to_string().into_bytes(),
        };
        let seen = self.plugin.see(KEY).await.unwrap();
        let (acted_on, placed) = (self.acted_on, self.placed);
        let next = (self.plugin).next(KEY, Some(&desired), &seen, &self.claim, acted_on, placed);
        match &next {
            Next::Step(step) => {
                let key = Intent {
                    resource: KEY.to_owned(),
                    desired_version: self.version,
                    step: step.clone(),
                    epoch: 1,
                }
                .key(1);
                let took = self
                    .plugin
                    .act(KEY, step, Some(&desired), self.version, 1, &key)
                    .await;
                if took.unwrap() == Verdict::Done {
                    self.acted_on = self.version;
                }
            }
            Next::Settled => self.acted_on = self.version,
            _ => {}
        }
        let seen = self.plugin.see(KEY).await.unwrap();
        (next, self.plugin.status(&seen))
    }
}

fn step(s: &str) -> Next {
    Next::Step(s.to_owned())
}

#[tokio::test]
async fn a_volume_from_its_entry_to_its_delete() {
    let mut b = Bench::new();
    let (next, status) = b.round().await;
    assert_eq!(next, step("make"));
    assert_eq!(
        status,
        json!({"state": "present", "open": false, "hosts": ["a"], "length": LENGTH, "start": 7})
    );
    assert_eq!(b.round().await.0, Next::Settled);
    b.change(|e| e["length"] = json!(2 * LENGTH));
    assert_eq!(b.round().await.0, step("grow"));
    assert_eq!(b.shelf.files()[FILE].len() as u64, 2 * LENGTH);
    // The service starts again: it looks, and makes nothing.
    b.plugin.book.forget("v1f");
    let (next, status) = b.round().await;
    assert_eq!(
        (next, &status["length"]),
        (step("look"), &json!(2 * LENGTH))
    );
    assert_eq!(b.round().await.0, Next::Settled);
    b.change(|e| e["deleting"] = json!(true));
    let (next, status) = b.round().await;
    assert_eq!(
        (next, &status["state"]),
        (step("delete"), &json!("deleted"))
    );
    assert!(b.shelf.files().is_empty());
    assert_eq!(b.round().await.0, Next::Settled);
    b.placed = false;
    assert_eq!(b.round().await.0, Next::Release);
    assert_eq!(b.plugin.book.of("v1f"), Known::default());
}

/// A file that was there and isn't now is never made again as an empty one.
#[tokio::test]
async fn a_volume_that_is_gone_from_its_box() {
    let mut b = Bench::new();
    b.round().await;
    b.shelf.files().clear();
    b.plugin.book.forget("v1f");
    let (next, status) = b.round().await;
    assert_eq!((next, &status["state"]), (step("look"), &json!("lost")));
    assert_eq!(b.round().await.0, Next::Wait);
    assert!(b.shelf.files().is_empty());
}

#[tokio::test]
async fn a_box_that_says_no_is_asked_again_and_the_page_says_why() {
    let mut b = Bench::new();
    *b.shelf.says.lock().unwrap() = Some(Fail::Refused("the share is read-only".to_owned()));
    for _ in 0..2 {
        let (next, status) = b.round().await;
        assert_eq!((next, &status["state"]), (step("make"), &json!("absent")));
        assert!(status["why"].as_str().unwrap().contains("read-only"));
    }
    *b.shelf.says.lock().unwrap() = None;
    let (_, status) = b.round().await;
    assert_eq!(
        (&status["state"], status.get("why")),
        (&json!("present"), None)
    );
}

/// While the disk is open here, the claim stays, so that no other machine gets
/// the volume, and nothing deletes it.
#[tokio::test]
async fn an_open_disk_keeps_the_volume_here() {
    use crate::disks::{Reply, Request};
    let mut b = Bench::new();
    b.round().await;
    b.round().await;
    let open = Request::Open {
        volume: "v1f".to_owned(),
        start: 7,
        uid: 0,
    };
    let disks = b.plugin.disks.clone();
    assert!(matches!(disks.answer(&open), Reply::Opened { .. }));
    // Taken from its VM, which still runs with it: the report says so under the
    // new start, and vm-placement waits.
    b.change(|e| {
        e.as_object_mut().unwrap().remove("vm");
        e["start"] = json!(8);
    });
    let (next, status) = b.round().await;
    assert_eq!(
        (next, &status["start"], &status["open"]),
        (Next::Settled, &json!(8), &json!(true))
    );
    b.change(|e| e["deleting"] = json!(true));
    let (next, status) = b.round().await;
    assert_eq!((next, &status["open"]), (Next::Wait, &json!(true)));
    b.change(|e| e["deleting"] = json!(false));
    b.placed = false;
    assert_eq!(b.round().await.0, Next::Wait);
    let close = Request::Close {
        volume: "v1f".to_owned(),
        start: 7,
    };
    assert_eq!(disks.answer(&close), Reply::Closed);
    let again = disks.answer(&open);
    assert!(matches!(again, Reply::Refused { .. }), "{again:?}");
    assert_eq!(b.round().await.0, Next::Release);
    assert!(b.shelf.files().contains_key(FILE));
}

#[tokio::test]
async fn what_is_left_alone() {
    let mut b = Bench::new();
    for claim in [State::Lost, State::InDoubt] {
        b.claim = claim;
        assert_eq!(b.round().await.0, Next::Wait);
    }
    b.claim = State::Held;
    b.change(|e| e["host"] = json!("b"));
    assert_eq!(b.round().await.0, Next::Wait);
    b.change(|e| e["host"] = json!("a"));
    b.change(|e| e["at"]["kind"] = json!("gluster"));
    assert_eq!(b.round().await.0, Next::Wait);
    let seen = Seen::default();
    for desired in [None, Some(Desired::Deleted { version: Some(3) })] {
        let next = decide("a", desired.as_ref(), &seen, &State::Held, 0, true);
        assert_eq!(next, Next::Wait);
    }
    assert!(b.shelf.files().is_empty());
}

#[tokio::test]
async fn a_displaced_host_drops_its_open_disk_immediately() {
    use crate::disks::{Reply, Request};
    let mut b = Bench::new();
    b.round().await;
    b.round().await;
    let open = Request::Open {
        volume: "v1f".to_owned(),
        start: 7,
        uid: 0,
    };
    assert!(matches!(b.plugin.disks.answer(&open), Reply::Opened { .. }));
    assert!(b.plugin.disks.open_here("v1f").0);

    // vm-placement reassigns the volume to host "b" during HA failover.
    b.change(|e| {
        e["host"] = json!("b");
        e["start"] = json!(8);
    });
    b.round().await;

    // The offer thread on "a" terminates without flushing stale writes.
    for _ in 0..50 {
        if !b.plugin.disks.open_here("v1f").0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!b.plugin.disks.open_here("v1f").0);
    assert_eq!(*b.shelf.flushes.lock().unwrap(), 0);
}

#[tokio::test]
async fn ceph_rbd_volume_reconcile_open_grow_and_delete() {
    use crate::disks::{Reply, Request};
    let mut b = Bench::new();
    b.entry = crate::wire::tests::ceph(4096);
    // First round makes the RBD image; second round settles.
    assert_eq!(b.round().await.0, Next::Step("make".to_owned()));
    let (next, status) = b.round().await;
    assert_eq!(next, Next::Settled);
    assert_eq!(status["state"], "present");
    assert_eq!(status["length"], 4096);

    // Open the Ceph disk at its entry's start (9).
    let open = Request::Open {
        volume: "v1f".to_owned(),
        start: 9,
        uid: 0,
    };
    assert!(matches!(b.plugin.disks.answer(&open), Reply::Opened { .. }));
    assert!(b.plugin.disks.open_here("v1f").0);

    // Grow the Ceph RBD volume to 8192 bytes.
    b.change(|e| e["length"] = json!(8192));
    assert_eq!(b.round().await.0, Next::Step("grow".to_owned()));
    let (next, status) = b.round().await;
    assert_eq!(next, Next::Settled);
    assert_eq!(status["length"], 8192);

    // Close and delete the RBD image cleanly.
    let close = Request::Close {
        volume: "v1f".to_owned(),
        start: 9,
    };
    assert_eq!(b.plugin.disks.answer(&close), Reply::Closed);
    b.change(|e| {
        e.as_object_mut().unwrap().remove("vm");
        e["deleting"] = json!(true);
        e["start"] = json!(10);
    });
    assert_eq!(b.round().await.0, Next::Step("delete".to_owned()));
    let (next, status) = b.round().await;
    assert_eq!(next, Next::Settled);
    assert_eq!(status["state"], "deleted");
}
