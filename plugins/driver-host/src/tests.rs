#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::path::PathBuf;
use std::sync::Mutex as StdMutex;

use felixd_driver::actions::Intent;
use felixd_driver::desired::Desired;
use felixd_driver::reconcile::Next;

use super::*;

const KEY: &str = "vm-qemu.vm.web-1";

/// A plugin whose list is a comma-separated text of keys, and with nothing
/// here: enough for the host loop's own rules.
struct Listed;

impl Plugin for Listed {
    type Seen = ();
    async fn see(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn status(&self, _: &()) -> serde_json::Value {
        serde_json::Value::Null
    }
    fn next(&self, _: &str, _: Option<&Desired>, _: &(), _: &State, _: u64, _: bool) -> Next {
        Next::Wait
    }
    async fn act(
        &self,
        _: &str,
        _: &str,
        _: Option<&Desired>,
        _: u64,
        _: u64,
        _: &ActionKey,
    ) -> Result<Verdict> {
        Ok(Verdict::Done)
    }
    async fn probe(&self, _: &Intent, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Done)
    }
}

impl HostPlugin for Listed {
    fn name(&self) -> &str {
        "vm-qemu"
    }
    async fn has(&self) -> Result<Has> {
        Ok([("vcpus".to_owned(), 8.into())].into_iter().collect())
    }
    fn list(&self, value: &[u8]) -> Result<BTreeSet<String>> {
        let text = std::str::from_utf8(value)?;
        Ok(text
            .split(',')
            .filter(|k| !k.is_empty())
            .map(|n| format!("vm-qemu.vm.{n}"))
            .collect())
    }
    async fn on_host(&self, _: &str) -> Result<OnHost> {
        Ok(OnHost {
            here: false,
            fenced: false,
        })
    }
    async fn here(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    async fn drain(&self, _: &str, _: u64, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Done)
    }
}

#[test]
fn keys() {
    assert_eq!(host_claim_key("node-3", "vm-qemu"), "node-3.vm-qemu");
    assert_eq!(
        list_key("node-3", "storage-local"),
        "storage-local.host.node-3"
    );
    let set = desired::Desired::Set {
        version: 4,
        value: b"vm-b,vm-a".to_vec(),
    };
    let keys: Vec<String> = placed_keys(&Listed, &set).unwrap().into_iter().collect();
    assert_eq!(keys, ["vm-qemu.vm.vm-a", "vm-qemu.vm.vm-b"]);
    assert!(
        placed_keys(&Listed, &desired::Desired::Deleted { version: None })
            .unwrap()
            .is_empty()
    );
}

#[test]
fn only_a_claim_with_an_epoch_on_another_host_says_what_runs_here_is_stale() {
    assert!(held_elsewhere(&Lease::held("node-2/driver-1", 9), "node-1"));
    // Still being made.
    assert!(!held_elsewhere(&Lease::claim("node-2/driver-1"), "node-1"));
    assert!(!held_elsewhere(
        &Lease::held("node-1/driver-1", 9),
        "node-1"
    ));
    // A host's name that starts with this one's is another host.
    assert!(held_elsewhere(
        &Lease::held("node-12/driver-1", 9),
        "node-1"
    ));
}

#[test]
fn a_vm_listed_again_while_its_task_ends_gets_a_new_task() {
    let mut roster = Roster::default();
    let a: BTreeSet<String> = [KEY.to_owned()].into();
    assert_eq!(roster.list(a.clone()), [(KEY.to_owned(), true)]);
    let placed = roster.started(KEY, true);
    // Taken off: the task is told.
    assert!(roster.list(BTreeSet::new()).is_empty());
    assert!(!*placed.borrow());
    // Listed again before it ended: the same task is told, no second one.
    assert!(roster.list(a).is_empty());
    assert!(*placed.borrow());
    // It ended anyway (it had released already): a new one starts.
    assert_eq!(roster.ended(KEY), Some((KEY.to_owned(), true)));
    // Not listed when it ends: none.
    let _ = roster.started(KEY, true);
    let _ = roster.list(BTreeSet::new());
    assert_eq!(roster.ended(KEY), None);
    assert!(roster.is_empty());
}

#[test]
fn running_vms_with_a_task_or_listed_get_none() {
    let mut roster = Roster::default();
    let _ = roster.list([KEY.to_owned()].into());
    let _ = roster.started("vm-qemu.vm.db", false);
    let orders = roster.running([KEY, "vm-qemu.vm.db", "vm-qemu.vm.old"].map(String::from));
    assert_eq!(orders, [("vm-qemu.vm.old".to_owned(), false)]);
    // Neither's steps are settled for it, the one with a task off the list
    // included.
    assert!(roster.has(KEY) && roster.has("vm-qemu.vm.db"));
    assert!(!roster.has("vm-qemu.vm.old"));
}

fn named(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| format!("vm-qemu.vm.{n}")).collect()
}

#[test]
fn a_vm_off_the_list_is_stopped_only_once_a_second_read_leaves_it_off() {
    // #478: web-1 ran here; a list that lags behind leaves it off.
    let mut stops = Stops::default();
    let list = named(&["db"]);
    let here: Vec<String> = named(&["web-1"]).into_iter().collect();
    let doubtful = stops.doubtful(&list, &named(&[]), &here);
    assert_eq!(doubtful, named(&["web-1"]));
    // No second read yet, or one that found the list older or gone: it
    // counts as listed and runs on.
    assert_eq!(
        stops.follow(&list, doubtful.clone(), None),
        named(&["db", "web-1"])
    );
    // A second read that names it (placed here again): runs on.
    let again = named(&["db", "web-1"]);
    assert_eq!(
        stops.follow(&list, doubtful.clone(), Some(&again)),
        named(&["db", "web-1"])
    );
    // One that leaves it off too: stopped, and not asked about again.
    assert_eq!(stops.follow(&list, doubtful, Some(&list)), named(&["db"]));
    assert!(stops.doubtful(&list, &named(&[]), &here).is_empty());
    // Listed again later: forgotten, and asked about afresh if it goes off.
    let _ = stops.follow(&named(&["db", "web-1"]), BTreeSet::new(), None);
    assert_eq!(stops.doubtful(&list, &named(&[]), &here), named(&["web-1"]));
    // Its task ended: the same.
    let _ = stops.follow(&list, named(&["web-1"]), Some(&list));
    stops.ended("vm-qemu.vm.web-1");
    assert_eq!(stops.doubtful(&list, &named(&[]), &here), named(&["web-1"]));
}

#[test]
fn a_vm_taken_off_the_list_is_doubtful_too() {
    let stops = Stops::default();
    let listed = named(&["db", "web-1"]);
    assert_eq!(
        stops.doubtful(&named(&["db"]), &listed, &[]),
        named(&["web-1"])
    );
}

#[test]
fn the_list_version_is_kept_and_only_raised() {
    let dir = std::env::temp_dir().join(format!("nl-vm-floor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("host-list");
    assert_eq!(read_floor(&path).unwrap(), 0);
    raise_floor(&path, 7).unwrap();
    raise_floor(&path, 5).unwrap();
    assert_eq!(read_floor(&path).unwrap(), 7);
    std::fs::write(&path, "seven").unwrap();
    assert!(read_floor(&path).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

struct Lagging(StdMutex<Found>);

impl desired::Source for Lagging {
    async fn get(&self, _: &str) -> Result<Found> {
        Ok(self.0.lock().unwrap().clone())
    }
}

#[tokio::test]
async fn a_second_read_counts_only_at_no_lower_version() {
    let source = Lagging(StdMutex::new(Found::Set {
        version: 4,
        value: b"db".to_vec(),
    }));
    assert_eq!(read_again(&Listed, &source, "k", 5, false).await, None);
    assert_eq!(
        read_again(&Listed, &source, "k", 4, false).await,
        Some(named(&["db"]))
    );
    // A view's delete has a version of its own, and one with nothing for the
    // key yet, or whose stream is behind it, says nothing.
    *source.0.lock().unwrap() = Found::Deleted { version: 4 };
    assert_eq!(read_again(&Listed, &source, "k", 5, true).await, None);
    assert_eq!(
        read_again(&Listed, &source, "k", 4, false).await,
        Some(named(&[]))
    );
    *source.0.lock().unwrap() = Found::NotYet;
    assert_eq!(read_again(&Listed, &source, "k", 4, true).await, None);
    *source.0.lock().unwrap() = Found::Absent;
    assert_eq!(read_again(&Listed, &source, "k", 4, false).await, None);
    assert_eq!(
        read_again(&Listed, &source, "k", 4, true).await,
        Some(named(&[]))
    );
}

/// A plugin's machine, whose room can change or be unknown.
struct Room(StdMutex<Option<u32>>);

/// The events published, by resource, and whether the next one fails.
#[derive(Default)]
struct Told {
    events: StdMutex<Vec<(String, Event)>>,
    down: StdMutex<bool>,
}

impl Events for Told {
    async fn publish(&self, resource: &str, payload: Vec<u8>) -> Result<u64> {
        anyhow::ensure!(!*self.down.lock().unwrap(), "no broker");
        let event = Event::decode(&payload)?;
        let mut events = self.events.lock().unwrap();
        events.push((resource.to_owned(), event));
        Ok(events.len() as u64)
    }
}

#[tokio::test]
async fn what_the_machine_has_is_said_once_and_again_when_it_changes() {
    let config = Config {
        host: "node-3".to_owned(),
        owner: "driver-1".to_owned(),
        incarnation: "0123456789abcdef0123456789abcdef".to_owned(),
        tenant: "t".to_owned(),
        namespace: "n".to_owned(),
        control: SYSTEM.to_owned(),
        place: placement(),
        timing: LeaseTiming {
            ttl: Duration::from_secs(15),
        },
        state: PathBuf::new(),
    };
    let (room, told, mut said) = (Room(StdMutex::new(Some(8))), Told::default(), None);
    let has = || async {
        let vcpus = room.0.lock().unwrap().context("not known")?;
        Ok(Has::from_iter([("vcpus".to_owned(), vcpus.into())]))
    };
    say(has().await, &config, "vm-qemu", 5, &told, &mut said)
        .await
        .unwrap();
    say(has().await, &config, "vm-qemu", 5, &told, &mut said)
        .await
        .unwrap();
    let one = told.events.lock().unwrap().clone();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].0, "vm-qemu.host.node-3");
    assert_eq!(one[0].1.resource, "vm-qemu.host.node-3");
    let observed = &one[0].1.observed;
    assert_eq!((observed.epoch, observed.host.as_str()), (5, "node-3"));
    assert_eq!(
        observed.status,
        serde_json::json!({"incarnation": "0123456789abcdef0123456789abcdef", "vcpus": 8})
    );
    // One that didn't reach the stream is said again.
    *room.0.lock().unwrap() = Some(16);
    *told.down.lock().unwrap() = true;
    assert!(
        say(has().await, &config, "vm-qemu", 5, &told, &mut said)
            .await
            .is_err()
    );
    *told.down.lock().unwrap() = false;
    say(has().await, &config, "vm-qemu", 5, &told, &mut said)
        .await
        .unwrap();
    assert_eq!(
        told.events.lock().unwrap()[1].1.observed.status["vcpus"],
        16
    );
    // A machine that can't say it now says nothing.
    *room.0.lock().unwrap() = None;
    assert!(
        say(has().await, &config, "vm-qemu", 5, &told, &mut said)
            .await
            .is_err()
    );
    assert_eq!(told.events.lock().unwrap().len(), 2);
}
