//! What a machine gets for a step of a backup, by what the log says of it.

#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::sync::Arc;

use nl_links::answer::{Links, Waiting};
use nl_links::steps::{Desired, StepAsk};
use nl_vm_backup::ChunkId;
use nl_vm_backup::asks::{For, Of};
use nl_vm_backup::links::Signer;
use nl_vm_backup::links::ask::Asked;
use nl_vm_backup::links::steps::Want;
use nl_vm_backup::s3::{Credentials, Endpoint};
use nl_vm_backup::workload::principal;
use nl_vm_images::links::{Answer, Opener, split_reply};
use ring::rand::SystemRandom;
use serde_json::{Value, json};
use tokio::sync::watch;

const ISSUER: &str = "nl:issuer.lab.example";
/// 2026-12-27 00:00 UTC.
const NOW: i64 = 1_798_329_600;
const CHUNK: ChunkId = ChunkId([5; 32]);

/// The two views, by the workload and the key.
struct Views(BTreeMap<(&'static str, &'static str), Value>);

impl Desired for Views {
    async fn desired(&self, workload: &str, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .iter()
            .find(|((w, k), _)| (*w, *k) == (workload, key))
            .map(|(_, value)| value.to_string().into_bytes()))
    }
}

fn step(host: &str, what: Value) -> Value {
    json!({"format": 1, "host": host, "what": what, "deadline_s": 3600,
        "go": true, "started_s": NOW - 60})
}

fn views() -> Views {
    let backs = json!({"kind": "back_up", "vm": "web", "backup": "s1"});
    let mut waits = step("w1", backs.clone());
    waits.as_object_mut().unwrap().remove("go");
    let mut late = step("w1", backs.clone());
    late["started_s"] = json!(NOW - 3600);
    let volume = |more: Value| {
        let mut entry = json!({"format": 1, "host": "w1", "length": 4096});
        let map = entry.as_object_mut().unwrap();
        map.extend(more.as_object().unwrap().clone());
        entry
    };
    Views(BTreeMap::from([
        (("vm-backup", "vm-backup.step.s1"), step("w1", backs)),
        (
            ("vm-backup", "vm-backup.step.s2"),
            step("w1", json!({"kind": "collect"})),
        ),
        (("vm-backup", "vm-backup.step.waits"), waits),
        (("vm-backup", "vm-backup.step.late"), late),
        (
            ("vm-placement", "storage-local.volume.v1"),
            volume(json!({"backup": {"vm": "web", "id": "s1", "disk": 0}})),
        ),
        (
            ("vm-placement", "storage-local.volume.v2"),
            volume(json!({"owner": "web"})),
        ),
    ]))
}

fn links() -> Links {
    let signer = Signer {
        endpoint: Endpoint {
            host: "s3.example.net".to_owned(),
            port: None,
            region: "us-east-1".to_owned(),
            bucket: "ninelives".to_owned(),
        },
        creds: Credentials::new("AKIDEXAMPLE", "not-a-secret"),
        prefix: "a".to_owned(),
        images_key: [7; 32],
        repository_key: Some([8; 32]),
    };
    Links {
        signer: watch::channel(Some(Arc::new(signer))).1,
        random: SystemRandom::new(),
        now: || NOW,
        waiting: Waiting::default(),
    }
}

/// What the service on `by` gets, which says that it is on `host`.
async fn asks(by: &str, host: &str, of: Of, wants: Vec<Want>) -> Answer {
    let incarnation = "ab".repeat(16);
    let opener = Opener::new(&SystemRandom::new()).unwrap();
    let asked = Asked {
        id: [3; 16],
        key: opener.public(),
        wants,
    };
    let whose = For {
        host: host.to_owned(),
        incarnation: incarnation.clone(),
        of,
    };
    let record = whose.record(&asked.encode()).unwrap();
    let publisher = principal(ISSUER, by, &incarnation);
    assert_eq!(StepAsk::read(&record, None), None);
    let ask = StepAsk::read(&record, publisher.as_deref()).unwrap();
    let reply = links().answer_step(&views(), ISSUER, &ask).await.unwrap();
    let (id, sealed) = split_reply(&reply).unwrap();
    opener.open(id, sealed).unwrap()
}

fn refused(why: &str) -> Answer {
    Answer::Refused(why.to_owned())
}

fn of(step: &str) -> Of {
    Of::Step(step.to_owned())
}

#[tokio::test]
async fn a_step_under_way_gets_its_links_and_the_key_with_the_config() {
    let answer = asks("w1", "w1", of("s1"), vec![Want::Config]).await;
    let Answer::Granted(first) = answer else {
        panic!("{answer:?}")
    };
    assert_eq!(first.key, Some([8; 32]));
    let config = "https://s3.example.net/ninelives/a/config?";
    assert!(first.links[0].url.starts_with(config), "{:?}", first.links);

    let answer = asks("w1", "w1", of("s1"), vec![Want::Send(CHUNK)]).await;
    let Answer::Granted(then) = answer else {
        panic!("{answer:?}")
    };
    let methods: Vec<_> = then.links.iter().map(|l| l.method.as_str()).collect();
    assert_eq!((methods, then.key), (vec!["HEAD", "PUT"], None));
}

#[tokio::test]
async fn nobody_gets_links_for_anothers_step() {
    let config = || vec![Want::Config];
    // Another machine that names itself, and one that names the step's.
    assert_eq!(asks("w2", "w2", of("s1"), config()).await, refused("step"));
    assert_eq!(
        asks("w2", "w1", of("s1"), config()).await,
        refused("machine")
    );
    for not in ["none", "waits", "late"] {
        assert_eq!(asks("w1", "w1", of(not), config()).await, refused("step"));
    }
    // The step's own machine, for what the step doesn't do.
    let drop = vec![Want::DropChunk(CHUNK)];
    assert_eq!(
        asks("w1", "w1", of("s1"), drop.clone()).await,
        refused("step")
    );
    let answer = asks("w1", "w1", of("s2"), drop).await;
    assert!(matches!(answer, Answer::Granted(_)), "{answer:?}");
}

#[tokio::test]
async fn a_volume_reads_the_backup_that_it_is_made_from() {
    let of = |volume: &str| Of::Volume(volume.to_owned());
    let manifest = |vm: &str, backup: &str| {
        let (vm, backup) = (vm.to_owned(), backup.to_owned());
        vec![Want::Manifest { vm, backup }]
    };
    let answer = asks("w1", "w1", of("v1"), manifest("web", "s1")).await;
    assert!(matches!(answer, Answer::Granted(_)), "{answer:?}");
    let answer = asks("w1", "w1", of("v1"), manifest("db", "s1")).await;
    assert_eq!(answer, refused("step"));
    // One that isn't made from a backup, and another machine's.
    let answer = asks("w1", "w1", of("v2"), vec![Want::Config]).await;
    assert_eq!(answer, refused("step"));
    let answer = asks("w2", "w2", of("v1"), vec![Want::Config]).await;
    assert_eq!(answer, refused("step"));
}
