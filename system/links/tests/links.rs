//! A person's upload and a machine's read, from what each writes on the log to
//! the links they open.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use nl_links::answer::{Links, Waiting};
use nl_links::ask::Ask;
use nl_links::records::{Records, entry_key};
use nl_vm_backup::links::Signer;
use nl_vm_backup::s3::{Credentials, Endpoint};
use nl_vm_images::library::controller::{Controller, DECISIONS, Read, Settings, To};
use nl_vm_images::library::{body, key_of};
use nl_vm_images::links::{Answer, Granted, Opener, Request, What, split_reply};
use nl_vm_images::present::Present;
use nl_vm_images::{Entry, ImageId, Kind};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use tokio::sync::watch;

const ANN: &str = "p:ann";
const BEN: &str = "p:ben";
/// 2026-12-26 00:00 UTC.
const NOW: i64 = 1_798_243_200;

type View = BTreeMap<String, Vec<u8>>;

/// The workload `images`, and its records as `nl-links` finds them.
#[derive(Default)]
struct Images {
    c: Mutex<(Controller, u64)>,
    view: Mutex<View>,
    /// How many looks see the records as they were before.
    behind: Mutex<Option<(u32, View)>>,
}

impl Images {
    /// A decision of admission's, which `images` acts on. It is what
    /// `nl-links` reads too.
    fn ask(&self, who: &str, kind: &str, key: &str, body: Value) -> Vec<u8> {
        let mut c = self.c.lock().unwrap();
        c.1 += 1;
        let decision = json!({"format": 1, "request": c.1, "id": key, "requester": who,
            "outcome": "granted", "type": format!("ninelives:image/{kind}@1"),
            "key": key, "body": body});
        let payload = decision.to_string().into_bytes();
        let settings = Settings::read([]).unwrap();
        let read = Read {
            stream: DECISIONS,
            offset: c.1,
            at_ms: 5,
            payload: &payload,
        };
        for w in c.0.step(&settings, read).unwrap() {
            let mut view = self.view.lock().unwrap();
            match (w.to, w.value) {
                (To::Out, Some(value)) => {
                    view.insert(w.key, value.to_string().into_bytes());
                }
                (To::Out, None) => {
                    view.remove(&w.key);
                }
                (To::Answers, Some(answer)) => {
                    assert_ne!(answer["outcome"], "refused", "{answer}");
                }
                (To::Answers, None) => panic!(),
            }
        }
        payload
    }
}

impl Records for Images {
    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let mut behind = self.behind.lock().unwrap();
        if let Some((looks, before)) = &mut *behind
            && *looks > 0
        {
            *looks -= 1;
            return Ok(before.get(key).cloned());
        }
        Ok(self.view.lock().unwrap().get(key).cloned())
    }
}

fn links() -> Links {
    Links {
        signer: watch::channel(Some(Arc::new(Signer {
            endpoint: Endpoint {
                host: "s3.example.net".to_owned(),
                port: Some(9000),
                region: "us-east-1".to_owned(),
                bucket: "ninelives".to_owned(),
            },
            creds: Credentials::new("AKIDEXAMPLE", "not-a-secret"),
            prefix: "cluster-a".to_owned(),
            images_key: [7; 32],
            repository_key: Some([8; 32]),
        })))
        .1,
        random: SystemRandom::new(),
        now: || NOW,
        waiting: Waiting::default(),
    }
}

/// An image of 600 MiB, all of it there: three parts.
fn entry(name: &str, id: u8, key: Vec<u8>) -> Entry {
    let length = 600 << 20;
    Entry {
        id: ImageId::from_digest([id; 32]),
        name: name.to_owned(),
        kind: Kind::Disk,
        length,
        present: Present::from_bits(vec![0xff; 75], length).unwrap(),
        key,
        parts: vec![[3; 32]; 3],
        source: None,
    }
}

fn request(image: &Entry, what: What) -> (Request, Opener) {
    let random = SystemRandom::new();
    let opener = Opener::new(&random).unwrap();
    let mut id = [0; 16];
    random.fill(&mut id).unwrap();
    let request = Request {
        request: id,
        what,
        namespace: "team".to_owned(),
        image: image.id,
        key: opener.public(),
    };
    (request, opener)
}

fn open(asked: &Request, opener: Opener, reply: &[u8]) -> Answer {
    let (id, sealed) = split_reply(reply).unwrap();
    assert_eq!(id, &asked.request);
    opener.open(id, sealed).unwrap()
}

/// Asks as fx does, through admission.
async fn person(images: &Images, who: &str, image: &Entry, what: What) -> Answer {
    let kind = match what {
        What::Delete => "delete-link",
        _ => "upload-links",
    };
    let (asked, opener) = request(image, what);
    let key = key_of(&format!("team/{}", image.name));
    let body = body::write_links(&asked).unwrap();
    let ask = Ask::of_decision(&images.ask(who, kind, &key, body)).unwrap();
    assert_eq!(ask.request, asked);
    let reply = links().answer(images, &ask).await.unwrap();
    open(&asked, opener, &reply)
}

/// Asks as storage-local does.
async fn machine(images: &Images, image: &Entry) -> Answer {
    let (asked, opener) = request(image, What::Read);
    let ask = Ask::of_machine(&asked.encode()).unwrap();
    let reply = links().answer(images, &ask).await.unwrap();
    open(&asked, opener, &reply)
}

fn granted(answer: Answer) -> Granted {
    match answer {
        Answer::Granted(granted) => granted,
        Answer::Refused(why) => panic!("refused: {why}"),
    }
}

fn refused(why: &str) -> Answer {
    Answer::Refused(why.to_owned())
}

#[tokio::test(start_paused = true)]
async fn an_image_is_uploaded_read_and_deleted_by_links() {
    let images = Images::default();
    let unmade = entry("debian-13", 1, vec![0; 60]);
    let begin = granted(person(&images, ANN, &unmade, What::Create).await);
    assert_eq!(begin.links.len(), 1);
    let object = format!(
        "https://s3.example.net:9000/ninelives/cluster-a/images/team/{}?",
        unmade.id
    );
    assert!(begin.links[0].url.starts_with(&object), "{:?}", begin.links);

    let image = entry("debian-13", 1, begin.wrapped.unwrap());
    let key = key_of("team/debian-13");
    let made = body::write_create(&image, "up-1");
    images.ask(ANN, "create", &key, made);
    let rest = || What::Upload {
        upload_id: "up-1".to_owned(),
        first: 0,
    };
    // A part each, the list of what the store has, and the end of the upload.
    let sent = granted(person(&images, ANN, &image, rest()).await);
    assert_eq!(sent.links.len(), 5);
    assert_eq!((sent.key, sent.wrapped), (begin.key, None));
    // The upload is Ann's, and so is its key.
    let bens = person(&images, BEN, &image, rest()).await;
    assert_eq!(bens, refused("grant"));
    assert_eq!(machine(&images, &image).await, refused("state"));
    // It is there, so nobody begins it again.
    let again = person(&images, ANN, &image, What::Create).await;
    assert_eq!(again, refused("state"));

    let finish = json!({"id": image.id.to_string()});
    images.ask(ANN, "finish", &key, finish);
    let read = granted(machine(&images, &image).await);
    assert_eq!(read.links.len(), 1);
    assert_eq!(read.links[0].method, "GET");
    assert_eq!(read.key, begin.key);
    // A link isn't one that rights at the bucket last longer than.
    assert!(read.links[0].url.contains("X-Amz-Expires=900"));

    // While it has a record its bytes stay.
    let kept = person(&images, ANN, &image, What::Delete).await;
    assert_eq!(kept, refused("state"));
    images.ask(ANN, "delete", &key, json!({}));
    let gone = granted(person(&images, ANN, &image, What::Delete).await);
    assert_eq!(gone.links[0].method, "DELETE");
    assert_eq!((gone.key, gone.wrapped), (None, None));
    assert_eq!(machine(&images, &image).await, refused("record"));
}

/// fx asks for the links of an upload right after it asked for the image, and
/// the view may not have it yet.
#[tokio::test(start_paused = true)]
async fn a_person_waits_for_the_records_and_a_machine_does_not() {
    let images = Images::default();
    let wrapped = {
        let unmade = entry("a", 2, vec![0; 60]);
        granted(person(&images, ANN, &unmade, What::Create).await).wrapped
    };
    let image = entry("a", 2, wrapped.unwrap());
    images.ask(ANN, "create", "team_a", body::write_create(&image, "up-2"));
    *images.behind.lock().unwrap() = Some((4, BTreeMap::new()));
    let abort = What::Abort {
        upload_id: "up-2".to_owned(),
    };
    let links = granted(person(&images, ANN, &image, abort).await);
    assert_eq!(links.links[0].method, "DELETE");
    let before = tokio::time::Instant::now();
    assert_eq!(machine(&images, &image).await, refused("state"));
    assert_eq!(before.elapsed().as_millis(), 0);
}

/// One who asks for what isn't there, again and again, doesn't keep anybody
/// else waiting.
#[tokio::test(start_paused = true)]
async fn only_a_few_requests_of_one_person_wait() {
    let (images, links) = (Images::default(), links());
    let image = entry("a", 5, vec![0; 60]);
    let ask = |who: &str| {
        let abort = What::Abort {
            upload_id: "none".to_owned(),
        };
        let body = body::write_links(&request(&image, abort).0).unwrap();
        Ask::of_decision(&images.ask(who, "upload-links", "team_a", body)).unwrap()
    };
    let asks: Vec<Ask> = [[ANN; 6], [BEN; 6]].concat().into_iter().map(ask).collect();
    let took = |ask| {
        let (images, links) = (&images, &links);
        async move {
            let before = tokio::time::Instant::now();
            links.answer(images, ask).await.unwrap();
            before.elapsed().as_secs()
        }
    };
    let a = |n: usize| took(&asks[n]);
    let anns = tokio::join!(a(0), a(1), a(2), a(3), a(4), a(5), a(6));
    assert_eq!(anns, (5, 5, 5, 5, 0, 0, 5));
    // They are over, so there is room again.
    assert_eq!(a(4).await, 5);
}

/// A day later the upload is given up, and another one begins with a new key.
#[tokio::test(start_paused = true)]
async fn an_upload_that_was_given_up_begins_again() {
    let images = Images::default();
    let first = granted(person(&images, ANN, &entry("a", 3, vec![0; 60]), What::Create).await);
    let image = entry("a", 3, first.wrapped.unwrap());
    images.ask(ANN, "create", "team_a", body::write_create(&image, "up-3"));
    let record = "image/team/a";
    let mut shown: Value = serde_json::from_slice(&images.view.lock().unwrap()[record]).unwrap();
    shown["state"] = json!("refused");
    shown["refused"] = json!("incomplete");
    let shown = shown.to_string().into_bytes();
    images.view.lock().unwrap().insert(record.to_owned(), shown);
    let second = granted(person(&images, BEN, &image, What::Create).await);
    assert_ne!(second.key, first.key);
    assert_eq!(machine(&images, &image).await, refused("state"));
}

#[tokio::test]
async fn what_asks_for_nothing_gets_no_answer() {
    let image = entry("a", 4, vec![0; 60]);
    for what in [What::Create, What::Delete] {
        // By a machine's stream nothing is written or deleted.
        assert_eq!(Ask::of_machine(&request(&image, what).0.encode()), None);
    }
    let (asked, _) = request(&image, What::Create);
    let decision = |outcome: &str, kind: &str, key: &str, who: Option<&str>| {
        let decision = json!({"format": 1, "request": 1, "id": "", "requester": who,
            "outcome": outcome, "reason": "no_grant", "detail": "", "type": kind, "key": key,
            "body": body::write_links(&asked).unwrap()});
        Ask::of_decision(decision.to_string().as_bytes())
    };
    let links = "ninelives:image/upload-links@1";
    let ask = decision("granted", links, "team_a", Some(ANN)).unwrap();
    assert!(ask.who.upload && !ask.who.delete && !ask.who.machine);
    assert_eq!(decision("rejected", links, "team_a", Some(ANN)), None);
    assert_eq!(decision("granted", links, "team_a", None), None);
    assert_eq!(decision("granted", links, "team.a", Some(ANN)), None);
    let other = "ninelives:image/create@1";
    assert_eq!(decision("granted", other, "team_a", Some(ANN)), None);
    // A record that isn't an entry any more is an error, and no answer.
    let images = Images::default();
    let at = entry_key("team", &image.id);
    images.view.lock().unwrap().insert(at, b"{}".to_vec());
    assert!(links_of(&images, &ask).await.is_err());
}

async fn links_of(images: &Images, ask: &Ask) -> anyhow::Result<Vec<u8>> {
    links().answer(images, ask).await
}
