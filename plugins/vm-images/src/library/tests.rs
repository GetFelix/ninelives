#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::controller::{Controller, DECISIONS, NotTaken, Read, Settings, To, UPLOAD_MS};
use super::shown::{self, Shown};
use super::*;
use crate::links::{Request, What};
use crate::parts::count;
use crate::present::{BLOCK, object_len};

const MIB: u64 = 1 << 20;

/// An image of `mib` MiB with every second block in it.
fn entry(name: &str, n: u8, mib: u64) -> Entry {
    let length = mib * MIB;
    let mut bits = vec![0b0101_0101u8; length.div_ceil(BLOCK).div_ceil(8) as usize];
    if !mib.is_multiple_of(8) {
        *bits.last_mut().unwrap() &= (1 << (mib % 8)) - 1;
    }
    let present = Present::from_bits(bits, length).unwrap();
    let parts = count(object_len(length, &present));
    Entry {
        id: ImageId::from_digest([n; 32]),
        name: name.to_owned(),
        kind: Kind::Disk,
        length,
        present,
        key: vec![7; 60],
        parts: vec![[n; 32]; parts as usize],
        source: Some(Source {
            format: SourceFormat::Qcow2,
            sha256: [9; 32],
            length: 5,
        }),
    }
}

struct Log {
    c: Controller,
    settings: Settings,
    offset: u64,
    at_ms: u64,
    view: BTreeMap<String, Value>,
}

impl Log {
    fn new(quota: &str) -> Self {
        Self {
            c: Controller::default(),
            settings: Settings::read([("quota-gib", quota)]).unwrap(),
            offset: 0,
            at_ms: 1_000,
            view: BTreeMap::new(),
        }
    }

    /// The answer to `by`'s request, without what is the same in each.
    fn ask(&mut self, by: &str, kind: &str, key: &str, body: Value) -> Value {
        self.offset += 1;
        let decision = json!({"format": 1, "request": 900 + self.offset, "requester": by,
            "outcome": "granted", "type": format!("ninelives:image/{kind}@1"), "key": key,
            "body": body});
        let payload = decision.to_string();
        let read = Read {
            stream: DECISIONS,
            offset: self.offset,
            at_ms: self.at_ms,
            payload: payload.as_bytes(),
        };
        let mut answers = Vec::new();
        for w in self.c.step(&self.settings, read).unwrap() {
            match (w.to, w.value) {
                (To::Out, Some(v)) => {
                    self.view.insert(w.key, v);
                }
                (To::Out, None) => assert!(self.view.remove(&w.key).is_some(), "{}", w.key),
                (To::Answers, v) => answers.push(v.unwrap()),
            }
        }
        // Each state has its entry, and nothing else has one.
        let mut entries: Vec<String> = Vec::new();
        for (key, v) in self.view.iter().filter(|(k, _)| k.starts_with("image/")) {
            let ns = key.split('/').nth(1).unwrap();
            entries.push(format!("entry/{ns}/{}", v["id"].as_str().unwrap()));
        }
        entries.sort();
        let has: Vec<&String> = self
            .view
            .keys()
            .filter(|k| k.starts_with("entry/"))
            .collect();
        assert_eq!(has, entries.iter().collect::<Vec<_>>());
        assert!(answers.len() <= 1);
        answers.pop().unwrap_or(Value::Null)
    }

    fn create(&mut self, by: &str, key: &str, e: &Entry) -> Value {
        self.ask(by, "create", key, body::write_create(e, "up-1"))
    }

    fn finish(&mut self, by: &str, key: &str, e: &Entry) -> Value {
        self.ask(by, "finish", key, json!({"id": e.id.to_string()}))
    }

    fn state(&self, path: &str) -> &str {
        self.view[&format!("image/{path}")]["state"]
            .as_str()
            .unwrap()
    }
}

#[test]
fn an_image_from_its_upload_to_its_end() {
    let mut l = Log::new("1");
    let debian = entry("debian-13.1", 1, 700);
    let key = "public_debian-13.1";
    assert_eq!(l.create("ann", key, &debian)["outcome"], "written");
    let at = &l.view["image/public/debian-13.1"];
    assert_eq!(
        (&at["state"], &at["upload"]),
        (&json!("uploading"), &json!("up-1"))
    );
    assert_eq!(at["bytes"], 350 * (MIB + 16));
    // What a machine and `nl-links` read is the entry that fx made.
    let kept = &l.view[&format!("entry/public/{}", debian.id)];
    assert_eq!(read_entry(kept.to_string().as_bytes()).unwrap(), debian);

    assert_eq!(l.create("ann", key, &debian)["word"], "exists");
    assert_eq!(l.finish("ben", key, &debian)["word"], "not_theirs");
    assert_eq!(l.finish("ann", key, &entry("x", 2, 1))["word"], "changed");
    assert_eq!(l.finish("ann", "public_other", &debian)["word"], "no_image");
    let shown = |l: &Log| {
        let raw = l.view["image/public/debian-13.1"].to_string();
        Shown::read(raw.as_bytes()).unwrap()
    };
    let at = shown(&l);
    assert_eq!((at.id, at.owner.as_str()), (debian.id, "ann"));
    assert_eq!(at.bytes, 350 * (MIB + 16));
    assert_eq!(at.state, shown::State::Uploading("up-1".to_owned()));
    let done = l.finish("ann", key, &debian);
    assert_eq!(shown(&l).state, shown::State::Uploaded);
    assert_eq!(
        done,
        json!({"format": 1, "request": 906, "image": "public/debian-13.1", "outcome": "uploaded"})
    );
    assert_eq!(l.state("public/debian-13.1"), "uploaded");
    assert_eq!(l.finish("ann", key, &debian)["word"], "state");

    // The same bytes have one name in a namespace, and one in each.
    let again = l.create("ann", "public_trixie", &entry("trixie", 1, 700));
    assert_eq!(
        again["reason"],
        "the image is there, and its name is debian-13.1"
    );
    assert_eq!(
        l.create("ann", "ben_trixie", &entry("trixie", 1, 700))["outcome"],
        "written"
    );
    // A namespace has its quota, by what is in the bucket.
    let large = entry("large", 3, 1500);
    assert_eq!(l.create("ann", "public_large", &large)["word"], "quota");
    assert_eq!(l.create("ann", "cy_large", &large)["outcome"], "written");

    assert_eq!(l.ask("ann", "delete", key, json!({}))["outcome"], "deleted");
    assert_eq!(l.ask("ann", "delete", key, json!({}))["word"], "no_image");
    assert_eq!(
        l.create("ann", "public_large", &large)["outcome"],
        "written"
    );
}

#[test]
fn an_upload_that_takes_a_day_is_refused_and_gives_way() {
    let mut l = Log::new("1024");
    l.create("ann", "public_a", &entry("a", 1, 9));
    l.at_ms += 1;
    l.create("ann", "public_b", &entry("b", 2, 9));
    l.finish("ann", "public_b", &entry("b", 2, 9));
    l.at_ms += UPLOAD_MS - 2;
    // Any decision tells the time.
    l.ask("ann", "nothing", "x", json!({}));
    assert_eq!(l.state("public/a"), "uploading");
    l.at_ms += 1;
    l.ask("ann", "nothing", "x", json!({}));
    assert_eq!(l.state("public/a"), "refused");
    assert_eq!(l.view["image/public/a"]["refused"], "incomplete");
    assert_eq!(l.state("public/b"), "uploaded");
    assert_eq!(
        l.finish("ann", "public_a", &entry("a", 1, 9))["word"],
        "state"
    );
    // Another person's, of other bytes.
    assert_eq!(
        l.create("ben", "public_a", &entry("a", 3, 9))["outcome"],
        "written"
    );
    assert_eq!(l.state("public/a"), "uploading");
}

#[test]
fn a_body_says_what_is_wrong_with_it() {
    let good = body::write_create(&entry("a", 1, 9), "up");
    let (e, upload) = body::create("a", &good).unwrap();
    assert_eq!((e, upload.as_str()), (entry("a", 1, 9), "up"));
    for (field, value, why) in [
        ("id", json!("AB"), "id is not a SHA-256"),
        ("kind", json!("tape"), "kind is not disk or iso"),
        ("length", json!(5), "present doesn't fit"),
        ("present", json!("!"), "present is not base64"),
        ("key", json!("AAAA"), "key is not a wrapped key"),
        ("part", json!(5), "part is not"),
        ("parts", json!([]), "the parts do not fit"),
        ("parts", json!(["x"]), "a part is not a SHA-256"),
        ("source", json!({"format": "vmdk"}), "source's format"),
        ("upload", json!("a b"), "upload is not"),
        ("name", json!("a"), "\"name\" is not a field"),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        let got = body::create("a", &bad).unwrap_err();
        assert!(got.starts_with(why), "{field}: {got}");
    }
    assert!(body::create("A", &good).unwrap_err().contains("the name"));
    // A hundred gibibytes fit in a request, and not four times that.
    let of = |gib: u64| body::write_create(&entry("a", 1, gib * 1024), "up");
    assert!(body::create("a", &of(100)).is_ok());
    assert!(
        body::create("a", &of(400))
            .unwrap_err()
            .contains("too large")
    );
    let mut l = Log::new("1");
    assert_eq!(
        l.ask("ann", "create", "public_a", json!({}))["word"],
        "body"
    );
}

#[test]
fn a_request_for_links_reads_back() {
    let of = |what| Request {
        request: [3; 16],
        what,
        namespace: "public".to_owned(),
        image: ImageId::from_digest([1; 32]),
        key: [4; 32],
    };
    let upload = |first| What::Upload {
        upload_id: "up-1".to_owned(),
        first,
    };
    let abort = What::Abort {
        upload_id: "up-1".to_owned(),
    };
    for what in [What::Create, upload(0), upload(2000), abort] {
        let body = body::write_links(&of(what.clone())).unwrap();
        assert_eq!(body::upload_links("public_a", &body).unwrap(), of(what));
        assert!(body::delete_link("public_a", &body).is_err());
        assert!(body::upload_links("a", &body).is_err());
    }
    let body = body::write_links(&of(What::Delete)).unwrap();
    assert_eq!(
        body::delete_link("public_a", &body).unwrap(),
        of(What::Delete)
    );
    assert!(body::upload_links("public_a", &body).is_err());
    assert_eq!(body::write_links(&of(What::Read)), None);
    let odd = body::write_links(&of(upload(7))).unwrap();
    assert!(body::upload_links("public_a", &odd).is_err());
}

#[test]
fn what_is_no_decision_is_passed_over() {
    let mut l = Log::new("1");
    let read = |stream, payload| Read {
        stream,
        offset: 1,
        at_ms: 1,
        payload,
    };
    let other = l.c.step(&l.settings, read("wl.other.out", b"{}"));
    assert_eq!(other, Err(NotTaken::Input("wl.other.out".to_owned())));
    let odd = l.c.step(&l.settings, read(DECISIONS, b"{"));
    assert!(matches!(odd, Err(NotTaken::Unreadable(_))));
    assert!(Settings::read([("quota", "1")]).is_err());
    assert!(Settings::read([("quota-gib", "0")]).is_err());
}

/// Passed over means whole: an upload whose day is over then waits for the next
/// decision, and its record isn't lost.
#[test]
fn a_request_of_an_odd_key_ends_no_upload() {
    let mut l = Log::new("1");
    l.create("ann", "public_a", &entry("a", 1, 9));
    l.at_ms += UPLOAD_MS;
    let id = entry("a", 1, 9).id;
    // A name that reads as an id would stand for the image that has it.
    for key in ["public".to_owned(), format!("public_{id}")] {
        let decision = json!({"format": 1, "request": 1, "requester": "ben", "outcome": "granted",
            "type": "ninelives:image/delete@1", "key": key, "body": {}});
        let payload = decision.to_string();
        let read = Read {
            stream: DECISIONS,
            offset: 9,
            at_ms: l.at_ms,
            payload: payload.as_bytes(),
        };
        let odd = l.c.step(&l.settings, read);
        assert!(matches!(odd, Err(NotTaken::Unreadable(_))), "{key}");
    }
    l.ask("ann", "nothing", "x", json!({}));
    assert_eq!(l.state("public/a"), "refused");
}

/// The same bytes under another name, once nobody waits for the first upload.
#[test]
fn an_upload_that_was_given_up_leaves_its_bytes_to_another_name() {
    let mut l = Log::new("1");
    l.create("ann", "public_a", &entry("a", 1, 9));
    let b = entry("b", 1, 9);
    assert_eq!(l.create("ben", "public_b", &b)["word"], "has_name");
    l.at_ms += UPLOAD_MS;
    assert_eq!(l.create("ben", "public_b", &b)["outcome"], "written");
    assert!(!l.view.contains_key("image/public/a"));
    let kept = &l.view[&format!("entry/public/{}", b.id)];
    assert_eq!(read_entry(kept.to_string().as_bytes()).unwrap(), b);
    assert_eq!(l.finish("ben", "public_b", &b)["outcome"], "uploaded");
}

#[test]
fn a_key_is_one_images_and_no_other_namespaces() {
    use super::{key, key_of};
    assert_eq!(key_of("team/debian-13.1"), "team_debian-13.1");
    assert_eq!(key("team_debian-13.1"), Some(("team", "debian-13.1")));
    let id = entry("x", 1, 1).id;
    for bad in ["team.debian", "team", "_x", "team_", "te.am_x", "team_a_b"] {
        assert_eq!(key(bad), None, "{bad}");
    }
    assert_eq!(key(&key_of(&format!("team/{id}"))), None);
}
