//! The library folded from recorded inputs: the invariants L1 to L6 of
//! library.md. Each signature here is the hash of the key and what it signs;
//! the state takes whatever check the program brings.

#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use nl_library::Entry;
use nl_library::entry::Id;
use nl_library::request::Offer;
use nl_library::state::{Changes, Publishers, Rejected, State, Verify, code};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const KEY: [u8; 32] = [7; 32];
/// 2026-12-25T00:00:00Z.
const DAY: u64 = 1_798_156_800 * 1_000_000;

struct Hashes;

impl Verify for Hashes {
    fn verify(&self, key: &[u8; 32], signed: &[u8], signature: &[u8; 64]) -> bool {
        sign(key, signed) == *signature
    }
}

fn sign(key: &[u8; 32], signed: &[u8]) -> [u8; 64] {
    let mut signature = [0; 64];
    let hash = Sha256::digest([key, signed].concat());
    signature[..32].copy_from_slice(&hash);
    signature
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn publishers() -> Publishers {
    BTreeMap::from([("getfelix".to_owned(), vec![[1; 32], KEY])])
}

/// The threshold alert, as `id` and `version`.
fn manifest(id: &str, version: &str) -> String {
    std::fs::read_to_string("entries/getfelix/threshold-alert.toml")
        .unwrap()
        .replace("\"getfelix/threshold-alert\"", &format!("{id:?}"))
        .replace("version = \"1.0.0\"", &format!("version = {version:?}"))
}

fn hash(manifest: &str) -> String {
    hex(&Sha256::digest(manifest))
}

fn listing(id: &str, version: &str) -> Value {
    let manifest = hash(&manifest(id, version));
    json!({"id": id, "version": version, "manifest": format!("sha256:{manifest}"), "state": "offered"})
}

fn index(number: u64, entries: &[Value]) -> Value {
    json!({
        "format": 1, "publisher": "getfelix", "number": number,
        "signed": "2026-12-25T00:00:00Z", "expires": "2027-01-25T00:00:00Z",
        "entries": entries,
    })
}

fn signed(body: &Value) -> Vec<u8> {
    let body = body.to_string();
    let signature = hex(&sign(&KEY, body.as_bytes()));
    format!("index ed25519:{signature}\n{body}").into_bytes()
}

/// A library, and the view its outputs make.
#[derive(Default)]
struct Library {
    state: State,
    view: BTreeMap<String, Value>,
}

impl Library {
    fn take(&mut self, record: &[u8], at: u64) -> Result<(), Rejected> {
        let result = self.state.step(record, at, &publishers(), &Hashes);
        self.wrote(result)
    }

    fn wrote(&mut self, result: Result<Changes, Rejected>) -> Result<(), Rejected> {
        let changes = match &result {
            Ok(changes) => changes,
            Err(rejected) => &rejected.changes,
        };
        self.view.extend(changes.iter().cloned());
        result.map(drop)
    }

    fn send(&mut self, manifest: &str) -> Result<(), Rejected> {
        self.take(format!("manifest\n{manifest}").as_bytes(), DAY)
    }

    fn keys(&self) -> Vec<&str> {
        self.view.keys().map(String::as_str).collect()
    }
}

const ALERT: &str = "getfelix/threshold-alert";
const INDEX: &str = "index/getfelix";

fn offering(versions: &[&str]) -> Library {
    let mut library = Library::default();
    for version in versions {
        library.send(&manifest(ALERT, version)).unwrap();
    }
    let entries: Vec<Value> = versions.iter().map(|v| listing(ALERT, v)).collect();
    library.take(&signed(&index(5, &entries)), DAY).unwrap();
    library
}

#[test]
fn an_index_offers_what_it_lists() {
    let mut library = Library::default();
    library.send(&manifest(ALERT, "1.0.0")).unwrap();
    // L1: a manifest alone offers nothing.
    assert!(library.view.is_empty());
    let library = offering(&["1.0.0", "1.10.0", "1.9.0"]);
    let versions = ["@1.0.0", "@1.10.0", "@1.9.0"].map(|v| format!("{ALERT}{v}"));
    let mut keys = vec![ALERT];
    keys.extend(versions.iter().map(String::as_str));
    keys.push(INDEX);
    assert_eq!(library.keys(), keys);
    assert_eq!(library.view[ALERT]["version"], "1.10.0");
    assert_eq!(library.view[ALERT]["since"], "2026-12-25T00:00:00Z");
    let shown = &library.view[INDEX];
    assert_eq!(
        (&shown["number"], &shown["refused"]),
        (&json!(5), &Value::Null)
    );
}

/// What a sync that stopped halfway left out is told, and shows once it comes.
#[test]
fn a_manifest_may_come_after_its_index() {
    let mut library = Library::default();
    let entries = [listing(ALERT, "1.0.0"), listing(ALERT, "2.0.0")];
    library.send(&manifest(ALERT, "1.0.0")).unwrap();
    library.take(&signed(&index(1, &entries)), DAY).unwrap();
    assert_eq!(library.view[ALERT]["version"], "1.0.0");
    assert_eq!(
        library.view[INDEX]["missing"],
        json!([format!("{ALERT}@2.0.0")])
    );
    library.send(&manifest(ALERT, "2.0.0")).unwrap();
    assert_eq!(library.view[ALERT]["version"], "2.0.0");
    assert_eq!(library.view[INDEX]["missing"], json!([]));
}

/// L2: only a listed key's signature counts, and only over exactly these bytes.
#[test]
fn an_index_nobody_listed_signed_changes_nothing() {
    let mut library = offering(&["1.0.0"]);
    let before = library.state.clone();
    let good = signed(&index(6, &[listing(ALERT, "1.0.0")]));
    let mut bad: Vec<Vec<u8>> = (0..good.len())
        .map(|n| {
            let mut bytes = good.clone();
            bytes[n] ^= 1;
            bytes
        })
        .collect();
    let mut other = index(6, &[]);
    other["publisher"] = json!("stranger");
    bad.push(signed(&other));
    bad.push(good[..good.len() - 1].to_vec());
    for record in bad {
        let rejected = library.take(&record, DAY).unwrap_err();
        assert!(rejected.changes.is_empty(), "{rejected:?}");
        assert!([code::UNSIGNED, code::UNKNOWN].contains(&rejected.code));
        assert_eq!(library.state, before);
    }
    library.take(&good, DAY).unwrap();
}

/// What a signed index may not do. The library stays as it was, and the view
/// says why the newest index was not taken.
#[test]
fn an_index_that_breaks_a_rule_is_refused_whole() {
    let one = || listing(ALERT, "1.0.0");
    let with = |change: &dyn Fn(&mut Value)| {
        let mut listed = one();
        change(&mut listed);
        index(6, &[listed])
    };
    let another = hash(&manifest(ALERT, "3.0.0"));
    let cases: Vec<(Value, &str)> = vec![
        (index(5, &[one()]), "not above 5"),
        (index(4, &[one()]), "not above 5"),
        (index(6, &[]), "leaves out getfelix/threshold-alert 1.0.0"),
        (index(6, &[one(), one()]), "listed twice"),
        (
            with(&|l| l["manifest"] = json!(format!("sha256:{another}"))),
            "already stands for",
        ),
        (
            with(&|l| l["id"] = json!("other/threshold-alert")),
            "not under getfelix",
        ),
        (with(&|l| l["state"] = json!("gone")), "why is missing"),
        (with(&|l| l["state"] = json!("blocked")), "why is missing"),
        (with(&|l| l["hidden"] = json!(true)), "hidden"),
        (
            with(&|l| {
                l["state"] = json!("blocked");
                l["why"] = json!("see https://example.com");
            }),
            "holds a link",
        ),
        // A manifest already here is another entry's.
        (
            index(
                6,
                &[one(), {
                    let mut two = listing(ALERT, "2.0.0");
                    two["manifest"] = one()["manifest"].clone();
                    two
                }],
            ),
            "not getfelix/threshold-alert 2.0.0",
        ),
        (
            {
                let mut old = index(6, &[one()]);
                old["expires"] = json!("2026-12-25T00:00:00Z");
                old
            },
            "expired",
        ),
        (
            {
                let mut newer = index(6, &[one()]);
                newer["format"] = json!(2);
                newer
            },
            "format",
        ),
    ];
    for (body, why) in cases {
        let mut library = offering(&["1.0.0"]);
        let entry = library.view[ALERT].clone();
        let rejected = library.take(&signed(&body), DAY).unwrap_err();
        assert_eq!(rejected.code, code::INDEX);
        assert!(rejected.why.contains(why), "{why}: {}", rejected.why);
        assert_eq!(library.view[ALERT], entry);
        let shown = &library.view[INDEX];
        assert_eq!(shown["number"], 5);
        assert!(shown["refused"].as_str().unwrap().contains(why), "{shown}");
        // The next good one clears it.
        library.take(&signed(&index(7, &[one()])), DAY).unwrap();
        assert_eq!(library.view[INDEX]["refused"], Value::Null);
    }
}

/// L5: a withdrawn entry stays, with why; the newest that can be started is
/// the one shown first.
#[test]
fn a_withdrawn_version_stays_and_says_why() {
    let mut library = offering(&["1.0.0", "2.0.0"]);
    let withdrawn = |version: &str| {
        let mut listed = listing(ALERT, version);
        listed["state"] = json!("blocked");
        listed["why"] = json!("It loses alerts");
        listed["replaced-by"] = json!("getfelix/other");
        listed
    };
    let later = DAY + 60_000_000;
    let entries = [listing(ALERT, "1.0.0"), withdrawn("2.0.0")];
    library.take(&signed(&index(6, &entries)), later).unwrap();
    assert_eq!(library.view[ALERT]["version"], "1.0.0");
    let blocked = &library.view[&format!("{ALERT}@2.0.0")];
    assert_eq!(blocked["state"], "blocked");
    assert_eq!(blocked["replaced-by"], "getfelix/other");
    // When it was first offered, not when it changed.
    assert_eq!(blocked["since"], "2026-12-25T00:00:00Z");
    let entries = [withdrawn("1.0.0"), withdrawn("2.0.0")];
    library.take(&signed(&index(7, &entries)), later).unwrap();
    assert_eq!(library.view[ALERT]["version"], "2.0.0");
    assert_eq!(library.view[ALERT]["why"], "It loses alerts");
}

#[test]
fn an_accepted_offer_takes_the_index_s_place() {
    let mut library = offering(&["1.0.0"]);
    let bytes = manifest("ours/desk", "1.0.0");
    library.send(&bytes).unwrap();
    let entry: Entry = nl_library::read(bytes.as_bytes()).unwrap();
    let offer = Offer {
        entry: entry.id.clone(),
        version: entry.version,
        manifest: hash(&bytes),
    };
    let wrote = library.state.offered(&offer, false, DAY, &publishers());
    library.wrote(wrote).unwrap();
    assert_eq!(library.view["ours/desk"]["state"], "offered");
    let known = library.state.manifest_of(&entry.id, entry.version);
    assert_eq!(known, Some(offer.manifest.as_str()));
    let wrote = library.state.offered(&offer, true, DAY, &publishers());
    library.wrote(wrote).unwrap();
    assert_eq!(library.view["ours/desk"]["state"], "withdrawn");
    // Another manifest for the version, and a name whose entries are signed.
    let other = Offer {
        manifest: "0".repeat(64),
        ..offer.clone()
    };
    let refused = library.state.offered(&other, false, DAY, &publishers());
    assert_eq!(refused.unwrap_err().code, code::OFFER);
    let theirs = Offer {
        entry: Id {
            publisher: "getfelix".to_owned(),
            name: "desk".to_owned(),
        },
        ..offer
    };
    let refused = library.state.offered(&theirs, false, DAY, &publishers());
    assert!(refused.unwrap_err().why.contains("index it signs"));
}

/// L6: nothing on the stream stops the program or changes what is offered.
#[test]
fn whatever_else_is_on_the_stream_is_passed_over() {
    let mut library = offering(&["1.0.0"]);
    let before = library.state.clone();
    for record in [
        &b""[..],
        b"\n",
        b"manifest",
        b"manifest\n",
        b"manifest\nformat = 1",
        b"manifest\n\xff\xfe",
        b"manifests\nformat = 1",
        b"index",
        b"index ed25519:",
        b"index ed25519:00\n{}",
        b"index ed25519:zz\n{\"publisher\": \"getfelix\"}",
        b"{\"publisher\": \"getfelix\"}",
    ] {
        assert!(library.take(record, DAY).is_err());
        assert_eq!(library.state, before);
    }
}

/// What is sent and never offered is let go, oldest first, and what is offered
/// is not.
#[test]
fn manifests_nothing_names_do_not_pile_up() {
    let mut library = offering(&["1.0.0"]);
    for n in 0..=nl_library::state::MAX_UNNAMED {
        library
            .send(&manifest("getfelix/other", &format!("1.0.{n}")))
            .unwrap();
    }
    let chunks = library.state.chunks();
    assert_eq!(chunks.len(), 1 + 1 + nl_library::state::MAX_UNNAMED);
    let entries = [listing(ALERT, "1.0.0"), listing("getfelix/other", "1.0.0")];
    library.take(&signed(&index(6, &entries)), DAY).unwrap();
    let missing = &library.view[INDEX]["missing"];
    assert_eq!(*missing, json!(["getfelix/other@1.0.0"]));
}

#[test]
fn a_restored_library_goes_on_as_the_one_it_was() {
    let mut library = offering(&["1.0.0", "2.0.0"]);
    let mut blocked = listing(ALERT, "2.0.0");
    blocked["state"] = json!("withdrawn");
    blocked["why"] = json!("Superseded");
    let entries = [listing(ALERT, "1.0.0"), blocked, listing(ALERT, "3.0.0")];
    library.take(&signed(&index(6, &entries)), DAY + 1).unwrap();
    library
        .take(&signed(&index(6, &entries)), DAY + 2)
        .unwrap_err();
    let restored = State::restored(&library.state.chunks()).unwrap();
    assert_eq!(restored, library.state);
    assert_eq!(
        State::restored(&State::default().chunks()),
        Ok(State::default())
    );
    assert!(State::restored(&[]).is_err());
    let mut chunks = library.state.chunks();
    chunks[1].truncate(40);
    assert!(State::restored(&chunks).is_err());
}

/// The entries that come with NineLives are offered at the first record, and
/// once: what is written again would be read as news.
#[test]
fn shipped_entries_are_offered_once_for_each_set() {
    let mut library = Library::default();
    let first = [manifest(ALERT, "1.0.0")];
    let ship = |library: &mut Library, all: &[String], at: u64| {
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        let changes = library.state.ship(&all, at);
        let wrote = changes.len();
        library.wrote(Ok(changes)).unwrap();
        wrote
    };
    assert_eq!(ship(&mut library, &first, DAY), 2);
    assert_eq!(library.keys(), [ALERT, "getfelix/threshold-alert@1.0.0"]);
    let shown = &library.view[ALERT];
    assert_eq!(shown["state"], "offered");
    // A client starts it from the manifest, which is the one that was checked.
    assert_eq!(shown["manifest"]["sha256"], json!(hash(&first[0])));
    assert_eq!(shown["manifest"]["text"], json!(first[0]));
    assert_eq!(ship(&mut library, &first, DAY + 1), 0);
    // Also after a restart from a snapshot.
    library.state = State::restored(&library.state.chunks()).unwrap();
    assert_eq!(ship(&mut library, &first, DAY + 2), 0);

    // The next image has a new version, and changed the old one by mistake.
    let changed = first[0].replace("licence = \"MIT\"", "licence = \"BSD-3-Clause\"");
    assert_ne!(changed, first[0]);
    let next = [changed, manifest(ALERT, "1.1.0")];
    assert_eq!(ship(&mut library, &next, DAY + 3), 3);
    assert_eq!(library.view[ALERT]["version"], "1.1.0");
    let old = &library.view["getfelix/threshold-alert@1.0.0"];
    assert_eq!(old["licence"], "MIT");
    assert_eq!(old["since"], "2026-12-25T00:00:00Z");
    // Back on the image before, nothing leaves.
    assert_eq!(ship(&mut library, &first, DAY + 4), 0);
    assert_eq!(library.view[ALERT]["version"], "1.1.0");
}

#[test]
fn a_signed_index_has_the_last_word_over_what_is_shipped() {
    let mut library = Library::default();
    let old = manifest(ALERT, "1.0.0");
    let changes = library.state.ship(&[&old], DAY);
    library.wrote(Ok(changes)).unwrap();
    // It lists what was offered, as after any index of its own.
    let refused = library.take(&signed(&index(1, &[listing(ALERT, "1.1.0")])), DAY);
    assert!(refused.unwrap_err().why.contains("leaves out"));
    let mut blocked = listing(ALERT, "1.0.0");
    blocked["state"] = json!("blocked");
    blocked["why"] = json!("It loses alerts.");
    library.take(&signed(&index(2, &[blocked])), DAY).unwrap();
    assert_eq!(library.view[ALERT]["state"], "blocked");
    let new = manifest(ALERT, "1.2.0");
    assert!(library.state.ship(&[&old, &new], DAY).is_empty());
}

/// What admission writes for a granted request, of type `library/<ask>@1`.
fn decision(ask: &str, id: &str, version: &str) -> Value {
    let manifest = hash(&manifest(id, version));
    json!({
        "format": 1, "request": 9, "id": "library/x", "requester": "p:ann", "reads": 14,
        "outcome": "granted", "type": format!("ninelives:library/{ask}@1"),
        "key": id.replace('/', "_"),
        "body": {"version": version, "manifest": format!("sha256:{manifest}")},
    })
}

#[test]
fn an_accepted_offer_is_read_from_admissions_output() {
    let id = "acme/oven-alert";
    let mut library = Library::default();
    library.send(&manifest(id, "1.0.0")).unwrap();
    let decide = |library: &mut Library, decision: &Value| {
        let decision = decision.to_string();
        let result = library
            .state
            .decided(decision.as_bytes(), DAY, &publishers());
        library.wrote(result)
    };
    // Requests about anything else, and refused ones, are none of its business.
    let mut refused = decision("offer", id, "1.0.0");
    refused["outcome"] = json!("rejected");
    let other = json!({"format": 1, "outcome": "granted", "type": "ninelives:vm/create@1"});
    for passed in [refused, other, json!({"outcome": "accepted", "spec": {}})] {
        decide(&mut library, &passed).unwrap();
        assert!(library.view.is_empty(), "{passed}");
    }
    decide(&mut library, &decision("offer", id, "1.0.0")).unwrap();
    assert_eq!(library.view[id]["state"], "offered");
    decide(&mut library, &decision("withdraw", id, "1.0.0")).unwrap();
    assert_eq!(library.view[id]["state"], "withdrawn");

    // What admission should have refused is refused here as well.
    let code_of = |library: &mut Library, decision: &Value| {
        let before = library.state.clone();
        let code = decide(library, decision).unwrap_err().code;
        assert_eq!(library.state, before);
        code
    };
    let never = decision("withdraw", "acme/other", "1.0.0");
    assert_eq!(code_of(&mut library, &never), code::OFFER);
    let theirs = decision("offer", ALERT, "1.0.0");
    assert_eq!(code_of(&mut library, &theirs), code::OFFER);
    let mut newer = decision("offer", id, "1.0.0");
    newer["format"] = json!(2);
    assert_eq!(code_of(&mut library, &newer), code::DECISION);
    let read = library.state.decided(b"{", DAY, &publishers());
    assert_eq!(read.unwrap_err().code, code::DECISION);
}

#[test]
fn what_the_view_says_reads_back() {
    use nl_library::view::{self, State as Is};
    let mut library = offering(&["1.0.0"]);
    let value = library.view["getfelix/threshold-alert"].clone();
    let shown = view::read(value.to_string().as_bytes()).unwrap();
    let text = manifest("getfelix/threshold-alert", "1.0.0");
    assert_eq!(shown.manifest, hash(&text));
    assert_eq!(
        shown.entry,
        nl_library::manifest::read(text.as_bytes()).unwrap()
    );
    assert_eq!(shown.state, Is::Offered);
    assert_eq!(shown.since, "2026-12-25T00:00:00Z");

    let mut gone = listing("getfelix/threshold-alert", "1.0.0");
    gone["state"] = json!("withdrawn");
    gone["why"] = json!("It loses alerts");
    gone["replaced-by"] = json!("getfelix/better");
    library.take(&signed(&index(9, &[gone])), DAY).unwrap();
    let value = library.view["getfelix/threshold-alert"].clone();
    let shown = view::read(value.to_string().as_bytes()).unwrap();
    let state = Is::Withdrawn {
        why: "It loses alerts".to_owned(),
        instead: Some("getfelix/better".to_owned()),
    };
    assert_eq!(shown.state, state);

    // What was changed on the way, or is of another time, is not started from.
    let refused = |change: &dyn Fn(&mut Value), why: &str| {
        let mut value = value.clone();
        change(&mut value);
        let said = view::read(value.to_string().as_bytes()).unwrap_err();
        assert!(said.contains(why), "{said}");
    };
    refused(&|v| v["format"] = json!(2), "of a format");
    refused(&|v| v["state"] = json!("paused"), "a state");
    refused(
        &|v| v["id"] = json!("acme/alert"),
        "getfelix/threshold-alert 1.0.0's",
    );
    refused(
        &|v| v["version"] = json!("1.0.1"),
        "getfelix/threshold-alert 1.0.0's",
    );
    refused(
        &|v| v["manifest"]["text"] = json!(text.replace("MIT", "MIR")),
        "the hash",
    );
    refused(
        &|v| {
            v["manifest"] = json!({"sha256": hash("format = 9"), "text": "format = 9"});
        },
        "its manifest: ",
    );
    refused(
        &|v| drop(v.as_object_mut().unwrap().remove("manifest")),
        "without",
    );
    assert!(view::read(b"{").is_err());
}
