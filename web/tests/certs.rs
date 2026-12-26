//! An order against an authority that goes wrong in every way it may, what is
//! checked of a certificate, and what is kept. The way it goes right is in
//! `pebble.rs`, against a real one.
#![deny(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use nl_web::certs::Error;
use nl_web::certs::authority::Answer;
use nl_web::certs::chain;
use nl_web::certs::dns;
use nl_web::certs::kept::{Certificate, Kept};
use nl_web::certs::key::Key;
use nl_web::certs::order::{Choice, Proof, World, obtain, obtain_by};
use serde_json::{Value, json};

const HOST: &str = "desk.nl.example";
const TOKEN: &str = "0123456789abcdefTOKEN_-";
/// While the certificate in `data/chain.pem` is valid.
const NOW: u64 = 1_798_400_000;

/// From Pebble. Its key was thrown away.
const CHAIN: &[u8] = include_bytes!("data/chain.pem");

/// An authority that plays back what a test wrote down.
#[derive(Default)]
struct Fake {
    answers: VecDeque<(&'static str, Answer)>,
    /// Each request: its path, and what it said.
    asked: Vec<(String, Value)>,
    published: Vec<String>,
    live: Vec<String>,
    /// DNS-01's records: each one set, and those still there.
    records: Vec<(String, String)>,
    live_records: Vec<String>,
    waited: u64,
}

fn answer(status: u16, body: Value) -> Answer {
    Answer {
        status,
        nonce: Some("nonce".into()),
        location: None,
        retry_after: None,
        body: body.to_string().into_bytes(),
    }
}

fn at(location: &str, answer: Answer) -> Answer {
    let location = Some(format!("https://ca.example{location}"));
    Answer { location, ..answer }
}

fn problem(status: u16, kind: &str) -> Answer {
    let kind = format!("urn:ietf:params:acme:error:{kind}");
    answer(status, json!({"type": kind, "detail": "because\nof this"}))
}

impl World for Fake {
    fn send(&mut self, method: &str, url: &str, body: Option<&str>) -> Result<Answer, Error> {
        let path = url.strip_prefix("https://ca.example").expect("its host");
        if method == "HEAD" {
            return Ok(answer(200, Value::Null));
        }
        self.asked
            .push((path.to_owned(), body.map_or(Value::Null, said)));
        let (wanted, answer) = self.answers.pop_front().expect(path);
        assert_eq!(path, wanted);
        Ok(answer)
    }
    fn publish(&mut self, token: &str, answer: &str) -> Result<(), Error> {
        self.published.push(answer.to_owned());
        self.live.push(token.to_owned());
        Ok(())
    }
    fn withdraw(&mut self, token: &str) {
        self.live.retain(|t| t != token);
    }
    fn publish_record(&mut self, name: &str, value: &str) -> Result<(), Error> {
        self.records.push((name.to_owned(), value.to_owned()));
        self.live_records.push(name.to_owned());
        Ok(())
    }
    fn withdraw_record(&mut self, name: &str) {
        self.live_records.retain(|n| n != name);
    }
    fn wait(&mut self, time: Duration) {
        self.waited += time.as_secs();
    }
    fn now(&self) -> u64 {
        NOW
    }
}

/// The payload of a signed request, or null for one that only asks.
fn said(body: &str) -> Value {
    let body: Value = serde_json::from_str(body).expect("JSON");
    let text = body["payload"].as_str().expect("a payload");
    let standard = text.replace('-', "+").replace('_', "/");
    let padded = format!("{standard}{}", "=".repeat((4 - text.len() % 4) % 4));
    let pem = format!("-----BEGIN CERTIFICATE-----{padded}-----END CERTIFICATE-----");
    match text {
        "" => Value::Null,
        _ => {
            serde_json::from_slice(&chain::read(pem.as_bytes()).expect("base64")[0]).expect("JSON")
        }
    }
}

fn directory() -> Answer {
    let url = |path: &str| format!("https://ca.example/{path}");
    answer(
        200,
        json!({"newNonce": url("nonce"), "newAccount": url("account"), "newOrder": url("order"),
               "meta": {"termsOfService": "https://ca.example/terms-2"}}),
    )
}

fn order(status: &str) -> Value {
    json!({"status": status, "authorizations": ["https://ca.example/authz"],
           "finalize": "https://ca.example/finalize", "certificate": "https://ca.example/cert"})
}

fn question(status: &str) -> Value {
    json!({"status": status, "identifier": {"type": "dns", "value": HOST},
           "challenges": [{"type": "dns-01", "url": "https://ca.example/no", "token": TOKEN},
                          {"type": "http-01", "url": "https://ca.example/chall", "token": TOKEN}]})
}

/// Everything up to the question.
fn begun() -> Vec<(&'static str, Answer)> {
    vec![
        ("/dir", directory()),
        (
            "/account",
            at("/account/7", answer(201, json!({"status": "valid"}))),
        ),
        ("/order", at("/order/9", answer(201, order("pending")))),
    ]
}

fn run(steps: Vec<(&'static str, Answer)>) -> (Error, Fake) {
    let mut fake = Fake {
        answers: steps.into(),
        ..Fake::default()
    };
    let choice = Choice {
        directory: "https://ca.example/dir".into(),
        terms: Some("https://ca.example/terms-2".into()),
    };
    let (account, key) = (Key::make().expect("a key"), Key::make().expect("a key"));
    let result = obtain(&mut fake, &choice, &account, HOST, &key);
    assert_eq!(fake.answers.len(), 0, "every answer was asked for");
    assert!(fake.live.is_empty(), "no token stays");
    (result.expect_err("no certificate"), fake)
}

fn with(more: Vec<(&'static str, Answer)>) -> (Error, Fake) {
    run(begun().into_iter().chain(more).collect())
}

/// All the way to a certificate that was made for another key.
#[test]
fn it_asks_in_order_and_checks_what_it_gets() {
    let mut certificate = answer(200, Value::Null);
    certificate.body = CHAIN.to_vec();
    let mut busy = answer(200, order("processing"));
    busy.retry_after = Some(7);
    let (error, fake) = with(vec![
        ("/authz", answer(200, question("pending"))),
        ("/chall", answer(200, json!({"status": "processing"}))),
        ("/authz", answer(200, question("pending"))),
        ("/authz", answer(200, question("valid"))),
        ("/order/9", answer(200, order("ready"))),
        ("/finalize", busy),
        ("/order/9", answer(200, order("processing"))),
        ("/order/9", answer(200, order("valid"))),
        ("/cert", certificate),
    ]);
    assert_eq!(error, Error::Certificate("it is for another key"));
    let said = |path: &str| {
        let found = fake.asked.iter().find(|(p, _)| p == path);
        found.expect(path).1.clone()
    };
    assert_eq!(said("/account"), json!({"termsOfServiceAgreed": true}));
    let one = json!({"identifiers": [{"type": "dns", "value": HOST}]});
    assert_eq!(said("/order"), one);
    assert_eq!(said("/authz"), Value::Null);
    assert_eq!(said("/chall"), json!({}));
    assert!(said("/finalize")["csr"].as_str().expect("a request").len() > 200);
    assert!(fake.published[0].starts_with(&format!("{TOKEN}.")));
    // 2 s after each question, and what it asked for.
    assert_eq!(fake.waited, 2 + 2 + 7 + 2);
}

/// DNS-01, for a host the internet can't reach: the record holds the
/// SHA-256 of the answer, the record's challenge is the one answered, and
/// the record is taken back.
#[test]
fn a_name_can_be_shown_by_a_dns_record() {
    let mut fake = Fake {
        answers: begun()
            .into_iter()
            .chain([
                ("/authz", answer(200, question("pending"))),
                ("/no", answer(200, json!({"status": "processing"}))),
                ("/authz", answer(200, question("valid"))),
                ("/order/9", answer(200, order("invalid"))),
            ])
            .collect(),
        ..Fake::default()
    };
    let choice = Choice {
        directory: "https://ca.example/dir".into(),
        terms: Some("https://ca.example/terms-2".into()),
    };
    let (account, key) = (Key::make().expect("a key"), Key::make().expect("a key"));
    let result = obtain_by(&mut fake, &choice, &account, HOST, &key, Proof::Record);
    assert!(matches!(result, Err(Error::Refused { .. })), "{result:?}");
    assert_eq!(fake.answers.len(), 0, "every answer was asked for");
    let value = dns::value(&account.authorization(TOKEN));
    assert_eq!(
        fake.records,
        [(format!("_acme-challenge.{HOST}"), value.clone())]
    );
    assert_eq!(value.len(), 43);
    assert!(fake.live_records.is_empty(), "no record stays");
    assert!(fake.published.is_empty(), "nothing on port 80");

    // A machine that sets no records has no DNS-01, and an authority that
    // offers no DNS-01 can't be shown one.
    struct Plain(Fake);
    impl World for Plain {
        fn send(&mut self, m: &str, u: &str, b: Option<&str>) -> Result<Answer, Error> {
            self.0.send(m, u, b)
        }
        fn publish(&mut self, t: &str, a: &str) -> Result<(), Error> {
            self.0.publish(t, a)
        }
        fn withdraw(&mut self, t: &str) {
            self.0.withdraw(t);
        }
        fn wait(&mut self, time: Duration) {
            self.0.wait(time);
        }
        fn now(&self) -> u64 {
            NOW
        }
    }
    let mut plain = Plain(Fake {
        answers: begun()
            .into_iter()
            .chain([("/authz", answer(200, question("pending")))])
            .collect(),
        ..Fake::default()
    });
    let refused = obtain_by(&mut plain, &choice, &account, HOST, &key, Proof::Record);
    assert_eq!(
        refused,
        Err(Error::Machine("this machine sets no DNS records".into()))
    );
    let mut only_files = question("pending");
    only_files["challenges"] =
        json!([{"type": "http-01", "url": "https://ca.example/chall", "token": TOKEN}]);
    let mut fake = Fake {
        answers: begun()
            .into_iter()
            .chain([("/authz", answer(200, only_files))])
            .collect(),
        ..Fake::default()
    };
    let refused = obtain_by(&mut fake, &choice, &account, HOST, &key, Proof::Record);
    assert_eq!(
        refused,
        Err(Error::Answer("this name can't be shown by a DNS record"))
    );
}

#[test]
fn terms_that_nobody_agreed_to_stop_it() {
    let mut other = directory();
    let text = String::from_utf8(other.body)
        .expect("text")
        .replace("terms-2", "terms-3");
    other.body = text.into_bytes();
    let (error, _) = run(vec![("/dir", other)]);
    assert_eq!(error, Error::Terms("https://ca.example/terms-3".into()));
}

#[test]
fn the_reason_of_a_refusal_is_passed_on() {
    let refused = |kind: &str| Error::Refused {
        kind: kind.into(),
        detail: "because of this".into(),
    };
    let mut failed = question("invalid");
    failed["challenges"][1]["error"] = json!({
        "type": "urn:ietf:params:acme:error:dns", "detail": "because\nof this"});
    let (error, fake) = with(vec![
        ("/authz", answer(200, question("pending"))),
        ("/chall", answer(200, json!({}))),
        ("/authz", answer(200, failed)),
    ]);
    assert_eq!(error, refused("dns"));
    assert_eq!(fake.published.len(), 1);

    let (error, _) = with(vec![("/authz", problem(403, "unauthorized"))]);
    assert_eq!(error, refused("unauthorized"));
    let (error, _) = with(vec![
        ("/authz", answer(200, question("valid"))),
        ("/order/9", answer(200, order("invalid"))),
    ]);
    assert!(matches!(error, Error::Refused { .. }), "{error:?}");
}

#[test]
fn an_authority_that_is_busy_is_asked_later() {
    let mut busy = problem(429, "rateLimited");
    busy.retry_after = Some(86_400);
    let (error, _) = with(vec![("/authz", busy)]);
    assert_eq!(error, Error::Later(Some(86_400)));
    let (error, _) = run(vec![("/dir", problem(503, "x"))]);
    assert_eq!(error, Error::Later(None));
    let (error, _) = with(vec![("/authz", problem(500, "serverInternal"))]);
    assert!(matches!(error, Error::Unreachable(_)), "{error:?}");

    // It would have this machine wait for a day in the middle of an order.
    let mut slow = answer(200, question("pending"));
    slow.retry_after = Some(86_400);
    let (error, fake) = with(vec![
        ("/authz", answer(200, question("pending"))),
        ("/chall", slow),
    ]);
    assert_eq!(error, Error::Later(Some(86_400)));
    assert_eq!(fake.waited, 0);

    // Or go on asking for ever.
    let mut steps = vec![
        ("/authz", answer(200, question("pending"))),
        ("/chall", answer(200, json!({}))),
    ];
    steps.extend((0..150).map(|_| ("/authz", answer(200, question("pending")))));
    let (error, fake) = with(steps);
    assert_eq!((error, fake.waited), (Error::Later(None), 300));
}

#[test]
fn an_old_nonce_is_replaced_a_few_times() {
    let old = || ("/authz", problem(400, "badNonce"));
    let (error, _) = with(vec![
        old(),
        old(),
        old(),
        old(),
        ("/authz", problem(400, "malformed")),
    ]);
    assert!(matches!(error, Error::Refused { kind, .. } if kind == "malformed"));
    let (error, _) = with(vec![old(), old(), old(), old(), old()]);
    assert!(matches!(error, Error::Refused { kind, .. } if kind == "badNonce"));
}

/// What an authority says goes into a path, a record and a file's name.
#[test]
fn an_answer_that_makes_no_sense_ends_it() {
    let asks = |change: &dyn Fn(&mut Value)| {
        let mut value = question("pending");
        change(&mut value);
        let (error, fake) = with(vec![("/authz", answer(200, value))]);
        assert!(fake.published.is_empty());
        assert!(matches!(error, Error::Answer(_)), "{error:?}");
    };
    asks(&|q| q["identifier"]["value"] = json!("other.example"));
    asks(&|q| q["challenges"] = json!([]));
    for token in [
        "",
        "short",
        "../../../../etc/passwd",
        "0123456789abcdef\r\nx",
        &"a".repeat(300),
    ] {
        asks(&|q| q["challenges"][1]["token"] = json!(token));
    }
    let (error, _) = run(vec![("/dir", answer(200, json!([])))]);
    assert_eq!(error, Error::Answer("newNonce"));
}

#[test]
fn a_certificate_is_checked_before_it_is_used() {
    let good = chain::read(CHAIN).expect("a chain");
    let spki = ninelives_join::der::parse(&good[0])
        .expect("DER")
        .spki
        .to_vec();
    let check = |chain: &[Vec<u8>], host, spki: &[u8], now| {
        chain::check(chain, host, spki, now).map_err(|e| e.to_string())
    };
    let facts = check(&good, HOST, &spki, NOW).expect("it is good");
    assert!(facts.not_before < NOW && NOW < facts.not_after);
    for (chain, host, spki, now, why) in [
        (&good[..], "nl.example", &spki[..], NOW, "another name"),
        (&good, "desk.nl.example.org", &spki, NOW, "another name"),
        (&good, HOST, &spki[1..], NOW, "another key"),
        (&good, HOST, &spki, facts.not_before - 1, "isn't valid yet"),
        (&good, HOST, &spki, facts.not_after, "no longer valid"),
        (&[], HOST, &spki, NOW, "there is none"),
        (&[good[0].clone(), good[0].clone()], HOST, &spki, NOW, "gap"),
        (
            &[good[0].clone(), vec![0x30, 0]],
            HOST,
            &spki,
            NOW,
            "can't be read",
        ),
        (&good[1..], HOST, &spki, NOW, "another key"),
    ] {
        let said = check(chain, host, spki, now).expect_err(why);
        assert!(said.contains(why), "{said}: {why}");
    }
}

#[test]
fn files_are_private_whole_and_only_for_host_names() {
    let at = std::env::temp_dir().join(format!("nl-web-kept-{}", std::process::id()));
    std::fs::create_dir_all(&at).expect("a directory");
    let kept = Kept::at(&at);
    let mode = |name: &str| {
        let file = std::fs::metadata(at.join(name)).expect(name);
        file.permissions().mode() & 0o777
    };

    let one = kept.account("https://ca.example/dir").expect("a key");
    let again = kept.account("https://ca.example/dir").expect("a key");
    let other = kept.account("https://other.example/dir").expect("a key");
    assert_eq!(one.spki(), again.spki());
    assert_ne!(one.spki(), other.spki());
    for file in std::fs::read_dir(&at).expect("a directory") {
        let name = file.expect("a file").file_name();
        assert_eq!(mode(name.to_str().expect("text")), 0o600);
    }

    assert!(kept.get(HOST, NOW).expect("nothing wrong").is_none());
    let put = || Certificate {
        chain: chain::read(CHAIN).expect("a chain"),
        key: Key::make().expect("a key"),
    };
    // Left by a crash in the middle.
    std::fs::write(at.join(format!(".{HOST}.pem.new")), "half").expect("a file");
    kept.put(HOST, &put()).expect("kept");
    assert_eq!(
        mode(&format!("{HOST}.pem")) & 0o637,
        0o600,
        "its group reads"
    );
    assert!(!at.join(format!(".{HOST}.pem.new")).exists());
    // It reads back, and is found to be for another key than its own.
    let error = kept.get(HOST, NOW).expect_err("another key");
    assert_eq!(error, Error::Certificate("it is for another key"));

    std::fs::write(at.join(format!("{HOST}.pem")), "").expect("a file");
    assert!(kept.get(HOST, NOW).is_err());
    kept.remove(HOST).expect("removed");
    kept.remove(HOST).expect("nothing to remove");
    for bad in ["../x.example", "/etc/passwd", "", "a/b.example"] {
        assert!(kept.put(bad, &put()).is_err(), "{bad}");
        assert!(kept.get(bad, NOW).is_err(), "{bad}");
    }
    // The longest name there is has a file, and the one beside it, too.
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.{}", "a".repeat(54));
    kept.put(&long, &put()).expect("kept");
    let longer = format!("{long}a");
    assert!(matches!(kept.put(&longer, &put()), Err(Error::Machine(e)) if e.contains("no host")));
    std::fs::remove_dir_all(&at).expect("cleaned up");
}
