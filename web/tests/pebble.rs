//! Certificates from Pebble, the test authority that Let's Encrypt makes:
//! `scripts/web_certs_test.sh` starts one and runs this. Without
//! `NL_PEBBLE` (its directory's address) there is nothing to do, and with
//! `NL_PEBBLE_REQUIRED` that is a failure.
#![deny(unsafe_code)]
#![allow(clippy::expect_used, clippy::panic, clippy::print_stderr)]

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nl_web::certs::Error;
use nl_web::certs::authority::{Answer, Authority};
use nl_web::certs::chain;
use nl_web::certs::kept::{Certificate, Kept};
use nl_web::certs::key::Key;
use nl_web::certs::order::{Choice, World, obtain};
use nl_web::certs::port80;

type Tokens = Arc<Mutex<HashMap<String, String>>>;

struct Machine {
    authority: Authority,
    tokens: Tokens,
    /// Makes the answers wrong.
    broken: bool,
}

impl World for Machine {
    fn send(&mut self, method: &str, url: &str, body: Option<&str>) -> Result<Answer, Error> {
        self.authority.send(method, url, body)
    }
    fn publish(&mut self, token: &str, answer: &str) -> Result<(), Error> {
        let answer = if self.broken { "wrong" } else { answer };
        let mut tokens = self.tokens.lock().expect("a lock");
        tokens.insert(token.to_owned(), answer.to_owned());
        Ok(())
    }
    fn withdraw(&mut self, token: &str) {
        self.tokens.lock().expect("a lock").remove(token);
    }
    fn wait(&mut self, time: Duration) {
        std::thread::sleep(time);
    }
    fn now(&self) -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        now.expect("after 1970").as_secs()
    }
}

/// Port 80, where Pebble is told to look for it.
fn serve(tokens: Tokens) {
    let port = TcpListener::bind("0.0.0.0:5002").expect("port 5002");
    std::thread::spawn(move || {
        for connection in port.incoming() {
            let mut connection = connection.expect("a connection");
            let mut head = [0; 4096];
            let n = connection.read(&mut head).expect("a request");
            let head = String::from_utf8_lossy(head.get(..n).unwrap_or_default()).into_owned();
            let target = head.split(' ').nth(1).unwrap_or_default();
            let host = head.lines().find_map(|l| l.strip_prefix("Host: "));
            // The test authority names its odd port, which isn't 80.
            let open = |host: &str| host.ends_with(".nl.example");
            let token = |token: &str| tokens.lock().expect("a lock").get(token).cloned();
            let (status, body) = match port80::answer(host, target, open, token) {
                port80::Answer::Challenge(answer) => (200, answer),
                _ => (404, String::new()),
            };
            let length = body.len();
            let _ = write!(
                connection,
                "HTTP/1.1 {status} x\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
            );
        }
    });
}

#[test]
fn a_certificate_is_made_and_made_again() {
    let Ok(directory) = std::env::var("NL_PEBBLE") else {
        assert!(std::env::var("NL_PEBBLE_REQUIRED").is_err(), "no Pebble");
        eprintln!("NL_PEBBLE is not set: nothing tested");
        return;
    };
    let root = std::env::var("NL_PEBBLE_ROOT").expect("NL_PEBBLE_ROOT");
    let root = chain::read(&std::fs::read(root).expect("the root")).expect("PEM");
    let tokens = Tokens::default();
    serve(tokens.clone());
    let mut machine = Machine {
        authority: Authority::new(&directory, &root).expect("an authority"),
        tokens: tokens.clone(),
        broken: false,
    };
    let at = std::env::temp_dir().join(format!("nl-web-certs-{}", std::process::id()));
    std::fs::create_dir_all(&at).expect("a directory");
    let kept = Kept::at(&at);
    let account = kept.account(&directory).expect("an account's key");
    let host = "desk.nl.example";

    // Nobody agreed to its terms: nothing is asked of it.
    let mut choice = Choice {
        directory: directory.clone(),
        terms: None,
    };
    let key = Key::make().expect("a key");
    let refused = obtain(&mut machine, &choice, &account, host, &key);
    let Err(Error::Terms(terms)) = refused else {
        panic!("{refused:?}");
    };
    choice.terms = Some(terms);

    // Twice, as a renewal is: with a new key, and the same account.
    let mut serials = Vec::new();
    for _ in 0..2 {
        let key = Key::make().expect("a key");
        let chain = obtain(&mut machine, &choice, &account, host, &key).expect("a certificate");
        assert!(chain.len() >= 2, "the authority's own is with it");
        kept.put(host, &Certificate { chain, key }).expect("kept");
        let now = machine.now();
        let (read, facts) = kept.get(host, now).expect("read").expect("there");
        assert!(facts.not_after > now);
        serials.push(read.chain);
        let same = kept.account(&directory).expect("the account's key");
        assert_eq!(same.spki(), account.spki());
    }
    assert_ne!(serials.first(), serials.last());
    assert!(tokens.lock().expect("a lock").is_empty(), "taken back");

    // The authority says why, and it is passed on.
    machine.broken = true;
    let key = Key::make().expect("a key");
    let failed = obtain(&mut machine, &choice, &account, "other.nl.example", &key);
    let Err(Error::Refused { kind, detail }) = failed else {
        panic!("{failed:?}");
    };
    assert_eq!(kind, "unauthorized", "{detail}");
    assert!(tokens.lock().expect("a lock").is_empty(), "taken back");
    std::fs::remove_dir_all(&at).expect("cleaned up");
}
