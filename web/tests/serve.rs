//! One browser connection, with a log that plays back answers: files,
//! calls and their answers, and the limits on what a stranger can do.
#![deny(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use nl_web::call::{Address, BODY, Route, answer_key};
use nl_web::serve::{Gateway, Log, PER_CLIENT};
use nl_web::site::Site;
use serde_json::{Value, json};

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

#[derive(Default)]
struct Fake {
    published: Mutex<Vec<(String, Vec<u8>)>>,
    answers: Mutex<HashMap<String, Vec<u8>>>,
    /// Answers every call with this head, when set.
    echo: Option<Value>,
    refuse: bool,
    next: AtomicU64,
}

impl Log for Fake {
    fn publish(&self, program: &str, record: Vec<u8>) -> Result<(), String> {
        if self.refuse {
            return Err("refused".into());
        }
        self.published
            .lock()
            .unwrap()
            .push((program.to_owned(), record));
        Ok(())
    }
    fn answer(&self, key: &str, _until: Instant) -> Option<Vec<u8>> {
        if let Some(head) = &self.echo {
            return Some(framed(
                &json!({"outcome": "answered"}),
                &framed(head, b"done"),
            ));
        }
        self.answers.lock().unwrap().get(key).cloned()
    }
    fn principal(&self) -> &str {
        "p:web/edge-1"
    }
    fn id(&self) -> String {
        format!("c-{}", self.next.fetch_add(1, Ordering::Relaxed))
    }
    fn now_micros(&self) -> u64 {
        1_000_000
    }
}

fn framed(head: &Value, body: &[u8]) -> Vec<u8> {
    let head = head.to_string().into_bytes();
    let mut out = (head.len() as u32).to_be_bytes().to_vec();
    out.extend(head);
    out.extend(body);
    out
}

/// A connection: what the browser sends, and what it got.
struct Pipe {
    input: io::Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn address() -> Address {
    Address {
        host: "desk.example".into(),
        calls: vec![Route {
            path: "/api/".into(),
            to: "desk".into(),
            what: "receipts:desk/web@1".into(),
        }],
        headers: Vec::new(),
        by_s: 30,
        body: BODY,
        per_s: PER_CLIENT.0,
    }
}

fn site() -> Site {
    let mut header = vec![0u8; 512];
    header[..10].copy_from_slice(b"index.html");
    header[124..136].copy_from_slice(format!("{:011o}\0", 5).as_bytes());
    header[148..156].fill(b' ');
    header[156] = b'0';
    let sum: usize = header.iter().map(|&b| usize::from(b)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    header.extend_from_slice(b"front");
    header.resize(1024 + 1024, 0);
    Site::read(&header).expect("a site")
}

/// Sends `text` on one connection, and returns each reply's status and body.
fn exchange(gateway: &Gateway<'_, Fake>, text: &str) -> Vec<(u16, String)> {
    let mut pipe = Pipe {
        input: io::Cursor::new(text.as_bytes().to_vec()),
        output: Vec::new(),
    };
    gateway.serve(&mut pipe, CLIENT).expect("served");
    let out = String::from_utf8_lossy(&pipe.output).into_owned();
    let mut replies = Vec::new();
    let mut rest = out.as_str();
    while let Some((head, after)) = rest.split_once("\r\n\r\n") {
        let status = head[9..12].parse().unwrap();
        let length: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .unwrap()
            .parse()
            .unwrap();
        let length = if head.contains("HEAD-ONLY") {
            0
        } else {
            length.min(after.len())
        };
        replies.push((status, after[..length].to_owned()));
        rest = &after[length..];
    }
    replies
}

const HOST: &str = "Host: desk.example\r\n";

#[test]
fn a_call_is_published_and_its_answer_sent_back() {
    let fake = Fake::default();
    let key = answer_key("desk", "p:web/edge-1", "c-0");
    fake.answers.lock().unwrap().insert(
        key,
        framed(
            &json!({"outcome": "answered"}),
            &framed(
                &json!({"status": 200, "headers": [["content-type", "text/plain"]]}),
                b"total 7",
            ),
        ),
    );
    let gateway = Gateway::new(&fake);
    gateway.open(address(), Some(site()));
    let replies = exchange(
        &gateway,
        &format!(
            "POST /api/total HTTP/1.1\r\n{HOST}Cookie: s=1\r\nContent-Length: 2\r\n\r\nhi\
             GET / HTTP/1.1\r\n{HOST}Connection: close\r\n\r\n"
        ),
    );
    assert_eq!(replies, [(200, "total 7".into()), (200, "front".into())]);
    let published = fake.published.lock().unwrap();
    let [(program, record)] = &published[..] else {
        panic!("one call")
    };
    assert_eq!(program, "desk");
    assert!(record.ends_with(b"hi"));
    assert!(
        !String::from_utf8_lossy(record).contains("s=1"),
        "no cookie on the log"
    );
}

#[test]
fn what_a_program_never_answers_is_the_gateways_own() {
    // No answer by `by`, and a publish that didn't land.
    let fake = Fake::default();
    let gateway = Gateway::new(&fake);
    gateway.open(address(), None);
    let replies = exchange(&gateway, &format!("GET /api/x HTTP/1.1\r\n{HOST}\r\n"));
    assert_eq!(replies[0].0, 504);
    assert!(replies[0].1.contains("c-0"));
    let refusing = Fake {
        refuse: true,
        ..Fake::default()
    };
    let gateway = Gateway::new(&refusing);
    gateway.open(address(), None);
    let replies = exchange(&gateway, &format!("GET /api/x HTTP/1.1\r\n{HOST}\r\n"));
    assert_eq!(replies[0].0, 503);
    // Another host, and no site.
    let replies = exchange(&gateway, "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n");
    assert_eq!(replies[0].0, 421);
    let replies = exchange(&gateway, &format!("GET / HTTP/1.1\r\n{HOST}\r\n"));
    assert_eq!(replies[0].0, 404);
}

/// A request that two readers could read two ways ends the connection: what
/// follows it is never read as a request.
#[test]
fn a_smuggled_request_is_never_published() {
    let fake = Fake {
        echo: Some(json!({"status": 200})),
        ..Fake::default()
    };
    let gateway = Gateway::new(&fake);
    gateway.open(address(), None);
    let replies = exchange(
        &gateway,
        &format!(
            "POST /api/a HTTP/1.1\r\n{HOST}Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n\
             0\r\n\r\nPOST /api/b HTTP/1.1\r\n{HOST}\r\n\r\n"
        ),
    );
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].0, 411);
    assert!(fake.published.lock().unwrap().is_empty());
}

/// One client address gets a burst and a rate, so one stranger can't fill
/// the log; files cost the log nothing and aren't counted.
#[test]
fn one_client_can_only_call_so_often() {
    let fake = Fake {
        echo: Some(json!({"status": 200})),
        ..Fake::default()
    };
    let gateway = Gateway::new(&fake);
    gateway.open(address(), Some(site()));
    let burst = PER_CLIENT.1 as usize;
    let many: String = (0..burst + 5)
        .map(|_| format!("GET /api/x HTTP/1.1\r\n{HOST}\r\n"))
        .collect();
    let replies = exchange(&gateway, &many);
    let statuses: Vec<u16> = replies.iter().map(|r| r.0).collect();
    assert_eq!(
        statuses.iter().filter(|s| **s == 200).count(),
        burst,
        "{statuses:?}"
    );
    assert!(statuses[burst..].iter().all(|s| *s == 429), "{statuses:?}");
    assert_eq!(fake.published.lock().unwrap().len(), burst);
    let replies = exchange(&gateway, &format!("GET / HTTP/1.1\r\n{HOST}\r\n"));
    assert_eq!(replies[0].0, 200);
}

/// Each open address is its own: a host that isn't open is 421, a closed one
/// is too, and each takes the bodies its own limit allows.
#[test]
fn each_address_is_served_by_its_own_name() {
    let fake = Fake {
        echo: Some(json!({"status": 200})),
        ..Fake::default()
    };
    let gateway = Gateway::new(&fake);
    let status = |text: &str| exchange(&gateway, text)[0].0;
    let ask = |host: &str, body: usize| {
        format!(
            "POST /api/ HTTP/1.1\r\nhost: {host}\r\ncontent-length: {body}\r\n\r\n{}",
            "x".repeat(body)
        )
    };
    assert_eq!(status(&ask("desk.example", 0)), 421);
    gateway.open(address(), None);
    let small = Address {
        host: "notes.example".into(),
        body: 4,
        ..address()
    };
    gateway.open(small, None);
    assert_eq!(gateway.hosts(), ["desk.example", "notes.example"]);
    assert_eq!(status(&ask("desk.example", 10)), 200);
    assert_eq!(status(&ask("notes.example", 4)), 200);
    assert_eq!(status(&ask("notes.example", 10)), 413);
    assert_eq!(status(&ask("other.example", 0)), 421);
    gateway.close("desk.example");
    assert_eq!(status(&ask("desk.example", 0)), 421);
    let published = fake.published.lock().unwrap();
    assert_eq!(published.len(), 2);
}
