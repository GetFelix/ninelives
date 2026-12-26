#![allow(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use crate::book::{Begun, Books};
use crate::cert::{Root, Signer};
use crate::name::Name;
use crate::request::{Checked, Does, Request};
use crate::target::{Target, Targets};

mod ask;
mod book;
mod certs;
mod machine;
mod model;
mod request;
mod says;
mod sealed;
mod target;

/// 2026-12-25, in seconds.
const NOW: u64 = 1_798_156_800;
const HOUR: u64 = 3600;
const BOX: &str = "10.0.0.5:3260";

fn name(text: &str) -> Name {
    Name::parse(text).unwrap()
}

fn nas() -> Name {
    name("home/default/nas-login")
}

fn iscsi(at: &str) -> Target {
    Target::Iscsi(at.parse().unwrap())
}

fn targets(all: &[Target]) -> Targets {
    Targets::new(all.to_vec()).unwrap()
}

/// The three roots there are here, each with an intermediate.
struct Cluster {
    people: certs::Ca,
    credentials: certs::Ca,
    machines: certs::Ca,
}

impl Cluster {
    fn new() -> Cluster {
        Cluster {
            people: certs::Ca::new("People"),
            credentials: certs::Ca::new("Credentials"),
            machines: certs::Ca::new("Machines"),
        }
    }

    fn person(&self, principal: &str) -> Signer {
        let uri = format!("felix:principal:{principal}");
        self.people
            .signer(&certs::Leaf::uri(&uri, NOW - HOUR, NOW + 11 * HOUR))
    }

    fn core(&self, node: &str) -> Signer {
        self.credentials
            .signer(&certs::Leaf::dns(node, NOW - HOUR, NOW + 23 * HOUR))
    }

    fn machine(&self, node: &str) -> Signer {
        self.machines
            .signer(&certs::Leaf::dns(node, NOW - HOUR, NOW + 23 * HOUR))
    }

    fn people_root(&self) -> Root {
        self.people.root()
    }
}

fn cores(nodes: &[&str]) -> BTreeSet<String> {
    nodes.iter().map(|n| (*n).to_owned()).collect()
}

/// A request that was signed by `by`, for the tests of what comes after.
fn checked(name: &Name, version: u32, does: Does, by: &str) -> Checked {
    Checked {
        request: Request {
            name: name.clone(),
            version,
            does,
        },
        by: by.to_owned(),
    }
}

fn set(hash: u8, all: &[Target]) -> Does {
    Does::Set {
        targets: targets(all),
        sealed: [hash; 32],
        note: String::new(),
    }
}

/// Bytes that are nearly a record are none, and make nothing fall over.
fn only_whole<T: PartialEq + std::fmt::Debug>(
    raw: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, crate::Unreadable>,
    encode: impl Fn(&T) -> Vec<u8>,
) {
    assert_eq!(encode(&decode(raw).unwrap()), raw);
    for cut in 0..raw.len() {
        assert!(decode(&raw[..cut]).is_err(), "cut at {cut}");
    }
    assert!(decode(&[raw, b"\0"].concat()).is_err());
    for at in 0..raw.len() {
        for bit in [1, 0x80] {
            let mut other = raw.to_vec();
            other[at] ^= bit;
            if let Ok(read) = decode(&other) {
                assert_eq!(encode(&read), other, "written in one way only");
            }
        }
    }
}

fn begun(node: &str, book: u8, since_s: u64) -> Begun {
    Begun {
        node: node.to_owned(),
        book: [book; 16],
        since_s,
    }
}

/// What the first of `nodes` hears, whose books it all knows.
fn books(nodes: &[&str]) -> Books {
    let known: Vec<_> = nodes.iter().map(|node| begun(node, 1, 1)).collect();
    Books::new(known[0].clone(), cores(nodes), known)
}

/// `node` states the lines from its book.
fn hear(books: &mut Books, node: &str, lines: &[crate::book::Line]) {
    let speaks = crate::book::Speaks {
        book: [1; 16],
        since_s: 1,
        knows: Vec::new(),
    };
    books.hear(node, &speaks, lines);
}
