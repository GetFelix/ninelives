//! What the `nl-people` tests share: an issuer root that signs operator
//! lists, a People CA, two operators' keys and their self-signed
//! certificates, at the certificate tests' time.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::roster::{Cluster, Roster};
use crate::cert::CaKey;
use crate::cert::tests::{CaSpec, DAY, Key, NOW, TestCa, ca_cert};
use crate::entry::Hash;
use crate::operators::tests::Root;

/// The cluster's issuer name, as [`Root::start`] has it.
pub(crate) const ISSUER: &str = "issuer.lab.example";
/// Now, in milliseconds.
pub(crate) const NOW_MS: u64 = NOW * 1000;

pub(crate) struct Fixture {
    pub(crate) root: Root,
    pub(crate) people: TestCa,
    pub(crate) ana: Key,
    pub(crate) bo: Key,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self {
            root: Root::new(),
            people: TestCa::new("people"),
            ana: Key::new(),
            bo: Key::new(),
        }
    }

    pub(crate) fn cluster(&self) -> Cluster {
        Cluster {
            issuer: ISSUER.to_owned(),
            issuer_root: self.root.hash(),
        }
    }

    pub(crate) fn ops(&self) -> Vec<(&'static str, Hash)> {
        vec![
            ("ana", self.ana.fingerprint()),
            ("bo", self.bo.fingerprint()),
        ]
    }

    /// A list of ana and bo, sequence `sequence`, running a year.
    pub(crate) fn list(&self, sequence: u64) -> Vec<u8> {
        self.root
            .list(sequence, NOW_MS + 365 * DAY * 1000, &self.ops())
    }

    pub(crate) fn roster(&self) -> Roster {
        Roster::first(&self.cluster(), &self.list(1), NOW_MS).unwrap()
    }

    pub(crate) fn ca(&self) -> CaKey {
        self.people.ca_key()
    }
}

/// An operator's self-signed certificate for `key`, as fx makes it.
pub(crate) fn operator_cert(key: &Key) -> Vec<u8> {
    ca_cert(&CaSpec {
        subject: "operator",
        key,
        issuer: "operator",
        signer: key,
        not_before: NOW - DAY,
        not_after: NOW + 3650 * DAY,
        ski: None,
        ca: false,
    })
}
