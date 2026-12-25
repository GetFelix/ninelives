//! `nl-people`'s provisioning formats: the request and answer round trip,
//! the block's one spelling, and every certificate the answer must hold.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use ring::rand::SystemRandom;

use super::*;
use crate::cert::tests::{CaSpec, DAY, Key, NOW, ca_cert, server_leaf};
use crate::operators::tests::Root;
use crate::people::fixture::{ISSUER, NOW_MS};

/// A ceremony for `nl-people`: the issuer root, the People root, an
/// operator, and the keys an `nl-people` made.
pub(crate) struct People {
    pub(crate) issuer_root: Root,
    pub(crate) people_root: Key,
    pub(crate) operator: Key,
    pub(crate) request: Request,
    pub(crate) made: Made,
}

impl People {
    pub(crate) fn new() -> Self {
        let issuer_root = Root::new();
        let people_root = Key::new();
        let request = Request {
            issuer: ISSUER.to_owned(),
            issuer_root: issuer_root.hash(),
            people_root: people_root.fingerprint(),
            code: [0x5a; 16],
        };
        Self {
            issuer_root,
            people_root,
            operator: Key::new(),
            request,
            made: Made::generate(&SystemRandom::new()).unwrap(),
        }
    }

    pub(crate) fn block(&self) -> Block {
        self.made.block(&self.request.code).unwrap()
    }

    fn key(spki: &[u8; SPKI_LEN]) -> Key {
        // Only the public half is signed; the PKCS#8 is never read.
        Key {
            pkcs8: Vec::new(),
            spki: spki.to_vec(),
        }
    }

    /// The answer for a block, as the ceremony signs what it shows.
    pub(crate) fn answer_for_block(&self, block: &Block) -> Answer {
        self.answer_with(
            &crate::people::server_name(ISSUER),
            &block.server,
            &block.intermediate,
        )
    }

    pub(crate) fn answer_for(
        &self,
        server_name: &str,
        intermediate_key: &[u8; SPKI_LEN],
    ) -> Answer {
        self.answer_with(server_name, &self.block().server, intermediate_key)
    }

    fn answer_with(
        &self,
        server_name: &str,
        server_key: &[u8; SPKI_LEN],
        intermediate_key: &[u8; SPKI_LEN],
    ) -> Answer {
        let root_key = self.issuer_root.cert_key();
        let issuer_root = ca_cert(&CaSpec {
            subject: "issuer root",
            key: &root_key,
            issuer: "issuer root",
            signer: &root_key,
            not_before: NOW - DAY,
            not_after: NOW + 3650 * DAY,
            ski: Some(&[1; 20]),
            ca: true,
        });
        let people_root = ca_cert(&CaSpec {
            subject: "people root",
            key: &self.people_root,
            issuer: "people root",
            signer: &self.people_root,
            not_before: NOW - DAY,
            not_after: NOW + 3650 * DAY,
            ski: Some(&[2; 20]),
            ca: true,
        });
        let intermediate = ca_cert(&CaSpec {
            subject: "people intermediate",
            key: &Self::key(intermediate_key),
            issuer: "people root",
            signer: &self.people_root,
            not_before: NOW - DAY,
            not_after: NOW + 365 * DAY,
            ski: Some(&[3; 20]),
            ca: true,
        });
        let server = server_leaf(
            "issuer root",
            &root_key,
            &Self::key(server_key),
            server_name,
            NOW - DAY,
            NOW + 365 * DAY,
        );
        Answer {
            code: self.request.code,
            server,
            issuer_root,
            intermediate,
            people_root,
            operators: self.issuer_root.list(
                1,
                NOW_MS + 300 * DAY * 1000,
                &[("ana", self.operator.fingerprint())],
            ),
        }
    }

    pub(crate) fn answer(&self) -> Answer {
        self.answer_for(
            &crate::people::server_name(ISSUER),
            &self.block().intermediate,
        )
    }
}

#[test]
fn a_request_and_an_answer_read_back_as_written() {
    let p = People::new();
    let partition = p.request.write().unwrap();
    assert_eq!(Request::read(&partition).unwrap(), p.request);
    assert_eq!(
        Request::from_body(&p.request.body().unwrap()).unwrap(),
        p.request
    );
    let answer = p.answer();
    assert_eq!(Answer::read(&answer.write().unwrap()).unwrap(), answer);
    // Under the issuer's magic, neither reads.
    let issuer = crate::provision::frame(
        crate::provision::REQUEST_MAGIC,
        &p.request.body().unwrap(),
        MAX_REQUEST,
    )
    .unwrap();
    assert!(Request::read(&issuer).is_err());
}

#[test]
fn the_issuer_name_must_be_a_dns_name() {
    let mut p = People::new();
    for bad in [
        "",
        "Issuer.example",
        "a..b",
        &format!("{}.example", "a".repeat(246)),
    ] {
        p.request.issuer = bad.to_owned();
        assert!(p.request.write().is_err(), "{bad}");
    }
}

#[test]
fn the_block_has_one_spelling() {
    let p = People::new();
    let block = p.block();
    let text = block.text();
    assert!(text.starts_with("nl-people provisioning block v1\n"));
    let body: String = text
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with("fingerprint "))
        .collect();
    let bytes = crate::people::idtoken::base64url_decode(&body).unwrap();
    assert_eq!(Block::from_records(&bytes).unwrap(), block);
    assert!(text.ends_with(&format!("fingerprint {}\n", block.fingerprint())));
    assert_eq!(block.fingerprint().len(), 39);
}

#[test]
fn a_good_answer_checks_and_makes_the_ca_and_roster() {
    let p = People::new();
    let answer = p.answer();
    let checked = answer.check(&p.request, &p.made, NOW).unwrap();
    assert_eq!(checked.roster.name(&p.operator.fingerprint()), Some("ana"));
    assert_eq!(checked.ca.intermediate(), answer.intermediate.as_slice());
}

#[test]
fn every_part_of_the_answer_is_checked() {
    let p = People::new();
    let check = |a: &Answer| a.check(&p.request, &p.made, NOW);
    let mut a = p.answer();
    a.code = [0; 16];
    assert_eq!(check(&a).unwrap_err(), ProvisionError::Code);
    // A leaf for the issuer's own name, which could pose as the issuer.
    let a = p.answer_for(ISSUER, &p.block().intermediate);
    assert_eq!(
        check(&a).unwrap_err(),
        ProvisionError::Certificate(answer_tag::SERVER)
    );
    // The intermediate for a key nl-people did not make.
    let other = Key::new();
    let a = p.answer_for(
        &crate::people::server_name(ISSUER),
        &other.spki.as_slice().try_into().unwrap(),
    );
    assert_eq!(
        check(&a).unwrap_err(),
        ProvisionError::Certificate(answer_tag::INTERMEDIATE)
    );
    // Roots that are not the pinned ones.
    let mut a = p.answer();
    a.people_root = a.issuer_root.clone();
    assert_eq!(
        check(&a).unwrap_err(),
        ProvisionError::Certificate(answer_tag::PEOPLE_ROOT)
    );
    let mut a = p.answer();
    a.issuer_root = a.people_root.clone();
    assert_eq!(
        check(&a).unwrap_err(),
        ProvisionError::Certificate(answer_tag::ISSUER_ROOT)
    );
    // An operator list from another root, or one that has run out.
    let mut a = p.answer();
    a.operators = Root::new().list(1, NOW_MS + DAY * 1000, &[("ana", [1; 32])]);
    assert_eq!(
        check(&a).unwrap_err(),
        ProvisionError::Field(answer_tag::OPERATORS)
    );
    let mut a = p.answer();
    a.operators = p.issuer_root.list(1, NOW_MS, &[("ana", [1; 32])]);
    assert_eq!(
        check(&a).unwrap_err(),
        ProvisionError::Field(answer_tag::OPERATORS)
    );
    // Not yet valid, or long past.
    let a = p.answer();
    assert!(a.check(&p.request, &p.made, NOW - 2 * DAY).is_err());
    assert!(a.check(&p.request, &p.made, NOW + 400 * DAY).is_err());
}
