//! `nl-people`'s copy of the operator list: the issuer's rules for a new
//! list and a removal, and the file it is kept in.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::*;
use crate::cert::tests::{DAY, Key};
use crate::operators::tests::Root;
use crate::people::fixture::{Fixture, NOW_MS};

const YEAR_MS: u64 = 365 * DAY * 1000;

#[test]
fn a_listed_key_names_its_operator_until_removed() {
    let f = Fixture::new();
    let r = f.roster();
    assert_eq!(r.name(&f.ana.fingerprint()), Some("ana"));
    assert_eq!(r.name(&f.bo.fingerprint()), Some("bo"));
    assert_eq!(r.name(&Key::new().fingerprint()), None);
    let r = r.without("bo", "ana").unwrap();
    assert_eq!(r.name(&f.bo.fingerprint()), None);
    assert_eq!(r.name(&f.ana.fingerprint()), Some("ana"));
}

#[test]
fn a_removal_needs_a_listed_name_not_the_sender_s_and_happens_once() {
    let f = Fixture::new();
    let r = f.roster();
    assert_eq!(r.without("ana", "ana"), Err(RosterError::Removal));
    assert_eq!(r.without("cy", "ana"), Err(RosterError::Removal));
    let r = r.without("bo", "ana").unwrap();
    assert_eq!(r.without("bo", "ana"), Err(RosterError::Removal));
}

#[test]
fn a_new_list_must_be_newer_this_cluster_s_and_in_date_and_clears_removals() {
    let f = Fixture::new();
    let c = f.cluster();
    let r = f.roster().without("bo", "ana").unwrap();
    assert_eq!(r.replaced(&c, &f.list(1), NOW_MS), Err(RosterError::List));
    let next = r.replaced(&c, &f.list(2), NOW_MS).unwrap();
    assert_eq!(next.sequence(), 2);
    assert_eq!(next.name(&f.bo.fingerprint()), Some("bo"));
    // Run out already, or longer than 13 months.
    let old = f.root.list(3, NOW_MS, &f.ops());
    assert_eq!(r.replaced(&c, &old, NOW_MS), Err(RosterError::List));
    let long = f.root.list(3, NOW_MS + 14 * 31 * DAY * 1000, &f.ops());
    assert_eq!(r.replaced(&c, &long, NOW_MS), Err(RosterError::List));
    // Signed by another root.
    let other = Root::new().list(3, NOW_MS + YEAR_MS, &f.ops());
    assert_eq!(r.replaced(&c, &other, NOW_MS), Err(RosterError::List));
    // For another issuer.
    let elsewhere = Cluster {
        issuer: "issuer.elsewhere.example".into(),
        ..c.clone()
    };
    assert_eq!(
        Roster::first(&elsewhere, &f.list(1), NOW_MS),
        Err(RosterError::List)
    );
    assert_eq!(
        r.replaced(&c, b"not a list", NOW_MS),
        Err(RosterError::List)
    );
}

#[test]
fn a_list_runs_out_at_its_expiry() {
    let f = Fixture::new();
    let r = f.roster();
    assert!(!r.expired(NOW_MS));
    assert!(r.expired(NOW_MS + YEAR_MS));
}

#[test]
fn the_file_reads_back_with_its_removals_and_only_for_this_cluster() {
    let f = Fixture::new();
    let c = f.cluster();
    let r = f.roster().without("bo", "ana").unwrap();
    let bytes = r.encode().unwrap();
    assert_eq!(Roster::decode(&c, &bytes).unwrap(), r);
    let elsewhere = Cluster {
        issuer_root: [9; 32],
        ..c.clone()
    };
    assert_eq!(Roster::decode(&elsewhere, &bytes), Err(RosterError::List));
    // A removal of a name the list does not hold does not read.
    let mut bad = Vec::new();
    records::push(&mut bad, 1, &1u16.to_be_bytes()).unwrap();
    records::push(&mut bad, 2, &f.list(1)).unwrap();
    records::push(&mut bad, 3, b"cy").unwrap();
    assert_eq!(Roster::decode(&c, &bad), Err(RosterError::File));
    assert_eq!(Roster::decode(&c, b""), Err(RosterError::File));
    // A list that has run out since it was written still reads: its
    // operators may send the next one.
    let short = f.root.list(1, NOW_MS + 1000, &f.ops());
    let r = Roster::first(&c, &short, NOW_MS).unwrap();
    let back = Roster::decode(&c, &r.encode().unwrap()).unwrap();
    assert!(back.expired(NOW_MS + 2000));
}
