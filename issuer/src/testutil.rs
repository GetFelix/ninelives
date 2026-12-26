//! Entries for tests: a started registry, tokens, joins and renewals with
//! made-up keys and serials that never collide.
#![allow(clippy::arithmetic_side_effects)]

use ninelives_join::answer::kinds_for;
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::leasekeys::LeaseKeys;
use ninelives_join::state::Role;
use ninelives_join::wire::Kind;

use crate::entry::{
    Entry, Hash, HeldKey, Id, Joined, JoinedCert, Renewed, RenewedCert, Roots, Start, TokenMade,
};
use crate::service::Service;
use crate::state::{State, key_hash};

/// A time well after 2020, in milliseconds.
pub(crate) const NOW: u64 = 1_800_000_000_000;
/// A day in milliseconds.
pub(crate) const DAY: u64 = 24 * 3600 * 1000;

/// A cluster's lease key.
pub(crate) fn lease_keys() -> LeaseKeys {
    LeaseKeys::new(&[0x1e; 32]).unwrap()
}

pub(crate) fn start() -> Entry {
    Entry::Start(Box::new(Start {
        issuer: "issuer.lab.example".into(),
        broker: "broker.lab.example".into(),
        control_plane: "cp.lab.example".into(),
        roots: Roots {
            issuer: [1; 32],
            cluster: [2; 32],
            internal: [3; 32],
            raft: [4; 32],
            storage: [5; 32],
            credentials: [6; 32],
        },
        time: NOW,
        log_key: None,
        people_root: None,
    }))
}

/// A 16-byte id from a number, valid as a serial.
pub(crate) fn id(n: u32) -> Id {
    let mut out = [0u8; 16];
    out[12..].copy_from_slice(&n.to_be_bytes());
    out[0] = 0x11;
    out
}

/// A made-up but well-formed SubjectPublicKeyInfo.
pub(crate) fn spki(n: u32) -> [u8; SPKI_LEN] {
    let mut out = [0u8; SPKI_LEN];
    out[..SPKI_PREFIX.len()].copy_from_slice(&SPKI_PREFIX);
    out[SPKI_LEN - 4..].copy_from_slice(&n.to_be_bytes());
    out
}

pub(crate) fn token_made(token: u32, role: Role, node: &str) -> Entry {
    Entry::TokenMade(TokenMade {
        token: id(token),
        secret_hash: [9; 32],
        role,
        node: node.into(),
        expiry: NOW + 15 * 60 * 1000,
        source: None,
        operator: "ana".into(),
        time: NOW,
        ek: None,
        address: (role != Role::Worker).then(|| machine_address(node)),
    })
}

/// The address the test helpers give `node`'s core and storage tokens, the
/// same for every token of one node: 10.x.y.z from its name's SHA-256.
pub(crate) fn machine_address(node: &str) -> std::net::IpAddr {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(node.as_bytes());
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, h[0], h[1], h[2].max(1)))
}

/// A Formed naming `nodes`, members 1 to N in order, at their
/// [`machine_address`].
pub(crate) fn formed(nodes: &[&str]) -> Entry {
    Entry::Formed {
        members: (1u64..)
            .zip(nodes)
            .map(|(member, node)| crate::entry::Founder {
                node: (*node).to_owned(),
                member,
                address: machine_address(node),
            })
            .collect(),
        operator: "ana".into(),
        time: NOW,
    }
}

/// For tests about something else: when `node` is a core node and the
/// registry is not formed yet, forms it with `node` alone, so its join is
/// not held for Form. A later core node joins after Form.
pub(crate) fn form_alone<D: crate::registry::Disk>(
    registry: &mut crate::registry::Registry<D>,
    role: Role,
    node: &str,
) {
    let state = registry.state();
    if role == Role::Core
        && state.formed().is_none()
        && !state.nodes().any(|(_, n)| n.role == Role::Core)
    {
        registry.commit(&formed(&[node])).expect("formed");
    }
}

pub(crate) fn held(token: u32, role: Role, key_base: u32) -> Entry {
    Entry::Held {
        token: id(token),
        keys: kinds_for(role)
            .iter()
            .zip(key_base..)
            .map(|(k, n)| HeldKey {
                kind: *k,
                spki: spki(n),
            })
            .collect(),
        time: NOW,
        cluster_key: None,
    }
}

/// A Joined for `token`, serials from `serial_base`, keys from `key_base`
/// (as [`spki`] numbers, so they match a Held with the same base).
pub(crate) fn joined(token: u32, role: Role, node: &str, serial_base: u32, key_base: u32) -> Entry {
    Entry::Joined(Joined {
        token: id(token),
        node: node.into(),
        role,
        incarnation: id(1_000_000 + serial_base),
        certs: kinds_for(role)
            .iter()
            .zip(0..)
            .map(|(k, i)| JoinedCert {
                kind: *k,
                serial: id(serial_base + i),
                key: key_hash(&spki(key_base + i)),
                not_after: NOW + DAY,
            })
            .collect(),
        time: NOW,
        attested: None,
    })
}

/// A Renewed of `service` on `node`, replacing whatever the state holds,
/// with serials from `serial_base` and keys from `key_base`.
pub(crate) fn renewed(
    state: &State,
    node: &str,
    service: Service,
    serial_base: u32,
    key_base: u32,
) -> Entry {
    let n = state.node(node).expect("node");
    Entry::Renewed(Renewed {
        node: node.into(),
        certs: service
            .kinds()
            .iter()
            .zip(0..)
            .map(|(k, i)| RenewedCert {
                kind: *k,
                old: n.certs[k].serial,
                new: id(serial_base + i),
                key: key_hash(&spki(key_base + i)),
                not_after: NOW + 2 * DAY,
            })
            .collect(),
        time: NOW + DAY / 2,
    })
}

pub(crate) fn alert_subject() -> Hash {
    [7; 32]
}

/// Every kind a role holds, for tests that walk them.
pub(crate) fn kinds(role: Role) -> Vec<Kind> {
    kinds_for(role).to_vec()
}

/// The Raft group's name the test policies carry.
pub(crate) const CLUSTER: &str = "lab";

/// A policy env holding only [`CLUSTER`], for core joins after Form.
pub(crate) fn cluster_env() -> Vec<(String, String)> {
    vec![
        ("FELIX_AUTH_TENANT".into(), "cluster".into()),
        ("FELIX_RAFT_CLUSTER_ID".into(), CLUSTER.into()),
    ]
}

/// An assertion key for a seed: id `[n; 16]`, the point `04` then
/// `[n; 64]`.
pub(crate) fn seed_key(n: u8) -> crate::seed::SeedKey {
    let mut spki = [n; SPKI_LEN];
    spki[..SPKI_PREFIX.len()].copy_from_slice(&SPKI_PREFIX);
    spki[SPKI_PREFIX.len()] = 4;
    crate::seed::SeedKey { kid: [n; 16], spki }
}
