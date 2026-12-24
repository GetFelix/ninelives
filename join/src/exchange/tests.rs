//! The exchange against a scripted issuer: each message in turn, and each
//! way the issuer could answer out of turn or wrongly.
#![allow(clippy::arithmetic_side_effects)]

use std::net::SocketAddr;

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

use super::*;
use crate::config::Roots;
use crate::keys::SPKI_PREFIX;
use crate::state::{ISSUER_ROOT, KEYS};
use crate::testissuer::*;

fn run(issuer: &mut Issuer, disk: &Disk, roots: Roots) -> Result<Outcome, Stop> {
    let address: SocketAddr = "192.0.2.1:7443".parse().unwrap();
    let config = JoinConfig::new(
        TOKEN_ID,
        TokenSecret::new(SECRET),
        vec![address],
        "issuer.cluster.example".to_owned(),
        roots,
    )
    .unwrap();
    let local = Local {
        join_env: JOIN_ENV,
        now: &now,
    };
    exchange(issuer, disk, &config, &local)
}

#[test]
fn a_worker_join_ends_with_the_answer_saved() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Worker),
        issued(&cas, Role::Worker, "node-7"),
    ]);
    assert_eq!(run(&mut issuer, &disk, cas.roots()), Ok(Outcome::Saved));

    // A Join with the token, then the Proof, and nothing else.
    assert_eq!(issuer.sent.len(), 2);
    let join = Message::Join {
        token_id: TOKEN_ID,
        secret: TokenSecret::new(SECRET),
    };
    assert_eq!(issuer.sent[0], join.encode().unwrap().to_vec());

    // One proof for the one kind, verifying over the exporter, the nonce
    // and the token id.
    assert_eq!(issuer.proof.len(), 1);
    for e in &issuer.proof {
        let message = keys::proof_message(&EXPORTER, &NONCE, &TOKEN_ID, e.kind, &e.spki);
        let point = e.spki.strip_prefix(&SPKI_PREFIX).unwrap();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(&message, &e.signature)
            .unwrap();
    }

    // The answer is saved as the issuer sent it, with the root the
    // connection was pinned to; the keys stay for step 9.
    assert_eq!(disk.file(ISSUED), Some(issuer.given.clone()));
    assert_eq!(disk.file(ISSUER_ROOT), Some(ISSUER_ROOT_DER.to_vec()));
    let keys = KeySet::decode(&disk.file(KEYS).unwrap()).unwrap();
    assert_eq!(keys.keys()[0].spki(), issuer.proof[0].spki);
}

#[test]
fn every_role_s_join_is_saved() {
    for role in [Role::Core, Role::Storage, Role::Worker] {
        let cas = Cas::new();
        let disk = Disk::default();
        let mut issuer = Issuer::new(vec![hello(), challenge(role), issued(&cas, role, "node-7")]);
        assert_eq!(
            run(&mut issuer, &disk, cas.roots()),
            Ok(Outcome::Saved),
            "{role:?}"
        );
        let kinds: Vec<Kind> = issuer.proof.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, kinds_for(role));
    }
}

#[test]
fn a_refusal_to_retry_ends_the_run_at_any_point() {
    let cas = Cas::new();
    let scripts: [Vec<Step>; 3] = [
        vec![retry(30)],
        vec![hello(), retry(30)],
        vec![hello(), challenge(Role::Worker), retry(30)],
    ];
    for (n, script) in scripts.into_iter().enumerate() {
        let disk = Disk::default();
        let mut issuer = Issuer::new(script);
        assert_eq!(
            run(&mut issuer, &disk, cas.roots()),
            Ok(Outcome::RetryAfter(Duration::from_secs(30))),
            "script {n}"
        );
        assert_eq!(disk.file(ISSUED), None);
    }
}

#[test]
fn token_refused_and_bad_request_are_permanent() {
    let cas = Cas::new();
    for (refusal, reason) in [
        (Refusal::TokenRefused, Reason::TokenRefused),
        (Refusal::BadRequest, Reason::BadRequest),
    ] {
        for script in [
            vec![Step::Give(Message::Refused(refusal))],
            vec![hello(), Step::Give(Message::Refused(refusal))],
            vec![
                hello(),
                challenge(Role::Worker),
                Step::Give(Message::Refused(refusal)),
            ],
        ] {
            let mut issuer = Issuer::new(script);
            assert_eq!(
                run(&mut issuer, &Disk::default(), cas.roots()),
                Err(Stop::Permanent(reason))
            );
        }
    }
}

#[test]
fn a_message_out_of_turn_breaks_the_protocol() {
    let cas = Cas::new();
    let scripts: [Vec<Step>; 5] = [
        vec![challenge(Role::Worker)],
        vec![hello(), hello()],
        vec![
            hello(),
            Step::Give(Message::AwaitingApproval {
                fingerprint: [0; 32],
            }),
        ],
        vec![hello(), challenge(Role::Worker), challenge(Role::Worker)],
        vec![hello(), challenge(Role::Worker), hello()],
    ];
    for (n, script) in scripts.into_iter().enumerate() {
        let disk = Disk::default();
        let mut issuer = Issuer::new(script);
        assert_eq!(
            run(&mut issuer, &disk, cas.roots()),
            Err(Stop::Permanent(Reason::Protocol)),
            "script {n}"
        );
        assert_eq!(disk.file(ISSUED), None);
    }
}

#[test]
fn the_issuer_clock_is_checked_before_the_token_is_sent() {
    let cas = Cas::new();
    let mut issuer = Issuer::new(vec![Step::Give(Message::Hello {
        time: now() + Duration::from_secs(61),
    })]);
    assert_eq!(
        run(&mut issuer, &Disk::default(), cas.roots()),
        Err(Stop::Permanent(Reason::IssuerClock))
    );
    assert!(issuer.sent.is_empty());
}

#[test]
fn the_challenge_s_clock_is_checked_before_any_key_is_made() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        Step::Give(Message::Challenge {
            nonce: NONCE,
            time: now() - Duration::from_secs(61),
            kinds: kinds_for(Role::Worker).to_vec(),
        }),
    ]);
    assert_eq!(
        run(&mut issuer, &disk, cas.roots()),
        Err(Stop::Permanent(Reason::IssuerClock))
    );
    assert_eq!(disk.file(KEYS), None);
}

#[test]
fn a_challenge_for_no_role_s_kinds_makes_no_keys() {
    let cas = Cas::new();
    for kinds in [
        vec![Kind::FelixdClient, Kind::BrokerTls],
        vec![Kind::BrokerTls],
    ] {
        let disk = Disk::default();
        let mut issuer = Issuer::new(vec![
            hello(),
            Step::Give(Message::Challenge {
                nonce: NONCE,
                time: now(),
                kinds,
            }),
        ]);
        assert_eq!(
            run(&mut issuer, &disk, cas.roots()),
            Err(Stop::Permanent(Reason::Protocol))
        );
        assert_eq!(disk.file(KEYS), None);
    }
}

#[test]
fn a_core_join_awaits_approval_and_proves_the_same_keys_next_time() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Core),
        Step::Answer(Box::new(|p| Message::AwaitingApproval {
            fingerprint: fingerprint_of(p),
        })),
    ]);
    let outcome = run(&mut issuer, &disk, cas.roots()).unwrap();
    let keys = KeySet::decode(&disk.file(KEYS).unwrap()).unwrap();
    assert_eq!(
        outcome,
        Outcome::AwaitingApproval {
            fingerprint: keys::show_fingerprint(&keys.fingerprint())
        }
    );
    assert_eq!(disk.file(ISSUED), None);

    // Approved: the next run proves the saved keys and is issued.
    let mut again = Issuer::new(vec![
        hello(),
        challenge(Role::Core),
        issued(&cas, Role::Core, "node-7"),
    ]);
    assert_eq!(run(&mut again, &disk, cas.roots()), Ok(Outcome::Saved));
    let spkis = |p: &[ProofEntry]| p.iter().map(|e| e.spki).collect::<Vec<_>>();
    assert_eq!(spkis(&again.proof), spkis(&issuer.proof));
}

#[test]
fn another_fingerprint_is_permanent() {
    let cas = Cas::new();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Core),
        Step::Give(Message::AwaitingApproval {
            fingerprint: [1; 32],
        }),
    ]);
    assert_eq!(
        run(&mut issuer, &Disk::default(), cas.roots()),
        Err(Stop::Permanent(Reason::Fingerprint))
    );
}

#[test]
fn only_a_core_join_awaits_approval() {
    let cas = Cas::new();
    for role in [Role::Storage, Role::Worker] {
        let mut issuer = Issuer::new(vec![
            hello(),
            challenge(role),
            Step::Answer(Box::new(|p| Message::AwaitingApproval {
                fingerprint: fingerprint_of(p),
            })),
        ]);
        assert_eq!(
            run(&mut issuer, &Disk::default(), cas.roots()),
            Err(Stop::Permanent(Reason::Protocol)),
            "{role:?}"
        );
    }
}

#[test]
fn an_answer_that_fails_its_checks_is_not_saved() {
    let cas = Cas::new();

    // A node id that is not the env's.
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Worker),
        issued(&cas, Role::Worker, "node-8"),
    ]);
    assert_eq!(
        run(&mut issuer, &disk, cas.roots()),
        Err(Stop::Permanent(Reason::Values))
    );
    assert_eq!(disk.file(ISSUED), None);
    assert_eq!(disk.file(ISSUER_ROOT), None);

    // Roots the config does not pin.
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Worker),
        issued(&cas, Role::Worker, "node-7"),
    ]);
    assert_eq!(
        run(&mut issuer, &disk, Cas::new().roots()),
        Err(Stop::Permanent(Reason::Roots))
    );
    assert_eq!(disk.file(ISSUED), None);

    // Certificates for another role's kinds.
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Worker),
        issued(&cas, Role::Storage, "node-7"),
    ]);
    assert!(matches!(
        run(&mut issuer, &disk, cas.roots()),
        Err(Stop::Permanent(_))
    ));
    assert_eq!(disk.file(ISSUED), None);
}

#[test]
fn a_dropped_connection_is_retried() {
    let cas = Cas::new();
    for script in [
        vec![Step::Drop],
        vec![hello(), Step::Drop],
        vec![hello(), challenge(Role::Worker), Step::Drop],
    ] {
        let mut issuer = Issuer::new(script);
        assert_eq!(
            run(&mut issuer, &Disk::default(), cas.roots()),
            Err(Stop::Retry)
        );
    }
}

fn config_with(addresses: &[&str], cas: &Cas) -> Box<JoinConfig> {
    JoinConfig::new(
        TOKEN_ID,
        TokenSecret::new(SECRET),
        addresses.iter().map(|a| a.parse().unwrap()).collect(),
        "issuer.cluster.example".to_owned(),
        cas.roots(),
    )
    .unwrap()
}

/// The issuer's addresses and name, for the renewal helpers, only under
/// the names the image's services take: the init refuses a `join/env`
/// naming any other.
#[test]
fn the_issuer_lines_are_the_config_s_and_only_the_listed_ones() {
    let cas = Cas::new();
    let config = config_with(&["192.0.2.1:7443", "[2001:db8::1]:7443"], &cas);
    assert_eq!(
        issuer_lines(&config, &["FELIXD_NODE_ID", "NINELIVES_ISSUERS", "NINELIVES_ISSUER_NAME"]),
        b"NINELIVES_ISSUERS=192.0.2.1:7443,[2001:db8::1]:7443\nNINELIVES_ISSUER_NAME=issuer.cluster.example\n"
    );
    assert_eq!(
        issuer_lines(&config, &["NINELIVES_ISSUER_NAME"]),
        b"NINELIVES_ISSUER_NAME=issuer.cluster.example\n"
    );
    assert!(issuer_lines(&config, JOIN_ENV).is_empty());
}

#[test]
fn step_8_saves_the_issuer_lines() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Worker),
        issued(&cas, Role::Worker, "node-7"),
    ]);
    let config = config_with(&["192.0.2.1:7443"], &cas);
    let join_env: &[&str] = &["FELIXD_NODE_ID", "FELIX_BROKERS", "NINELIVES_ISSUERS"];
    let local = Local {
        join_env,
        now: &now,
    };
    assert_eq!(
        exchange(&mut issuer, &disk, &config, &local),
        Ok(Outcome::Saved)
    );
    assert_eq!(
        disk.file(crate::state::ISSUERS).unwrap(),
        b"NINELIVES_ISSUERS=192.0.2.1:7443\n"
    );
}
