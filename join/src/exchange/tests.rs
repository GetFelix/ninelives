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
    exchange(issuer, disk, &config, &local, None)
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
        version: 1,
    };
    assert_eq!(issuer.sent[0], join.encode().unwrap().to_vec());

    // One proof for each of the worker's kinds, verifying over the exporter,
    // the nonce and the token id.
    let proved: Vec<Kind> = issuer.proof.iter().map(|e| e.kind).collect();
    assert_eq!(proved, kinds_for(Role::Worker));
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
            attest: false,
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
                attest: false,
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

/// A TPM that answers each step with fixed values and records what it was
/// asked.
#[derive(Default)]
struct FakeTpm {
    steps: Vec<&'static str>,
    qualifying: Option<[u8; 32]>,
    refuse_credential: bool,
}

const TPM_SECRET: [u8; 32] = [0x51; 32];
const CLUSTER_KEY_PUBLIC: &[u8] = b"the cluster key's public area";

fn evidence() -> Evidence {
    Evidence {
        quote: vec![1; 145],
        quote_signature: vec![2; 72],
        pcrs: [[3; 32]; 4],
        event_log: vec![4; 300],
        cluster_key: CLUSTER_KEY_PUBLIC.to_vec(),
        certify: vec![5; 145],
        certify_signature: vec![6; 72],
    }
}

impl Attester for FakeTpm {
    fn endorse(&mut self, _data: &dyn Data) -> Result<attest::Endorsement, Stop> {
        self.steps.push("endorse");
        Ok(attest::Endorsement {
            ek: vec![7; 122],
            ak: vec![8; 90],
            ek_certificate: None,
        })
    }

    fn activate(&mut self, credential: &[u8], secret: &[u8]) -> Result<[u8; 32], Stop> {
        self.steps.push("activate");
        assert_eq!((credential, secret), (&[9u8; 68][..], &[10u8; 68][..]));
        if self.refuse_credential {
            return Err(Stop::Permanent(Reason::Tpm));
        }
        Ok(TPM_SECRET)
    }

    fn attest(&mut self, qualifying: &[u8; 32]) -> Result<Evidence, Stop> {
        self.steps.push("attest");
        self.qualifying = Some(*qualifying);
        Ok(evidence())
    }
}

fn run_attested(
    issuer: &mut Issuer,
    disk: &Disk,
    roots: Roots,
    tpm: &mut FakeTpm,
) -> Result<Outcome, Stop> {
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
        join_env: &["FELIXD_NODE_ID", "FELIX_BROKERS", "NINELIVES_ATTESTED"],
        now: &now,
    };
    exchange(issuer, disk, &config, &local, Some(tpm))
}

fn attest_challenge(role: Role) -> Step {
    Step::Give(Message::Challenge {
        nonce: NONCE,
        time: now(),
        kinds: kinds_for(role).to_vec(),
        attest: true,
    })
}

fn activate() -> Step {
    Step::Give(Message::Activate {
        credential: vec![9; 68],
        secret: vec![10; 68],
    })
}

fn sent_type(frame: &[u8]) -> u8 {
    let mut reader = frame;
    let body = crate::wire::read_frame(&mut reader).unwrap();
    // The type is the first record's one byte, after its tag and length.
    body[4]
}

#[test]
fn an_attested_join_endorses_activates_and_proves() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut tpm = FakeTpm::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        attest_challenge(Role::Core),
        activate(),
        issued(&cas, Role::Core, "node-7"),
    ]);
    assert_eq!(
        run_attested(&mut issuer, &disk, cas.roots(), &mut tpm),
        Ok(Outcome::Saved)
    );
    assert_eq!(tpm.steps, ["endorse", "activate", "attest"]);
    // The renewal helpers learn that this machine renews with its cluster key.
    assert_eq!(
        disk.file(crate::state::ISSUERS).unwrap(),
        b"NINELIVES_ATTESTED=1\n"
    );
    // Join version 2, the Endorse, the Proof with the evidence.
    let join = Message::Join {
        version: ATTESTED_VERSION,
        token_id: TOKEN_ID,
        secret: TokenSecret::new(SECRET),
    };
    assert_eq!(issuer.sent[0], join.encode().unwrap().to_vec());
    let types: Vec<u8> = issuer.sent.iter().map(|f| sent_type(f)).collect();
    assert_eq!(types, [2, 16, 4]);
    let mut reader = issuer.sent[2].as_slice();
    let body = crate::wire::read_frame(&mut reader).unwrap();
    let Message::Proof { attested, .. } = Message::decode(&body).unwrap() else {
        panic!("not a Proof");
    };
    let attested = attested.unwrap();
    assert_eq!(attested.secret, TPM_SECRET);
    assert_eq!(attested.cluster_key, CLUSTER_KEY_PUBLIC);
    assert_eq!(
        tpm.qualifying,
        Some(attest::qualifying(&EXPORTER, &NONCE, &TOKEN_ID))
    );
}

#[test]
fn a_join_with_a_tpm_and_a_token_without_an_ek_proves_as_before() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut tpm = FakeTpm::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Worker),
        issued(&cas, Role::Worker, "node-7"),
    ]);
    assert_eq!(
        run_attested(&mut issuer, &disk, cas.roots(), &mut tpm),
        Ok(Outcome::Saved)
    );
    assert_eq!(
        disk.file(crate::state::ISSUERS).unwrap(),
        b"NINELIVES_ATTESTED=0\n"
    );
    assert!(tpm.steps.is_empty());
    let types: Vec<u8> = issuer.sent.iter().map(|f| sent_type(f)).collect();
    assert_eq!(types, [2, 4]);
}

#[test]
fn an_attested_core_join_shows_the_fingerprint_with_the_cluster_key() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut tpm = FakeTpm::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        attest_challenge(Role::Core),
        activate(),
        Step::Answer(Box::new(|p| {
            let mut input = fingerprint_input(p);
            input.push(7);
            input.extend_from_slice(CLUSTER_KEY_PUBLIC);
            Message::AwaitingApproval {
                fingerprint: <sha2::Sha256 as sha2::Digest>::digest(&input).into(),
            }
        })),
    ]);
    assert!(matches!(
        run_attested(&mut issuer, &disk, cas.roots(), &mut tpm),
        Ok(Outcome::AwaitingApproval { .. })
    ));
    // The fingerprint without the cluster key is not this join's.
    let disk = Disk::default();
    let mut tpm = FakeTpm::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        attest_challenge(Role::Core),
        activate(),
        Step::Answer(Box::new(|p| Message::AwaitingApproval {
            fingerprint: fingerprint_of(p),
        })),
    ]);
    assert_eq!(
        run_attested(&mut issuer, &disk, cas.roots(), &mut tpm),
        Err(Stop::Permanent(Reason::Fingerprint))
    );
}

/// What [`fingerprint_of`] hashes.
fn fingerprint_input(entries: &[ProofEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        out.push(e.kind.wire());
        out.extend_from_slice(&e.spki);
    }
    out
}

#[test]
fn attestation_out_of_turn_or_refused_ends_the_run() {
    let cas = Cas::new();
    // Asked to attest after a version 1 Join.
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![hello(), attest_challenge(Role::Core)]);
    assert_eq!(
        run(&mut issuer, &disk, cas.roots()),
        Err(Stop::Permanent(Reason::Protocol))
    );
    // After the Endorse: a refusal, a retry, or a message out of turn.
    for (answer, want) in [
        (
            Step::Give(Message::Refused(Refusal::TokenRefused)),
            Err(Stop::Permanent(Reason::TokenRefused)),
        ),
        (retry(30), Ok(Outcome::RetryAfter(Duration::from_secs(30)))),
        (hello(), Err(Stop::Permanent(Reason::Protocol))),
        (
            attest_challenge(Role::Core),
            Err(Stop::Permanent(Reason::Protocol)),
        ),
    ] {
        let disk = Disk::default();
        let mut tpm = FakeTpm::default();
        let mut issuer = Issuer::new(vec![hello(), attest_challenge(Role::Core), answer]);
        assert_eq!(
            run_attested(&mut issuer, &disk, cas.roots(), &mut tpm),
            want
        );
        assert_eq!(tpm.steps, ["endorse"]);
        assert_eq!(issuer.proof.len(), 0);
    }
    // A credential the TPM will not open: no Proof is sent.
    let disk = Disk::default();
    let mut tpm = FakeTpm {
        refuse_credential: true,
        ..FakeTpm::default()
    };
    let mut issuer = Issuer::new(vec![hello(), attest_challenge(Role::Core), activate()]);
    assert_eq!(
        run_attested(&mut issuer, &disk, cas.roots(), &mut tpm),
        Err(Stop::Permanent(Reason::Tpm))
    );
    assert_eq!(issuer.sent.len(), 2);
}

#[test]
fn an_older_issuer_s_bad_request_to_version_2_leaves_the_token_for_later() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut tpm = FakeTpm::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        Step::Give(Message::Refused(Refusal::BadRequest)),
    ]);
    assert_eq!(
        run_attested(&mut issuer, &disk, cas.roots(), &mut tpm),
        Ok(Outcome::OlderIssuer)
    );
    // Nothing asked of the TPM, nothing saved, and only the one Join sent.
    assert!(tpm.steps.is_empty());
    assert_eq!(disk.file(ISSUED), None);
    assert_eq!(disk.file(crate::attest::AK), None);
    assert_eq!(issuer.sent.len(), 1);

    // After a challenge, a bad request is the issuer's answer to this
    // machine (an EK it cannot use, say), and stays permanent.
    let mut tpm = FakeTpm::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        attest_challenge(Role::Core),
        Step::Give(Message::Refused(Refusal::BadRequest)),
    ]);
    assert_eq!(
        run_attested(&mut issuer, &Disk::default(), cas.roots(), &mut tpm),
        Err(Stop::Permanent(Reason::BadRequest))
    );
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
        issuer_lines(
            &config,
            &["FELIXD_NODE_ID", "NINELIVES_ISSUERS", "NINELIVES_ISSUER_NAME", "NINELIVES_ATTESTED"],
            true,
            &[7; 16],
            None,
            &[]
        ),
        b"NINELIVES_ISSUERS=192.0.2.1:7443,[2001:db8::1]:7443\nNINELIVES_ISSUER_NAME=issuer.cluster.example\nNINELIVES_ATTESTED=1\n"
    );
    assert_eq!(
        issuer_lines(
            &config,
            &["NINELIVES_ISSUER_NAME"],
            false,
            &[7; 16],
            None,
            &[]
        ),
        b"NINELIVES_ISSUER_NAME=issuer.cluster.example\n"
    );
    assert_eq!(
        issuer_lines(&config, &["NINELIVES_ATTESTED"], false, &[7; 16], None, &[]),
        b"NINELIVES_ATTESTED=0\n"
    );
    assert_eq!(
        issuer_lines(
            &config,
            &["NINELIVES_INCARNATION"],
            false,
            &[0x0f; 16],
            None,
            &[]
        ),
        format!("NINELIVES_INCARNATION={}\n", "0f".repeat(16)).into_bytes()
    );
    assert!(issuer_lines(&config, JOIN_ENV, true, &[7; 16], None, &[]).is_empty());
    // The bootstrap token, in lowercase hex, last, and only where listed.
    let mut token = [0u8; 32];
    token[0] = 0xab;
    token[31] = 0x0f;
    let hex = format!("ab{}0f", "00".repeat(30));
    assert_eq!(
        issuer_lines(
            &config,
            &["FELIX_BOOTSTRAP_TOKEN", "NINELIVES_ATTESTED"],
            false,
            &[7; 16],
            Some(&token),
            &[]
        ),
        format!("NINELIVES_ATTESTED=0\nFELIX_BOOTSTRAP_TOKEN={hex}\n").into_bytes()
    );
    assert!(
        issuer_lines(
            &config,
            &["NINELIVES_ATTESTED"],
            false,
            &[7; 16],
            Some(&token),
            &[]
        ) == b"NINELIVES_ATTESTED=0\n"
    );
    // The bootstrap listener's default, `on`, last, only where listed and
    // only when the answer has no choice of its own.
    let listener = &["NINELIVES_ATTESTED", "NINELIVES_BOOTSTRAP_LISTENER"];
    assert_eq!(
        issuer_lines(&config, listener, false, &[7; 16], None, &[]),
        b"NINELIVES_ATTESTED=0\nNINELIVES_BOOTSTRAP_LISTENER=on\n"
    );
    let chosen = [("NINELIVES_BOOTSTRAP_LISTENER".to_owned(), "off".to_owned())];
    assert_eq!(
        issuer_lines(&config, listener, false, &[7; 16], None, &chosen),
        b"NINELIVES_ATTESTED=0\n"
    );
    assert_eq!(
        issuer_lines(&config, &["NINELIVES_ATTESTED"], false, &[7; 16], None, &[]),
        b"NINELIVES_ATTESTED=0\n"
    );
}

/// A core machine's join makes the control plane's bootstrap token: 32
/// fresh bytes in lowercase hex, saved with the issuer lines, different on
/// every join. No other role gets one.
#[test]
fn a_core_join_saves_a_fresh_bootstrap_token() {
    let join_env: &[&str] = &[
        "FELIXD_NODE_ID",
        "FELIX_BROKERS",
        "NINELIVES_ATTESTED",
        "FELIX_BOOTSTRAP_TOKEN",
    ];
    let token_of = |role: Role| {
        let cas = Cas::new();
        let disk = Disk::default();
        let mut issuer = Issuer::new(vec![hello(), challenge(role), issued(&cas, role, "node-7")]);
        let config = config_with(&["192.0.2.1:7443"], &cas);
        let local = Local {
            join_env,
            now: &now,
        };
        assert_eq!(
            exchange(&mut issuer, &disk, &config, &local, None),
            Ok(Outcome::Saved)
        );
        let lines = String::from_utf8(disk.file(crate::state::ISSUERS).unwrap()).unwrap();
        lines
            .lines()
            .find_map(|l| l.strip_prefix("FELIX_BOOTSTRAP_TOKEN="))
            .map(str::to_owned)
    };
    let first = token_of(Role::Core).unwrap();
    assert_eq!(first.len(), 64);
    assert!(
        first
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_ne!(token_of(Role::Core).unwrap(), first);
    assert_eq!(token_of(Role::Storage), None);
    assert_eq!(token_of(Role::Worker), None);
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
    let join_env: &[&str] = &[
        "FELIXD_NODE_ID",
        "FELIX_BROKERS",
        "NINELIVES_ISSUERS",
        "NINELIVES_ATTESTED",
    ];
    let local = Local {
        join_env,
        now: &now,
    };
    assert_eq!(
        exchange(&mut issuer, &disk, &config, &local, None),
        Ok(Outcome::Saved)
    );
    assert_eq!(
        disk.file(crate::state::ISSUERS).unwrap(),
        b"NINELIVES_ISSUERS=192.0.2.1:7443\nNINELIVES_ATTESTED=0\n"
    );
}
