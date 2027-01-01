#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

use ninelives_join::state::Role;
use ninelives_join::wire::Kind;

use super::*;
use crate::entry::Entry;
use crate::renew::tests::{HOUR_MS, Lab, Machine, NOW};

const MINUTE_MS: u64 = 60_000;

fn key(lab: &Lab) -> Key {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &lab.rng).unwrap();
    Key::from_pkcs8(pkcs8.as_ref(), &lab.rng).unwrap()
}

fn assertions(lab: &Lab) -> Assertions {
    let names = Names::new("issuer.lab.example", "cp.lab.example").unwrap();
    Assertions::new(names, key(lab), Some(key(lab)))
}

fn assert_as(lab: &mut Lab, a: &mut Assertions, client: &[u8], now: u64) -> (Message, Note) {
    a.assert(&mut lab.reg, &lab.w.cas, &lab.rng, client, now)
        .unwrap()
}

fn felixd(m: &Machine) -> &[u8] {
    m.leaf(Kind::FelixdClient)
}

fn refused(answer: (Message, Note)) -> (Refusal, Why) {
    match answer {
        (Message::Refused(r), Note::Refused(why)) => (r, why),
        other => panic!("not refused: {other:?}"),
    }
}

fn jwt(answer: (Message, Note)) -> String {
    match answer {
        (Message::Assertion { jwt, .. }, Note::Asserted) => jwt,
        other => panic!("not asserted: {other:?}"),
    }
}

fn unbase64url(text: &str) -> Vec<u8> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => panic!("not base64url: {c}"),
    };
    let mut out = Vec::new();
    for chunk in text.as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= u32::from(value(c)) << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    out
}

/// The token's header and claims, and whether `key` signed it.
fn open(jwt: &str, key: &Key) -> (String, String, bool) {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let input = format!("{}.{}", parts[0], parts[1]);
    let spki = key.spki().unwrap();
    let signed = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &spki[SPKI_PREFIX.len()..])
        .verify(input.as_bytes(), &unbase64url(parts[2]))
        .is_ok();
    (
        String::from_utf8(unbase64url(parts[0])).unwrap(),
        String::from_utf8(unbase64url(parts[1])).unwrap(),
        signed,
    )
}

fn subject(m: &Machine, kind: Kind) -> String {
    let p = cert::presented(m.leaf(kind)).unwrap();
    format!(
        "nl/{}/{}/{}",
        p.node,
        hex(&p.incarnation),
        Service::of(kind).name()
    )
}

#[test]
fn base64url_has_no_padding() {
    for (bytes, text) in [
        (b"".as_slice(), ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (b"fooba", "Zm9vYmE"),
        (b"foobar", "Zm9vYmFy"),
        (&[0xfb, 0xff], "-_8"),
    ] {
        assert_eq!(base64url(bytes), text);
        assert_eq!(unbase64url(text), bytes);
    }
}

#[test]
fn a_key_id_is_its_spki_hash() {
    let lab = Lab::new();
    let k = key(&lab);
    let digest = Sha256::digest(k.spki().unwrap());
    assert_eq!(k.id(), base64url(&digest[..16]));
    assert_eq!(k.id().len(), 22);
    assert_eq!(
        Key::from_pkcs8(b"not a key", &lab.rng).unwrap_err(),
        KeyError
    );
    assert!(!format!("{k:?}").contains("pair"));
}

#[test]
fn names_are_plain() {
    assert!(Names::new("issuer.example", "cp.example").is_ok());
    for bad in ["", "a\"b", "a\\b", "a b", "ä.example"] {
        assert_eq!(
            Names::new(bad, "cp.example").unwrap_err(),
            NameError(bad.into())
        );
        assert!(Names::new("issuer.example", bad).is_err());
    }
}

#[test]
fn felixd_gets_a_signed_token_with_its_claims() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    let written = lab.written();
    let token = jwt(assert_as(&mut lab, &mut a, felixd(&m), NOW + 1_500));
    let (header, claims, signed) = open(&token, a.active());
    assert!(signed);
    assert!(!open(&token, a.standby().unwrap()).2);
    assert_eq!(
        header,
        format!(
            r#"{{"alg":"ES256","kid":"{}","typ":"JWT"}}"#,
            a.active().id()
        )
    );
    let iat = NOW / 1000 + 1;
    let jti_at = claims.find(r#""jti":""#).unwrap() + 7;
    let jti = &claims[jti_at..jti_at + 22];
    assert_eq!(unbase64url(jti).len(), 16);
    assert_eq!(
        claims,
        format!(
            r#"{{"iss":"issuer.lab.example","sub":"{}","aud":"cp.lab.example","groups":["felixd"],"iat":{iat},"exp":{},"jti":"{jti}"}}"#,
            subject(&m, Kind::FelixdClient),
            iat + 60,
        )
    );
    // Not recorded: nothing is written for an assertion.
    assert_eq!(lab.written(), written);
    // Each token has its own jti.
    let again = jwt(assert_as(&mut lab, &mut a, felixd(&m), NOW + 1_500));
    assert_ne!(open(&again, a.active()).1, claims);
}

#[test]
fn a_broker_is_in_its_node_group() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    let token = jwt(assert_as(
        &mut lab,
        &mut a,
        m.leaf(Kind::BrokerControlPlaneClient),
        NOW,
    ));
    let (_, claims, signed) = open(&token, a.active());
    assert!(signed);
    let sub = subject(&m, Kind::BrokerControlPlaneClient);
    assert!(sub.ends_with("/broker"));
    assert!(claims.contains(&format!(r#""sub":"{sub}""#)));
    assert!(claims.contains(r#""groups":["broker","node-core-1"]"#));
}

/// The machine's own services are each a principal and a group of their own.
#[test]
fn a_machine_s_services_are_in_their_own_groups() {
    let mut lab = Lab::new();
    let core = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    for (kind, name) in [
        (Kind::CredentialsClient, "credentials"),
        (Kind::FiguresClient, "figures"),
        (Kind::AppsClient, "apps"),
    ] {
        let token = jwt(assert_as(&mut lab, &mut a, core.leaf(kind), NOW));
        let (_, claims, signed) = open(&token, a.active());
        assert!(signed);
        let sub = subject(&core, kind);
        assert!(sub.ends_with(&format!("/{name}")));
        assert!(claims.contains(&format!(r#""sub":"{sub}""#)));
        assert!(claims.contains(&format!(r#""groups":["{name}"]"#)));
    }
}

/// A core machine's felixd for the system programs is a node of their
/// namespaces (0019) and may run admission; its other felixd is neither.
#[test]
fn a_core_machine_s_system_felixd_is_a_node_of_the_system_programs() {
    let mut lab = Lab::new();
    let core = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    for (kind, groups) in [
        (
            Kind::FelixdSystemClient,
            r#""groups":["felixd-system","felixd-core"]"#,
        ),
        (Kind::FelixdClient, r#""groups":["felixd"]"#),
    ] {
        let token = jwt(assert_as(&mut lab, &mut a, core.leaf(kind), NOW));
        let (_, claims, _) = open(&token, a.active());
        assert!(claims.contains(groups), "{claims}");
    }
}

#[test]
fn a_machine_s_drivers_are_also_in_the_group_that_may_claim_it() {
    let mut lab = Lab::new();
    lab.join(1, "core-1", NOW);
    // A worker waits for a broker to reach.
    lab.join_as(Role::Storage, 2, "s1", NOW);
    let worker = lab.join_as(Role::Worker, 3, "w1", NOW);
    let mut a = assertions(&lab);
    for (kind, groups) in [
        (Kind::TunnelClient, r#"["tunnel"]"#),
        (Kind::VmQemuClient, r#"["vm-qemu","vm-qemu-node-w1"]"#),
        (
            Kind::StorageLocalClient,
            r#"["storage-local","storage-local-node-w1"]"#,
        ),
        (
            Kind::StorageReplicatedClient,
            r#"["storage-replicated","storage-replicated-node-w1"]"#,
        ),
        (
            Kind::StorageBoxClient,
            r#"["storage-box","storage-box-node-w1"]"#,
        ),
        (Kind::GuestDhcpClient, r#"["guest-dhcp"]"#),
        (
            Kind::VmConsoleClient,
            r#"["vm-console","vm-console-node-w1"]"#,
        ),
        (Kind::VmGuestClient, r#"["vm-guest"]"#),
    ] {
        let token = jwt(assert_as(&mut lab, &mut a, worker.leaf(kind), NOW));
        let (_, claims, _) = open(&token, a.active());
        assert!(
            claims.contains(&format!(r#""groups":{groups}"#)),
            "{claims}"
        );
    }
}

#[test]
fn only_felix_principals_get_one() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    for kind in [
        Kind::BrokerTls,
        Kind::BrokerInternal,
        Kind::ControlPlaneApi,
        Kind::ControlPlaneRaft,
        Kind::Credentials,
    ] {
        let answer = assert_as(&mut lab, &mut a, m.leaf(kind), NOW);
        assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Kind));
    }
    assert!(lab.alerts().is_empty());
}

#[test]
fn the_sixth_in_a_day_alerts_and_the_twenty_fifth_waits() {
    let mut lab = Lab::new();
    let mut m = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    let sub = subject(&m, Kind::FelixdClient);
    for i in 0..PER_DAY {
        let at = NOW + i as u64 * MINUTE_MS;
        jwt(assert_as(&mut lab, &mut a, felixd(&m), at));
        assert_eq!(
            lab.alerts().len(),
            usize::from(i + 1 >= ALERT_AT),
            "after {}",
            i + 1
        );
    }
    assert_eq!(
        lab.alerts(),
        vec![(AlertKind::Assertions, sub.into_bytes())]
    );
    // The broker on the same node is another principal.
    jwt(assert_as(
        &mut lab,
        &mut a,
        m.leaf(Kind::BrokerControlPlaneClient),
        NOW + HOUR_MS,
    ));
    // The 25th waits for the first to leave the 24 hours, within the
    // most the wire carries, an hour.
    let answer = assert_as(&mut lab, &mut a, felixd(&m), NOW + HOUR_MS);
    assert_eq!(
        refused(answer),
        (Refusal::Retry(Duration::from_secs(3600)), Why::Limit)
    );
    // Renewed, so a certificate outlives the first day.
    let at = NOW + 12 * HOUR_MS;
    let (new, (message, _)) = lab.renew_service(&m, Service::Felixd, at);
    let Message::Renewed { certs, .. } = message else {
        panic!("not renewed")
    };
    m.adopt(&new, &certs);
    let answer = assert_as(&mut lab, &mut a, felixd(&m), NOW + 24 * HOUR_MS - 1_500);
    assert_eq!(
        refused(answer),
        (Refusal::Retry(Duration::from_secs(2)), Why::Limit)
    );
    jwt(assert_as(&mut lab, &mut a, felixd(&m), NOW + 24 * HOUR_MS));
    // A refusal for the limit is not counted, and no second alert comes
    // while the count stays above six.
    assert_eq!(lab.alerts().len(), 1);
}

#[test]
fn a_renewed_service_keeps_its_count() {
    let mut lab = Lab::new();
    let mut m = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    for i in 0..5 {
        jwt(assert_as(&mut lab, &mut a, felixd(&m), NOW + i * MINUTE_MS));
    }
    let at = NOW + 12 * HOUR_MS;
    let (new, (message, _)) = lab.renew_service(&m, Service::Felixd, at);
    let Message::Renewed { certs, .. } = message else {
        panic!("not renewed")
    };
    m.adopt(&new, &certs);
    jwt(assert_as(&mut lab, &mut a, felixd(&m), at));
    assert_eq!(
        lab.alerts(),
        vec![(
            AlertKind::Assertions,
            subject(&m, Kind::FelixdClient).into_bytes()
        )]
    );
}

#[test]
fn a_superseded_certificate_is_refused_and_alerted() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    let at = NOW + 12 * HOUR_MS;
    let (_, (message, _)) = lab.renew_service(&m, Service::Felixd, at);
    assert!(matches!(message, Message::Renewed { .. }));
    let answer = assert_as(&mut lab, &mut a, felixd(&m), at);
    assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Superseded));
    assert_eq!(
        lab.alerts(),
        vec![(
            AlertKind::SerialSuperseded,
            m.serial(Kind::FelixdClient).to_vec()
        )]
    );
}

#[test]
fn a_refused_serial_or_revoked_node_is_refused_and_alerted() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    let serial = m.serial(Kind::FelixdClient);
    lab.reg
        .commit(&Entry::SerialRefused {
            serial,
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    let answer = assert_as(&mut lab, &mut a, felixd(&m), NOW);
    assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Refused));
    lab.reg
        .commit(&Entry::NodeRevoked {
            node: "core-1".into(),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    let broker = m.leaf(Kind::BrokerControlPlaneClient);
    let answer = assert_as(&mut lab, &mut a, broker, NOW);
    assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Refused));
    assert_eq!(
        lab.alerts(),
        vec![
            (AlertKind::SerialRefused, serial.to_vec()),
            (
                AlertKind::SerialRefused,
                m.serial(Kind::BrokerControlPlaneClient).to_vec()
            ),
        ]
    );
}

#[test]
fn an_expired_or_foreign_certificate_gets_nothing() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    // A break-glass window opens renewal past expiry, nothing else.
    lab.break_glass(NOW, NOW + 48 * HOUR_MS, NOW);
    let answer = assert_as(&mut lab, &mut a, felixd(&m), NOW + 24 * HOUR_MS);
    assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Expired));
    let mut elsewhere = Lab::new();
    let theirs = elsewhere.join(1, "core-1", NOW);
    for client in [b"not a certificate".as_slice(), felixd(&theirs)] {
        let answer = assert_as(&mut lab, &mut a, client, NOW);
        assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Certificate));
    }
    assert!(lab.alerts().is_empty());
}

#[test]
fn activate_swaps_in_the_standby_and_signs_with_it() {
    let mut lab = Lab::new();
    let mut a = assertions(&lab);
    let first = a.active().kid();
    let second = a.standby().unwrap().kid();
    assert_eq!(
        first.to_vec(),
        Sha256::digest(a.active().spki().unwrap())[..16]
    );
    assert_eq!(a.active().id(), base64url(&first));
    assert_eq!(a.activate(&[9; 16]), Err(UnknownKey));
    assert_eq!(a.active().kid(), first);
    assert_eq!(a.standby().unwrap().kid(), second);
    a.activate(&first).unwrap();
    assert_eq!(a.active().kid(), first);
    a.activate(&second).unwrap();
    assert_eq!(
        (a.active().kid(), a.standby().unwrap().kid()),
        (second, first)
    );
    let m = lab.join(1, "core-1", NOW);
    let token = jwt(assert_as(&mut lab, &mut a, felixd(&m), NOW + 1_500));
    let (header, _, signed) = open(&token, a.active());
    assert!(signed);
    assert!(
        header.contains(&format!(r#""kid":"{}""#, base64url(&second))),
        "{header}"
    );
}

/// A registry with a root-signed operator list, for operators' assertions
/// (formation.md, "Operators' Felix access").
struct Desk {
    root: crate::operators::tests::Root,
    disk: crate::renew::tests::MemDisk,
    reg: Registry<crate::renew::tests::MemDisk>,
    cas: Cas,
    rng: ring::rand::SystemRandom,
    ana: Vec<u8>,
    bo: Vec<u8>,
}

impl Desk {
    /// List 1 of ana and bo, good for 30 days from NOW.
    fn new() -> Self {
        let root = crate::operators::tests::Root::new();
        let disk = crate::renew::tests::MemDisk::default();
        let mut reg = Registry::create(disk.clone(), root.start()).unwrap();
        let ana = crate::cert::tests::TestCa::new("ana").root;
        let bo = crate::cert::tests::TestCa::new("bo").root;
        let mut names = vec![("ana", operator_hash(&ana)), ("bo", operator_hash(&bo))];
        names.sort();
        let list = root.list(1, NOW + 30 * 24 * HOUR_MS, &names);
        reg.commit(&Entry::Operators {
            change: crate::entry::OperatorChange::List(list),
            operator: "ceremony".into(),
            time: NOW,
        })
        .unwrap();
        Self {
            root,
            disk,
            reg,
            cas: crate::cert::tests::World::new().cas,
            rng: ring::rand::SystemRandom::new(),
            ana,
            bo,
        }
    }

    fn assert(&mut self, a: &mut Assertions, client: &[u8], now: u64) -> (Message, Note) {
        a.assert(&mut self.reg, &self.cas, &self.rng, client, now)
            .unwrap()
    }

    fn alerts(&self) -> Vec<(AlertKind, Vec<u8>)> {
        crate::log::read(&self.disk.bytes.borrow())
            .unwrap()
            .entries
            .into_iter()
            .filter_map(|(e, _)| match e {
                Entry::Alert { kind, subject, .. } => Some((kind, subject)),
                _ => None,
            })
            .collect()
    }

    fn assertions(&self) -> Assertions {
        let key = || {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.rng).unwrap();
            Key::from_pkcs8(pkcs8.as_ref(), &self.rng).unwrap()
        };
        Assertions::new(
            Names::new("issuer.lab.example", "cp.lab.example").unwrap(),
            key(),
            None,
        )
    }
}

fn operator_hash(cert: &[u8]) -> crate::entry::Hash {
    crate::state::key_hash(ninelives_join::der::parse(cert).unwrap().spki)
}

fn operator_jwt(answer: (Message, Note), name: &str) -> String {
    match answer {
        (Message::Assertion { jwt, .. }, Note::Operator(who)) if who == name => jwt,
        other => panic!("not asserted for {name}: {other:?}"),
    }
}

#[test]
fn a_listed_operator_gets_one_in_the_operators_group() {
    let mut desk = Desk::new();
    let mut a = desk.assertions();
    let written = desk.disk.bytes.borrow().len();
    let ana = desk.ana.clone();
    let token = operator_jwt(desk.assert(&mut a, &ana, NOW + 1_500), "ana");
    let (_, claims, signed) = open(&token, a.active());
    assert!(signed);
    let iat = NOW / 1000 + 1;
    let jti_at = claims.find(r#""jti":""#).unwrap() + 7;
    let jti = &claims[jti_at..jti_at + 22];
    assert_eq!(
        claims,
        format!(
            r#"{{"iss":"issuer.lab.example","sub":"op/ana","aud":"cp.lab.example","groups":["operators"],"iat":{iat},"exp":{},"jti":"{jti}"}}"#,
            iat + 60,
        )
    );
    assert_eq!(operator_subject("ana"), "op/ana");
    // Not recorded, as a machine's is not.
    assert_eq!(desk.disk.bytes.borrow().len(), written);
}

#[test]
fn an_operator_is_counted_and_alerted_like_any_principal() {
    let mut desk = Desk::new();
    let mut a = desk.assertions();
    let (ana, bo) = (desk.ana.clone(), desk.bo.clone());
    for i in 0..PER_DAY {
        let at = NOW + i as u64 * MINUTE_MS;
        operator_jwt(desk.assert(&mut a, &ana, at), "ana");
        assert_eq!(desk.alerts().len(), usize::from(i + 1 >= ALERT_AT));
    }
    assert_eq!(
        desk.alerts(),
        vec![(AlertKind::Assertions, b"op/ana".to_vec())]
    );
    let answer = desk.assert(&mut a, &ana, NOW + HOUR_MS);
    assert_eq!(
        refused(answer),
        (Refusal::Retry(Duration::from_secs(3600)), Why::Limit)
    );
    // Another operator is another principal.
    operator_jwt(desk.assert(&mut a, &bo, NOW + HOUR_MS), "bo");
    // The first leaves the window after a day.
    operator_jwt(desk.assert(&mut a, &ana, NOW + 24 * HOUR_MS), "ana");
}

#[test]
fn a_removed_operator_gets_none() {
    let mut desk = Desk::new();
    let mut a = desk.assertions();
    let (ana, bo) = (desk.ana.clone(), desk.bo.clone());
    desk.reg
        .commit(&Entry::Operators {
            change: crate::entry::OperatorChange::Removed("bo".into()),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    let answer = desk.assert(&mut a, &bo, NOW + 1_000);
    assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Operator));
    operator_jwt(desk.assert(&mut a, &ana, NOW + 1_000), "ana");
    // A newer list without the removal brings bo back, as it does for
    // Admin.
    let mut names = vec![("ana", operator_hash(&ana)), ("bo", operator_hash(&bo))];
    names.sort();
    let list = desk.root.list(2, NOW + 30 * 24 * HOUR_MS, &names);
    desk.reg
        .commit(&Entry::Operators {
            change: crate::entry::OperatorChange::List(list),
            operator: "ana".into(),
            time: NOW + 2_000,
        })
        .unwrap();
    operator_jwt(desk.assert(&mut a, &bo, NOW + 3_000), "bo");
    assert!(desk.alerts().is_empty());
}

#[test]
fn an_operator_gets_none_once_the_list_has_run_out() {
    let mut desk = Desk::new();
    let mut a = desk.assertions();
    let ana = desk.ana.clone();
    let after = NOW + 30 * 24 * HOUR_MS;
    let answer = desk.assert(&mut a, &ana, after);
    assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Operator));
    operator_jwt(desk.assert(&mut a, &ana, after - 1), "ana");
}

#[test]
fn a_self_signed_certificate_off_the_list_is_no_operator() {
    let mut desk = Desk::new();
    let mut a = desk.assertions();
    let stranger = crate::cert::tests::TestCa::new("cy").root;
    let answer = desk.assert(&mut a, &stranger, NOW);
    // Read as a machine's certificate, which it is not.
    assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Certificate));
}

#[test]
fn a_machine_still_gets_its_own_beside_operators() {
    // A machine's certificate is never read as an operator's, whatever
    // the list holds.
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let mut a = assertions(&lab);
    let token = jwt(assert_as(&mut lab, &mut a, felixd(&m), NOW));
    assert!(
        open(&token, a.active())
            .1
            .contains(r#""groups":["felixd"]"#)
    );
}
