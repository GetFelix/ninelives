#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use super::*;
use crate::login::tests::{Keys, people_cert};
use crate::tokens::tests::{answer, b64, scratch};

const NOW: u64 = 1_900_000_000;
const PRINCIPAL: &str = "abababababababababababababababababababababababababababababababab";
const ID_TOKEN: &[u8] = b"idp.id-token.sig";

/// A Felix token for `sub` that ends at `exp`, signed by nobody: fx reads
/// `exp` and `sub` only.
pub(crate) fn person_jwt(exp: u64, sub: &str, tag: &str) -> String {
    format!(
        "{}.{}.c2ln",
        b64(br#"{"alg":"EdDSA"}"#),
        b64(format!(r#"{{"sub":"{sub}","exp":{exp},"t":"{tag}"}}"#).as_bytes())
    )
}

pub(crate) fn granted(access: &str, refresh: &str) -> Vec<u8> {
    answer(
        200,
        &format!(
            r#"{{"felix_token":"{access}","expires_in":900,"token_type":"Bearer","refresh_token":"{refresh}","refresh_expires_in":43200}}"#
        ),
    )
}

/// What the fake control plane was sent, and its answers in order; with
/// none queued, a fresh pair of tokens for [`PRINCIPAL`].
#[derive(Default)]
pub(crate) struct Calls {
    pub(crate) exchanges: Vec<(Vec<u8>, Audience)>,
    pub(crate) refreshes: Vec<(Vec<u8>, Audience)>,
    pub(crate) answers: VecDeque<Result<Vec<u8>, Failed>>,
    /// Each certificate chain and key the control plane was reached with.
    pub(crate) presented: Vec<(Vec<Vec<u8>>, Vec<u8>)>,
}

#[derive(Clone, Default)]
pub(crate) struct Fake(pub(crate) Rc<RefCell<Calls>>);

impl Fake {
    pub(crate) fn then(self, a: Result<Vec<u8>, Failed>) -> Self {
        self.0.borrow_mut().answers.push_back(a);
        self
    }

    fn next(&self) -> Result<Vec<u8>, Failed> {
        let mut calls = self.0.borrow_mut();
        let n = calls.exchanges.len() + calls.refreshes.len();
        calls.answers.pop_front().unwrap_or_else(|| {
            Ok(granted(
                &person_jwt(4_000_000_000, PRINCIPAL, &format!("a{n}")),
                &format!("rid{n}.secret{n}"),
            ))
        })
    }
}

impl Felix for Fake {
    fn exchange(&mut self, token: &[u8], audience: Audience) -> Result<Vec<u8>, Failed> {
        self.0
            .borrow_mut()
            .exchanges
            .push((token.to_vec(), audience));
        self.next()
    }

    fn refresh(&mut self, refresh: &[u8], audience: Audience) -> Result<Vec<u8>, Failed> {
        self.0
            .borrow_mut()
            .refreshes
            .push((refresh.to_vec(), audience));
        self.next()
    }
}

impl crate::login::Mint for Fake {
    fn connect(&mut self, who: &Identity) -> Result<Box<dyn Felix>, String> {
        self.0
            .borrow_mut()
            .presented
            .push((who.chain.clone(), who.pkcs8.to_vec()));
        Ok(Box::new(self.clone()))
    }
}

fn lost() -> Failed {
    Failed {
        sent: true,
        message: "the answer was lost".to_owned(),
    }
}

/// A signed-in person: `person.pem` in `store` for a new key, which `keys`
/// holds, until `until`.
fn signed_in(store: &Store, keys: &mut Keys, until: u64) -> Identity {
    let rng = ring::rand::SystemRandom::new();
    let doc = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &rng,
    )
    .unwrap();
    let spki = spki_of(doc.as_ref()).unwrap();
    let leaf = people_cert(&spki, NOW - 300, until, PRINCIPAL);
    let mut text = Vec::new();
    pem::push(&mut text, pem::CERTIFICATE, &leaf);
    pem::push(&mut text, pem::CERTIFICATE, &[0x30, 0]);
    store.write_file(&store.file_path(FILE), &text).unwrap();
    keys.put(&key_name(store), doc.as_ref(), 3600).unwrap();
    load(store, keys, NOW).unwrap().unwrap()
}

fn setup(name: &str) -> (PathBuf, Store, Keys, Identity) {
    let root = scratch(name);
    let store = Store::open(&root, "cluster").unwrap();
    let mut keys = Keys::default();
    let who = signed_in(&store, &mut keys, NOW + 12 * 3600);
    (root, store, keys, who)
}

fn held(keys: &Keys, who: &Identity, refresh: bool) -> Option<(String, u32)> {
    keys.kept
        .get(&token_name(&who.key, AUDIENCE, refresh))
        .map(|(v, ttl)| (String::from_utf8(v.clone()).unwrap(), *ttl))
}

/// No file in the tenant's directory holds `secret` (I6).
fn in_no_file(root: &std::path::Path, secret: &[u8]) {
    for entry in std::fs::read_dir(root.join("cluster")).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap_or_default();
        assert!(
            !bytes.windows(secret.len()).any(|w| w == secret),
            "{} holds a secret",
            path.display()
        );
    }
}

#[test]
fn the_exchange_presents_the_id_token_over_the_person_s_certificate_and_keeps_nothing_in_a_file() {
    let (root, store, mut keys, who) = setup("session-exchange");
    let mut felix = Fake::default();
    let mut mint: Box<dyn Felix> = crate::login::Mint::connect(&mut felix, &who).unwrap();
    let got = exchange(&store, &mut keys, &who, mint.as_mut(), ID_TOKEN, NOW).unwrap();
    assert_eq!(got, Exchanged::Session);
    let calls = felix.0.borrow();
    // Once, for the brokers, with the ID token; no refresh, since the token
    // is good for long enough.
    assert_eq!(calls.exchanges, [(ID_TOKEN.to_vec(), Audience::Broker)]);
    assert!(calls.refreshes.is_empty());
    // Over the person's own certificate, the leaf then the intermediate,
    // and its key.
    assert_eq!(calls.presented, [(who.chain.clone(), who.pkcs8.to_vec())]);
    // Both tokens are in the keyring, the refresh token until the
    // certificate ends, the access token until it does.
    let (refresh, refresh_ttl) = held(&keys, &who, true).unwrap();
    assert_eq!((refresh.as_str(), refresh_ttl), ("rid1.secret1", 12 * 3600));
    let (access, access_ttl) = held(&keys, &who, false).unwrap();
    assert_eq!(felixtoken::jwt_exp(access.as_bytes()), Some(4_000_000_000));
    assert_eq!(access_ttl, 12 * 3600, "never past the certificate");
    // Neither, nor the ID token nor the key, is in any file.
    for secret in [
        refresh.as_bytes(),
        access.as_bytes(),
        ID_TOKEN,
        who.pkcs8.as_slice(),
    ] {
        in_no_file(&root, secret);
    }
    let files: Vec<String> = std::fs::read_dir(root.join("cluster"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    let mut files = files;
    files.sort();
    assert_eq!(files, ["lock", "person.pem"]);
}

#[test]
fn a_token_that_ends_with_the_id_token_is_refreshed_at_once() {
    let (_root, store, mut keys, who) = setup("session-short");
    // An ID token that ends in five minutes: Felix's token ends with it.
    let mut felix = Fake::default().then(Ok(granted(
        &person_jwt(NOW + 300, PRINCIPAL, "short"),
        "rid.short",
    )));
    let got = exchange(&store, &mut keys, &who, &mut felix, ID_TOKEN, NOW).unwrap();
    assert_eq!(got, Exchanged::Session);
    let calls = felix.0.borrow();
    assert_eq!(calls.refreshes, [(b"rid.short".to_vec(), Audience::Broker)]);
    assert!(held(&keys, &who, false).unwrap().0.contains('.'));
    assert_ne!(held(&keys, &who, true).unwrap().0, "rid.short");
}

#[test]
fn only_felix_s_own_no_permissions_is_read_as_no_grants() {
    assert!(no_permissions(
        r#"{"code":"forbidden","message":"no permissions","request_id":null}"#
    ));
    assert!(!no_permissions(
        r#"{"code":"forbidden","message":"issuer not allowed"}"#
    ));
    assert!(!no_permissions("no permissions"));
}

#[test]
fn no_permission_at_the_brokers_is_a_sign_in_with_no_session() {
    let (_root, store, mut keys, who) = setup("session-nogrants");
    keys.put(&token_name(&who.key, AUDIENCE, true), b"old.chain", 60)
        .unwrap();
    let mut felix = Fake::default().then(Ok(answer(
        403,
        r#"{"code":"forbidden","message":"no permissions","request_id":null}"#,
    )));
    let got = exchange(&store, &mut keys, &who, &mut felix, ID_TOKEN, NOW).unwrap();
    assert_eq!(got, Exchanged::NoGrants);
    // The last sign-in's chain went, and nothing came in its place.
    assert_eq!(held(&keys, &who, true), None);
    assert_eq!(held(&keys, &who, false), None);
    assert!(!has_chain(&mut keys, &who).unwrap());
}

#[test]
fn a_refused_exchange_or_a_token_for_another_principal_keeps_nothing() {
    let (_root, store, mut keys, who) = setup("session-refused");
    let mut felix = Fake::default().then(Ok(answer(
        401,
        r#"{"code":"invalid_token","message":"invalid token"}"#,
    )));
    let e = exchange(&store, &mut keys, &who, &mut felix, ID_TOKEN, NOW).unwrap_err();
    assert!(e.contains("did not take your ID token"), "{e}");
    assert_eq!(held(&keys, &who, true), None);

    let other = "cd".repeat(32);
    let mut felix = Fake::default().then(Ok(granted(
        &person_jwt(4_000_000_000, &other, "x"),
        "rid.other",
    )));
    let e = exchange(&store, &mut keys, &who, &mut felix, ID_TOKEN, NOW).unwrap_err();
    assert!(e.contains("another principal"), "{e}");
    assert_eq!(held(&keys, &who, true), None);
    assert_eq!(held(&keys, &who, false), None);

    // An answer that never came: nothing kept, the error is the
    // connection's.
    let mut felix = Fake::default().then(Err(Failed {
        sent: false,
        message: "could not reach the control plane".to_owned(),
    }));
    let e = exchange(&store, &mut keys, &who, &mut felix, ID_TOKEN, NOW).unwrap_err();
    assert!(e.contains("could not reach"), "{e}");
    assert_eq!(held(&keys, &who, true), None);
}

#[test]
fn a_good_token_is_used_as_it_is_and_one_near_its_end_is_refreshed_over_the_same_certificate() {
    let (_root, store, mut keys, who) = setup("session-ensure");
    let mut felix = Fake::default().then(Ok(granted(
        &person_jwt(NOW + 900, PRINCIPAL, "first"),
        "rid.first",
    )));
    exchange(&store, &mut keys, &who, &mut felix, ID_TOKEN, NOW).unwrap();
    // Within the 10 minutes' margin: as it is, nothing sent.
    let (token, got) = ensure(&store, &mut keys, &who, &mut felix, NOW + 299).unwrap();
    assert_eq!(got, Got::Held);
    assert_eq!(*token, person_jwt(NOW + 900, PRINCIPAL, "first"));
    assert!(felix.0.borrow().refreshes.is_empty());
    // Under 10 minutes left: refreshed with the refresh token held.
    let (token, got) = ensure(&store, &mut keys, &who, &mut felix, NOW + 301).unwrap();
    assert_eq!(got, Got::Refreshed);
    assert_ne!(*token, person_jwt(NOW + 900, PRINCIPAL, "first"));
    assert_eq!(
        felix.0.borrow().refreshes,
        [(b"rid.first".to_vec(), Audience::Broker)]
    );
    assert_eq!(held(&keys, &who, true).unwrap().0, "rid2.secret2");
    // The refreshed token is held now.
    let (again, got) = ensure(&store, &mut keys, &who, &mut felix, NOW + 302).unwrap();
    assert_eq!((got, again), (Got::Held, token));
}

#[test]
fn a_refused_refresh_ends_the_session() {
    for (status, body) in [
        (
            401,
            r#"{"code":"invalid_token","message":"invalid refresh token"}"#,
        ),
        (
            403,
            r#"{"code":"forbidden","message":"no permissions","request_id":null}"#,
        ),
        (
            401,
            r#"{"code":"certificate_mismatch","message":"certificate not issued to the token's principal"}"#,
        ),
    ] {
        let (_root, store, mut keys, who) = setup("session-ended");
        let mut felix = Fake::default();
        exchange(&store, &mut keys, &who, &mut felix, ID_TOKEN, NOW).unwrap();
        keys.remove(&token_name(&who.key, AUDIENCE, false)).unwrap();
        let mut felix = felix.then(Ok(answer(status, body)));
        let e = ensure(&store, &mut keys, &who, &mut felix, NOW).unwrap_err();
        assert!(e.contains("Felix ended your session"), "{e}");
        assert!(e.contains("fx login --idp again"), "{e}");
        assert!(!has_chain(&mut keys, &who).unwrap());
        // Nothing left to refresh with: no request goes out.
        let before = felix.0.borrow().refreshes.len();
        let e = ensure(&store, &mut keys, &who, &mut felix, NOW).unwrap_err();
        assert!(e.contains("no Felix session"), "{e}");
        assert_eq!(felix.0.borrow().refreshes.len(), before);
    }
}

#[test]
fn a_refresh_whose_answer_was_lost_is_never_sent_again_and_one_never_sent_is_kept() {
    let (_root, store, mut keys, who) = setup("session-lost");
    let mut felix = Fake::default();
    exchange(&store, &mut keys, &who, &mut felix, ID_TOKEN, NOW).unwrap();
    keys.remove(&token_name(&who.key, AUDIENCE, false)).unwrap();
    let mut felix = felix
        .then(Err(Failed {
            sent: false,
            message: "could not reach the control plane".to_owned(),
        }))
        .then(Err(lost()));
    let e = ensure(&store, &mut keys, &who, &mut felix, NOW).unwrap_err();
    assert!(e.contains("could not reach"), "{e}");
    assert!(has_chain(&mut keys, &who).unwrap(), "never sent: kept");
    let e = ensure(&store, &mut keys, &who, &mut felix, NOW).unwrap_err();
    assert!(e.contains("set aside"), "{e}");
    assert!(!has_chain(&mut keys, &who).unwrap());
    let sent = felix.0.borrow().refreshes.len();
    assert!(ensure(&store, &mut keys, &who, &mut felix, NOW).is_err());
    assert_eq!(felix.0.borrow().refreshes.len(), sent, "not sent again");
}

#[test]
fn the_certificate_must_be_there_good_for_ten_minutes_and_with_its_key() {
    let root = scratch("session-load");
    let store = Store::open(&root, "cluster").unwrap();
    let mut keys = Keys::default();
    assert!(matches!(
        load(&store, &mut keys, NOW).unwrap(),
        Err(Missing::NotSignedIn)
    ));
    let who = signed_in(&store, &mut keys, NOW + 3600);
    assert_eq!(who.principal, PRINCIPAL);
    assert_eq!(who.chain.len(), 2);
    assert!(matches!(
        load(&store, &mut keys, NOW + 3600 - 599).unwrap(),
        Err(Missing::Ending)
    ));
    assert!(matches!(
        load(&store, &mut keys, NOW - 301).unwrap(),
        Err(Missing::Ending)
    ));
    // Another key in the keyring under the name, or none.
    let rng = ring::rand::SystemRandom::new();
    let other = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &rng,
    )
    .unwrap();
    keys.put(&who.key, other.as_ref(), 60).unwrap();
    assert!(matches!(
        load(&store, &mut keys, NOW).unwrap(),
        Err(Missing::KeyGone)
    ));
    keys.remove(&who.key).unwrap();
    assert!(matches!(
        load(&store, &mut keys, NOW).unwrap(),
        Err(Missing::KeyGone)
    ));
    for m in [Missing::NotSignedIn, Missing::Ending, Missing::KeyGone] {
        assert!(m.say("cluster").contains("fx login --idp"), "{m:?}");
    }
    assert!(Missing::NotSignedIn.say("cluster").contains("--token-file"));
}

#[test]
fn a_session_presents_nothing_before_it_is_readied_or_when_nobody_signed_in() {
    let root = scratch("session-unready");
    let session = Session::new(Settings {
        tenant: "cluster".to_owned(),
        token_dir: root.clone(),
        control_plane: "cp.lab.example:8443".to_owned(),
        ca_file: "/nonexistent/ca.pem".into(),
        timeout: Duration::from_secs(1),
    });
    assert!(session.token().unwrap_err().contains("not readied"));
    assert!(session.identity().is_err());
    // No person.pem: no keyring is read and the control plane is not
    // reached.
    #[cfg(target_os = "linux")]
    {
        let e = session.prepare().unwrap_err();
        assert!(
            e.contains("nobody is signed in here for tenant cluster"),
            "{e}"
        );
    }
}

#[test]
fn keyring_names_are_the_sign_in_s_own() {
    assert_eq!(
        token_name("ninelives-fx:person:00ff", Audience::Broker, true),
        "ninelives-fx:person:00ff:broker.refresh"
    );
    assert_eq!(
        token_name("ninelives-fx:person:00ff", Audience::Broker, false),
        "ninelives-fx:person:00ff:broker.jwt"
    );
}

/// The person's certificate reaches the control plane, through
/// `Https::with_identity`, and the brokers, through the reader's held
/// credentials, and nothing else: not the issuer or `nl-people` (I7).
#[test]
fn i7_the_person_s_certificate_goes_only_to_the_control_plane_and_the_brokers() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let read = |name: &str| std::fs::read_to_string(src.join(name)).unwrap();
    let mut using_tls = Vec::new();
    let mut using_held = Vec::new();
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if text.contains(".tls()") {
                using_tls.push(name.clone());
            }
            if text.contains("with_identity(") {
                using_held.push(name);
            }
        }
    }
    using_tls.sort();
    using_held.sort();
    assert_eq!(using_tls, ["main.rs", "session.rs"]);
    assert_eq!(using_held, ["controlplane.rs", "main.rs", "session.rs"]);
    // Where main uses it, it is for the control plane.
    let main = read("main.rs");
    let at = main.find("who.tls()").unwrap();
    assert!(main[at..].contains("controlplane::Https::with_identity("));
    for other in ["people.rs", "issuer.rs", "idp.rs", "cluster.rs"] {
        assert!(!read(other).contains("session::"), "{other}");
    }
}

/// Every connection to the brokers is readied first, so a session's token
/// is refreshed before felix-client asks for it.
#[test]
fn every_connection_is_readied_first() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let main = std::fs::read_to_string(src.join("main.rs")).unwrap();
    assert_eq!(main.matches("conn::check_files(").count(), 1);
    assert_eq!(main.matches(".prepare()").count(), 1);
    let ready = main.find("fn ready(").unwrap();
    assert!(main[ready..].find("conn::check_files(").unwrap() < 300);
    // Each command, a function or an arm of `run`, readies before it connects.
    let starts: Vec<usize> = ["\nfn ", "\n        Command::"]
        .iter()
        .flat_map(|start| main.match_indices(start).map(|(at, _)| at))
        .collect();
    let mut connects = 0;
    for call in [
        "Felix::connect(",
        "felix::client(",
        "ninelives_start::connect(",
    ] {
        for (at, _) in main.match_indices(call) {
            let from = starts.iter().filter(|start| **start < at).max().unwrap();
            let before = &main[*from..at];
            let readied = before.contains("ready(&") || before.contains("ready(conn)");
            assert!(readied, "not readied: {before}");
            connects += 1;
        }
    }
    assert!(connects > 10, "{connects}");
}
