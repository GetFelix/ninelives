#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashMap;

use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};

use super::*;
use crate::session::tests::Fake;
use crate::tokens::tests::scratch;

const NOW: u64 = 1_900_000_000;
const ISS: &str = "https://idp.example";
const CLIENT: &str = "ninelives";

fn login_settings(dir: &std::path::Path) -> Login {
    Login {
        idp: ISS.to_owned(),
        client_id: CLIENT.to_owned(),
        tenant: "cluster".to_owned(),
        issuer_name: "issuer.lab.example".to_owned(),
        control_plane: "cp.lab.example:8443".to_owned(),
        ca_file: "/ca.pem".into(),
        issuer_root: [1; 32],
        people: vec!["10.0.0.1:7444".to_owned()],
        token_dir: dir.to_owned(),
        again: false,
        json: false,
    }
}

#[test]
fn the_words_and_settings_read_as_given() {
    let env = |var: &str| match var {
        "FX_IDP" => Some(ISS.to_owned()),
        "FX_IDP_CLIENT_ID" => Some(CLIENT.to_owned()),
        "FX_TENANT" => Some("cluster".to_owned()),
        "FX_ISSUER" => Some("10.0.0.1:7443,issuer.lab.example:7443".to_owned()),
        "FX_ISSUER_NAME" => Some("issuer.lab.example".to_owned()),
        "FX_ISSUER_ROOT" => Some("ab".repeat(32)),
        "FX_CONTROL_PLANE" => Some("cp.lab.example:8443".to_owned()),
        "FX_CA_FILE" => Some("/ca.pem".to_owned()),
        "XDG_STATE_HOME" => Some("/state".to_owned()),
        _ => None,
    };
    let l = parse(&["--again".to_owned()], &env).unwrap();
    assert_eq!(l.idp, ISS);
    assert_eq!(l.issuer_root, [0xab; 32]);
    assert_eq!(l.people, ["10.0.0.1:7444", "issuer.lab.example:7444"]);
    assert_eq!(l.token_dir, PathBuf::from("/state/ninelives-fx"));
    assert_eq!(l.control_plane, "cp.lab.example:8443");
    assert_eq!(l.ca_file, PathBuf::from("/ca.pem"));
    assert!(l.again);
    let l = parse(&["--people".to_owned(), "people.lab:9".to_owned()], &env).unwrap();
    assert_eq!(l.people, ["people.lab:9"]);
    for (words, says) in [
        (
            vec!["--idp", "http://idp.example"],
            "not an identity provider",
        ),
        (vec!["--tenant", "a/b"], "--tenant"),
        (vec!["--issuer-root", "zz"], "--issuer-root"),
        (vec!["--people", "nohost"], "--people"),
        (vec!["--token-dir", "relative"], "absolute"),
        (
            vec!["--control-plane", "10.0.0.1:8443"],
            "--control-plane is host:port",
        ),
        (vec!["--operator-cert", "/x"], "unknown word"),
        (vec!["--idp", ISS, "--idp", ISS], "given twice"),
    ] {
        let words: Vec<String> = words.into_iter().map(str::to_owned).collect();
        let e = parse(&words, &env).unwrap_err();
        assert!(e.contains(says), "{words:?}: {e}");
    }
    assert!(
        parse(&[], &|_| None)
            .unwrap_err()
            .contains("--idp or FX_IDP")
    );
}

#[test]
fn the_callback_gives_the_code_only_for_this_state() {
    let head = |target: &str| format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert_eq!(
        callback(&head("/cb?code=a%2Fb&state=s1"), "s1"),
        Callback::Code(Zeroizing::new("a/b".to_owned()))
    );
    assert!(matches!(
        callback(&head("/cb?code=a&state=other"), "s1"),
        Callback::Error(e) if e.contains("another request")
    ));
    assert!(matches!(
        callback(&head("/cb?code=a"), "s1"),
        Callback::Error(_)
    ));
    assert!(matches!(
        callback(&head("/cb?error=access_denied&error_description=no+mfa&state=s1"), "s1"),
        Callback::Error(e) if e.contains("access_denied: no mfa")
    ));
    assert!(matches!(
        callback(&head("/cb?state=s1&code="), "s1"),
        Callback::Error(_)
    ));
    assert_eq!(callback(&head("/favicon.ico"), "s1"), Callback::Other);
    assert_eq!(
        callback("POST /cb?code=a&state=s1 HTTP/1.1\r\n\r\n", "s1"),
        Callback::Other
    );
    assert_eq!(callback("", "s1"), Callback::Other);
}

#[test]
fn the_authorize_address_carries_pkce_the_nonce_and_max_age() {
    let url = authorize_url(
        "https://idp.example/auth?prompt=login",
        CLIENT,
        "http://127.0.0.1:5000/cb",
        "st",
        "no",
        "verifier",
    );
    let challenge = base64url(digest(&SHA256, b"verifier").as_ref());
    assert_eq!(
        url,
        format!(
            "https://idp.example/auth?prompt=login&response_type=code&client_id=ninelives&\
             redirect_uri=http%3A%2F%2F127.0.0.1%3A5000%2Fcb&scope=openid&state=st&nonce=no&\
             code_challenge={challenge}&code_challenge_method=S256&max_age=43200"
        )
    );
}

#[test]
fn the_nonce_commits_to_the_salt_and_the_key() {
    // As sign-in.md has it: b64url(SHA-256(salt || SPKI)).
    let salt = [0x5a; PERSON_SALT_LEN];
    let mut spki = [0u8; SPKI_LEN];
    spki[..SPKI_PREFIX.len()].copy_from_slice(&SPKI_PREFIX);
    let both = [salt.as_slice(), spki.as_slice()].concat();
    assert_eq!(
        nonce(&salt, &spki),
        base64url(digest(&SHA256, &both).as_ref())
    );
    let mut other = salt;
    other[0] ^= 1;
    assert_ne!(nonce(&other, &spki), nonce(&salt, &spki));
}

#[test]
fn only_an_id_token_is_taken_from_the_token_endpoint() {
    let t = id_token(
        200,
        br#"{"access_token":"at","refresh_token":"rt","id_token":"a.b.c"}"#,
    )
    .unwrap();
    assert_eq!(t.as_str(), "a.b.c");
    assert!(
        id_token(400, br#"{"error":"invalid_grant"}"#)
            .unwrap_err()
            .contains("invalid_grant")
    );
    assert!(id_token(200, br#"{"access_token":"at"}"#).is_err());
    assert!(id_token(200, b"<html>").is_err());
    let long = format!(r#"{{"id_token":"{}"}}"#, "a".repeat(MAX_ID_TOKEN + 1));
    assert!(id_token(200, long.as_bytes()).is_err());
    // An Entra ID token with its 200 groups is about 10 KB.
    let entra = format!(r#"{{"id_token":"{}"}}"#, "a".repeat(10_500));
    assert_eq!(id_token(200, entra.as_bytes()).unwrap().len(), 10_500);
}

/// Reads one DER TLV: its tag, its content and what follows.
fn read(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = der[0];
    let (len, at) = match der[1] {
        n if n < 0x80 => (usize::from(n), 2),
        0x81 => (usize::from(der[2]), 3),
        _ => ((usize::from(der[2]) << 8) | usize::from(der[3]), 4),
    };
    (tag, &der[at..at + len], &der[at + len..])
}

#[test]
fn the_request_is_a_self_signed_p256_pkcs10_with_no_subject() {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let request = csr(doc.as_ref(), &rng).unwrap();
    let (tag, outer, rest) = read(&request);
    assert_eq!((tag, rest.len()), (0x30, 0));
    let info_len = outer.len() - read(outer).2.len();
    let info_der = &outer[..info_len];
    let (_, info, after_info) = read(outer);
    let (tag, alg, after_alg) = read(after_info);
    assert_eq!(tag, 0x30);
    assert_eq!(alg, ninelives_join::der::ECDSA_WITH_SHA256);
    let (tag, bits, _) = read(after_alg);
    assert_eq!((tag, bits[0]), (0x03, 0));
    let (_, version, rest) = read(info);
    assert_eq!(version, [0]);
    let (tag, subject, rest) = read(rest);
    assert_eq!((tag, subject.len()), (0x30, 0));
    let spki = spki_of(doc.as_ref()).unwrap();
    assert!(rest.starts_with(&spki));
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &spki[SPKI_PREFIX.len()..])
        .verify(info_der, &bits[1..])
        .unwrap();
}

/// A People certificate as nl-people's would read: for `spki`, valid from
/// `from` to `until`, naming `principal`. Its signature is no one's, which
/// fx does not check: the brokers and the control plane do.
pub(crate) fn people_cert(spki: &[u8], from: u64, until: u64, principal: &str) -> Vec<u8> {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        super::tlv(tag, content).unwrap()
    }
    fn utc(secs: u64) -> Vec<u8> {
        // 2030-03-17 and around: fixed digits, as UTCTime.
        let days = secs / 86_400;
        let rest = secs % 86_400;
        let z = days as i64 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        tlv(
            0x17,
            format!(
                "{:02}{m:02}{d:02}{:02}{:02}{:02}Z",
                y % 100,
                rest / 3600,
                rest % 3600 / 60,
                rest % 60
            )
            .as_bytes(),
        )
    }
    let alg = tlv(0x30, ninelives_join::der::ECDSA_WITH_SHA256);
    let uri = format!("felix:principal:{principal}");
    let san = tlv(
        0x30,
        &[
            tlv(0x06, &[0x55, 0x1d, 0x11]),
            tlv(0x01, &[0xff]),
            tlv(0x04, &tlv(0x30, &tlv(0x86, uri.as_bytes()))),
        ]
        .concat(),
    );
    let tbs = tlv(
        0x30,
        &[
            tlv(0xa0, &tlv(0x02, &[2])),
            tlv(0x02, &[1]),
            alg.clone(),
            tlv(0x30, &[]),
            tlv(0x30, &[utc(from), utc(until)].concat()),
            tlv(0x30, &[]),
            spki.to_vec(),
            tlv(0xa3, &tlv(0x30, &san)),
        ]
        .concat(),
    );
    tlv(0x30, &[tbs, alg, tlv(0x03, &[0, 1, 2, 3])].concat())
}

struct Provider {
    pages: HashMap<String, Vec<u8>>,
    /// What the token endpoint was sent.
    posted: Vec<Vec<(String, String)>>,
    gets: usize,
}

impl Web for Provider {
    fn get(&mut self, url: &str) -> Result<Vec<u8>, String> {
        self.gets += 1;
        self.pages
            .get(url)
            .cloned()
            .ok_or_else(|| format!("{url}: 404"))
    }

    fn post_form(
        &mut self,
        url: &str,
        form: &[(&str, &str)],
    ) -> Result<(u16, Zeroizing<Vec<u8>>), String> {
        assert_eq!(url, format!("{ISS}/token"));
        self.posted.push(
            form.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        Ok((
            200,
            Zeroizing::new(br#"{"access_token":"at","id_token":"head.claims.sig"}"#.to_vec()),
        ))
    }
}

fn provider() -> Provider {
    let mut pages = HashMap::new();
    pages.insert(
        format!("{ISS}/.well-known/openid-configuration"),
        crate::idp::tests::discovery(ISS).into_bytes(),
    );
    Provider {
        pages,
        posted: Vec::new(),
        gets: 0,
    }
}

struct Back {
    states: Vec<String>,
}

impl Redirect for Back {
    fn uri(&self) -> String {
        "http://127.0.0.1:5555/cb".to_owned()
    }

    fn wait(&mut self, state: &str) -> Result<Zeroizing<String>, String> {
        self.states.push(state.to_owned());
        Ok(Zeroizing::new("the-code".to_owned()))
    }
}

/// nl-people as far as a sign-in goes: what it was sent, and a
/// certificate for the request's key, or a refusal.
type Answer = Box<dyn FnMut(&Person) -> Result<Chain, String>>;

struct People {
    sent: Vec<Person>,
    answer: Answer,
}

impl PersonCa for People {
    fn person(&mut self, person: Person) -> Result<Chain, String> {
        let answer = (self.answer)(&person);
        self.sent.push(person);
        answer
    }
}

/// The key of a request fx made, as nl-people reads it.
fn request_key(csr: &[u8]) -> Vec<u8> {
    let (_, outer, _) = read(csr);
    let (_, info, _) = read(outer);
    let (_, _, rest) = read(info);
    let (_, _, rest) = read(rest);
    rest[..SPKI_LEN].to_vec()
}

fn certifying(now: u64) -> People {
    People {
        sent: Vec::new(),
        answer: Box::new(move |p: &Person| {
            Ok((
                people_cert(
                    &request_key(&p.csr),
                    now - 300,
                    now + 12 * 3600,
                    &"ab".repeat(32),
                ),
                vec![0x30, 0],
            ))
        }),
    }
}

#[derive(Default)]
pub(crate) struct Keys {
    pub(crate) kept: HashMap<String, (Vec<u8>, u32)>,
    pub(crate) broken: bool,
}

impl KeyStore for Keys {
    fn put(&mut self, name: &str, key: &[u8], ttl: u32) -> Result<(), String> {
        if self.broken {
            return Err("no key store here".to_owned());
        }
        self.kept.insert(name.to_owned(), (key.to_vec(), ttl));
        Ok(())
    }

    fn get(&mut self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Ok(self.kept.get(name).map(|(k, _)| Zeroizing::new(k.clone())))
    }

    fn remove(&mut self, name: &str) -> Result<(), String> {
        if self.broken {
            return Err("no key store here".to_owned());
        }
        self.kept.remove(name);
        Ok(())
    }
}

fn run(
    l: &Login,
    store: &Store,
    web: &mut Provider,
    people: &mut People,
    keys: &mut Keys,
    now: u64,
) -> (Result<Signed, String>, Vec<String>, Vec<String>) {
    run_with(l, store, web, people, keys, &mut Fake::default(), now)
}

fn run_with(
    l: &Login,
    store: &Store,
    web: &mut Provider,
    people: &mut People,
    keys: &mut Keys,
    felix: &mut Fake,
    now: u64,
) -> (Result<Signed, String>, Vec<String>, Vec<String>) {
    let mut back = Back { states: Vec::new() };
    let mut shown = Vec::new();
    let mut show = |url: &str| shown.push(url.to_owned());
    let got = login(
        l,
        store,
        Parts {
            web,
            redirect: &mut back,
            people,
            keys,
            felix,
            rng: &SystemRandom::new(),
            show: &mut show,
        },
        now,
    );
    (got, shown, back.states)
}

#[test]
fn a_sign_in_keeps_the_certificate_in_a_file_and_its_key_in_the_keyring_only() {
    let dir = scratch("login-signed");
    let l = login_settings(&dir);
    let store = Store::open(&dir, "cluster").unwrap();
    let mut web = provider();
    let mut people = certifying(NOW);
    let mut keys = Keys::default();
    let (got, shown, states) = run(&l, &store, &mut web, &mut people, &mut keys, NOW);
    let signed = got.unwrap();
    assert!(!signed.held);
    assert_eq!(signed.principal, "ab".repeat(32));
    assert_eq!(signed.not_after, NOW + 12 * 3600);
    assert_eq!(signed.path, dir.join("cluster").join(FILE));

    // The browser was sent to the provider with this sign-in's state, the
    // nonce for its salt and key, and PKCE.
    let [url] = shown.as_slice() else { panic!() };
    let [state] = states.as_slice() else { panic!() };
    assert!(url.starts_with(&format!(
        "{ISS}/auth?response_type=code&client_id={CLIENT}&"
    )));
    assert!(url.contains(&format!("&state={state}&")));
    assert!(url.contains("&code_challenge_method=S256&max_age=43200"));
    let [sent] = people.sent.as_slice() else {
        panic!()
    };
    let key = request_key(&sent.csr);
    let n = nonce(&sent.salt, &key.as_slice().try_into().unwrap());
    assert!(url.contains(&format!("&nonce={n}&")), "{url}");
    // The code went back with the verifier whose challenge the address had.
    let form: HashMap<String, String> = web.posted[0].iter().cloned().collect();
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], "the-code");
    assert_eq!(form["redirect_uri"], "http://127.0.0.1:5555/cb");
    let challenge = base64url(digest(&SHA256, form["code_verifier"].as_bytes()).as_ref());
    assert!(url.contains(&format!("&code_challenge={challenge}&")));
    // nl-people got the ID token, for the tenant, and nothing else of the
    // provider's.
    assert_eq!(sent.tenant, "cluster");
    assert_eq!(sent.token, "head.claims.sig");

    // The certificate is on disk, 0600; the key is not, anywhere in the
    // token directory, and is in the keyring until the certificate ends.
    let text = std::fs::read(&signed.path).unwrap();
    assert_eq!(pem::decode_all(pem::CERTIFICATE, &text).unwrap().len(), 2);
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&signed.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let (pkcs8, ttl) = &keys.kept[&signed.key];
    assert_eq!(*ttl, 12 * 3600);
    assert_eq!(spki_of(pkcs8).unwrap().to_vec(), key);
    for entry in std::fs::read_dir(dir.join("cluster")).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap_or_default();
        assert!(!bytes.windows(pkcs8.len()).any(|w| w == pkcs8.as_slice()));
        assert!(!String::from_utf8_lossy(&bytes).contains("PRIVATE KEY"));
        assert!(!String::from_utf8_lossy(&bytes).contains("head.claims.sig"));
    }

    // Held while it has 10 minutes left: nothing asked of anyone.
    let (got, shown, _) = run(&l, &store, &mut web, &mut people, &mut keys, NOW + 3600);
    assert!(got.unwrap().held);
    assert!(shown.is_empty());
    assert_eq!(people.sent.len(), 1);
    // Under 10 minutes left: a new sign-in, with a new key.
    let late = NOW + 12 * 3600 - 599;
    let mut fresh_people = certifying(late);
    let (got, shown, _) = run(&l, &store, &mut web, &mut fresh_people, &mut keys, late);
    assert!(!got.unwrap().held);
    assert_eq!(shown.len(), 1);
    assert_ne!(request_key(&fresh_people.sent[0].csr), key);
}

#[test]
fn a_certificate_whose_key_left_the_keyring_or_again_signs_in_again() {
    let dir = scratch("login-again");
    let store = Store::open(&dir, "cluster").unwrap();
    let mut web = provider();
    let mut people = certifying(NOW);
    let mut keys = Keys::default();
    let l = login_settings(&dir);
    run(&l, &store, &mut web, &mut people, &mut keys, NOW)
        .0
        .unwrap();
    // Asked to.
    let again = Login {
        again: true,
        ..l.clone()
    };
    let (got, _, _) = run(&again, &store, &mut web, &mut people, &mut keys, NOW);
    assert!(!got.unwrap().held);
    // The key is gone (a reboot): the certificate alone is no sign-in.
    keys.kept.clear();
    let (got, shown, _) = run(&l, &store, &mut web, &mut people, &mut keys, NOW);
    assert!(!got.unwrap().held);
    assert_eq!(shown.len(), 1);
}

#[test]
fn a_refusal_or_a_certificate_for_another_key_keeps_nothing() {
    let dir = scratch("login-refused");
    let store = Store::open(&dir, "cluster").unwrap();
    let l = login_settings(&dir);
    let mut keys = Keys::default();
    let mut refused = People {
        sent: Vec::new(),
        answer: Box::new(|_| {
            crate::people::person_certified(ninelives_join::wire::Message::NotCertified(
                ninelives_join::wire::PersonRefusal::Unregistered,
            ))
        }),
    };
    let (got, _, _) = run(&l, &store, &mut provider(), &mut refused, &mut keys, NOW);
    assert!(
        got.unwrap_err()
            .contains("does not trust this identity provider")
    );
    let mut other = People {
        sent: Vec::new(),
        answer: Box::new(|_| {
            let mut spki = [7u8; SPKI_LEN];
            spki[..SPKI_PREFIX.len()].copy_from_slice(&SPKI_PREFIX);
            Ok((
                people_cert(&spki, NOW - 300, NOW + 3600, "cd"),
                vec![0x30, 0],
            ))
        }),
    };
    let (got, _, _) = run(&l, &store, &mut provider(), &mut other, &mut keys, NOW);
    assert!(got.unwrap_err().contains("another key"));
    let mut short = People {
        sent: Vec::new(),
        answer: Box::new(|p: &Person| {
            Ok((
                people_cert(&request_key(&p.csr), NOW - 300, NOW + 300, "ef"),
                vec![0x30, 0],
            ))
        }),
    };
    let (got, _, _) = run(&l, &store, &mut provider(), &mut short, &mut keys, NOW);
    assert!(got.unwrap_err().contains("10 minutes"));
    // No key store: no sign-in, and no certificate kept without its key.
    let mut broken = Keys {
        broken: true,
        ..Keys::default()
    };
    let (got, _, _) = run(
        &l,
        &store,
        &mut provider(),
        &mut certifying(NOW),
        &mut broken,
        NOW,
    );
    assert!(got.unwrap_err().contains("no key store"));
    assert!(keys.kept.is_empty());
    assert!(!dir.join("cluster").join(FILE).exists());
}

#[test]
fn a_sign_in_exchanges_its_id_token_over_the_new_certificate_for_a_felix_session() {
    let dir = scratch("login-exchange");
    let l = login_settings(&dir);
    let store = Store::open(&dir, "cluster").unwrap();
    let mut keys = Keys::default();
    let mut felix = Fake::default();
    let (got, _, _) = run_with(
        &l,
        &store,
        &mut provider(),
        &mut certifying(NOW),
        &mut keys,
        &mut felix,
        NOW,
    );
    let signed = got.unwrap();
    assert_eq!(signed.felix, Exchanged::Session);
    {
        let calls = felix.0.borrow();
        // The ID token nl-people took, for the brokers, once.
        assert_eq!(
            calls.exchanges,
            [(b"head.claims.sig".to_vec(), crate::tokens::Audience::Broker)]
        );
        // Over the certificate person.pem holds, with the keyring's key.
        let text = std::fs::read(&signed.path).unwrap();
        let chain = pem::decode_all(pem::CERTIFICATE, &text).unwrap();
        let [(presented, key)] = calls.presented.as_slice() else {
            panic!()
        };
        assert_eq!(presented, &chain);
        assert_eq!(key, &keys.kept[&signed.key].0);
    }
    // The session's tokens are beside the key, and in no file.
    let refresh = crate::session::token_name(&signed.key, crate::session::AUDIENCE, true);
    let access = crate::session::token_name(&signed.key, crate::session::AUDIENCE, false);
    assert!(keys.kept.contains_key(&refresh) && keys.kept.contains_key(&access));
    for entry in std::fs::read_dir(dir.join("cluster")).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap_or_default();
        for (secret, _) in [&keys.kept[&refresh], &keys.kept[&access]] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_slice()));
        }
    }
    let text = text(&signed, "cluster", false);
    assert!(
        text.contains("a session at the brokers in tenant cluster"),
        "{text}"
    );
    // Held as it is: nothing exchanged again.
    let (got, shown, _) = run_with(
        &l,
        &store,
        &mut provider(),
        &mut certifying(NOW),
        &mut keys,
        &mut felix,
        NOW + 60,
    );
    assert!(got.unwrap().held);
    assert!(shown.is_empty());
    assert_eq!(felix.0.borrow().exchanges.len(), 1);
}

#[test]
fn a_sign_in_felix_grants_nothing_keeps_no_session_and_says_whom_to_grant() {
    let dir = scratch("login-nogrants");
    let l = login_settings(&dir);
    let store = Store::open(&dir, "cluster").unwrap();
    let mut keys = Keys::default();
    let mut felix = Fake::default().then(Ok(crate::tokens::tests::answer(
        403,
        r#"{"code":"forbidden","message":"no permissions","request_id":null}"#,
    )));
    let (got, _, _) = run_with(
        &l,
        &store,
        &mut provider(),
        &mut certifying(NOW),
        &mut keys,
        &mut felix,
        NOW,
    );
    let signed = got.unwrap();
    assert_eq!(signed.felix, Exchanged::NoGrants);
    let said = text(&signed, "cluster", false);
    assert!(
        said.contains(&format!("grants it to principal {}", "ab".repeat(32))),
        "{said}"
    );
    let json: Value = serde_json::from_str(&text(&signed, "cluster", true)).unwrap();
    assert_eq!(json["felix"], "no-grants");
    // Only the key is in the keyring; the next login signs in again.
    assert_eq!(keys.kept.len(), 1);
    let (got, shown, _) = run_with(
        &l,
        &store,
        &mut provider(),
        &mut certifying(NOW),
        &mut keys,
        &mut Fake::default(),
        NOW + 60,
    );
    assert!(!got.unwrap().held);
    assert_eq!(shown.len(), 1);
}

#[test]
fn a_failed_exchange_keeps_no_token_and_the_next_login_signs_in_again() {
    let dir = scratch("login-exchange-failed");
    let l = login_settings(&dir);
    let store = Store::open(&dir, "cluster").unwrap();
    let mut keys = Keys::default();
    let mut felix = Fake::default().then(Ok(crate::tokens::tests::answer(
        403,
        r#"{"code":"forbidden","message":"issuer not allowed"}"#,
    )));
    let (got, _, _) = run_with(
        &l,
        &store,
        &mut provider(),
        &mut certifying(NOW),
        &mut keys,
        &mut felix,
        NOW,
    );
    let e = got.unwrap_err();
    assert!(e.contains("did not take your ID token"), "{e}");
    assert_eq!(keys.kept.len(), 1, "the key alone");
    let (got, shown, _) = run(
        &l,
        &store,
        &mut provider(),
        &mut certifying(NOW),
        &mut keys,
        NOW + 60,
    );
    assert!(!got.unwrap().held);
    assert_eq!(shown.len(), 1);
}

#[test]
fn the_redirect_answers_the_browser_and_takes_only_its_own_request() {
    let mut back = Loopback::bind(Duration::from_secs(10)).unwrap();
    let uri = back.uri();
    let port: u16 = uri
        .strip_prefix("http://127.0.0.1:")
        .and_then(|r| r.strip_suffix("/cb"))
        .unwrap()
        .parse()
        .unwrap();
    let browser = std::thread::spawn(move || {
        let ask = |target: &str| {
            let mut sock = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            write!(sock, "GET {target} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            let mut answer = String::new();
            sock.read_to_string(&mut answer).unwrap();
            answer
        };
        let favicon = ask("/favicon.ico");
        let done = ask("/cb?state=s9&code=c0de");
        (favicon, done)
    });
    let code = back.wait("s9").unwrap();
    assert_eq!(code.as_str(), "c0de");
    let (favicon, done) = browser.join().unwrap();
    assert!(favicon.starts_with("HTTP/1.1 404"));
    assert!(done.starts_with("HTTP/1.1 200"));
    // Nothing comes back: it stops waiting.
    let mut idle = Loopback::bind(Duration::from_millis(300)).unwrap();
    assert!(idle.wait("s").unwrap_err().contains("did not come back"));
}

#[cfg(target_os = "linux")]
#[test]
fn the_kernel_keyring_keeps_a_key_for_this_user() {
    let name = format!("ninelives-fx:test:{}", std::process::id());
    let mut kernel = Kernel;
    match kernel.put(&name, b"key bytes", 5) {
        Ok(()) => {
            assert_eq!(kernel.get(&name).unwrap().unwrap().as_slice(), b"key bytes");
            kernel.put(&name, b"another", 5).unwrap();
            assert_eq!(kernel.get(&name).unwrap().unwrap().as_slice(), b"another");
            assert!(kernel.get("ninelives-fx:test:none").unwrap().is_none());
            // A Felix token with many permissions is longer than a key.
            let token = vec![b't'; 8 * 1024];
            kernel.put(&name, &token, 5).unwrap();
            assert_eq!(kernel.get(&name).unwrap().unwrap().as_slice(), token);
            kernel.remove(&name).unwrap();
            assert!(kernel.get(&name).unwrap().is_none());
            kernel.remove(&name).unwrap();
        }
        // A sandbox that offers no keyring (seccomp in some containers):
        // there is then no sign-in, which put's error says.
        Err(e) => assert!(e.contains("the kernel keyring did not take the key"), "{e}"),
    }
}

#[test]
fn sign_in_is_refused_where_fx_has_no_key_store() {
    assert_eq!(unsupported_on("linux"), None);
    let mac = unsupported_on("macos").unwrap_or_default();
    assert!(mac.contains("isn't supported on macOS yet"), "{mac}");
    let other = unsupported_on("windows").unwrap_or_default();
    assert!(
        other.contains("isn't supported on this system yet"),
        "{other}"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(unsupported(), None);
}
