#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use ninelives_join::wire::admin::{IdpRow, Page};
use zeroize::Zeroizing;

use super::*;

const ISS: &str = "https://idp.example/realms/lab";
/// RFC 7638, section 3.1's key: an RSA key of 2048 bits.
const RFC_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
const EC_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
const EC_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

fn words(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_owned).collect()
}

const SETTINGS_WORDS: &str = "--issuer 10.0.0.1:7443 --issuer-name issuer.lab.example \
    --issuer-root 0000000000000000000000000000000000000000000000000000000000000001 \
    --operator-cert /op/cert.pem --operator-key /op/key.pem \
    --control-plane cp.lab.example:8443 --tenant cluster --ca-file /ca.pem --token-dir /tokens";

fn parsed(command: &str) -> Result<IdpCommand, String> {
    parse(&words(&format!("{command} {SETTINGS_WORDS}")), &|_| None)
}

#[test]
fn each_command_takes_its_own_words() {
    let c = parsed(&format!(
        "add --idp {ISS} --client-id ninelives --groups-claim groups --two-factor amr:mfa,otp"
    ))
    .unwrap();
    assert_eq!(
        c.ask,
        Ask::Add {
            idp: ISS.to_owned(),
            client_id: "ninelives".to_owned(),
            groups_claim: Some("groups".to_owned()),
            two_factor: TwoFactorRule::Amr(vec!["mfa".to_owned(), "otp".to_owned()]),
            yes: false,
        }
    );
    let cp = c.control_plane.as_ref().unwrap();
    assert_eq!(cp.tenant, "cluster");
    assert!(cp.token_file.is_none());
    assert_eq!(
        parsed(&format!("keys --idp {ISS} --yes")).unwrap().ask,
        Ask::Keys {
            idp: ISS.to_owned(),
            groups_claim: None,
            yes: true,
        }
    );
    assert_eq!(
        parsed(&format!("remove --idp {ISS}")).unwrap().ask,
        Ask::Remove {
            idp: ISS.to_owned(),
            yes: false
        }
    );
    let list = parse(
        &words(
            "list --json --issuer 10.0.0.1:7443 --issuer-name issuer.lab.example \
             --issuer-root 0000000000000000000000000000000000000000000000000000000000000001 \
             --operator-cert /c --operator-key /k --token-dir /t",
        ),
        &|_| None,
    )
    .unwrap();
    assert_eq!(list.ask, Ask::List);
    assert!(list.control_plane.is_none());
    assert!(list.json);
}

#[test]
fn bad_words_are_refused() {
    for (command, says) in [
        (
            "add --idp http://idp.example --client-id c --two-factor enforced-by-idp",
            "not an identity provider",
        ),
        (
            "add --idp https://idp.example/#x --client-id c --two-factor enforced-by-idp",
            "not an identity provider",
        ),
        (
            &format!("add --idp {ISS} --two-factor amr:mfa"),
            "--client-id is required",
        ),
        (
            &format!("add --idp {ISS} --client-id c"),
            "--two-factor is required",
        ),
        (
            &format!("add --idp {ISS} --client-id c --two-factor mfa"),
            "--two-factor is",
        ),
        (
            &format!("add --idp {ISS} --client-id c --two-factor amr:"),
            "--two-factor is",
        ),
        (
            &format!("add --idp {ISS} --client-id c --two-factor xyz:a"),
            "--two-factor is",
        ),
        (&format!("keys --idp {ISS} --client-id c"), "not for this"),
        (
            &format!("remove --idp {ISS} --groups-claim g"),
            "not for this",
        ),
        (&format!("list --idp {ISS}"), "not for this"),
        (&format!("add --idp {ISS} --idp {ISS}"), "given twice"),
        (&format!("keys --idp {ISS} --token-file /t"), "--token-dir"),
        (
            &format!("keys --idp {ISS} --groups-claim a\"b"),
            "a claim's name",
        ),
        ("rotate", "add, keys, remove or list"),
        (
            &format!("keys --idp {ISS} --cert-file /x"),
            "not for fx cluster",
        ),
    ] {
        let e = parsed(command).unwrap_err();
        assert!(e.contains(says), "{command}: {e}");
    }
}

#[test]
fn a_two_factor_rule_reads_as_nl_people_takes_it() {
    assert_eq!(
        two_factor("enforced-by-idp").unwrap(),
        TwoFactorRule::EnforcedByIdp
    );
    assert_eq!(
        two_factor("acr:gold,urn:x").unwrap(),
        TwoFactorRule::Acr(vec!["gold".to_owned(), "urn:x".to_owned()])
    );
    assert!(two_factor("amr:a,,b").is_err());
    assert!(
        two_factor(&format!(
            "amr:{}",
            ["a"; MAX_TWO_FACTOR_VALUES + 1].join(",")
        ))
        .is_err()
    );
}

/// The keys' JSON as a provider publishes them: one EC and one RSA key to
/// sign with, an encryption key and a key of a type nl-people does not
/// check, both left out.
fn published_jwks() -> String {
    format!(
        r#"{{"keys":[
            {{"kty":"EC","crv":"P-256","kid":"ec1","x":"{EC_X}","y":"{EC_Y}","alg":"ES256","use":"sig"}},
            {{"kty":"RSA","kid":"2011-04-29","n":"{RFC_N}","e":"AQAB","x5c":["MII..."]}},
            {{"kty":"RSA","kid":"enc","use":"enc","n":"{RFC_N}","e":"AQAB"}},
            {{"kty":"OKP","crv":"Ed25519","kid":"ed","x":"AA"}}
        ]}}"#
    )
}

#[test]
fn a_key_set_keeps_the_signing_keys_nl_people_checks_with_their_rfc_7638_thumbprints() {
    let keys = keys(published_jwks().as_bytes()).unwrap();
    assert_eq!(
        keys.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>(),
        ["ec1", "2011-04-29"]
    );
    assert_eq!(keys[0].kind, "EC P-256");
    assert_eq!(keys[1].kind, "RSA 2048");
    assert_eq!(
        base64url(&keys[1].thumbprint),
        "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    );
    // Only the required members, kid and use go on.
    let set: Value = serde_json::from_str(&key_set(&keys)).unwrap();
    assert_eq!(
        set["keys"][1],
        json!({"kty": "RSA", "kid": "2011-04-29", "use": "sig", "n": RFC_N, "e": "AQAB"})
    );
    assert_eq!(
        set["keys"][0],
        json!({"kty": "EC", "kid": "ec1", "use": "sig", "crv": "P-256", "x": EC_X, "y": EC_Y})
    );
    // The set reads back to the same keys.
    assert_eq!(super::keys(key_set(&keys).as_bytes()).unwrap(), keys);
}

#[test]
fn a_key_set_without_ids_or_with_weak_or_no_keys_is_refused() {
    for bad in [
        r#"{"keys":[]}"#.to_owned(),
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","x":"AA"}]}"#.to_owned(),
        format!(r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{EC_X}","y":"{EC_Y}"}}]}}"#),
        format!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"a","x":"{EC_X}","y":"{EC_Y}"}},{{"kty":"EC","crv":"P-256","kid":"a","x":"{EC_X}","y":"{EC_Y}"}}]}}"#
        ),
        r#"{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}"#.to_owned(),
        r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"a","x":"AA","y":"AA"}]}"#.to_owned(),
        "not json".to_owned(),
        r#"{"nokeys":1}"#.to_owned(),
    ] {
        assert!(keys(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[derive(Default)]
struct FakeWeb {
    pages: HashMap<String, Vec<u8>>,
}

impl Web for FakeWeb {
    fn get(&mut self, url: &str) -> Result<Vec<u8>, String> {
        self.pages
            .get(url)
            .cloned()
            .ok_or_else(|| format!("{url} answered 404"))
    }

    fn post_form(
        &mut self,
        _url: &str,
        _form: &[(&str, &str)],
    ) -> Result<(u16, Zeroizing<Vec<u8>>), String> {
        Err("no post here".to_owned())
    }
}

pub(crate) fn discovery(issuer: &str) -> String {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/auth"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/certs"),
        "code_challenge_methods_supported": ["plain", "S256"],
    })
    .to_string()
}

fn provider_web(doc: String) -> FakeWeb {
    let mut web = FakeWeb::default();
    web.pages.insert(
        format!("{ISS}/.well-known/openid-configuration"),
        doc.into_bytes(),
    );
    web.pages
        .insert(format!("{ISS}/certs"), published_jwks().into_bytes());
    web
}

#[test]
fn discovery_must_name_the_issuer_asked_for_and_https_endpoints() {
    let found = discover(&mut provider_web(discovery(ISS)), ISS).unwrap();
    assert_eq!(found.token_endpoint, format!("{ISS}/token"));
    assert_eq!(
        published(&mut provider_web(discovery(ISS)), ISS)
            .unwrap()
            .len(),
        2
    );
    // A document for another issuer, such as one a mix-up serves.
    let other = discovery("https://evil.example");
    let e = discover(&mut provider_web(other), ISS).unwrap_err();
    assert!(e.contains("another issuer"), "{e}");
    // An endpoint that is not https.
    let mut doc: Value = serde_json::from_str(&discovery(ISS)).unwrap();
    doc["token_endpoint"] = json!("http://idp.example/token");
    assert!(discover(&mut provider_web(doc.to_string()), ISS).is_err());
    // No PKCE S256.
    let mut doc: Value = serde_json::from_str(&discovery(ISS)).unwrap();
    doc["code_challenge_methods_supported"] = json!(["plain"]);
    let e = discover(&mut provider_web(doc.to_string()), ISS).unwrap_err();
    assert!(e.contains("S256"), "{e}");
    // Not JSON.
    assert!(discover(&mut provider_web("<html>".to_owned()), ISS).is_err());
}

type Log = Rc<RefCell<Vec<String>>>;

struct FakeFelix {
    log: Log,
    configs: Vec<Value>,
    refuse: bool,
    found: bool,
}

impl Issuers for FakeFelix {
    fn upsert_issuer(&mut self, config: &Value) -> Result<(), String> {
        self.log.borrow_mut().push("felix upsert".to_owned());
        if self.refuse {
            return Err("the control plane refused your token (403)".to_owned());
        }
        self.configs.push(config.clone());
        Ok(())
    }

    fn delete_issuer(&mut self, issuer: &str) -> Result<bool, String> {
        self.log.borrow_mut().push(format!("felix delete {issuer}"));
        Ok(self.found)
    }
}

struct FakeRegistry {
    log: Log,
    rows: Vec<Row>,
    outcome: Outcome,
    sent: Vec<Command>,
}

impl Registry for FakeRegistry {
    fn ask(&mut self, command: &Command) -> Result<Answer, String> {
        self.log
            .borrow_mut()
            .push(format!("people {}", command.code()));
        self.sent.push(command.clone());
        if *command == Command::Idps {
            return Ok(Answer {
                page: Some(Page {
                    rows: self.rows.clone(),
                    next: None,
                }),
                ..Answer::bare(Outcome::Done)
            });
        }
        Ok(Answer::bare(self.outcome))
    }
}

fn fakes(log: &Log) -> (FakeFelix, FakeRegistry) {
    (
        FakeFelix {
            log: log.clone(),
            configs: Vec::new(),
            refuse: false,
            found: true,
        },
        FakeRegistry {
            log: log.clone(),
            rows: Vec::new(),
            outcome: Outcome::Done,
            sent: Vec::new(),
        },
    )
}

fn trust(keys: &[Key]) -> TrustIdp {
    TrustIdp {
        tenant: "cluster".to_owned(),
        issuer: ISS.to_owned(),
        client_id: "ninelives".to_owned(),
        jwks: key_set(keys),
        max_lifetime: MAX_LIFETIME,
        two_factor: TwoFactorRule::Amr(vec!["mfa".to_owned()]),
    }
}

#[test]
fn add_writes_felix_then_nl_people_the_same_keys() {
    let keys = keys(published_jwks().as_bytes()).unwrap();
    let log = Log::default();
    let (mut felix, mut registry) = fakes(&log);
    let t = trust(&keys);
    add(
        &mut felix,
        &mut registry,
        "cluster",
        &t,
        &keys,
        Some("groups"),
    )
    .unwrap();
    assert_eq!(*log.borrow(), ["felix upsert", "people 19"]);
    let config = &felix.configs[0];
    assert_eq!(config["issuer"], ISS);
    assert_eq!(config["audiences"], json!(["ninelives"]));
    assert_eq!(config["max_token_lifetime_seconds"], 3600);
    assert_eq!(config["refresh_ttl_seconds"], 43_200);
    assert_eq!(
        config["claim_mappings"],
        json!({"subject_claim": "sub", "groups_claim": "groups"})
    );
    assert!(config.get("jwks_url").is_none() && config.get("discovery_url").is_none());
    // Both sides hold the same key set.
    let Command::TrustIdp(sent) = &registry.sent[0] else {
        panic!()
    };
    let at_people: Value = serde_json::from_str(&sent.jwks).unwrap();
    assert_eq!(at_people, config["jwks"]);
    // Felix refuses: nl-people is never asked.
    let log = Log::default();
    let (mut felix, mut registry) = fakes(&log);
    felix.refuse = true;
    assert!(add(&mut felix, &mut registry, "cluster", &t, &keys, None).is_err());
    assert_eq!(*log.borrow(), ["felix upsert"]);
    // nl-people refuses: said, so the operator knows Felix has it.
    let log = Log::default();
    let (mut felix, mut registry) = fakes(&log);
    registry.outcome = Outcome::Refused;
    let e = add(&mut felix, &mut registry, "cluster", &t, &keys, None).unwrap_err();
    assert!(e.contains("Felix trusts the issuer now"), "{e}");
}

fn held_row(keys: &[([u8; 32], &str)]) -> Row {
    Row::Idp(Box::new(IdpRow {
        tenant: "cluster".to_owned(),
        issuer: ISS.to_owned(),
        client_id: "ninelives".to_owned(),
        max_lifetime: 1800,
        two_factor: TwoFactorRule::EnforcedByIdp,
        keys: keys.iter().map(|(t, k)| (*t, (*k).to_owned())).collect(),
        operator: "ana".to_owned(),
        time: 1_800_000_000_000,
    }))
}

#[test]
fn keys_shows_what_goes_and_writes_felix_then_nl_people() {
    let keys = keys(published_jwks().as_bytes()).unwrap();
    let log = Log::default();
    let (mut felix, mut registry) = fakes(&log);
    registry.rows = vec![held_row(&[(keys[0].thumbprint, "ec1"), ([7; 32], "old")])];
    // The preview only reads.
    let text = rotate(None, &mut registry, "cluster", ISS, &keys, None).unwrap();
    assert!(text.contains("goes: kid old"), "{text}");
    assert!(text.contains("revokes every principal"), "{text}");
    assert_eq!(*log.borrow(), ["people 22"]);
    log.borrow_mut().clear();
    rotate(
        Some(&mut felix),
        &mut registry,
        "cluster",
        ISS,
        &keys,
        Some("roles"),
    )
    .unwrap();
    assert_eq!(*log.borrow(), ["people 22", "felix upsert", "people 20"]);
    // The client id and lifetime are the ones nl-people holds.
    assert_eq!(felix.configs[0]["audiences"], json!(["ninelives"]));
    assert_eq!(felix.configs[0]["max_token_lifetime_seconds"], 1800);
    // Nothing to replace: the provider is not trusted here.
    let log = Log::default();
    let (mut felix, mut registry) = fakes(&log);
    let e = rotate(Some(&mut felix), &mut registry, "cluster", ISS, &keys, None).unwrap_err();
    assert!(e.contains("fx idp add first"), "{e}");
    assert_eq!(*log.borrow(), ["people 22"]);
}

#[test]
fn remove_untrusts_at_nl_people_before_felix() {
    let log = Log::default();
    let (mut felix, mut registry) = fakes(&log);
    let text = remove(&mut felix, &mut registry, "cluster", ISS).unwrap();
    assert_eq!(
        *log.borrow(),
        ["people 21".to_owned(), format!("felix delete {ISS}")]
    );
    assert!(text.contains("removed at nl-people"), "{text}");
    assert!(text.contains("removed in Felix"), "{text}");
    // Neither side had it: said so, and still asked of both.
    let log = Log::default();
    let (mut felix, mut registry) = fakes(&log);
    registry.outcome = Outcome::NotFound;
    felix.found = false;
    let text = remove(&mut felix, &mut registry, "cluster", ISS).unwrap();
    assert!(
        text.contains("not trusted at nl-people; not trusted in Felix"),
        "{text}"
    );
}

#[test]
fn list_shows_each_key_and_how_people_sign_in() {
    let text = list_text(&[held_row(&[([0xab; 32], "k1")])]);
    assert!(
        text.contains(&format!("cluster {ISS}  client ninelives  enforced-by-idp")),
        "{text}"
    );
    assert!(
        text.contains(&format!("kid k1  SHA-256 {}", "ab".repeat(32))),
        "{text}"
    );
    assert!(text.contains(&format!(
        "fx login --idp {ISS} --client-id ninelives --tenant cluster"
    )));
    assert_eq!(list_text(&[]), "nl-people trusts no identity provider\n");
    let j: Value = serde_json::from_str(&list_json(&[held_row(&[([1; 32], "k")])])).unwrap();
    assert_eq!(j["idps"][0]["keys"][0]["kid"], "k");
}

#[test]
fn base64url_reads_one_spelling() {
    assert_eq!(base64url_decode("AQAB").unwrap(), [1, 0, 1]);
    assert_eq!(base64url_decode("_w").unwrap(), [0xff]);
    assert!(base64url_decode("_x").is_none());
    assert!(base64url_decode("A").is_none());
    assert!(base64url_decode("AQ==").is_none());
    assert!(base64url_decode("A+B/").is_none());
    for n in 0..40u8 {
        let bytes: Vec<u8> = (0..n).collect();
        assert_eq!(base64url_decode(&base64url(&bytes)).unwrap(), bytes);
    }
}
