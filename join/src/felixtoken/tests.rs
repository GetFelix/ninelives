//! The dead-chain rule, the two requests, Felix's answers and the writes,
//! against a disk in memory.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;

use zeroize::Zeroizing;

use super::*;

/// `$DATA` in memory, with each file's mode and the order of writes.
#[derive(Default)]
struct Disk {
    files: RefCell<BTreeMap<String, (Vec<u8>, u32)>>,
    writes: RefCell<Vec<String>>,
    fail: Option<&'static str>,
}

impl Data for Disk {
    fn exists(&self, path: &str) -> io::Result<bool> {
        Ok(self.files.borrow().contains_key(path))
    }
    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        match self.files.borrow().get(path) {
            Some((b, _)) if b.len() <= limit => Ok(Zeroizing::new(b.clone())),
            Some(_) => Err(io::Error::from(io::ErrorKind::FileTooLarge)),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }
    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> io::Result<()> {
        crate::state::check_path(path).unwrap();
        if self.fail.is_some_and(|f| path.ends_with(f)) {
            return Err(io::Error::from(io::ErrorKind::StorageFull));
        }
        self.writes.borrow_mut().push(path.to_owned());
        self.files
            .borrow_mut()
            .insert(path.to_owned(), (bytes.to_vec(), mode));
        Ok(())
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.files.borrow_mut().remove(path);
        Ok(())
    }
    fn make_dir(&self, _: &str, _: u32) -> io::Result<()> {
        Ok(())
    }
    fn remove_dir(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
    fn list(&self, _: &str) -> io::Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn sync(&self) -> io::Result<()> {
        Ok(())
    }
}

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut n = 0u32;
        for (i, &b) in chunk.iter().enumerate() {
            n |= u32::from(b) << (16 - 8 * i);
        }
        for i in 0..=chunk.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn jwt(payload: &str) -> Vec<u8> {
    format!(
        "{}.{}.c2ln",
        b64(br#"{"alg":"EdDSA"}"#),
        b64(payload.as_bytes())
    )
    .into_bytes()
}

const NOW: u64 = 1_800_000_000;

fn at(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

fn disk_with(service: TokenService, token: Option<&[u8]>, refresh: Option<&[u8]>) -> Disk {
    let disk = Disk::default();
    if let Some(t) = token {
        disk.files
            .borrow_mut()
            .insert(service.path(service.token_file()), (t.to_vec(), 0o640));
    }
    if let Some(r) = refresh {
        disk.files
            .borrow_mut()
            .insert(service.path(service.refresh_file()), (r.to_vec(), 0o640));
    }
    disk
}

#[test]
fn exp_is_read_from_the_payload_alone() {
    assert_eq!(
        jwt_exp(&jwt(
            r#"{"sub":"x","exp":1800000900,"groups":["a",{"b":[1,2]}]}"#
        )),
        Some(1_800_000_900)
    );
    assert_eq!(jwt_exp(&jwt(r#" { "exp" : 7 } "#)), Some(7));
    let mut padded = jwt(r#"{"exp":7}"#);
    padded.extend_from_slice(b"\n");
    assert_eq!(jwt_exp(&padded), Some(7));
}

#[test]
fn an_exp_that_does_not_read_is_none() {
    for payload in [
        r#"{"sub":"x"}"#,
        r#"{"exp":"7"}"#,
        r#"{"exp":-7}"#,
        r#"{"exp":7.5}"#,
        r#"{"exp":7,"exp":8}"#,
        r#"{"exp":99999999999999999999}"#,
        r#"["exp",7]"#,
        r#"{"exp":7"#,
        r#"{"exp":7} x"#,
        r#"{"a":[[[[[[[[[[1]]]]]]]]]],"exp":7}"#,
    ] {
        assert_eq!(jwt_exp(&jwt(payload)), None, "{payload}");
    }
    assert_eq!(jwt_exp(b"onlyone"), None);
    assert_eq!(jwt_exp(b"a.b"), None);
    assert_eq!(jwt_exp(b"a.!!!.c"), None);
    assert_eq!(jwt_exp(b"a.b.c.d"), None);
}

#[test]
fn a_missing_file_is_a_dead_chain() {
    for service in [TokenService::Broker, TokenService::Felixd] {
        let token = jwt(&format!(r#"{{"exp":{}}}"#, NOW + 900));
        for (t, r) in [
            (None, None),
            (Some(&token[..]), None),
            (None, Some(&b"id.secret"[..])),
        ] {
            let disk = disk_with(service, t, r);
            assert!(dead(&disk, service, &mut Watch::default(), at(NOW)).unwrap());
        }
    }
}

#[test]
fn a_working_chain_is_left_alone() {
    let service = TokenService::Felixd;
    let token = jwt(&format!(r#"{{"exp":{}}}"#, NOW + 900));
    let disk = disk_with(service, Some(&token), Some(b"id.secret"));
    let mut watch = Watch::default();
    assert!(!dead(&disk, service, &mut watch, at(NOW)).unwrap());
    assert!(!dead(&disk, service, &mut watch, at(NOW + 1500)).unwrap());
}

#[test]
fn an_expired_token_is_dead_only_once_the_refresh_file_has_been_still() {
    let service = TokenService::Broker;
    let token = jwt(&format!(r#"{{"exp":{NOW}}}"#));
    let disk = disk_with(service, Some(&token), Some(b"id.secret"));
    let mut watch = Watch::default();
    // First seen now: the file may have just changed.
    assert!(!dead(&disk, service, &mut watch, at(NOW + 3600)).unwrap());
    assert!(!dead(&disk, service, &mut watch, at(NOW + 3600 + 600)).unwrap());
    assert!(dead(&disk, service, &mut watch, at(NOW + 3600 + 601)).unwrap());
}

#[test]
fn a_refresh_in_flight_starts_the_wait_again() {
    let service = TokenService::Broker;
    let token = jwt(&format!(r#"{{"exp":{NOW}}}"#));
    let disk = disk_with(service, Some(&token), Some(b"id.secret"));
    let mut watch = Watch::default();
    assert!(!dead(&disk, service, &mut watch, at(NOW + 700)).unwrap());
    disk.files.borrow_mut().insert(
        service.path(service.refresh_file()),
        (b"id.secret2".to_vec(), 0o640),
    );
    assert!(!dead(&disk, service, &mut watch, at(NOW + 1400)).unwrap());
    assert!(dead(&disk, service, &mut watch, at(NOW + 2001)).unwrap());
}

#[test]
fn a_token_only_just_expired_is_not_dead() {
    let service = TokenService::Felixd;
    let token = jwt(&format!(r#"{{"exp":{NOW}}}"#));
    let disk = disk_with(service, Some(&token), Some(b"id.secret"));
    let mut watch = Watch::default();
    assert!(!dead(&disk, service, &mut watch, at(NOW - 2000)).unwrap());
    assert!(!dead(&disk, service, &mut watch, at(NOW + 600)).unwrap());
    assert!(dead(&disk, service, &mut watch, at(NOW + 601)).unwrap());
}

#[test]
fn a_garbled_token_counts_as_long_expired() {
    let service = TokenService::Felixd;
    let disk = disk_with(service, Some(b"garbage"), Some(b"id.secret"));
    let mut watch = Watch::default();
    assert!(!dead(&disk, service, &mut watch, at(NOW)).unwrap());
    assert!(dead(&disk, service, &mut watch, at(NOW + 601)).unwrap());
}

const HELPED: [TokenService; 4] = [
    TokenService::Credentials,
    TokenService::CredentialsControl,
    TokenService::Figures,
    TokenService::Tunnel,
];

/// A service that only reads its token has it refreshed before it runs out.
#[test]
fn a_token_its_service_does_not_refresh_is_refreshed_in_time() {
    for service in HELPED {
        let token = jwt(&format!(r#"{{"exp":{}}}"#, NOW + 900));
        let disk = disk_with(service, Some(&token), Some(b"id.secret\n"));
        let mut watch = Watch::default();
        let mut at = |secs| need(&disk, service, &mut watch, at(secs)).unwrap();
        assert_eq!(at(NOW), Need::Nothing);
        assert_eq!(at(NOW + 599), Need::Nothing);
        for late in [600, 899, 900, 90_000] {
            assert_eq!(at(NOW + late), Need::Refresh(b"id.secret".to_vec()));
        }
        // One whose `exp` doesn't read is refreshed at once.
        let disk = disk_with(service, Some(b"x"), Some(b"id.secret"));
        let read = need(&disk, service, &mut Watch::default(), Duration::ZERO);
        assert_eq!(read, Ok(Need::Refresh(b"id.secret".to_vec())));
    }
}

#[test]
fn a_new_chain_is_needed_without_a_pair() {
    let token = jwt(&format!(r#"{{"exp":{}}}"#, NOW));
    for (t, r) in [
        (None, None),
        (Some(&token[..]), None),
        (None, Some(&b"id.secret"[..])),
        (Some(&token[..]), Some(&b"nosecret"[..])),
        (Some(&token[..]), Some(&b""[..])),
    ] {
        let disk = disk_with(TokenService::Tunnel, t, r);
        let needs = need(
            &disk,
            TokenService::Tunnel,
            &mut Watch::default(),
            at(NOW + 1),
        );
        assert_eq!(needs, Ok(Need::Exchange));
    }
}

/// The helper never spends the refresh token of a service that does.
#[test]
fn a_service_that_refreshes_its_own_gets_a_new_chain_or_nothing() {
    for service in [TokenService::Broker, TokenService::Felixd] {
        let token = jwt(&format!(r#"{{"exp":{NOW}}}"#));
        let disk = disk_with(service, Some(&token), Some(b"id.secret"));
        let mut watch = Watch::default();
        for (secs, needs) in [
            (NOW - 1, Need::Nothing),
            (NOW + 599, Need::Nothing),
            (NOW + 601, Need::Exchange),
        ] {
            assert_eq!(need(&disk, service, &mut watch, at(secs)), Ok(needs));
        }
    }
}

#[test]
fn a_refresh_carries_the_token_and_the_audience_only() {
    let request = refresh_request("cp:8443", "cluster", b"id.se-_", TokenService::Figures);
    let body = r#"{"refresh_token":"id.se-_","audience":"felix-broker"}"#;
    assert_eq!(
        String::from_utf8(request.unwrap()).unwrap(),
        format!(
            "POST /v1/tenants/cluster/token/refresh HTTP/1.1\r\nHost: cp:8443\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    for bad in [&b"id"[..], b"i.d\"", b"a.b.c", b""] {
        assert!(refresh_request("cp", "t", bad, TokenService::Figures).is_err());
    }
}

#[test]
fn only_a_refusal_ends_a_chain() {
    let status = |s| Error::Status(s, String::new());
    // Felix 0.8.1 answers 403 for a refresh token that was spent.
    for ended in [400, 401, 403] {
        assert!(status(ended).ends_the_chain());
    }
    for other in [408, 429, 500, 503] {
        assert!(!status(other).ends_the_chain());
    }
    assert!(!Error::BadAnswer("no length").ends_the_chain());
}

#[test]
fn the_requests_are_exact() {
    assert_eq!(
        jwks_request("10.0.0.11:8443", "cluster").unwrap(),
        b"GET /v1/tenants/cluster/.well-known/jwks.json HTTP/1.1\r\nHost: 10.0.0.11:8443\r\nConnection: close\r\n\r\n"
    );
    let assertion = jwt(r#"{"exp":1}"#);
    let request = exchange_request(
        "[fd00::1]:8443",
        "cluster",
        &assertion,
        TokenService::Broker,
    )
    .unwrap();
    let text = String::from_utf8(request).unwrap();
    let body = r#"{"audience":"felix-controlplane"}"#;
    assert_eq!(
        text,
        format!(
            "POST /v1/tenants/cluster/token/exchange HTTP/1.1\r\nHost: [fd00::1]:8443\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {}\r\n\r\n{body}",
            body.len(),
            String::from_utf8(assertion).unwrap()
        )
    );
    let felixd = exchange_request("cp:8443", "cluster", &jwt("{}"), TokenService::Felixd).unwrap();
    assert!(felixd.ends_with(br#"{"audience":"felix-broker"}"#));
}

#[test]
fn nothing_odd_goes_into_a_request() {
    let a = jwt("{}");
    for host in ["", "cp\r\nX: y", "cp/x", "cp 8443"] {
        assert_eq!(
            jwks_request(host, "t"),
            Err(Error::BadRequest("the control plane's host"))
        );
        assert!(exchange_request(host, "t", &a, TokenService::Felixd).is_err());
    }
    for tenant in ["", "T", "a/b", "a b", "../x"] {
        assert_eq!(
            jwks_request("cp", tenant),
            Err(Error::BadRequest("the tenant"))
        );
    }
    for assertion in [&b"x.y"[..], b"a.b.c\r\nX: y", b"a..c", b""] {
        assert_eq!(
            exchange_request("cp", "t", assertion, TokenService::Felixd),
            Err(Error::BadRequest("the assertion is not a JWT"))
        );
    }
}

fn answer(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn the_tenant_is_ready_on_200_only() {
    assert_eq!(tenant_ready(&answer("200 OK", r#"{"keys":[]}"#)), Ok(()));
    assert_eq!(
        tenant_ready(&answer("401 Unauthorized", "no such tenant\nmore")),
        Err(Error::Status(401, "no such tenant".to_owned()))
    );
    assert_eq!(
        tenant_ready(&answer("503 Service Unavailable", "no leader \u{1b}[31m")),
        Err(Error::Status(503, "no leader ?[31m".to_owned()))
    );
}

#[test]
fn an_exchange_answer_gives_both_tokens() {
    let access = jwt(r#"{"exp":1}"#);
    let body = format!(
        r#"{{"felix_token":"{}","expires_in":900,"token_type":"Bearer","refresh_token":"abc_-1.s3cr-et","refresh_expires_in":2592000}}"#,
        String::from_utf8(access.clone()).unwrap()
    );
    let tokens = exchange_answer(&answer("200 OK", &body)).unwrap();
    assert_eq!(tokens.access, access);
    assert_eq!(tokens.refresh, b"abc_-1.s3cr-et");
    assert_eq!(format!("{tokens:?}"), "Tokens { .. }");
}

#[test]
fn an_exchange_answer_without_a_usable_pair_is_refused() {
    let access = String::from_utf8(jwt("{}")).unwrap();
    let cases = [
        (
            format!(r#"{{"felix_token":"{access}"}}"#),
            Error::BadToken("no refresh_token"),
        ),
        (
            r#"{"refresh_token":"a.b"}"#.to_owned(),
            Error::BadToken("no felix_token"),
        ),
        (
            format!(r#"{{"felix_token":"{access}","refresh_token":"a.b","refresh_token":"c.d"}}"#),
            Error::BadToken("a field is repeated"),
        ),
        (
            format!(r#"{{"felix_token":"{access}","refresh_token":7}}"#),
            Error::BadToken("a token is not a string"),
        ),
        (
            r#"{"felix_token":"x.y","refresh_token":"a.b"}"#.to_owned(),
            Error::BadToken("felix_token is not a JWT"),
        ),
        (
            format!(r#"{{"felix_token":"{access}","refresh_token":"a.b.c"}}"#),
            Error::BadToken("refresh_token is not <id>.<secret>"),
        ),
        (
            format!("{{\"felix_token\":\"{access}\",\"refresh_token\":\"a\nb.c\"}}"),
            Error::BadAnswer("the body is not a JSON object"),
        ),
        (
            format!(r#"{{"felix_token":"{access}","refresh_token":"a\u002eb"}}"#),
            Error::BadToken("a token is not a string"),
        ),
        (
            "[]".to_owned(),
            Error::BadAnswer("the body is not a JSON object"),
        ),
    ];
    for (body, error) in cases {
        assert_eq!(
            exchange_answer(&answer("200 OK", &body)),
            Err(error),
            "{body}"
        );
    }
    assert_eq!(
        exchange_answer(&answer("403 Forbidden", "principal revoked")),
        Err(Error::Status(403, "principal revoked".to_owned()))
    );
}

#[test]
fn an_answer_that_is_not_plain_http_is_refused() {
    let cases: [(&[u8], &str); 8] = [
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n{}",
            "no end to the head",
        ),
        (
            b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            "no status",
        ),
        (
            b"HTTP/1.1 2x0 OK\r\nContent-Length: 2\r\n\r\n{}",
            "no status",
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            "a transfer encoding",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\n{}",
            "two lengths",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\n{}",
            "a bad length",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}",
            "the body is not its length",
        ),
        (b"HTTP/1.1 200 OK\r\n\r\n{}", "no length"),
    ];
    for (bytes, why) in cases {
        assert_eq!(exchange_answer(bytes), Err(Error::BadAnswer(why)), "{why}");
    }
    let long = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        TOKEN_MAX + 1
    );
    assert_eq!(
        exchange_answer(long.as_bytes()),
        Err(Error::BadAnswer("the body is too long"))
    );
}

#[test]
fn the_refresh_token_is_written_first() {
    for service in [TokenService::Broker, TokenService::Felixd] {
        let disk = Disk::default();
        let tokens = Tokens {
            access: jwt("{}"),
            refresh: b"a.b".to_vec(),
        };
        save(&disk, service, &tokens).unwrap();
        let refresh = format!("credentials/{}/{}", service.dir(), service.refresh_file());
        let token = format!("credentials/{}/{}", service.dir(), service.token_file());
        assert_eq!(*disk.writes.borrow(), vec![refresh.clone(), token.clone()]);
        assert_eq!(disk.files.borrow()[&token], (tokens.access.clone(), 0o640));
        assert_eq!(
            disk.files.borrow()[&refresh],
            (tokens.refresh.clone(), 0o640)
        );
    }
}

#[test]
fn a_failed_refresh_write_writes_no_access_token() {
    let disk = Disk {
        fail: Some("refresh.jwt"),
        ..Disk::default()
    };
    let tokens = Tokens {
        access: jwt("{}"),
        refresh: b"a.b".to_vec(),
    };
    let err = save(&disk, TokenService::Felixd, &tokens).unwrap_err();
    assert_eq!(
        err,
        Error::Disk(
            "credentials/felixd/refresh.jwt".to_owned(),
            io::ErrorKind::StorageFull
        )
    );
    assert!(disk.writes.borrow().is_empty());
}

#[test]
fn the_services_and_their_files() {
    let named = |name| TokenService::from_name(name).collect::<Vec<_>>();
    assert_eq!(named("broker"), [TokenService::Broker]);
    assert_eq!(named("felixd"), [TokenService::Felixd]);
    assert_eq!(named("control-plane"), []);
    // A refresh token is for one audience, so this one has two chains, each
    // with files of its own.
    let two = [TokenService::Credentials, TokenService::CredentialsControl];
    assert_eq!(named("credentials"), two);
    assert_ne!(two[0].token_file(), two[1].token_file());
    assert_ne!(two[0].refresh_file(), two[1].refresh_file());
    for service in HELPED {
        assert!(named(service.dir()).contains(&service));
        let audience = match service {
            TokenService::CredentialsControl => "felix-controlplane",
            _ => "felix-broker",
        };
        assert_eq!(service.audience(), audience);
        // Its kind is one that its renewal service holds.
        let renewed = crate::renewal::Service::from_name(service.dir()).unwrap();
        assert!(renewed.kinds().contains(&service.presents()));
    }
    assert_eq!(TokenService::Broker.audience(), "felix-controlplane");
    assert_eq!(TokenService::Felixd.audience(), "felix-broker");
}

#[test]
fn a_helper_keeps_every_token_of_its_service_each_in_files_of_its_own() {
    let mut files = Vec::new();
    for service in TokenService::ALL {
        // By the name its helper is started with, which is its directory's.
        assert!(
            TokenService::from_name(service.dir()).any(|s| s == service),
            "{service:?}"
        );
        for file in [service.token_file(), service.refresh_file()] {
            files.push(service.path(file));
        }
    }
    let count = files.len();
    files.sort();
    files.dedup();
    assert_eq!(files.len(), count);

    let console: Vec<_> = TokenService::from_name("vm-console").collect();
    assert_eq!(
        console,
        [TokenService::VmConsole, TokenService::VmConsoleControl]
    );
    let audiences: Vec<_> = console.iter().map(|s| s.audience()).collect();
    assert_eq!(audiences, ["felix-broker", "felix-controlplane"]);

    let system: Vec<_> = TokenService::from_name("felixd-system").collect();
    assert_eq!(
        system,
        [
            TokenService::FelixdSystem,
            TokenService::FelixdSystemControlPlane
        ]
    );
    let audiences: Vec<_> = system.iter().map(|s| s.audience()).collect();
    assert_eq!(audiences, ["felix-broker", "felix-controlplane"]);
    for service in system {
        assert_eq!(service.presents(), Kind::FelixdSystemClient);
        assert!(!service.refreshes_itself());
        assert!(kinds_for(Role::Core).contains(&service.presents()));
        assert!(!kinds_for(Role::Storage).contains(&service.presents()));
        assert!(!kinds_for(Role::Worker).contains(&service.presents()));
    }
}

/// A connection that answers Assert with one message, or fails.
struct Issuer {
    answer: Option<Message>,
    sent: Vec<bool>,
}

impl Channel for Issuer {
    fn exporter(&self) -> Result<[u8; 32], crate::state::Stop> {
        Ok([0; 32])
    }
    fn issuer_root(&self) -> Result<Vec<u8>, crate::state::Stop> {
        Ok(Vec::new())
    }
    fn send(&mut self, message: &Message) -> Result<(), crate::state::Stop> {
        self.sent.push(matches!(message, Message::Assert));
        Ok(())
    }
    fn receive(&mut self) -> Result<Message, crate::state::Stop> {
        self.answer.take().ok_or(crate::state::Stop::Retry)
    }
}

fn asked(answer: Option<Message>) -> Asserted {
    let mut issuer = Issuer {
        answer,
        sent: Vec::new(),
    };
    let got = assert(&mut issuer);
    assert_eq!(issuer.sent, vec![true]);
    got
}

#[test]
fn assert_takes_the_issuers_answer() {
    let token = String::from_utf8(jwt(r#"{"exp":1}"#)).unwrap();
    assert_eq!(
        asked(Some(Message::Assertion {
            jwt: token.clone(),
            time: at(NOW)
        })),
        Asserted::Assertion(token.into_bytes())
    );
    assert_eq!(
        asked(Some(Message::Assertion {
            jwt: "x.y".to_owned(),
            time: at(NOW)
        })),
        Asserted::Refused("the assertion is not a JWT")
    );
    assert_eq!(
        asked(Some(Message::Refused(Refusal::Retry(at(0))))),
        Asserted::Retry(at(1))
    );
    assert_eq!(
        asked(Some(Message::Refused(Refusal::Retry(at(30))))),
        Asserted::Retry(at(30))
    );
    assert_eq!(
        asked(Some(Message::Refused(Refusal::Retry(at(90_000))))),
        Asserted::Retry(at(3600))
    );
    assert_eq!(
        asked(Some(Message::Refused(Refusal::TokenRefused))),
        Asserted::Refused("token_refused")
    );
    assert_eq!(
        asked(Some(Message::Refused(Refusal::BadRequest))),
        Asserted::Refused("bad_request")
    );
    assert_eq!(
        asked(Some(Message::Assert)),
        Asserted::Refused("a message out of turn")
    );
    assert_eq!(asked(None), Asserted::Retry(CHECK_EVERY));
    let shown = format!("{:?}", Asserted::Assertion(b"secret".to_vec()));
    assert_eq!(shown, "Assertion(..)");
}

#[test]
fn the_control_plane_url_names_an_address() {
    assert_eq!(
        control_plane("https://10.0.0.11:8443").unwrap(),
        ControlPlane {
            address: "10.0.0.11:8443".parse().unwrap(),
            host: "10.0.0.11:8443".to_owned(),
            server_name: "10.0.0.11".to_owned(),
        }
    );
    assert_eq!(
        control_plane("https://[fd00::b]:8443/")
            .unwrap()
            .server_name,
        "fd00::b"
    );
    for url in [
        "http://10.0.0.11:8443",
        "https://cp.example:8443",
        "https://10.0.0.11",
        "https://10.0.0.11:0",
        "https://10.0.0.11:8443/v1",
        "https://user@10.0.0.11:8443",
        "",
    ] {
        assert!(control_plane(url).is_err(), "{url}");
    }
}

#[test]
fn backoff_doubles_to_an_hour() {
    let waits: Vec<u64> = (0..9).map(|n| backoff(n).as_secs()).collect();
    assert_eq!(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600]);
    assert_eq!(backoff(u32::MAX), at(3600));
}

#[test]
fn each_service_presents_its_principals_certificate() {
    assert_eq!(
        TokenService::Broker.presents(),
        Kind::BrokerControlPlaneClient
    );
    assert_eq!(TokenService::Felixd.presents(), Kind::FelixdClient);
}

#[test]
fn an_answer_is_whole_once_its_length_has_come() {
    let full = answer("200 OK", r#"{"keys":[]}"#);
    for cut in 0..full.len() {
        assert!(!answer_whole(&full[..cut]), "{cut}");
    }
    assert!(answer_whole(&full));
    let mut longer = full.clone();
    longer.push(b'x');
    assert!(answer_whole(&longer));
    assert!(answer_whole(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    ));
    assert!(answer_whole(&vec![b'x'; 8 * 1024]));
}

#[test]
fn one_duty_does_not_cut_the_other_s_wait_short() {
    let (mut certificates, mut tokens) = (Due::default(), Due::default());
    assert!(certificates.is(1000) && tokens.is(1000));
    certificates.after(1000, Duration::from_secs(3600));
    tokens.after(1000, CHECK_EVERY);
    // The next pass is the tokens' alone.
    assert_eq!(tokens.wait(1000), CHECK_EVERY);
    assert!(tokens.is(1060) && !certificates.is(1060) && !certificates.is(4599));
    assert_eq!(certificates.wait(1060), Duration::from_secs(3540));
    assert!(certificates.is(4600));
    assert_eq!(certificates.wait(5000), Duration::ZERO);
}

#[test]
fn a_wait_with_its_own_length_is_no_failure() {
    let mut waits = Waits::default();
    // Hours before the cluster forms: still looked for each minute.
    for _ in 0..500 {
        assert_eq!(waits.failed(Some(CHECK_EVERY)), CHECK_EVERY);
    }
    assert_eq!(waits.failed(None), backoff(0));
    assert_eq!(waits.failed(None), backoff(1));
    waits.done();
    assert_eq!(waits.failed(None), backoff(0));
}
