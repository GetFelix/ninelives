#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;

use super::*;

const NOW: u64 = 1_900_000_000;

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// A JWT whose `exp` is `exp`, signed by nobody: fx reads `exp` only.
/// Whose the tokens of [`jwt`] are, as Felix names a principal.
pub(crate) const SUB: &str = "5b1f0c9ae2d84736b1f0c9ae2d847365b1f0c9ae2d847365b1f0c9ae2d847365";

pub(crate) fn jwt(exp: u64, tag: &str) -> String {
    format!(
        "{}.{}.c2ln",
        b64(br#"{"alg":"EdDSA"}"#),
        b64(format!(r#"{{"exp":{exp},"t":"{tag}","sub":"{SUB}"}}"#).as_bytes())
    )
}

pub(crate) fn answer(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

pub(crate) fn tokens(access: &str, refresh: &str) -> Vec<u8> {
    answer(
        200,
        &format!(
            r#"{{"felix_token":"{access}","expires_in":60,"token_type":"Bearer","refresh_token":"{refresh}"}}"#
        ),
    )
}

#[derive(Default)]
pub(crate) struct FakeIssuer {
    pub(crate) asked: usize,
    pub(crate) refuse: bool,
}

impl Issuer for FakeIssuer {
    fn assertion(&mut self) -> Result<Zeroizing<Vec<u8>>, String> {
        self.asked += 1;
        if self.refuse {
            return Err("refused".to_owned());
        }
        Ok(Zeroizing::new(jwt(NOW + 60, "assertion").into_bytes()))
    }
}

/// What the fake control plane was sent, and answers in order.
#[derive(Default)]
pub(crate) struct FakeFelix {
    pub(crate) exchanges: Vec<(Vec<u8>, Audience)>,
    pub(crate) refreshes: Vec<(Vec<u8>, Audience)>,
    pub(crate) answers: VecDeque<Result<Vec<u8>, Failed>>,
}

impl FakeFelix {
    pub(crate) fn then(mut self, a: Result<Vec<u8>, Failed>) -> Self {
        self.answers.push_back(a);
        self
    }

    fn next(&mut self) -> Result<Vec<u8>, Failed> {
        self.answers.pop_front().expect("an answer queued")
    }
}

impl Felix for FakeFelix {
    fn exchange(&mut self, assertion: &[u8], audience: Audience) -> Result<Vec<u8>, Failed> {
        self.exchanges.push((assertion.to_vec(), audience));
        self.next()
    }

    fn refresh(&mut self, refresh: &[u8], audience: Audience) -> Result<Vec<u8>, Failed> {
        self.refreshes.push((refresh.to_vec(), audience));
        self.next()
    }
}

pub(crate) fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fx-tokens-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap().trim().to_owned()
}

fn lost() -> Failed {
    Failed {
        sent: true,
        message: "the answer was lost".to_owned(),
    }
}

#[test]
fn a_first_run_exchanges_then_refreshes_into_a_full_token() {
    let root = scratch("first");
    let store = Store::open(&root, "cluster").unwrap();
    let mut issuer = FakeIssuer::default();
    let mut felix = FakeFelix::default()
        .then(Ok(tokens(&jwt(NOW + 60, "short"), "id1.secret1")))
        .then(Ok(tokens(&jwt(NOW + 900, "full"), "id2.secret2")));
    let (path, got) = ensure(&store, Audience::ControlPlane, &mut issuer, &mut felix, NOW).unwrap();
    assert_eq!(got, Got::Exchanged);
    assert_eq!(issuer.asked, 1);
    assert_eq!(felix.exchanges.len(), 1);
    assert_eq!(felix.exchanges[0].1, Audience::ControlPlane);
    // The exchanged token lived as long as the assertion: refreshed at once
    // with the refresh token the exchange gave.
    assert_eq!(
        felix.refreshes,
        [(b"id1.secret1".to_vec(), Audience::ControlPlane)]
    );
    assert_eq!(path, root.join("cluster/controlplane.jwt"));
    assert_eq!(text(&path), jwt(NOW + 900, "full"));
    assert_eq!(
        text(&root.join("cluster/controlplane.refresh")),
        "id2.secret2"
    );
    for dir in [&root, &root.join("cluster")] {
        assert_eq!(mode(dir), 0o700);
    }
    for file in ["controlplane.jwt", "controlplane.refresh"] {
        assert_eq!(mode(&root.join("cluster").join(file)), 0o600);
    }
    // No temporary file is left.
    let names: Vec<String> = std::fs::read_dir(root.join("cluster"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.starts_with('.')), "{names:?}");
}

#[test]
fn a_good_token_is_used_as_it_is() {
    let root = scratch("held");
    let store = Store::open(&root, "cluster").unwrap();
    let mut issuer = FakeIssuer::default();
    let mut felix = FakeFelix::default().then(Ok(tokens(&jwt(NOW + 900, "a"), "id.s")));
    ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW).unwrap();
    let (_, got) = ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW + 299).unwrap();
    assert_eq!(got, Got::Held);
    assert_eq!(issuer.asked, 1);
    // The other audience is its own chain.
    let mut felix = felix.then(Ok(tokens(&jwt(NOW + 900, "b"), "id.t")));
    let (path, got) = ensure(&store, Audience::ControlPlane, &mut issuer, &mut felix, NOW).unwrap();
    assert_eq!((got, issuer.asked), (Got::Exchanged, 2));
    assert!(path.ends_with("controlplane.jwt"));
}

#[test]
fn a_token_near_its_end_is_refreshed_without_the_issuer() {
    let root = scratch("refresh");
    let store = Store::open(&root, "cluster").unwrap();
    let mut issuer = FakeIssuer::default();
    let mut felix = FakeFelix::default()
        .then(Ok(tokens(&jwt(NOW + 900, "a"), "id.one")))
        .then(Ok(tokens(&jwt(NOW + 1800, "b"), "id.two")));
    ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW).unwrap();
    let later = NOW + 900 - MARGIN + 1;
    let (path, got) = ensure(&store, Audience::Broker, &mut issuer, &mut felix, later).unwrap();
    assert_eq!(got, Got::Refreshed);
    assert_eq!(issuer.asked, 1);
    assert_eq!(felix.refreshes, [(b"id.one".to_vec(), Audience::Broker)]);
    assert_eq!(text(&path), jwt(NOW + 1800, "b"));
    assert_eq!(text(&root.join("cluster/broker.refresh")), "id.two");
}

#[test]
fn a_refused_refresh_starts_a_new_chain() {
    let root = scratch("refused");
    let store = Store::open(&root, "cluster").unwrap();
    let mut issuer = FakeIssuer::default();
    let mut felix = FakeFelix::default()
        .then(Ok(tokens(&jwt(NOW + 900, "a"), "id.one")))
        .then(Ok(answer(403, r#"{"code":"refresh_refused"}"#)))
        .then(Ok(tokens(&jwt(NOW + 4000, "new"), "id.new")));
    ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW).unwrap();
    let (path, got) = ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW + 900).unwrap();
    assert_eq!(got, Got::Exchanged);
    assert_eq!(issuer.asked, 2);
    assert_eq!(text(&path), jwt(NOW + 4000, "new"));
    assert_eq!(text(&root.join("cluster/broker.refresh")), "id.new");
}

#[test]
fn a_refresh_whose_answer_was_lost_is_never_sent_again() {
    let root = scratch("lost");
    let store = Store::open(&root, "cluster").unwrap();
    let mut issuer = FakeIssuer::default();
    let mut felix = FakeFelix::default()
        .then(Ok(tokens(&jwt(NOW + 900, "a"), "id.one")))
        .then(Err(lost()));
    ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW).unwrap();
    let error = ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW + 900).unwrap_err();
    assert!(error.contains("may have been spent"), "{error}");
    assert!(!root.join("cluster/broker.refresh").exists());
    // The next run asks the issuer rather than present a spent token,
    // which Felix would answer by ending the whole chain.
    let mut felix = felix.then(Ok(tokens(&jwt(NOW + 4000, "new"), "id.new")));
    let (_, got) = ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW + 900).unwrap();
    assert_eq!(got, Got::Exchanged);
    assert_eq!(felix.refreshes.len(), 1);
}

#[test]
fn a_refresh_that_never_went_out_keeps_its_token() {
    let root = scratch("unsent");
    let store = Store::open(&root, "cluster").unwrap();
    let mut issuer = FakeIssuer::default();
    let mut felix = FakeFelix::default()
        .then(Ok(tokens(&jwt(NOW + 900, "a"), "id.one")))
        .then(Err(Failed {
            sent: false,
            message: "could not reach the control plane".to_owned(),
        }));
    ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW).unwrap();
    assert!(ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW + 900).is_err());
    assert_eq!(text(&root.join("cluster/broker.refresh")), "id.one");
    assert_eq!(issuer.asked, 1);
}

#[test]
fn a_refused_exchange_writes_nothing() {
    let root = scratch("exchange");
    let store = Store::open(&root, "cluster").unwrap();
    let mut issuer = FakeIssuer::default();
    let mut felix =
        FakeFelix::default().then(Ok(answer(403, r#"{"message":"issuer not allowed"}"#)));
    let error = ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW).unwrap_err();
    assert!(
        error.contains("403") && error.contains("removed"),
        "{error}"
    );
    assert!(!root.join("cluster/broker.jwt").exists());
    assert!(!root.join("cluster/broker.refresh").exists());
    // An answer without a refresh token keeps nothing either.
    let mut felix = FakeFelix::default().then(Ok(answer(
        200,
        &format!(r#"{{"felix_token":"{}"}}"#, jwt(NOW + 60, "x")),
    )));
    assert!(ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW).is_err());
    assert!(!root.join("cluster/broker.jwt").exists());
    // The issuer's refusal stops it before the control plane.
    let mut refusing = FakeIssuer {
        refuse: true,
        ..FakeIssuer::default()
    };
    let mut felix = FakeFelix::default();
    assert!(ensure(&store, Audience::Broker, &mut refusing, &mut felix, NOW).is_err());
    assert!(felix.exchanges.is_empty());
}

#[test]
fn a_directory_open_to_others_or_a_shared_file_is_refused() {
    let root = scratch("open");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    let error = Store::open(&root, "cluster").unwrap_err();
    assert!(error.contains("chmod 700"), "{error}");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = Store::open(&root, "cluster").unwrap();
    let path = store.token_path(Audience::Broker);
    std::fs::write(&path, jwt(NOW + 900, "a")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut issuer = FakeIssuer::default();
    let mut felix = FakeFelix::default();
    let error = ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW).unwrap_err();
    assert!(error.contains("chmod 600"), "{error}");
    assert_eq!(issuer.asked, 0);
}

#[test]
fn the_default_directory_is_the_user_s_state_directory() {
    let env = |vars: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        }
    };
    assert_eq!(
        default_dir(&env(&[("XDG_STATE_HOME", "/s"), ("HOME", "/h")])),
        Some(PathBuf::from("/s/ninelives-fx"))
    );
    assert_eq!(
        default_dir(&env(&[("HOME", "/h")])),
        Some(PathBuf::from("/h/.local/state/ninelives-fx"))
    );
    assert_eq!(
        default_dir(&env(&[("XDG_STATE_HOME", "rel"), ("HOME", "/h")])),
        Some(PathBuf::from("/h/.local/state/ninelives-fx"))
    );
    assert_eq!(default_dir(&env(&[])), None);
}

#[test]
fn audiences_are_felix_s() {
    assert_eq!(
        Audience::parse("controlplane"),
        Some(Audience::ControlPlane)
    );
    assert_eq!(Audience::parse("broker"), Some(Audience::Broker));
    assert_eq!(Audience::parse("felix-broker"), None);
    assert_eq!(Audience::ControlPlane.felix(), "felix-controlplane");
    assert_eq!(Audience::Broker.felix(), "felix-broker");
}

#[test]
fn directories_above_the_token_directory_are_made_private() {
    let root = scratch("above");
    std::fs::create_dir_all(&root).unwrap();
    let state = root.join(".local/state");
    Store::open(&state.join("ninelives-fx"), "cluster").unwrap();
    assert_eq!(mode(&state), 0o700);
    assert_eq!(mode(&state.join("ninelives-fx/cluster")), 0o700);
}

#[test]
fn a_new_chain_felix_will_not_refresh_is_an_error() {
    let root = scratch("short");
    let store = Store::open(&root, "cluster").unwrap();
    let mut issuer = FakeIssuer::default();
    let mut felix = FakeFelix::default()
        .then(Ok(tokens(&jwt(NOW + 60, "x"), "id.one")))
        .then(Ok(answer(403, r#"{"code":"refresh_refused"}"#)));
    let error = ensure(&store, Audience::Broker, &mut issuer, &mut felix, NOW).unwrap_err();
    assert!(error.contains("refused to refresh"), "{error}");
    assert!(!root.join("cluster/broker.refresh").exists());
}
