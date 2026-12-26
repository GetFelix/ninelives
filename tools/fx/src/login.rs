//! `fx login --idp`: a person's sign-in through their organisation's
//! identity provider, to a People certificate for their principal
//! (sign-in.md, "The flow", steps 1 to 3).
//!
//! 1. **Key and nonce.** A fresh P-256 key for this sign-in, and
//!    `nonce = b64url(SHA-256(salt ‖ SPKI))` over 32 random bytes of salt.
//! 2. **Authorize.** Authorization code with PKCE (S256), `state`, the
//!    nonce and `max_age` 43200, in the person's own browser: fx prints the
//!    address to open and starts no program (I13), and takes the redirect on
//!    `http://127.0.0.1:<random port>/cb`. The code buys an ID token at the
//!    provider's token endpoint; its other tokens are dropped unread.
//! 3. **Person certificate.** Person to `nl-people`, with the tenant, the ID
//!    token, the salt and a request signed with the key. The ID token is
//!    dropped after it.
//!
//! 4. **Exchange.** The ID token, at the control plane, over TLS with the
//!    new certificate and its key, for the person's Felix session
//!    ([`crate::session`]). The ID token is dropped after it.
//!
//! The certificate is kept as `person.pem` in the tenant's token directory
//! (0700, 0600), the leaf then the People intermediate, and its key and the
//! session's tokens in the system's key store until the certificate ends,
//! never in a file (I2, I6): the kernel's user keyring on Linux, the login
//! keychain on macOS ([`crate::keychain`]). A run while the certificate has more
//! than [`MARGIN`] left, its key is still in the keyring and its session
//! holds a refresh token signs in again only if asked to; otherwise it says
//! so and is done. Where there is no keyring, there is no sign-in.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::pem;
use ninelives_join::wire::{MAX_ID_TOKEN, PERSON_SALT_LEN, Person, valid_tenant};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::idp::discover;
use crate::issuer::{base64url, hex};
use crate::people::{Chain, PersonCa};
use crate::render::escape;
use crate::session::{Exchanged, Identity};
use crate::tokens::{Felix, MARGIN, Store};
use crate::web::{Web, form_encode, percent_decode};

/// The file fx keeps a person's certificate in, in the tenant's token
/// directory.
pub(crate) const FILE: &str = "person.pem";
/// How old a sign-in at the provider may be: the session (sign-in.md,
/// choice 2).
pub(crate) const MAX_AGE: u64 = 43_200;
/// How long fx waits for the browser to come back.
pub(crate) const WAIT: Duration = Duration::from_secs(300);
/// The longest secret read back from the keyring: the kernel's limit for
/// its `user` keys. A P-256 PKCS#8 document is 138 bytes; a Felix token is
/// longer, with every permission it carries.
#[cfg(target_os = "linux")]
const MAX_SECRET: usize = 32_767;

/// `fx login`'s settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Login {
    /// The provider's issuer, its tokens' `iss`.
    pub(crate) idp: String,
    pub(crate) client_id: String,
    pub(crate) tenant: String,
    /// The cluster issuer's name, whose `people.` name `nl-people` has.
    pub(crate) issuer_name: String,
    /// The control plane's `host:port`, where the ID token is exchanged.
    pub(crate) control_plane: String,
    /// The cluster CA, which the control plane's certificate chains to.
    pub(crate) ca_file: PathBuf,
    /// The issuer root's pin.
    pub(crate) issuer_root: [u8; 32],
    /// `nl-people`'s addresses.
    pub(crate) people: Vec<String>,
    pub(crate) token_dir: PathBuf,
    /// Sign in again even with a certificate held.
    pub(crate) again: bool,
    pub(crate) json: bool,
}

/// `fx login`'s own settings, each a flag or the variable beside it.
pub(crate) const SETTINGS: [(&str, &str); 10] = [
    ("--idp", "FX_IDP"),
    ("--client-id", "FX_IDP_CLIENT_ID"),
    ("--tenant", "FX_TENANT"),
    ("--control-plane", "FX_CONTROL_PLANE"),
    ("--ca-file", "FX_CA_FILE"),
    ("--issuer", "FX_ISSUER"),
    ("--issuer-name", "FX_ISSUER_NAME"),
    ("--issuer-root", "FX_ISSUER_ROOT"),
    ("--people", "FX_PEOPLE"),
    ("--token-dir", "FX_TOKEN_DIR"),
];

/// Parses the words after `fx login`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Login, String> {
    let mut args = args.iter();
    let mut given: Vec<(&str, String)> = Vec::new();
    let mut json = false;
    let mut again = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--again" => again = true,
            flag => {
                let Some((flag, _)) = SETTINGS.iter().find(|(f, _)| *f == flag) else {
                    return Err(format!(
                        "unknown word {:?} for fx login",
                        escape(flag.as_bytes())
                    ));
                };
                let v = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
                if given.iter().any(|(f, _)| f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, v.clone()));
            }
        }
    }
    let get = |flag: &str| -> Option<String> {
        let var = SETTINGS
            .iter()
            .find(|(f, _)| *f == flag)
            .map_or("", |(_, v)| *v);
        given
            .iter()
            .find(|(f, _)| *f == flag)
            .map(|(_, v)| v.clone())
            .or_else(|| env(var))
            .filter(|v| !v.is_empty())
    };
    let need = |flag: &str| {
        let var = SETTINGS
            .iter()
            .find(|(f, _)| *f == flag)
            .map_or("", |(_, v)| *v);
        get(flag).ok_or_else(|| format!("{flag} or {var} is required"))
    };
    let idp = crate::idp::idp_issuer(&need("--idp")?)?;
    let client_id = need("--client-id")?;
    if !ninelives_join::wire::admin::valid_client_id(client_id.as_bytes()) {
        return Err("--client-id is 1 to 255 visible characters".to_owned());
    }
    let tenant = need("--tenant")?;
    if !valid_tenant(&tenant) {
        return Err("--tenant may hold only letters, digits, '-', '_' and '.'".to_owned());
    }
    let issuer_name = need("--issuer-name")?;
    let issuer_root = crate::config::hex32(&need("--issuer-root")?)
        .ok_or("--issuer-root is the 64 hex digits of the root's SHA-256")?;
    let control_plane = need("--control-plane")?;
    crate::controlplane::address(&control_plane)?;
    let ca_file = PathBuf::from(need("--ca-file")?);
    let people: Vec<String> = match get("--people") {
        Some(list) => list.split(',').map(|a| a.trim().to_owned()).collect(),
        None => {
            let issuer: Vec<String> = need("--issuer")
                .map_err(|_| "--people or FX_PEOPLE, or --issuer or FX_ISSUER, is required")?
                .split(',')
                .map(|a| a.trim().to_owned())
                .collect();
            crate::people::default_addresses(&issuer)
        }
    };
    if people.is_empty()
        || people
            .iter()
            .any(|a| ninelives_reader::conn::broker(a).is_err())
    {
        return Err("--people is host:port, comma separated".to_owned());
    }
    let token_dir = match get("--token-dir") {
        Some(dir) => PathBuf::from(dir),
        None => crate::tokens::default_dir(env)
            .ok_or("--token-dir is required: neither XDG_STATE_HOME nor HOME is set")?,
    };
    if !token_dir.is_absolute() {
        return Err("--token-dir is an absolute path".to_owned());
    }
    Ok(Login {
        idp,
        client_id,
        tenant,
        issuer_name,
        control_plane,
        ca_file,
        issuer_root,
        people,
        token_dir,
        again,
        json,
    })
}

/// Where a person's device key and Felix tokens are kept. Tests use a
/// fake.
pub(crate) trait KeyStore {
    /// Keeps `key` as `name` for `ttl` seconds, replacing one of that name.
    fn put(&mut self, name: &str, key: &[u8], ttl: u32) -> Result<(), String>;
    /// The key kept as `name`, if it is still there.
    fn get(&mut self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String>;
    /// Removes the key kept as `name`, if there is one.
    fn remove(&mut self, name: &str) -> Result<(), String>;
}

/// The kernel's user keyring.
#[cfg(target_os = "linux")]
pub(crate) struct Kernel;

/// What fx calls the key store it uses here, in what it prints.
#[cfg(target_os = "linux")]
pub(crate) const STORE: &str = "kernel keyring";
#[cfg(target_os = "macos")]
pub(crate) const STORE: &str = "login keychain";
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) const STORE: &str = "key store";

/// When the store drops a key before its end, for a person who finds it
/// gone.
#[cfg(target_os = "linux")]
pub(crate) const DROPPED: &str = "a restart or a new login session ends it";
#[cfg(not(target_os = "linux"))]
pub(crate) const DROPPED: &str = "it was removed";

/// The key store on this system: the kernel's user keyring on Linux, the
/// login keychain on macOS, and none elsewhere.
pub(crate) fn system() -> Box<dyn KeyStore> {
    #[cfg(target_os = "linux")]
    let store: Box<dyn KeyStore> = Box::new(Kernel);
    #[cfg(target_os = "macos")]
    let store: Box<dyn KeyStore> = Box::new(crate::keychain::Keychain::new(
        crate::keychain::Login::fx(),
        Box::new(crate::tokens::now),
    ));
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let store: Box<dyn KeyStore> = Box::new(NoStore);
    store
}

/// Why a person can't sign in on this system, if they can't: fx keeps a
/// person's key only in a key store, never in a file (sign-in I2): the
/// kernel keyring on Linux, and on macOS the login keychain, which is not
/// turned on until it has run on a Mac. Checked before the browser opens,
/// so nobody signs in to their identity provider for nothing.
pub(crate) fn unsupported() -> Option<&'static str> {
    unsupported_on(std::env::consts::OS)
}

/// [`unsupported`] for a named system.
pub(crate) fn unsupported_on(os: &str) -> Option<&'static str> {
    match os {
        "linux" => None,
        "macos" => Some(
            "signing in as a person isn't supported on macOS yet: fx keeps a person's key \
             only in a key store, never in a file, and the macOS Keychain isn't wired up yet",
        ),
        _ => Some(
            "signing in as a person isn't supported on this system yet: fx keeps a person's \
             key only in a key store, never in a file, and has one only on Linux so far",
        ),
    }
}

#[cfg(target_os = "linux")]
impl KeyStore for Kernel {
    fn put(&mut self, name: &str, key: &[u8], ttl: u32) -> Result<(), String> {
        crate::sys::put(name, key, ttl)
            .map_err(|e| format!("the kernel keyring did not take the key: {e}"))
    }

    fn get(&mut self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        crate::sys::get(name, MAX_SECRET).map_err(|e| format!("the kernel keyring: {e}"))
    }

    fn remove(&mut self, name: &str) -> Result<(), String> {
        crate::sys::remove(name).map_err(|e| format!("the kernel keyring: {e}"))
    }
}

/// No key store: nothing is kept, so there is no sign-in.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) struct NoStore;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl KeyStore for NoStore {
    fn put(&mut self, _name: &str, _key: &[u8], _ttl: u32) -> Result<(), String> {
        Err("fx has no key store on this system, so no sign-in".to_owned())
    }

    fn get(&mut self, _name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Ok(None)
    }

    fn remove(&mut self, _name: &str) -> Result<(), String> {
        Ok(())
    }
}

/// The browser's return to fx, once the person signed in. Tests use a
/// fake.
pub(crate) trait Redirect {
    /// The redirect URI the provider sends the browser back to.
    fn uri(&self) -> String;
    /// The authorization code, once a request for `state` comes back.
    fn wait(&mut self, state: &str) -> Result<Zeroizing<String>, String>;
}

/// What came back to the redirect URI.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Callback {
    /// The code, for this state.
    Code(Zeroizing<String>),
    /// The provider said why not, or the state is another's: the sign-in
    /// stops.
    Error(String),
    /// Another path, such as the browser's favicon: wait on.
    Other,
}

/// Reads the head of a request to the redirect URI.
pub(crate) fn callback(head: &str, state: &str) -> Callback {
    let Some(line) = head.lines().next() else {
        return Callback::Other;
    };
    let mut words = line.split(' ');
    let (Some("GET"), Some(target)) = (words.next(), words.next()) else {
        return Callback::Other;
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/cb" {
        return Callback::Other;
    }
    let mut code = None;
    let mut got_state = None;
    let mut error = None;
    let mut description = None;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(v) = percent_decode(v) else {
            return Callback::Error(
                "the sign-in came back with an address fx does not read".to_owned(),
            );
        };
        match k {
            "code" => code = Some(Zeroizing::new(v)),
            "state" => got_state = Some(v),
            "error" => error = Some(v),
            "error_description" => description = Some(v),
            _ => {}
        }
    }
    if got_state.as_deref() != Some(state) {
        return Callback::Error(
            "the sign-in came back for another request than fx's: start again".to_owned(),
        );
    }
    if let Some(error) = error {
        let why = description.map_or_else(String::new, |d| format!(": {}", escape(d.as_bytes())));
        return Callback::Error(format!(
            "the identity provider said {}{why}",
            escape(error.as_bytes())
        ));
    }
    match code {
        Some(code) if !code.is_empty() => Callback::Code(code),
        _ => Callback::Error("the sign-in came back with no code".to_owned()),
    }
}

/// The redirect on `127.0.0.1`, at a port the system picks.
pub(crate) struct Loopback {
    listener: TcpListener,
    port: u16,
    within: Duration,
}

impl Loopback {
    pub(crate) fn bind(within: Duration) -> Result<Loopback, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| format!("could not listen on 127.0.0.1 for the sign-in: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        Ok(Loopback {
            listener,
            port,
            within,
        })
    }

    fn answer(sock: &mut TcpStream, status: &str, text: &str) {
        let page = format!("<!doctype html><meta charset=utf-8><title>fx</title><p>{text}</p>");
        let _ = write!(
            sock,
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
             Cache-Control: no-store\r\nConnection: close\r\n\r\n{page}",
            page.len()
        );
        let _ = sock.flush();
    }
}

impl Redirect for Loopback {
    fn uri(&self) -> String {
        format!("http://127.0.0.1:{}/cb", self.port)
    }

    fn wait(&mut self, state: &str) -> Result<Zeroizing<String>, String> {
        let deadline = Instant::now().checked_add(self.within).ok_or("the clock")?;
        loop {
            match self.listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
                    let mut head = Zeroizing::new(Vec::new());
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
                        match sock.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => head.extend_from_slice(buf.get(..n).unwrap_or_default()),
                        }
                    }
                    let text = String::from_utf8_lossy(&head);
                    match callback(&text, state) {
                        Callback::Code(code) => {
                            Self::answer(
                                &mut sock,
                                "200 OK",
                                "Signed in. You can close this tab and go back to fx.",
                            );
                            return Ok(code);
                        }
                        Callback::Error(e) => {
                            Self::answer(
                                &mut sock,
                                "400 Bad Request",
                                "The sign-in did not finish: see fx.",
                            );
                            return Err(e);
                        }
                        Callback::Other => Self::answer(&mut sock, "404 Not Found", "Not here."),
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "the browser did not come back within {} minutes: run fx login again",
                            self.within.as_secs().checked_div(60).unwrap_or(0)
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(e) => return Err(format!("waiting for the sign-in: {e}")),
            }
        }
    }
}

/// What [`login`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Signed {
    /// The certificate's file.
    pub(crate) path: PathBuf,
    /// Its principal id.
    pub(crate) principal: String,
    /// Its `notAfter`, seconds.
    pub(crate) not_after: u64,
    /// Held as it was, or new from this sign-in.
    pub(crate) held: bool,
    /// The keyring's name for the key.
    pub(crate) key: String,
    /// The Felix session: a new sign-in's exchange, or one held.
    pub(crate) felix: Exchanged,
}

/// The keyring's name for the key of `store`'s certificate: one per token
/// directory and tenant, so two clusters' tenants of one name do not meet.
pub(crate) fn key_name(store: &Store) -> String {
    let path = store.file_path(FILE);
    let hash = digest(&SHA256, path.to_string_lossy().as_bytes());
    let short = hash.as_ref().get(..16).unwrap_or_default();
    format!("ninelives-fx:person:{}", hex(short))
}

/// The pieces of one sign-in that the randomness makes.
struct Fresh {
    pkcs8: Zeroizing<Vec<u8>>,
    spki: [u8; SPKI_LEN],
    salt: [u8; PERSON_SALT_LEN],
    verifier: Zeroizing<String>,
    state: String,
}

fn fresh(rng: &dyn SecureRandom) -> Result<Fresh, String> {
    let fail = |_| "the system's randomness failed".to_owned();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng).map_err(fail)?;
    let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
    let spki = spki_of(&pkcs8).ok_or("the new key does not read")?;
    let mut salt = [0u8; PERSON_SALT_LEN];
    rng.fill(&mut salt).map_err(fail)?;
    let mut verifier = Zeroizing::new([0u8; 32]);
    rng.fill(verifier.as_mut_slice()).map_err(fail)?;
    let mut state = [0u8; 16];
    rng.fill(&mut state).map_err(fail)?;
    Ok(Fresh {
        pkcs8,
        spki,
        salt,
        verifier: Zeroizing::new(base64url(verifier.as_slice())),
        state: base64url(&state),
    })
}

/// A PKCS#8 P-256 key's SubjectPublicKeyInfo.
pub(crate) fn spki_of(pkcs8: &[u8]) -> Option<[u8; SPKI_LEN]> {
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &SystemRandom::new())
            .ok()?;
    [SPKI_PREFIX.as_slice(), pair.public_key().as_ref()]
        .concat()
        .try_into()
        .ok()
}

/// `nonce = b64url(SHA-256(salt ‖ SPKI))` (sign-in.md, "The flow", step 1).
pub(crate) fn nonce(salt: &[u8; PERSON_SALT_LEN], spki: &[u8; SPKI_LEN]) -> String {
    let mut both = Vec::with_capacity(PERSON_SALT_LEN.saturating_add(SPKI_LEN));
    both.extend_from_slice(salt);
    both.extend_from_slice(spki);
    base64url(digest(&SHA256, &both).as_ref())
}

/// The provider's authorization address for this sign-in.
pub(crate) fn authorize_url(
    endpoint: &str,
    client_id: &str,
    redirect: &str,
    state: &str,
    nonce: &str,
    verifier: &str,
) -> String {
    let challenge = base64url(digest(&SHA256, verifier.as_bytes()).as_ref());
    let query = form_encode(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", "openid"),
        ("state", state),
        ("nonce", nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("max_age", &MAX_AGE.to_string()),
    ]);
    let join = if endpoint.contains('?') { '&' } else { '?' };
    format!("{endpoint}{join}{query}")
}

/// The ID token in a token endpoint's answer, or what it said instead.
/// Every other token in it is dropped unread.
pub(crate) fn id_token(status: u16, body: &[u8]) -> Result<Zeroizing<String>, String> {
    let doc: Value = serde_json::from_slice(body)
        .map_err(|_| format!("the token endpoint answered {status}, not JSON"))?;
    if status != 200 {
        let error = doc.get("error").and_then(Value::as_str).unwrap_or("");
        return Err(format!(
            "the token endpoint answered {status}: {}",
            escape(error.as_bytes())
        ));
    }
    let token = doc
        .get("id_token")
        .and_then(Value::as_str)
        .ok_or("the token endpoint gave no ID token: is openid among the client's scopes?")?;
    if token.is_empty()
        || token.len() > MAX_ID_TOKEN
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(format!(
            "the ID token is not one nl-people reads (at most {} KiB)",
            MAX_ID_TOKEN / 1024
        ));
    }
    Ok(Zeroizing::new(token.to_owned()))
}

fn tlv(tag: u8, content: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![tag];
    let n = content.len();
    match u8::try_from(n) {
        Ok(short) if short < 0x80 => out.push(short),
        Ok(byte) => out.extend([0x81, byte]),
        Err(_) => {
            let two = u16::try_from(n).ok()?;
            out.push(0x82);
            out.extend_from_slice(&two.to_be_bytes());
        }
    }
    out.extend_from_slice(content);
    Some(out)
}

/// A PKCS#10 request for the key, with an empty subject and no
/// attributes, signed with it (ECDSA with SHA-256).
pub(crate) fn csr(pkcs8: &[u8], rng: &dyn SecureRandom) -> Result<Vec<u8>, String> {
    let bad = || "the certificate request could not be made".to_owned();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, rng).map_err(|_| bad())?;
    let spki = [SPKI_PREFIX.as_slice(), pair.public_key().as_ref()].concat();
    let version = tlv(0x02, &[0]).ok_or_else(bad)?;
    let subject = tlv(0x30, &[]).ok_or_else(bad)?;
    let attributes = tlv(0xa0, &[]).ok_or_else(bad)?;
    let info = tlv(0x30, &[version, subject, spki, attributes].concat()).ok_or_else(bad)?;
    let signature = pair.sign(rng, &info).map_err(|_| bad())?;
    let mut bits = vec![0];
    bits.extend_from_slice(signature.as_ref());
    let alg = tlv(0x30, ninelives_join::der::ECDSA_WITH_SHA256).ok_or_else(bad)?;
    tlv(
        0x30,
        &[info, alg, tlv(0x03, &bits).ok_or_else(bad)?].concat(),
    )
    .ok_or_else(bad)
}

/// The principal id a People certificate names.
pub(crate) fn principal(leaf: &[u8]) -> Option<String> {
    let cert = ninelives_join::der::parse(leaf).ok()?;
    ninelives_join::der::sans(&cert)
        .ok()?
        .into_iter()
        .find_map(|s| match s {
            ninelives_join::der::San::Uri(uri) => std::str::from_utf8(uri)
                .ok()?
                .strip_prefix("felix:principal:")
                .map(str::to_owned),
            _ => None,
        })
}

/// The certificate on disk and its key in the keyring, if both are there,
/// belong together and are good for [`MARGIN`] more at `now`, and its
/// Felix session holds a refresh token.
fn held(store: &Store, keys: &mut dyn KeyStore, now: u64) -> Result<Option<Signed>, String> {
    let Ok(who) = crate::session::load(store, keys, now)? else {
        return Ok(None);
    };
    if !crate::session::has_chain(keys, &who)? {
        return Ok(None);
    }
    Ok(Some(Signed {
        path: store.file_path(FILE),
        principal: who.principal.clone(),
        not_after: who.not_after,
        held: true,
        key: who.key.clone(),
        felix: Exchanged::Session,
    }))
}

/// The control plane, reached over TLS with a person's new certificate.
/// Tests use a fake.
pub(crate) trait Mint {
    fn connect(&mut self, who: &Identity) -> Result<Box<dyn Felix>, String>;
}

/// Everything one sign-in talks to.
pub(crate) struct Parts<'a> {
    pub(crate) web: &'a mut dyn Web,
    pub(crate) redirect: &'a mut dyn Redirect,
    pub(crate) people: &'a mut dyn PersonCa,
    pub(crate) keys: &'a mut dyn KeyStore,
    pub(crate) felix: &'a mut dyn Mint,
    pub(crate) rng: &'a dyn SecureRandom,
    /// Shows the person the address to open.
    pub(crate) show: &'a mut dyn FnMut(&str),
}

/// A People certificate good for [`MARGIN`] more at `now`: the one held,
/// unless `login.again`, or a new one from a sign-in.
pub(crate) fn login(
    login: &Login,
    store: &Store,
    parts: Parts<'_>,
    now: u64,
) -> Result<Signed, String> {
    if !login.again
        && let Some(signed) = held(store, parts.keys, now)?
    {
        return Ok(signed);
    }
    let fresh = fresh(parts.rng)?;
    let found = discover(parts.web, &login.idp)?;
    let redirect = parts.redirect.uri();
    let url = authorize_url(
        &found.authorization_endpoint,
        &login.client_id,
        &redirect,
        &fresh.state,
        &nonce(&fresh.salt, &fresh.spki),
        &fresh.verifier,
    );
    (parts.show)(&url);
    let code = parts.redirect.wait(&fresh.state)?;
    let (status, body) = parts.web.post_form(
        &found.token_endpoint,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect),
            ("client_id", &login.client_id),
            ("code_verifier", &fresh.verifier),
        ],
    )?;
    let token = id_token(status, &body)?;
    drop(body);
    let request = csr(&fresh.pkcs8, parts.rng)?;
    let (leaf, intermediate): Chain = parts.people.person(Person {
        tenant: login.tenant.clone(),
        token: token.to_string(),
        salt: fresh.salt,
        csr: request,
    })?;
    let cert = ninelives_join::der::parse(&leaf)
        .map_err(|_| "nl-people's certificate does not read".to_owned())?;
    if cert.spki != fresh.spki.as_slice() {
        return Err("nl-people's certificate is for another key than this sign-in's".to_owned());
    }
    if cert.not_before > now || cert.not_after < now.saturating_add(MARGIN) {
        return Err(
            "nl-people's certificate is not good for 10 minutes from now: is this computer's \
             clock right?"
                .to_owned(),
        );
    }
    let principal = principal(&leaf).ok_or("nl-people's certificate names no Felix principal")?;
    let ttl = u32::try_from(cert.not_after.saturating_sub(now)).unwrap_or(u32::MAX);
    let not_after = cert.not_after;
    let name = key_name(store);
    // The last sign-in's tokens go with it.
    crate::session::forget(parts.keys, &name)?;
    // The key first: a certificate on disk without its key is only a
    // sign-in to do again, never a key in a file.
    parts.keys.put(&name, &fresh.pkcs8, ttl)?;
    let mut text = Vec::new();
    pem::push(&mut text, pem::CERTIFICATE, &leaf);
    pem::push(&mut text, pem::CERTIFICATE, &intermediate);
    let path = store.file_path(FILE);
    store.write_file(&path, &text)?;
    let who = Identity {
        chain: vec![leaf, intermediate],
        pkcs8: fresh.pkcs8,
        principal,
        not_after,
        key: name,
    };
    let mut felix = parts.felix.connect(&who)?;
    let exchanged = crate::session::exchange(
        store,
        parts.keys,
        &who,
        felix.as_mut(),
        token.as_bytes(),
        now,
    );
    drop(token);
    Ok(Signed {
        path,
        principal: who.principal,
        not_after,
        held: false,
        key: who.key,
        felix: exchanged?,
    })
}

/// What `fx login` prints.
pub(crate) fn text(signed: &Signed, tenant: &str, json: bool) -> String {
    let felix = match signed.felix {
        Exchanged::Session => "session",
        Exchanged::NoGrants => "no-grants",
    };
    if json {
        let mut j = json!({
            "cert_file": signed.path.to_string_lossy(),
            "principal": signed.principal,
            "not_after": crate::issuer::millis(signed.not_after.saturating_mul(1000)),
            "got": if signed.held { "held" } else { "signed-in" },
            "key": format!("{STORE}: {}", signed.key),
            "felix": felix,
        })
        .to_string();
        j.push('\n');
        return j;
    }
    let session = match signed.felix {
        Exchanged::Session => format!(
            "Felix: a session at the brokers in tenant {tenant}, its tokens in the {STORE} \
             beside the key; fx commands use it when no --token-file is given\n"
        ),
        Exchanged::NoGrants => format!(
            "Felix gives this principal and your groups no permission at the brokers in tenant \
             {tenant} yet: an operator grants it to principal {}, or maps one of your groups to \
             a role. Then run fx login --idp again\n",
            signed.principal
        ),
    };
    format!(
        "{}principal {} until {}\ncertificate {}\nits key: the {STORE}'s {}\n{session}",
        if signed.held {
            "Still signed in (--again for a new sign-in): "
        } else {
            "Signed in: "
        },
        signed.principal,
        crate::issuer::millis(signed.not_after.saturating_mul(1000)),
        signed.path.display(),
        signed.key,
    )
}

#[cfg(test)]
pub(crate) mod tests;
