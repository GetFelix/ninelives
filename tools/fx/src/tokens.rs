//! An operator's own Felix tokens, on their computer (formation.md,
//! "Operators' Felix access"; fx.md, "`fx cluster`").
//!
//! The cluster tenant trusts one identity provider, the issuer, so an
//! operator's Felix token starts as an assertion the issuer signs for their
//! operator certificate, exchanged at the control plane over TLS with their
//! client certificate. Felix spends a refresh token when it is used, so
//! the files have one owner, fx, and one fx at a time holds them (a lock).
//! Unlike a machine's helper, which leaves refreshing to its service
//! (felix-tokens.md), fx refreshes itself: nothing else on a person's
//! computer would.
//!
//! The files, per tenant, in a directory only the user can open (0700):
//! `<audience>.jwt`, the access token, and `<audience>.refresh`, the refresh
//! token, each 0600, replaced whole (written to a new name, synced, renamed,
//! the directory synced), the refresh token first, as Felix asks.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ninelives_join::felixtoken::{self, Tokens};
use zeroize::Zeroizing;

use crate::controlplane::Failed;
use crate::render::escape;

/// How long an access token must still be good for to be used as it is,
/// in seconds. An exchange's token lives no longer than the assertion, 60
/// seconds, so fx refreshes it at once into a full one (Felix's default is
/// 15 minutes): long enough for `felixd init`, which reads it as it goes.
pub(crate) const MARGIN: u64 = 600;

/// Which Felix token: one for the control plane's API, or one for the
/// brokers. Felix accepts each at one of the two only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Audience {
    ControlPlane,
    Broker,
}

impl Audience {
    pub(crate) fn parse(word: &str) -> Option<Audience> {
        match word {
            "controlplane" => Some(Audience::ControlPlane),
            "broker" => Some(Audience::Broker),
            _ => None,
        }
    }

    /// As fx's flag names it, and its files.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Audience::ControlPlane => "controlplane",
            Audience::Broker => "broker",
        }
    }

    /// As Felix names it.
    pub(crate) fn felix(self) -> &'static str {
        match self {
            Audience::ControlPlane => "felix-controlplane",
            Audience::Broker => "felix-broker",
        }
    }
}

/// The issuer, as far as tokens go: one assertion, for the operator whose
/// certificate the connection presents.
pub(crate) trait Issuer {
    /// The assertion, a JWT.
    fn assertion(&mut self) -> Result<Zeroizing<Vec<u8>>, String>;
}

/// The control plane, as far as tokens go: the two calls that mint one.
/// Each answers the whole HTTP answer, unread.
pub(crate) trait Felix {
    fn exchange(&mut self, assertion: &[u8], audience: Audience) -> Result<Vec<u8>, Failed>;
    fn refresh(&mut self, refresh: &[u8], audience: Audience) -> Result<Vec<u8>, Failed>;
}

impl Felix for crate::controlplane::Https {
    fn exchange(&mut self, assertion: &[u8], audience: Audience) -> Result<Vec<u8>, Failed> {
        let path = format!("/v1/tenants/{}/token/exchange", self.tenant());
        let body = format!("{{\"audience\":\"{}\"}}", audience.felix());
        self.send("POST", &path, Some(assertion), body.as_bytes())
    }

    fn refresh(&mut self, refresh: &[u8], audience: Audience) -> Result<Vec<u8>, Failed> {
        let path = format!("/v1/tenants/{}/token/refresh", self.tenant());
        // A refresh token is `<id>.<secret>`, both base64url, which the
        // store checked, so it needs no escaping.
        let mut body = Zeroizing::new(b"{\"refresh_token\":\"".to_vec());
        body.extend_from_slice(refresh);
        body.extend_from_slice(format!("\",\"audience\":\"{}\"}}", audience.felix()).as_bytes());
        self.send("POST", &path, None, &body)
    }
}

/// The directory fx keeps tokens in when `--token-dir` and `FX_TOKEN_DIR`
/// are not set: `$XDG_STATE_HOME/ninelives-fx`, or
/// `$HOME/.local/state/ninelives-fx`.
pub(crate) fn default_dir(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let absolute = |v: String| Some(PathBuf::from(v)).filter(|p| p.is_absolute());
    env("XDG_STATE_HOME")
        .and_then(absolute)
        .or_else(|| {
            env("HOME")
                .and_then(absolute)
                .map(|h| h.join(".local").join("state"))
        })
        .map(|d| d.join("ninelives-fx"))
}

/// One tenant's tokens.
#[derive(Debug)]
pub(crate) struct Store {
    dir: PathBuf,
}

/// What [`ensure`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Got {
    /// The token on disk is good for [`MARGIN`] more.
    Held,
    /// Refreshed with the refresh token on disk.
    Refreshed,
    /// A new chain: an assertion from the issuer, exchanged.
    Exchanged,
}

impl Store {
    /// Opens `<root>/<tenant>`, making both directories, 0700, if they are
    /// not there. Each must be the user's own and closed to others.
    pub(crate) fn open(root: &Path, tenant: &str) -> Result<Store, String> {
        let dir = root.join(tenant);
        for d in [root, dir.as_path()] {
            make_private_dir(d)?;
        }
        Ok(Store { dir })
    }

    /// The access token's file, which `--token-file` takes.
    pub(crate) fn token_path(&self, audience: Audience) -> PathBuf {
        self.dir.join(format!("{}.jwt", audience.word()))
    }

    /// Another file of the tenant's, such as the operator's certificate
    /// ([`crate::people`]).
    pub(crate) fn file_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// A file's text, ending in one newline, or `None` when it is not
    /// there; checked as a token file is.
    pub(crate) fn read_file(&self, path: &Path) -> Result<Option<Vec<u8>>, String> {
        Ok(self.read(path)?.map(|text| {
            let mut text = text.to_vec();
            text.push(b'\n');
            text
        }))
    }

    /// Replaces `path` whole with `text`, ending in one newline, mode 0600.
    pub(crate) fn write_file(&self, path: &Path, text: &[u8]) -> Result<(), String> {
        self.write(path, text.trim_ascii_end())
    }

    fn refresh_path(&self, audience: Audience) -> PathBuf {
        self.dir.join(format!("{}.refresh", audience.word()))
    }

    /// One fx at a time: a second would present a refresh token the first
    /// just spent, and Felix ends the whole chain on that.
    pub(crate) fn lock(&self) -> Result<File, String> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.dir.join("lock");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        file.lock()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(file)
    }

    /// A file's bytes, trimmed, or `None` when it is not there.
    fn read(&self, path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
            Ok(_) => {}
        }
        ninelives_reader::conn::check_private(path)?;
        let bytes =
            Zeroizing::new(std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
        let text = bytes.trim_ascii();
        Ok(Some(Zeroizing::new(text.to_vec())))
    }

    /// Replaces `path` whole with `bytes`, mode 0600.
    fn write(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
        use std::os::unix::fs::OpenOptionsExt;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("a token file has no name")?;
        let temporary = self.dir.join(format!(".{name}.new"));
        let shown = |e: std::io::Error| format!("{}: {e}", temporary.display());
        // One left by a run that stopped is ours to replace.
        match std::fs::remove_file(&temporary) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(shown(e)),
            _ => {}
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(shown)?;
        file.write_all(bytes)
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
            .map_err(shown)?;
        std::fs::rename(&temporary, path).map_err(|e| format!("{}: {e}", path.display()))?;
        File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("{}: {e}", self.dir.display()))
    }

    fn remove(&self, path: &Path) -> Result<(), String> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("{}: {e}", path.display()))
            }
            _ => Ok(()),
        }
    }

    /// The refresh token first, then the access token (felix-tokens.md,
    /// "One exchange", step 4): a stop between the two leaves a working
    /// refresh token beside a stale access token, which the next run
    /// refreshes.
    fn save(&self, audience: Audience, tokens: &Tokens) -> Result<(), String> {
        self.write(&self.refresh_path(audience), &tokens.refresh)?;
        self.write(&self.token_path(audience), &tokens.access)
    }
}

/// Makes `dir` 0700 if it is not there, with the directories above it that
/// are missing (`~/.local/state` often is); refuses one that is another
/// user's, open to others, or not a directory.
fn make_private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let shown = dir.display();
    match std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
    {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(format!("{shown}: {e}"));
        }
        _ => {}
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{shown}: {e}"))?;
    if !meta.is_dir() {
        return Err(format!("{shown} is not a directory"));
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!("{shown} belongs to another user"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{shown} can be opened by others; chmod 700 it, since it holds your Felix tokens"
        ));
    }
    Ok(())
}

/// Seconds since 1970.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A token for `audience` good for [`MARGIN`] more at `now`, in seconds:
/// the one on disk, a refreshed one, or a new chain from an assertion. The
/// path of its file, and what it took.
pub(crate) fn ensure(
    store: &Store,
    audience: Audience,
    issuer: &mut dyn Issuer,
    felix: &mut dyn Felix,
    now: u64,
) -> Result<(PathBuf, Got), String> {
    let _lock = store.lock()?;
    let token = store.token_path(audience);
    let good = |path: &Path| -> Result<bool, String> {
        Ok(store
            .read(path)?
            .and_then(|t| felixtoken::jwt_exp(&t))
            .is_some_and(|exp| exp >= now.saturating_add(MARGIN)))
    };
    if good(&token)? {
        return Ok((token, Got::Held));
    }
    if store.read(&store.refresh_path(audience))?.is_some() && refresh(store, audience, felix)? {
        return Ok((token, Got::Refreshed));
    }
    let assertion = issuer.assertion()?;
    let answer = felix
        .exchange(&assertion, audience)
        .map_err(|f| f.message)?;
    let tokens = felixtoken::exchange_answer(&answer).map_err(|e| exchange_refused(&e))?;
    store.save(audience, &tokens)?;
    // An exchanged token lives no longer than the assertion did: refresh
    // it into a full one now, while the chain is a second old.
    if !good(&token)? && !refresh(store, audience, felix)? {
        return Err(
            "Felix exchanged the assertion and then refused to refresh that token, which is \
             good for a minute at most; the next run starts a new chain"
                .to_owned(),
        );
    }
    Ok((token, Got::Exchanged))
}

/// Refreshes with the refresh token on disk. `false` when Felix refused it
/// (the chain ended, was revoked, or ran out), so a new exchange is due.
/// Once sent, the refresh token is gone from disk unless a replacement
/// came: one that went out with its answer lost may be spent, and Felix
/// ends the chain if a spent one comes back.
fn refresh(store: &Store, audience: Audience, felix: &mut dyn Felix) -> Result<bool, String> {
    let path = store.refresh_path(audience);
    let Some(current) = store.read(&path)? else {
        return Ok(false);
    };
    let answer = match felix.refresh(&current, audience) {
        Ok(answer) => answer,
        Err(Failed {
            sent: false,
            message,
        }) => return Err(message),
        Err(Failed { message, .. }) => {
            store.remove(&path)?;
            return Err(format!(
                "{message}; the refresh token may have been spent, so it is set aside, and the \
                 next run starts a new chain"
            ));
        }
    };
    match felixtoken::exchange_answer(&answer) {
        Ok(tokens) => {
            store.save(audience, &tokens)?;
            Ok(true)
        }
        Err(felixtoken::Error::Status(401 | 403, _)) => {
            store.remove(&path)?;
            Ok(false)
        }
        Err(e) => {
            store.remove(&path)?;
            Err(format!(
                "the refresh was not answered with tokens ({}); the refresh token is set aside",
                escape(e.to_string().as_bytes())
            ))
        }
    }
}

/// The words for an exchange Felix refused.
fn exchange_refused(e: &felixtoken::Error) -> String {
    let said = escape(e.to_string().as_bytes());
    match e {
        felixtoken::Error::Status(401 | 403, _) => format!(
            "{said}: the tenant does not take this operator's assertion. It may not be formed \
             yet, your client certificate may not be issued to your Felix principal, or you were \
             removed"
        ),
        _ => said,
    }
}

#[cfg(test)]
pub(crate) mod tests;
