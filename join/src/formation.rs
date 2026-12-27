//! `nl-form`'s logic (formation.md, "The cluster tenant"): on a founding
//! core member, send the issuer's seed to the control plane's bootstrap
//! listener on loopback, with the token the join made, and record that the
//! tenant exists so no later boot sends it again.
//!
//! Felix 0.8.1 creates the tenant, its signing keys, the issuer as its
//! identity provider (inline keys, single-use `jti`, 60 s), the seed's
//! cluster-scope rules and groupings, and `group:<issuer>#operators` as
//! tenant admin in one atomic step, once per tenant across every replica;
//! every later call gets 409 `already_initialized` (felix-controlplane-service,
//! `api/bootstrap.rs`). So `nl-form` makes one call, and the seed is that
//! call's body, verbatim: the issuer built it, the same bytes for every
//! founder, and nothing here composes or changes it. A second call cannot
//! add what the first left out, since only the bootstrap may write a
//! `cluster:*` rule (Felix's control-plane.md, "Day 0").
//!
//! Once the tenant exists, or on a core member that joined after formation,
//! it also records the cluster's choice for the bootstrap listener
//! (formation.md, "The bootstrap listener after formation"): with
//! `NINELIVES_BOOTSTRAP_LISTENER=off` it writes [`BOOTSTRAP_OFF`], which
//! makes the init leave the listener's settings out of the control plane's
//! environment from its next boot on; with `on`, the default, it removes
//! one an earlier start left. Never before: a formation that has not
//! finished keeps the listener, so a later run can finish it.
//!
//! What touches the machine (the connection, sleeping, the clock and the
//! output) sits behind [`Machine`], and the disk behind [`Data`], so a run
//! is tested whole against a fake control plane.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::answer::{
    BOOTSTRAP_LISTENER_ENV, BOOTSTRAP_LISTENER_OFF, BOOTSTRAP_LISTENER_ON, BOOTSTRAP_TOKEN_ENV,
    RAFT_EXISTING, RAFT_NEW, RAFT_STATE_ENV,
};
use crate::felixtoken::{self, TENANT_ENV, Value};
use crate::state::{Data, Exit, Stop, classify};
use crate::wire;

/// Where the join leaves a founding member's seed (formation.md, "The
/// seed"): `nl-form`'s own credential directory, which the init makes
/// group `form`, so no other service reads it.
pub const SEED: &str = "credentials/form/seed.json";

/// The record that the tenant exists, in `nl-form`'s `state_dir`. Once it
/// is there, every later start exits 0 without a connection.
pub const FORMED: &str = "form/formed";

/// Mode of [`FORMED`]: the service's own, in a directory only it reads.
pub const MODE_FORMED: u32 = 0o600;

/// The record that the bootstrap listener may go, in `nl-form`'s
/// `state_dir`: the control plane's `env_unless` file in
/// images/production/init.toml. PID 1 looks for it at boot, as root, and
/// only whether it is a regular file counts; what it holds is for people.
pub const BOOTSTRAP_OFF: &str = "form/bootstrap-off";

/// Mode of [`BOOTSTRAP_OFF`], as [`FORMED`]'s.
pub const MODE_BOOTSTRAP_OFF: u32 = 0o600;

/// The control plane's bootstrap listener: loopback only
/// (`FELIX_BOOTSTRAP_BIND_ADDR` in images/production/init.toml). Fixed, not
/// configurable, so nothing can point the token anywhere else.
pub const BOOTSTRAP: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9095));

/// How long a run keeps trying before it exits 75: 30 seconds under the
/// service's `run_timeout_s` of 300, so the run ends with its own exit
/// rather than being killed, as the join's does.
pub const RUN_BUDGET: Duration = Duration::from_secs(270);

/// The wait between two calls in one run.
pub const RETRY_EVERY: Duration = Duration::from_secs(5);

/// How long a connection to the bootstrap listener may take to open.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one read or write may wait: past Felix's own wait for a Raft
/// commit, which answers 503 when it runs out.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest one call is counted as taking when deciding whether another
/// fits in [`RUN_BUDGET`].
pub const CALL_MAX: Duration = CONNECT_TIMEOUT.saturating_add(IO_TIMEOUT);

/// The token the join writes: 32 bytes in lowercase hex.
const TOKEN_LEN: usize = 64;

/// What `nl-form` reads from its environment, which the init fills from
/// `join/env` (`join_env`).
pub struct Settings {
    /// The cluster tenant, `FELIX_AUTH_TENANT`.
    pub tenant: String,
    /// The bootstrap token, `FELIX_BOOTSTRAP_TOKEN`, if the join wrote one.
    pub token: Option<Zeroizing<String>>,
    /// `FELIX_RAFT_INITIAL_CLUSTER_STATE`: `new` on a founding member.
    pub state: Option<String>,
    /// `NINELIVES_BOOTSTRAP_LISTENER`: whether the listener stays once
    /// the cluster is formed. Absent is on.
    pub listener: Listener,
}

/// The cluster's choice for the bootstrap listener after formation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listener {
    /// It stays, on loopback: the default.
    On,
    /// It goes from the control plane's next boot once the cluster is
    /// formed.
    Off,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("tenant", &self.tenant)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("state", &self.state)
            .field("listener", &self.listener)
            .finish()
    }
}

impl Settings {
    /// From the process environment, through `get`.
    ///
    /// # Errors
    ///
    /// No tenant, or a bootstrap listener choice that is neither `on` nor
    /// `off`, which the join refuses already.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let tenant = get(TENANT_ENV).ok_or(format!("{TENANT_ENV} is not set"))?;
        let listener = match get(BOOTSTRAP_LISTENER_ENV).as_deref() {
            None | Some(BOOTSTRAP_LISTENER_ON) => Listener::On,
            Some(BOOTSTRAP_LISTENER_OFF) => Listener::Off,
            Some(_) => {
                return Err(format!(
                    "{BOOTSTRAP_LISTENER_ENV} is neither {BOOTSTRAP_LISTENER_ON} nor {BOOTSTRAP_LISTENER_OFF}"
                ));
            }
        };
        Ok(Self {
            tenant,
            token: get(BOOTSTRAP_TOKEN_ENV).map(Zeroizing::new),
            state: get(RAFT_STATE_ENV),
            listener,
        })
    }
}

/// Why nothing was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The tenant is not one Felix takes, or one this would put in a path.
    Tenant,
    /// The token is not 64 lowercase hex digits.
    Token,
    /// The seed is not a JSON object of printable ASCII Issued may carry.
    Seed,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refused::Tenant => "the tenant is not one this sends",
            Refused::Token => "the bootstrap token is not 64 lowercase hex digits",
            Refused::Seed => "the seed is not one this sends",
        })
    }
}

/// The bootstrap call, `POST /internal/bootstrap/tenants/{t}/initialize`,
/// with the token in `X-Felix-Bootstrap-Token` and the seed as its body.
/// The token is in it, so it is zeroed when dropped.
///
/// # Errors
///
/// [`Refused`]: nothing is sent.
pub fn initialize_request(
    tenant: &str,
    token: &str,
    seed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Refused> {
    felixtoken::check_tenant(tenant).map_err(|_| Refused::Tenant)?;
    let token_ok = token.len() == TOKEN_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !token_ok {
        return Err(Refused::Token);
    }
    let seed_ok =
        wire::valid_seed(seed) && seed.first() == Some(&b'{') && seed.last() == Some(&b'}');
    if !seed_ok {
        return Err(Refused::Seed);
    }
    let head = format!(
        "POST /internal/bootstrap/tenants/{tenant}/initialize HTTP/1.1\r\nHost: {BOOTSTRAP}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Felix-Bootstrap-Token: ",
        seed.len()
    );
    let mut request = Zeroizing::new(Vec::with_capacity(
        head.len()
            .saturating_add(TOKEN_LEN)
            .saturating_add(4)
            .saturating_add(seed.len()),
    ));
    request.extend_from_slice(head.as_bytes());
    request.extend_from_slice(token.as_bytes());
    request.extend_from_slice(b"\r\n\r\n");
    request.extend_from_slice(seed);
    Ok(request)
}

/// What the control plane's answer means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// 200: this call made the tenant.
    Initialized,
    /// 409 `already_initialized`: another founder's call, or an earlier one
    /// of this machine's whose answer was lost, made it.
    AlreadyInitialized,
    /// Try again: no leader yet, a write not committed in time, or anything
    /// else that may pass. The reason, for the log.
    Retry(String),
    /// Trying again cannot help: the token, the seed or the listener is
    /// wrong (400, 401, 404, 405, 415, 422). The reason, for the log.
    Permanent(String),
}

/// Reads the control plane's answer to [`initialize_request`].
#[must_use]
pub fn read_answer(answer: &[u8]) -> Answer {
    let (status, body) = match felixtoken::http_answer(answer) {
        Ok(a) => a,
        Err(e) => return Answer::Retry(e.to_string()),
    };
    let why = || {
        format!(
            "the bootstrap listener answered {status}: {}",
            felixtoken::first_line(body)
        )
    };
    match status {
        200 => Answer::Initialized,
        // Felix's only 409 here; any other code is not one this knows, so
        // the tenant is not taken to exist.
        409 if error_code(body).as_deref() == Some(b"already_initialized".as_slice()) => {
            Answer::AlreadyInitialized
        }
        400 | 401 | 404 | 405 | 415 | 422 => Answer::Permanent(why()),
        _ => Answer::Retry(why()),
    }
}

/// The `code` of Felix's error body, `{"code":..,"message":..}`.
fn error_code(body: &[u8]) -> Option<Vec<u8>> {
    felixtoken::flat_object(body)?
        .into_iter()
        .find_map(|(key, value)| match value {
            Value::String(s) if key == b"code" => Some(s),
            _ => None,
        })
}

/// What a run needs of the machine.
pub trait Machine {
    /// Sends `request` to [`BOOTSTRAP`] and returns the whole answer.
    ///
    /// # Errors
    ///
    /// No connection, a timeout, or the answer cut short.
    fn call(&mut self, request: &[u8]) -> io::Result<Vec<u8>>;

    /// Sleeps for `delay`.
    fn wait(&mut self, delay: Duration);

    /// How long this run has lasted.
    fn elapsed(&self) -> Duration;

    /// One line of output.
    fn say(&mut self, line: &str);
}

/// One run: exit 0 once the tenant exists or this machine has nothing to
/// form, 75 to be started again, 78 when nothing a retry can change is
/// wrong.
pub fn run(data: &impl Data, settings: &Settings, machine: &mut impl Machine) -> Exit {
    match data.exists(FORMED) {
        Ok(true) => {
            machine.say("the cluster tenant was made on an earlier start");
            return done(data, settings, machine);
        }
        Ok(false) => {}
        Err(e) => {
            machine.say(&format!("{FORMED}: {e}"));
            return disk(&e);
        }
    }
    let seed = match data.exists(SEED) {
        Ok(true) => match data.read(SEED, wire::MAX_SEED) {
            Ok(seed) => seed,
            Err(e) => {
                machine.say(&format!("{SEED}: {e}"));
                return disk(&e);
            }
        },
        Ok(false) => return no_seed(data, settings, machine),
        Err(e) => {
            machine.say(&format!("{SEED}: {e}"));
            return disk(&e);
        }
    };
    if settings.state.as_deref() != Some(RAFT_NEW) {
        machine.say(&format!(
            "a seed without {RAFT_STATE_ENV}={RAFT_NEW}: the join's files disagree"
        ));
        return Exit::Permanent;
    }
    let Some(token) = &settings.token else {
        machine.say(&format!("{BOOTSTRAP_TOKEN_ENV} is not set"));
        return Exit::Permanent;
    };
    let request = match initialize_request(&settings.tenant, token, &seed) {
        Ok(r) => r,
        Err(e) => {
            machine.say(&format!("nothing sent: {e}"));
            return Exit::Permanent;
        }
    };
    let mut said = None;
    loop {
        let answer = match machine.call(&request) {
            Ok(answer) => read_answer(&answer),
            Err(e) => Answer::Retry(format!("the bootstrap listener at {BOOTSTRAP}: {e}")),
        };
        match answer {
            Answer::Initialized => {
                return formed(data, settings, machine, "made the cluster tenant");
            }
            Answer::AlreadyInitialized => {
                return formed(data, settings, machine, "the cluster tenant exists already");
            }
            Answer::Permanent(why) => {
                machine.say(&why);
                return Exit::Permanent;
            }
            Answer::Retry(why) => {
                // Said once while it stays the same: before every founder
                // has started, each call gets the same answer.
                if said.as_deref() != Some(why.as_str()) {
                    machine.say(&format!("waiting: {why}"));
                    said = Some(why);
                }
            }
        }
        // Another call only if it ends within the budget, however long it
        // takes.
        let next_ends = machine
            .elapsed()
            .saturating_add(RETRY_EVERY)
            .saturating_add(CALL_MAX);
        if next_ends > RUN_BUDGET {
            machine.say("no tenant yet; to be started again");
            return Exit::Retry;
        }
        machine.wait(RETRY_EVERY);
    }
}

/// No seed: a core member joined after formation has none and nothing to
/// do; a founding member without one is a join that went wrong.
fn no_seed(data: &impl Data, settings: &Settings, machine: &mut impl Machine) -> Exit {
    if settings.state.as_deref() == Some(RAFT_EXISTING) {
        machine.say("not a founding member: the founders made the cluster tenant");
        done(data, settings, machine)
    } else {
        machine.say(&format!(
            "no seed at {SEED}, and {RAFT_STATE_ENV} is not {RAFT_EXISTING}"
        ));
        Exit::Permanent
    }
}

fn formed(data: &impl Data, settings: &Settings, machine: &mut impl Machine, what: &str) -> Exit {
    let line = format!("{what}\n");
    match data.write(FORMED, line.as_bytes(), MODE_FORMED) {
        Ok(()) => {
            machine.say(what);
            done(data, settings, machine)
        }
        Err(e) => {
            // The next run gets 409 and writes it then.
            machine.say(&format!("{what}, but {FORMED}: {e}"));
            disk(&e)
        }
    }
}

/// Formation is done from this machine's view: record the bootstrap
/// listener choice, then exit 0. A failure to record it is said and leaves
/// the listener as the last boot had it, which a later start fixes; it never
/// holds back the services that wait for this one.
fn done(data: &impl Data, settings: &Settings, machine: &mut impl Machine) -> Exit {
    match (settings.listener, data.exists(BOOTSTRAP_OFF)) {
        (_, Err(e)) => machine.say(&format!("{BOOTSTRAP_OFF}: {e}")),
        (Listener::Off, Ok(true)) | (Listener::On, Ok(false)) => {}
        (Listener::Off, Ok(false)) => {
            let line = format!("{BOOTSTRAP_LISTENER_ENV}={BOOTSTRAP_LISTENER_OFF}\n");
            match data.write(BOOTSTRAP_OFF, line.as_bytes(), MODE_BOOTSTRAP_OFF) {
                Ok(()) => machine.say(&format!(
                    "{BOOTSTRAP_LISTENER_ENV}={BOOTSTRAP_LISTENER_OFF}: wrote {BOOTSTRAP_OFF}; \
                     the control plane starts without its bootstrap listener from the next boot"
                )),
                Err(e) => machine.say(&format!(
                    "the bootstrap listener stays on for now: {BOOTSTRAP_OFF}: {e}"
                )),
            }
        }
        (Listener::On, Ok(true)) => match data.remove(BOOTSTRAP_OFF) {
            Ok(()) => machine.say(&format!(
                "{BOOTSTRAP_LISTENER_ENV}={BOOTSTRAP_LISTENER_ON}: removed {BOOTSTRAP_OFF}; \
                 the control plane keeps its bootstrap listener from the next boot"
            )),
            Err(e) => machine.say(&format!("{BOOTSTRAP_OFF}: {e}")),
        },
    }
    Exit::Done
}

/// A disk error's exit, sorted as the join sorts its own: a full disk or an
/// I/O error is retried, a disk not as the init left it is not.
fn disk(e: &io::Error) -> Exit {
    match classify(e) {
        Stop::Retry => Exit::Retry,
        Stop::Permanent(_) | Stop::Failed => Exit::Permanent,
    }
}

#[cfg(test)]
mod tests;
