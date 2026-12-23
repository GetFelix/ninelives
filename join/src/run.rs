//! A whole run, steps 1 to 12 (docs/components/join.md, "Order of a run"),
//! and what the binary needs around it: its arguments and the image's build
//! time.
//!
//! What touches the machine (fd 3, the clock, the network, sleeping and
//! the output) sits behind [`Machine`], so a run can be tested whole. The
//! binary gives the real one.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use crate::clock::ClockWait;
use crate::config::{self, JoinConfig, Source};
use crate::exchange::{self, Channel, Local, Outcome};
use crate::install;
use crate::partition::{self, Device, PartitionError};
use crate::state::{self, Data, Exit, Reason, Role, Start, Stop, classify};
use crate::wire::valid_env_name;

/// The earliest build time the join accepts: 2026-12-15 00:00 UTC. A build
/// without `SOURCE_DATE_EPOCH`, or with an older one, carries this instead,
/// so the clock check never accepts a clock from before this code existed.
pub const BUILD_FLOOR: u64 = 1_797_292_800;

/// The image's build time, which the clock must have reached before
/// anything is sent (join.md, "Time"): `SOURCE_DATE_EPOCH` when the binary
/// was built, as the image builds set it, and never before
/// [`BUILD_FLOOR`].
pub const BUILD_TIME: Duration = Duration::from_secs(build_time(option_env!("SOURCE_DATE_EPOCH")));

// A malformed SOURCE_DATE_EPOCH stops the build rather than being ignored.
const _: () = assert!(
    epoch_valid(option_env!("SOURCE_DATE_EPOCH")),
    "SOURCE_DATE_EPOCH must be a number of seconds"
);

/// How long a run may last before it stops waiting on the issuer's
/// requested delay: 30 seconds under the join's `run_timeout_s` of 300
/// (join.md, "Privileges, sandbox and egress"), so the run ends with its own exit 75
/// rather than being killed.
pub const RUN_BUDGET: Duration = Duration::from_secs(270);

/// The most names `--join-env` takes.
pub const MAX_JOIN_ENV: usize = 64;

/// Seconds since the epoch, as decimal digits only.
const fn parse_epoch(text: &str) -> Option<u64> {
    let mut rest = text.as_bytes();
    if rest.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    while let Some((&b, tail)) = rest.split_first() {
        if !b.is_ascii_digit() {
            return None;
        }
        value = match value.checked_mul(10) {
            Some(v) => match v.checked_add(b.wrapping_sub(b'0') as u64) {
                Some(v) => v,
                None => return None,
            },
            None => return None,
        };
        rest = tail;
    }
    Some(value)
}

const fn epoch_valid(env: Option<&str>) -> bool {
    match env {
        None => true,
        Some(text) => parse_epoch(text).is_some(),
    }
}

const fn build_time(env: Option<&str>) -> u64 {
    let epoch = match env {
        Some(text) => match parse_epoch(text) {
            Some(v) => v,
            None => 0,
        },
        None => 0,
    };
    if epoch > BUILD_FLOOR {
        epoch
    } else {
        BUILD_FLOOR
    }
}

/// What a run needs from the machine.
pub trait Machine {
    /// The config partition.
    type Device: Device;
    /// A connection to the issuer.
    type Channel: Channel;

    /// The config partition the init passed as fd 3.
    ///
    /// # Errors
    ///
    /// None was passed, or it is not a block device open read-write.
    fn config_partition(&mut self) -> io::Result<Self::Device>;

    /// Whether the clock can be trusted yet ([`crate::clock::ready`]).
    ///
    /// # Errors
    ///
    /// Why the join waits.
    fn clock(&self) -> Result<(), ClockWait>;

    /// The real-time clock, since the epoch.
    fn now(&self) -> Duration;

    /// How long this run has lasted.
    fn elapsed(&self) -> Duration;

    /// A connection to the issuer the config names, past every check of
    /// [`crate::tls`].
    ///
    /// # Errors
    ///
    /// As [`crate::tls::connect`].
    fn connect(&mut self, config: &JoinConfig) -> Result<Self::Channel, Stop>;

    /// Sleeps.
    fn wait(&mut self, delay: Duration);

    /// Writes one line of the run's output.
    fn say(&mut self, line: &str);

    /// The machine's TPM for an attested join (attested-join.md), or none.
    /// With one the Join is version 2, and the issuer asks for attestation
    /// only when the token holds an EK pin.
    fn tpm(&mut self) -> Option<Box<dyn crate::attest::Attester>> {
        None
    }
}

/// Runs the join once and gives its exit status. A permanent failure
/// leaves its reason in `join/failed` ([`state::stop`]).
pub fn run(data: &impl Data, machine: &mut impl Machine, join_env: &[&str]) -> Exit {
    match steps(data, machine, join_env) {
        Ok(role) => {
            machine.say(&format!("joined as a {} machine", role.name()));
            Exit::Done
        }
        Err(stop) => {
            match stop {
                Stop::Retry => machine.say("stopped; the init runs the join again"),
                Stop::Failed => machine.say("an earlier run failed for good: see join/failed"),
                Stop::Permanent(reason) => {
                    machine.say(&format!("failed for good: {}", reason.line()));
                }
            }
            state::stop(data, stop)
        }
    }
}

fn steps(data: &impl Data, machine: &mut impl Machine, join_env: &[&str]) -> Result<Role, Stop> {
    // Steps 1 to 3.
    let start = state::start(data)?;
    // A resumed run reads no config, but step 11 still zeroes it.
    let device = machine.config_partition().map_err(|e| config_error(&e))?;
    if let Start::Fresh { .. } = start {
        fresh(data, machine, &device, join_env)?;
    }
    // Step 9, then 10 to 12.
    let saved = install::load(data)?;
    let role = install::install(data, &saved)?;
    state::finish(data, Some(&device), role)?;
    Ok(role)
}

/// Steps 4 to 8.
fn fresh<M: Machine>(
    data: &impl Data,
    machine: &mut M,
    device: &M::Device,
    join_env: &[&str],
) -> Result<(), Stop> {
    let config = read_config(device)?;
    if let Err(wait) = machine.clock() {
        machine.say(&wait.to_string());
        return Err(Stop::Retry);
    }
    let mut channel = match machine.connect(&config) {
        Ok(channel) => channel,
        Err(stop) => {
            if stop == Stop::Retry {
                machine.say("no connection to the issuer passed its checks");
            }
            return Err(stop);
        }
    };
    let mut tpm = machine.tpm();
    let outcome = {
        let clock: &M = machine;
        let now = || clock.now();
        let local = Local {
            join_env,
            now: &now,
        };
        let attester = tpm
            .as_mut()
            .map(|t| -> &mut dyn crate::attest::Attester { t.as_mut() });
        exchange::exchange(&mut channel, data, &config, &local, attester)?
    };
    drop(tpm);
    drop(channel);
    match outcome {
        Outcome::Saved => Ok(()),
        Outcome::RetryAfter(delay) => {
            let wait = delay.min(RUN_BUDGET.saturating_sub(machine.elapsed()));
            machine.say(&format!(
                "the issuer asked for a retry in {} s; waiting {} s",
                delay.as_secs(),
                wait.as_secs()
            ));
            machine.wait(wait);
            Err(Stop::Retry)
        }
        Outcome::OlderIssuer => {
            let wait =
                exchange::OLDER_ISSUER_RETRY.min(RUN_BUDGET.saturating_sub(machine.elapsed()));
            machine.say(&format!(
                "the issuer does not serve the attested join this image sends: upgrade the issuer; the token is unspent, waiting {} s to try again",
                wait.as_secs()
            ));
            machine.wait(wait);
            Err(Stop::Retry)
        }
        Outcome::AwaitingApproval { fingerprint } => {
            machine.say(&format!(
                "waiting for an operator to approve this machine; approve it only if the issuer shows the key fingerprint {fingerprint}"
            ));
            // For the console: the init reads the file after this run and
            // shows it there, since this output goes to a file instead.
            // Without it the line above still says it, so a failed write
            // is said and the run goes on to its retry.
            let mut line = fingerprint;
            line.push('\n');
            if let Err(e) = data.write(state::FINGERPRINT, line.as_bytes(), state::MODE_SHARED) {
                machine.say(&format!("join/fingerprint not written: {e}"));
            }
            Err(Stop::Retry)
        }
    }
}

/// Step 4 on a non-cloud image: the partition, parsed. Its bytes are zeroed
/// once parsed; the config zeroes its own copy of the secret.
fn read_config(device: &impl Device) -> Result<Box<JoinConfig>, Stop> {
    let bytes = partition::read(device).map_err(|e| match e {
        PartitionError::TooSmall(_) | PartitionError::TooLarge => {
            Stop::Permanent(Reason::PartitionSize)
        }
        PartitionError::Io(e) => config_error(&e),
        PartitionError::WriteStalled(_) | PartitionError::NotZeroed(_) => {
            Stop::Permanent(Reason::ConfigUnreadable)
        }
    })?;
    match config::parse(&bytes) {
        Ok(Source::Config(config)) => Ok(config),
        // Cloud metadata comes in M5; until then no image reads it.
        Ok(Source::Empty) => Err(Stop::Permanent(Reason::ConfigEmpty)),
        Err(_) => Err(Stop::Permanent(Reason::ConfigInvalid)),
    }
}

/// A failure to take or read the partition: retried where [`classify`]
/// retries, otherwise permanent, since the init checked the partition
/// before passing it.
fn config_error(e: &io::Error) -> Stop {
    match classify(e) {
        Stop::Retry => Stop::Retry,
        Stop::Permanent(_) | Stop::Failed => Stop::Permanent(Reason::ConfigUnreadable),
    }
}

/// The binary's arguments: `--data PATH [--join-env NAME[,NAME...]]`, each
/// once, in either order. They come from the image's init config, which is
/// part of the image, and `init check` holds them to it.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    /// `$DATA`, the data partition's mount: an absolute path.
    pub data: PathBuf,
    /// Every name the image's services list in `join_env`: the only env
    /// names the issuer's answer may carry. None without `--join-env`.
    pub join_env: Vec<String>,
}

/// Why the arguments were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArgsError(pub &'static str);

impl std::fmt::Display for ArgsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ArgsError {}

impl Args {
    /// Reads the arguments after the program's name.
    ///
    /// # Errors
    ///
    /// An unknown or repeated flag, a missing value, a relative or
    /// non-UTF-8 path, no `--data`, or a `join_env` list that is empty, too
    /// long, repeats a name or holds one the init would refuse.
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Self, ArgsError> {
        let mut data = None;
        let mut join_env = None;
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            let value = || ArgsError("a flag without its value");
            match flag.to_str() {
                Some("--data") if data.is_none() => {
                    let path = PathBuf::from(args.next().ok_or_else(value)?);
                    if !path.is_absolute() || path.to_str().is_none() {
                        return Err(ArgsError("--data is not an absolute UTF-8 path"));
                    }
                    data = Some(path);
                }
                Some("--join-env") if join_env.is_none() => {
                    let list = args.next().ok_or_else(value)?;
                    join_env = Some(names(&list)?);
                }
                _ => return Err(ArgsError("an unknown or repeated argument")),
            }
        }
        Ok(Self {
            data: data.ok_or(ArgsError("--data is missing"))?,
            join_env: join_env.unwrap_or_default(),
        })
    }
}

fn names(list: &OsString) -> Result<Vec<String>, ArgsError> {
    let list = list.to_str().ok_or(ArgsError("--join-env is not UTF-8"))?;
    let mut names: Vec<String> = Vec::new();
    for name in list.split(',') {
        if !valid_env_name(name) {
            return Err(ArgsError("--join-env holds a name the init would refuse"));
        }
        if names.iter().any(|n| n == name) {
            return Err(ArgsError("--join-env lists a name twice"));
        }
        if names.len() >= MAX_JOIN_ENV {
            return Err(ArgsError("--join-env lists too many names"));
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

#[cfg(test)]
mod tests;
