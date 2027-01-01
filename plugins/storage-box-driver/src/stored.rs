//! The boxes' passwords, as the cluster keeps them (credentials.md, "An ask"):
//! a core machine gives one to the machine that sees to a volume on that box.
//!
//! One is asked for when it is first needed and when there is a newer version,
//! and is held in memory: each that is given out goes on record, and a box may
//! ask us to sign in again at any time, also while the log is away.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use felix_client::Client;
use nl_credentials::name::Name;
use nl_credentials::target::Target;
use nl_machine_felix::Felix;
use nl_machine_felix::credentials::{Asks, Follow, Told, Work};
use tokio::runtime::Handle;
use tokio::sync::watch;

use crate::boxes::Passwords;
use crate::wire::By;

/// How long after the connection failed there is another.
const AGAIN: Duration = Duration::from_secs(5);

/// What the core machines say there is, or why that isn't known now.
type Known = Result<(Arc<Client>, Told), String>;

/// The secrets that were given to this machine: by credential and target, the
/// version and the secret bytes.
type Given = BTreeMap<(String, Target), (u32, Vec<u8>)>;

pub struct Stored {
    felix: Felix,
    asks: Asks,
    known: watch::Receiver<Known>,
    /// Where an ask is waited for. Who wants a password is a thread that waits
    /// for a box.
    on: Handle,
    given: Mutex<Given>,
}

impl Stored {
    /// Follows what the core machines say from now on. Called on a runtime.
    pub fn follow(felix: Felix, asks: Asks) -> Self {
        let first = Err("the core machines aren't asked yet".to_owned());
        let (to, known) = watch::channel(first);
        tokio::spawn(follow(felix.clone(), to));
        Self {
            felix,
            asks,
            known,
            on: Handle::current(),
            given: Mutex::default(),
        }
    }
}

async fn follow(felix: Felix, to: watch::Sender<Known>) {
    loop {
        let ended = async {
            let client = Arc::new(felix.connect().await?);
            let mut follow = Follow::begin(&client, &felix).await?;
            loop {
                let _ = to.send_replace(Ok((client.clone(), follow.told().clone())));
                follow.more().await?;
            }
        };
        let ended: anyhow::Result<()> = ended.await;
        if let Err(why) = ended {
            tracing::warn!(error = %format!("{why:#}"), "which passwords are stored isn't known now");
            let _ = to.send_replace(Err(format!("{why:#}")));
        }
        if to.is_closed() {
            return;
        }
        tokio::time::sleep(AGAIN).await;
    }
}

/// The newest version of `name` that is in use for `target`.
fn newest(told: &Told, name: &str, target: &Target) -> Option<u32> {
    let mut versions = told.in_use(name).rev();
    let is = |(_, targets): &(u32, &[Target])| targets.contains(target);
    versions.find(is).map(|(version, _)| version)
}

fn target_hint(target: &Target) -> String {
    match target {
        Target::Iscsi(address) => format!("iscsi={address}"),
        Target::Ceph(monitors) => {
            let all: Vec<String> = monitors.iter().map(ToString::to_string).collect();
            format!("ceph={}", all.join(","))
        }
        other => format!("{other:?}"),
    }
}

/// What to do for a secret: use the one that is here, or ask for a version.
#[derive(Debug, PartialEq, Eq)]
enum Do {
    Use(Vec<u8>),
    Ask(u32),
}

/// `told` is what the core machines say, if that is known, and `here` the
/// version that was given to this machine.
fn what(
    told: Result<&Told, &str>,
    here: Option<&(u32, Vec<u8>)>,
    by: &By,
    target: &Target,
) -> Result<Do, String> {
    let By { credential, .. } = by;
    let told = match (told, here) {
        (Ok(told), _) => told,
        // The box asked us to sign in again while the log is away.
        (Err(_), Some((_, password))) => return Ok(Do::Use(password.clone())),
        (Err(why), None) => {
            return Err(format!(
                "the credential {credential} can't be asked for: {why}"
            ));
        }
    };
    let version = newest(told, credential, target).ok_or_else(|| {
        let hint = target_hint(target);
        format!(
            "no credential {credential} for {hint} is stored: fx credential set {credential} \
             --for {hint}"
        )
    })?;
    match here {
        Some((had, password)) if *had == version => Ok(Do::Use(password.clone())),
        _ => Ok(Do::Ask(version)),
    }
}

impl Passwords for Stored {
    fn secret(&self, by: &By, target: &Target) -> Result<Vec<u8>, String> {
        let key = (by.credential.clone(), target.clone());
        let given = || self.given.lock().unwrap_or_else(PoisonError::into_inner);
        let known = self.known.borrow().clone();
        let here = given().get(&key).cloned();
        let told = known.as_ref().map(|(_, told)| told).map_err(String::as_str);
        let version = match what(told, here.as_ref(), by, target) {
            Ok(Do::Use(password)) => return Ok(password),
            Ok(Do::Ask(version)) => version,
            Err(why) => {
                // Somebody ended it.
                given().remove(&key);
                return Err(why);
            }
        };
        let (client, _) = known?;
        let Felix {
            tenant, namespace, ..
        } = &self.felix;
        let volume = Name::new(tenant, namespace, &by.volume);
        let volume = volume.ok_or_else(|| format!("{:?} is no volume's id", by.volume))?;
        let work = Some(Work::Volume(volume));
        let asked = self
            .asks
            .ask(&client, &self.felix, &by.credential, version, target, work);
        let password = self.on.block_on(asked).map_err(|why| format!("{why:#}"))?;
        let password = password.as_bytes().to_vec();
        given().insert(key, (version, password.clone()));
        Ok(password)
    }
}

#[cfg(test)]
mod tests;
