//! A stored password or key, for one of the machine's services
//! (credentials.md, "An ask"): which versions the core machines say there are,
//! and the ask for one of them.
//!
//! Storage machines hold the streams and the cache. What they say of a version
//! only picks what is asked for: the value counts if a core machine signed the
//! answer, for this ask and this target.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use felix_client::{
    AckMode, CacheWatchFilter, CacheWatchItem, Client, ClusterCacheWatch, StartPosition,
};
pub use nl_credentials::ask::Work;
use nl_credentials::ask::{Answer, Asker, NoValue, Waiting};
use nl_credentials::cert::{Root, Signer};
use nl_credentials::name::Name;
use nl_credentials::sealed::Secret;
use nl_credentials::target::{Service, Target};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::Value;

use crate::Felix;

const ASK: &str = "plg.credentials.ask";
const ANSWER: &str = "plg.credentials.answer";
const CACHE: &str = "credentials";

/// How long an ask waits. A core machine that can't answer hands it to another
/// one, up to five times.
const PATIENCE: Duration = Duration::from_secs(20);

/// The service that asks.
#[derive(Debug, Clone)]
pub struct Asks {
    pub node: String,
    /// As [`crate::incarnation`] reads it.
    pub incarnation: String,
    pub service: Service,
    /// The root that the core machines' own certificates chain to, which every
    /// machine has.
    pub root: PathBuf,
}

/// What the core machines tell of the credentials of one namespace: by name and
/// version, what each of them says.
#[derive(Debug, Clone, Default)]
pub struct Told(BTreeMap<String, BTreeMap<u32, BTreeMap<String, Says>>>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Says {
    /// In use, for these targets.
    InUse(Vec<Target>),
    Ended,
    /// Anything else: not in use yet, or never.
    Not,
}

/// From records under `<name>/<version>/<machine>`.
impl<'a> FromIterator<(&'a str, Vec<u8>)> for Told {
    fn from_iter<T: IntoIterator<Item = (&'a str, Vec<u8>)>>(records: T) -> Told {
        let mut told = Told::default();
        for (key, record) in records {
            told.take(key, Some(&record));
        }
        told
    }
}

impl Told {
    /// Takes in what is under `<name>/<version>/<machine>`, or that nothing is.
    fn take(&mut self, key: &str, record: Option<&[u8]>) {
        let mut parts = key.split('/');
        let (Some(name), Some(version), Some(machine), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return;
        };
        let Ok(version) = version.parse() else { return };
        match record.and_then(says) {
            Some(says) => {
                let versions = self.0.entry(name.to_owned()).or_default();
                let by_machine = versions.entry(version).or_default();
                by_machine.insert(machine.to_owned(), says);
            }
            None => {
                let versions = self.0.get_mut(name);
                if let Some(by_machine) = versions.and_then(|v| v.get_mut(&version)) {
                    by_machine.remove(machine);
                }
            }
        }
    }

    /// The versions of `name` that a core machine says are in use and none says
    /// is ended, oldest first, with what they are for.
    pub fn in_use(&self, name: &str) -> impl DoubleEndedIterator<Item = (u32, &[Target])> {
        let versions = self.0.get(name).into_iter().flatten();
        versions.filter_map(|(version, by_machine)| {
            let mut all = by_machine.values();
            if all.clone().any(|says| *says == Says::Ended) {
                return None;
            }
            all.find_map(|says| match says {
                Says::InUse(targets) => Some((*version, targets.as_slice())),
                _ => None,
            })
        })
    }
}

/// Reads a `credential.version` record.
fn says(raw: &[u8]) -> Option<Says> {
    let record: Value = serde_json::from_slice(raw).ok()?;
    if record.get("format")? != 1 || record.get("type")? != "credential.version" {
        return None;
    }
    Some(match record.get("state")?.as_str()? {
        "in_use" => {
            let targets = record.get("for")?.as_array()?;
            Says::InUse(targets.iter().filter_map(Target::from_json).collect())
        }
        "ended" => Says::Ended,
        _ => Says::Not,
    })
}

/// Follows what the core machines tell of the credentials in the service's own
/// namespace.
pub struct Follow {
    watch: ClusterCacheWatch,
    within: String,
    told: Told,
}

impl Follow {
    /// Has what is there already when it returns.
    pub async fn begin(client: &Arc<Client>, felix: &Felix) -> Result<Follow> {
        let Felix {
            tenant, namespace, ..
        } = felix;
        let within = format!("state/{tenant}/{namespace}/");
        let filter = CacheWatchFilter::Prefix(within.clone());
        let watch = client.watch_cache_retained(tenant, namespace, CACHE, filter);
        let watch = watch.await.with_context(|| format!("follow {CACHE}"))?;
        let mut follow = Follow {
            watch,
            within,
            told: Told::default(),
        };
        follow.rest().await?;
        Ok(follow)
    }

    pub fn told(&self) -> &Told {
        &self.told
    }

    /// Waits until they tell something new.
    pub async fn more(&mut self) -> Result<()> {
        self.one().await?;
        self.rest().await
    }

    async fn rest(&mut self) -> Result<()> {
        while self.watch.in_state_phase() {
            self.one().await?;
        }
        Ok(())
    }

    async fn one(&mut self) -> Result<()> {
        match self.watch.recv().await {
            Some(CacheWatchItem::Change(change)) => {
                if let Some(key) = change.key.strip_prefix(&self.within) {
                    self.told.take(key, change.value.as_deref());
                }
                Ok(())
            }
            // The client goes to the other broker itself.
            Some(CacheWatchItem::ShardMoved(_)) => Ok(()),
            // All of it is read again on the next connection.
            _ => bail!("{CACHE} is followed no more"),
        }
    }
}

impl Asks {
    /// The value of `name`'s version `version`, for `target`, which `work`
    /// needs. Only `nl-links` may ask for no work in particular.
    pub async fn ask(
        &self,
        client: &Arc<Client>,
        felix: &Felix,
        name: &str,
        version: u32,
        target: &Target,
        work: Option<Work>,
    ) -> Result<Secret> {
        let Felix {
            tenant, namespace, ..
        } = felix;
        let root = certificates(&self.root)?;
        let root = Root::new(root.iter().map(|cert| cert.as_ref()));
        let root = root.with_context(|| format!("{} can't be used", self.root.display()))?;
        let name = Name::new(tenant, namespace, name).context("not a credential's name")?;
        let asker = Asker::new(&self.node, &self.incarnation, self.service);
        let waiting = Waiting::new(
            asker.context("not a machine's name")?,
            name.clone(),
            Some(version),
            target.clone(),
            work,
            &signer(felix)?,
            now()?,
        );
        let waiting = waiting.context("sign the ask")?;
        // Before the ask, so that no answer is missed.
        let answers = client.subscribe_from(tenant, namespace, ANSWER, Some(StartPosition::Latest));
        let mut answers = answers.await.with_context(|| format!("follow {ANSWER}"))?;
        let ask = waiting.ask().encode();
        let sent = client.publish(tenant, namespace, ASK, ask, AckMode::PerMessage);
        sent.await.with_context(|| format!("append to {ASK}"))?;
        let answered = async {
            while let Some(event) = answers.next_event().await? {
                let Ok(answer) = Answer::decode(&event.payload) else {
                    continue;
                };
                // Only a core machine has a certificate that chains to this
                // root, so its name says no more.
                match waiting.open(&answer, &root, |_| true, now()?) {
                    Ok((_, value)) => return Ok(value),
                    // To another ask, or from somebody who isn't one of them.
                    Err(NoValue::Untrusted(_)) => {}
                    Err(NoValue::Refused(why)) => {
                        bail!("the core machines refuse {name}, version {version}: {why:?}")
                    }
                    Err(NoValue::Closed) => bail!("the answer for {name} can't be opened"),
                }
            }
            bail!("{ANSWER} is followed no more")
        };
        let waited = tokio::time::timeout(PATIENCE, answered).await;
        waited.with_context(|| format!("no core machine answered for {name}"))?
    }
}

/// With the certificate that the service reaches Felix with, as it is now.
fn signer(felix: &Felix) -> Result<Signer> {
    let (cert, key) = felix.identity.as_ref().context("no client certificate")?;
    let chain = certificates(cert)?.iter().map(|c| c.to_vec()).collect();
    // Without the reason, which may quote the file.
    let failed = || format!("{} holds no key that can be used", key.display());
    let key = PrivatePkcs8KeyDer::from_pem_file(key).ok();
    let key = key.with_context(failed)?;
    Signer::new(key.secret_pkcs8_der(), chain).with_context(failed)
}

/// All of a file's certificates, at least one.
fn certificates(path: &std::path::Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path).and_then(Iterator::collect::<Result<_, _>>);
    let certs: Vec<_> = certs.with_context(|| format!("read {}", path.display()))?;
    if certs.is_empty() {
        bail!("{} holds no certificate", path.display());
    }
    Ok(certs)
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[cfg(test)]
mod tests;
