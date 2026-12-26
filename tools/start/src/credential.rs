//! Setting, ending and deleting a stored password or key
//! (docs/components/credentials.md, 0034).
//!
//! The value is sealed here, on the person's device, to the key of each core
//! machine, and only then leaves it. The person's own key signs the request,
//! since the core machines take nobody else's word for it. Admission decides
//! the request as it does any other, and then each core machine checks it for
//! itself: a version is in use once more than half of them have it.
//!
//! A core machine's key counts only when it is signed under the credentials
//! root ([`Root`]), which is the person's own copy: whoever could show the
//! device another key could read what it seals.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use ninelives_reader::cluster::Caches;
use ninelives_reader::credentials::{self, CACHE, Credentials, KEYS, OUT, Refused, State, Version};
use ninelives_reader::error::said;
use ninelives_reader::path::StreamRef;
use ninelives_reader::walk::{self, Log};
use nl_credentials::cert::{Root, Signer};
use nl_credentials::name::Name;
use nl_credentials::request::{Does, Request, Signed};
use nl_credentials::says::{Says, Statement};
use nl_credentials::sealed::{PublicKey, Sealed, Secret};
use nl_credentials::target::Targets;
use tokio::time::Instant;

use crate::Stopped;
use crate::typed::{self, CONTROL, Settled};
use crate::writes::{Requests, Values, WriteError};

/// The pause between looks at what the core machines say.
const POLL: Duration = Duration::from_millis(250);

/// What to do with a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// Its next version, with this value.
    Set {
        targets: Targets,
        value: Secret,
        note: String,
    },
    /// Its next version, with a value that a core machine draws.
    Make { targets: Targets, bytes: u8 },
    /// Ends one version.
    End { version: u32 },
    /// Ends every version there is.
    Delete,
}

/// Who asks, and what their device trusts.
pub struct Person<'a> {
    pub tenant: &'a str,
    /// The principal that the certificate names.
    pub principal: &'a str,
    /// The key they sign in with, and its People certificate.
    pub signer: &'a Signer,
    /// The credentials root. Only a value that is given here is sealed, so
    /// only `Set` needs it.
    pub root: Option<&'a Root>,
    /// Now, in seconds since 1970.
    pub now_s: u64,
}

/// A request that was decided, and what the core machines made of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// Its offset on `sys.intake` in [`CONTROL`].
    pub request: u64,
    /// The version it is about.
    pub version: u32,
    pub came: Came,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Came {
    /// Admission refused it.
    Refused {
        reason: String,
        word: Option<String>,
        detail: String,
    },
    /// It is in use, or ended, by more than half of the core machines. Of one
    /// that ended, some may still be [`Version::missing`].
    Done(Version),
    /// Another request took this version first, or nobody's value got it.
    Lost(Version),
    /// More than half of the core machines didn't take it.
    NotTaken(Vec<Refused>),
    /// Neither, within the wait.
    NotYet {
        version: Version,
        refused: Vec<Refused>,
    },
}

/// The sealing keys of the core machines in the cache's `entries`, by machine.
/// One that isn't signed under `root`, or is a day old, is left out.
pub fn sealing_keys(
    entries: &BTreeMap<String, Vec<u8>>,
    root: &Root,
    now_s: u64,
) -> BTreeMap<String, PublicKey> {
    let read = |(at, raw): (&String, &Vec<u8>)| {
        let node = at.strip_prefix(KEYS)?;
        let stated = Statement::decode(raw).ok()?.check(root, now_s).ok()?;
        let Says::Key { key, .. } = stated.says else {
            return None;
        };
        (stated.node == node).then(|| (node.to_owned(), key))
    };
    entries.iter().filter_map(read).collect()
}

/// Sends what `ask` asks for `name`, and waits up to `wait` for admission,
/// and then for the core machines. `control` reads [`CONTROL`].
pub async fn send<L: Log + Caches, W: Requests + Values>(
    control: &L,
    writes: &W,
    person: &Person<'_>,
    name: &str,
    ask: Ask,
    wait: Duration,
) -> Result<Sent, Stopped> {
    let entries = control.entries(CACHE).await.map_err(said);
    let entries = entries
        .with_context(|| format!("read the cache {CACHE} in {CONTROL}"))
        .map_err(Stopped::Unasked)?;
    let known = Credentials::of(&entries, person.tenant, CONTROL);
    let (signed, version) = prepare(writes, person, &entries, known.newest(name), name, ask)
        .await
        .map_err(Stopped::Unasked)?;
    let nodes: BTreeSet<&str> = entries
        .keys()
        .filter_map(|k| k.strip_prefix(KEYS))
        .collect();
    let told = StreamRef::named(OUT);
    let before = walk::known_tail(control, &told).await.map_err(|e| {
        Stopped::Unasked(said(e).context(format!("read where {OUT} in {CONTROL} ends")))
    })?;
    let request = typed::Request {
        kind: signed.request().kind().to_owned(),
        key: name.to_owned(),
        seen: None,
        body: signed.to_body(),
    };
    let (offset, settled) = typed::decide(control, writes, &request, wait).await?;
    let came = match settled {
        Settled::Refused {
            reason,
            word,
            detail,
            ..
        } => Came::Refused {
            reason,
            word,
            detail,
        },
        Settled::Granted { .. } => {
            let watch = Watch {
                full: signed.request().name.to_string(),
                version,
                sealed: match &signed.request().does {
                    Does::Set { sealed, .. } => Some(hex(sealed)),
                    _ => None,
                },
                by: person.principal,
                ends: matches!(signed.request().does, Does::End | Does::Delete),
                nodes,
                request: offset,
                told: before.unwrap_or(0),
                refused: BTreeMap::new(),
            };
            watch
                .watch(control, wait)
                .await
                .map_err(|why| Stopped::Unsettled {
                    request: offset,
                    why,
                })?
        }
    };
    Ok(Sent {
        request: offset,
        version,
        came,
    })
}

/// Signs the request, and for a value given here puts its sealed form in the
/// cache first: a core machine that takes the request looks for it there.
async fn prepare<W: Values>(
    writes: &W,
    person: &Person<'_>,
    entries: &BTreeMap<String, Vec<u8>>,
    newest: Option<u32>,
    name: &str,
    ask: Ask,
) -> Result<(Signed, u32)> {
    let name = Name::new(person.tenant, CONTROL, name)
        .filter(Name::is_credential)
        .context("a credential's name is 1 to 64 of a-z, 0-9 and -")?;
    let there = || newest.with_context(|| format!("there is no credential {}", name.last()));
    let next = newest.unwrap_or(0).checked_add(1);
    let next = next.context("its versions are used up")?;
    let (version, does) = match ask {
        Ask::Set {
            targets,
            value,
            note,
        } => {
            if targets.is_cluster() {
                return Err(anyhow!("a key of the cluster's own is made and never set"));
            }
            let root = person.root.context("no credentials root was given")?;
            let keys = sealing_keys(entries, root, person.now_s);
            if keys.is_empty() {
                return Err(anyhow!(
                    "no core machine has a sealing key in the cache {CACHE} that is signed under \
                     the credentials root given, so there is nobody to seal the value to"
                ));
            }
            let sealing = "the value could not be sealed";
            let (sealed, key) = Sealed::new(name.clone(), next, targets.clone(), &value)
                .map_err(|_| anyhow!(sealing))?;
            drop(value);
            let hash = sealed.hash();
            put(writes, &format!("value/{}", hex(&hash)), sealed.encode()).await?;
            for to in keys.values() {
                let entry = key.seal_to(to, &sealed).map_err(|_| anyhow!(sealing))?;
                let at = format!("entry/{}/{}", hex(&hash), hex(&to.id()));
                put(writes, &at, entry.encode()).await?;
            }
            let does = Does::Set {
                targets,
                sealed: hash,
                note,
            };
            (next, does)
        }
        Ask::Make { targets, bytes } => (next, Does::Make { targets, bytes }),
        Ask::End { version } => {
            let newest = there()?;
            if version == 0 || version > newest {
                return Err(anyhow!(
                    "there is no version {version} of {}; the newest is {newest}",
                    name.last()
                ));
            }
            (version, Does::End)
        }
        Ask::Delete => (there()?, Does::Delete),
    };
    let request = Request {
        name,
        version,
        does,
    };
    let signed = request.sign(person.signer, person.now_s).context(
        "the request could not be signed: a note is at most 200 characters, and a value that is \
         made is 16 to 64 bytes",
    )?;
    Ok((signed, version))
}

async fn put<W: Values>(writes: &W, key: &str, value: Vec<u8>) -> Result<()> {
    let put = writes.put_sealed(key, value).await;
    put.map_err(|why| match why {
        WriteError::NotWritten(why) => said(why),
        WriteError::Unknown(why) => anyhow!(why),
    })
    .with_context(|| {
        format!("put the sealed value in the cache {CACHE} in {CONTROL}; nothing was asked for")
    })
}

/// What a granted request waits for.
struct Watch<'a> {
    /// The credential's full name.
    full: String,
    version: u32,
    /// The hash of the value that was given, if one was.
    sealed: Option<String>,
    /// Who asks.
    by: &'a str,
    /// Whether it ends the version, and does not begin it.
    ends: bool,
    /// The core machines that have a sealing key.
    nodes: BTreeSet<&'a str>,
    /// The request's offset, which a refusal names.
    request: u64,
    /// The next record to read on [`OUT`].
    told: u64,
    refused: BTreeMap<String, Refused>,
}

impl Watch<'_> {
    async fn watch<L: Log>(mut self, log: &L, wait: Duration) -> Result<Came> {
        let deadline = Instant::now()
            .checked_add(wait)
            .context("the clock is at its end")?;
        loop {
            let version = self.version(log).await?;
            match (version.state(), self.ends) {
                (State::Ended, true) if version.missing().is_empty() => {
                    return Ok(Came::Done(version));
                }
                (State::InUse, false) if self.is_ours(&version) => return Ok(Came::Done(version)),
                (
                    State::InUse | State::Another | State::Split | State::Burnt | State::Ended,
                    false,
                ) => {
                    return Ok(Came::Lost(version));
                }
                _ => {}
            }
            self.refusals(log).await?;
            if self.refused.len() > self.nodes.len() / 2 {
                return Ok(Came::NotTaken(self.refused.into_values().collect()));
            }
            if Instant::now() >= deadline {
                if version.state() == State::Ended {
                    return Ok(Came::Done(version));
                }
                return Ok(Came::NotYet {
                    version,
                    refused: self.refused.into_values().collect(),
                });
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Whether the version in use is the one that was asked for, and not that of
    /// somebody whose request came first. A value that a core machine drew has
    /// a hash that nobody could know before, so there it goes by who asked.
    fn is_ours(&self, version: &Version) -> bool {
        let used = version.told();
        used.is_some_and(|told| match &self.sealed {
            Some(ours) => told.sealed.as_ref() == Some(ours),
            None => told.set_by.as_deref() == Some(self.by),
        })
    }

    /// What each core machine says of the version now.
    async fn version<L: Log>(&self, log: &L) -> Result<Version> {
        let mut version = Version::default();
        for node in &self.nodes {
            let key = credentials::state_key(&self.full, self.version, node);
            let found = log.cache_get(CACHE, &key).await.map_err(said);
            let found = found.with_context(|| format!("read {key} in the cache {CACHE}"))?;
            if let Some(told) = found.as_deref().and_then(credentials::Told::read) {
                version.0.insert((*node).to_owned(), told);
            }
        }
        Ok(version)
    }

    /// Reads the refusals of the request that came since the last look.
    async fn refusals<L: Log>(&mut self, log: &L) -> Result<()> {
        let stream = StreamRef::named(OUT);
        let reading = || format!("read {OUT} in {CONTROL}");
        let end = walk::known_tail(log, &stream).await.map_err(said);
        // A new cluster's core machines have told nothing yet.
        let Some(end) = end.with_context(reading)? else {
            return Ok(());
        };
        let records = walk::read(log, &stream, self.told, end).await.map_err(said);
        for record in records.with_context(reading)? {
            if let Some(refused) = credentials::refused(&record.payload, self.request) {
                self.refused.insert(refused.machine.clone(), refused);
            }
        }
        self.told = self.told.max(end);
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
