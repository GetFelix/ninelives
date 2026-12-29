//! The log, read from Felix as the person running fx.
//!
//! This is the only code in the crate that talks to Felix, and it calls only
//! `read`, `offset_for_time`, `cache_get`, `cache_get_versioned`,
//! `watch_cache_retained`, `stream_shards` and `topology` (I1). Tests fail if this
//! file names a call that writes, or another file names the client.
//!
//! The client itself can write, so it stays in here. Only the `write` feature
//! hands it out, for `ninelives-start` and `fx bind`.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use felix_client::{
    AuthError, BrokerError, CacheWatchFilter, CacheWatchItem, Client, ClientConfig, ClientIdentity,
    ClusterCacheWatch, ClusterSubscription, Connection, CursorErrorReason, ErrorCode,
    ReconnectPolicy, Seed, SubscribeCursorError, TokenFuture, TokenProvider, quic_client_config,
    quic_client_config_with_identity, root_store_from_pem_file,
};
use felixd_core::names;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::check;
use crate::cluster::Caches;
use crate::conn::{Broker, Conn, read_token};
use crate::copies::Machines;
use crate::path::{Space, StreamRef};
use crate::settings::Setting;
use crate::walk::{Live, Log, Page, ReadError, Rec, Records};

/// Streams have one shard, as felixd uses them.
const SHARD: u32 = 0;
/// How long the broker behind a listed cache may take to show it is there.
const ANSWERS_WITHIN: Duration = Duration::from_secs(2);

/// The token file, read again each time Felix asks.
struct TokenFile(std::path::PathBuf);

impl TokenProvider for TokenFile {
    fn token(&self) -> TokenFuture<'_> {
        let token = read_token(&self.0).map_err(anyhow::Error::msg);
        Box::pin(async move { token })
    }
}

/// A read-only connection to one tenant's namespace and its system namespace.
pub struct Felix {
    client: Arc<Client>,
    tenant: String,
    namespace: String,
    system: String,
    timeout: Duration,
    /// How many brokers the settings name.
    named: u32,
    lists: Mutex<HashMap<String, Kept>>,
}

/// A cache's entries, kept current by a watch that stays open. A watch for
/// each listing would leave one more on the broker every time: a dropped one
/// ends there at the cache's next write
/// (https://github.com/GetFelix/felix/issues/4181).
struct Kept {
    listed: watch::Receiver<Listed>,
    /// The broker the watch is on.
    broker: Arc<Connection>,
    task: JoinHandle<()>,
}

#[derive(Default)]
struct Listed {
    entries: BTreeMap<String, Vec<u8>>,
    /// Every entry there was at the start has arrived.
    whole: bool,
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Keeps `listed` current until the watch ends or was opened again. One that
/// was opened again may have missed that a key went away.
async fn keep(mut changes: ClusterCacheWatch, listed: watch::Sender<Listed>) {
    loop {
        if !changes.in_state_phase() {
            listed.send_if_modified(|l| !std::mem::replace(&mut l.whole, true));
        }
        let Some(CacheWatchItem::Change(change)) = changes.recv().await else {
            return;
        };
        if changes.moves() > 0 || changes.reconnects() > 0 {
            return;
        }
        listed.send_modify(|l| {
            match change.value {
                Some(value) => l.entries.insert(change.key, value.to_vec()),
                None => l.entries.remove(&change.key),
            };
        });
    }
}

/// A connection to the brokers as the user, which can also write what the
/// user may write.
#[cfg(feature = "write")]
pub async fn client(conn: &Conn) -> Result<Arc<Client>> {
    open(conn).await
}

/// The message on top alone, and why `path` cannot be opened when that is it.
/// The reason under a file that does not parse can quote the file, which may
/// be a key.
fn outer(error: &anyhow::Error, path: &Path) -> anyhow::Error {
    let opened = std::fs::metadata(path).and_then(|m| match m.is_file() {
        true => std::fs::File::open(path).map(drop),
        false => Ok(()),
    });
    match opened {
        Ok(()) => anyhow::Error::msg(error.to_string()),
        Err(why) => anyhow::anyhow!("{error}: {why}"),
    }
}

/// Whether loading an identity failed at its key, not its certificate.
fn of_key(error: &anyhow::Error) -> bool {
    error.to_string().contains("private key")
}

async fn open(conn: &Conn) -> Result<Arc<Client>> {
    // The CA file is the only trust root: fx never passes `None`, which
    // would mean the platform's roots.
    let roots =
        Arc::new(root_store_from_pem_file(&conn.ca_file).map_err(|e| outer(&e, &conn.ca_file))?);
    let quinn = match &conn.identity {
        Some((cert, key)) => quic_client_config_with_identity(
            Some(roots),
            ClientIdentity::from_pem_files(cert, key)
                .map_err(|e| outer(&e, if of_key(&e) { key } else { cert }))?,
            true,
        )?,
        None => quic_client_config(Some(roots), true)?,
    };
    let config = ClientConfig {
        auth_tenant_id: Some(conn.tenant.clone()),
        token_provider: Some(Arc::new(TokenFile(conn.token_file.clone()))),
        timestamps: true,
        publishers: true,
        ..ClientConfig::optimized_defaults(quinn)
    };
    let seeds: Vec<Seed> = conn
        .brokers
        .iter()
        .map(|b| match b {
            Broker::Addr(addr) => Seed::Addr(*addr),
            Broker::Name(name) => Seed::Name(name.clone()),
        })
        .collect();
    let connect = Client::connect_seeds(
        &seeds,
        &conn.server_name,
        config,
        ReconnectPolicy::default(),
    );
    let client = tokio::time::timeout(conn.timeout, connect)
        .await
        .context("connecting to Felix took too long")?
        .context("connect to Felix")?;
    Ok(Arc::new(client))
}

impl Felix {
    pub async fn connect(conn: &Conn) -> Result<Felix> {
        Ok(Felix::reading(open(conn).await?, conn))
    }

    /// Connects, and reads once to see that the token may. When something is
    /// wrong, says which setting to look at. No message holds the token or
    /// the key.
    pub async fn check(conn: &Conn) -> Result<Felix, Vec<(Setting, String)>> {
        let faults = check::files(conn);
        if !faults.is_empty() {
            return Err(faults);
        }
        let one = |setting, why: String| vec![(setting, why)];
        // As in `outer`, a file that does not parse is not quoted.
        let roots = root_store_from_pem_file(&conn.ca_file)
            .map_err(|e| one(Setting::CaFile, e.to_string()))?;
        if let Some((cert, key)) = &conn.identity {
            let identity = ClientIdentity::from_pem_files(cert, key).map_err(|e| {
                let at = if of_key(&e) {
                    Setting::KeyFile
                } else {
                    Setting::CertFile
                };
                one(at, e.to_string())
            })?;
            quic_client_config_with_identity(Some(Arc::new(roots)), identity, true).map_err(
                |_| {
                    let why = "This key does not belong to the certificate, or is of a kind Felix cannot use.";
                    one(Setting::KeyFile, why.to_owned())
                },
            )?;
        }
        let felix = Felix::connect(conn).await.map_err(|error| {
            let why = format!("{error:#}");
            if error.downcast_ref::<AuthError>().is_some() || check::token_revoked(&why) {
                let why = format!(
                    "The brokers refused this token. It may have expired or been revoked, or be for another tenant than {}: {why}",
                    conn.tenant
                );
                return one(Setting::TokenFile, why);
            }
            one(check::at_fault(&why), why)
        })?;
        match felix.cache_get(check::CACHE, check::KEY).await {
            Ok(_) => Ok(felix),
            Err(error) => Err(vec![check::unread(conn, error)]),
        }
    }

    /// Reads through `client`, a connection [`client`] made.
    #[cfg(feature = "write")]
    pub fn over(client: Arc<Client>, conn: &Conn) -> Felix {
        Felix::reading(client, conn)
    }

    /// A reader of `namespace` in the same tenant, over the same connection
    /// and as the same principal: where a computed path's records are kept
    /// when the program that writes them runs in another namespace than the
    /// one connected to (docs/components/names.md, "Where a kind's records
    /// are"). It reads, as this one does, and nothing more.
    pub fn beside(&self, namespace: &str) -> Felix {
        Felix {
            client: Arc::clone(&self.client),
            tenant: self.tenant.clone(),
            namespace: namespace.to_owned(),
            system: format!("{namespace}.sys"),
            timeout: self.timeout,
            named: self.named,
            lists: Mutex::default(),
        }
    }

    /// The namespace this reads.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    fn reading(client: Arc<Client>, conn: &Conn) -> Felix {
        Felix {
            client,
            tenant: conn.tenant.clone(),
            namespace: conn.namespace.clone(),
            system: format!("{}.sys", conn.namespace),
            timeout: conn.timeout,
            named: u32::try_from(conn.brokers.len()).unwrap_or(u32::MAX),
            lists: Mutex::default(),
        }
    }

    async fn bounded<T>(&self, call: impl Future<Output = Result<T>>) -> Result<T, ReadError> {
        match tokio::time::timeout(self.timeout, call).await {
            Err(_) => Err(ReadError::Failed(format!(
                "no answer within {} seconds",
                self.timeout.as_secs()
            ))),
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(read_error(&error)),
        }
    }
}

/// The reason a broker gives with `ShardUnavailable` for a stream it knows no
/// owner of. felix-wire's `shard_unavailable_reason::NOT_ASSIGNED`, which
/// felix-client does not export.
const NOT_ASSIGNED: &str = "not_assigned";

pub fn read_error(error: &anyhow::Error) -> ReadError {
    if let Some(cursor) = error.downcast_ref::<SubscribeCursorError>() {
        return match cursor.reason {
            CursorErrorReason::TooOld => ReadError::Trimmed {
                oldest: cursor.available,
            },
            _ => ReadError::NotWritten,
        };
    }
    let broker = error.downcast_ref::<BrokerError>();
    match broker.map(|b| &b.code) {
        Some(ErrorCode::NotFound) => ReadError::NoStream,
        Some(ErrorCode::ShardUnavailable)
            if broker.and_then(BrokerError::reason) == Some(NOT_ASSIGNED) =>
        {
            ReadError::Unassigned
        }
        Some(ErrorCode::ShardUnavailable) => ReadError::NotReady(format!("{error:#}")),
        Some(ErrorCode::Forbidden) => ReadError::Refused(format!("{error:#}")),
        _ => ReadError::Failed(format!("{error:#}")),
    }
}

impl Felix {
    fn namespace_of(&self, stream: &StreamRef) -> &str {
        match stream.space {
            Space::Workload => &self.namespace,
            Space::System => &self.system,
        }
    }
}

impl Live for Felix {
    type Records = Followed;

    async fn follow(&self, stream: &StreamRef) -> Result<Followed, ReadError> {
        let namespace = self.namespace_of(stream);
        let follow = self.client.subscribe(&self.tenant, namespace, &stream.name);
        self.bounded(follow).await.map(Followed)
    }
}

/// [`Records`] on Felix.
pub struct Followed(ClusterSubscription);

impl Records for Followed {
    async fn next(&mut self) -> Result<Vec<u8>, ReadError> {
        match self.0.next_event().await {
            Ok(Some(event)) => Ok(event.payload.to_vec()),
            Ok(None) => Err(ReadError::Failed("the stream ended".to_owned())),
            Err(error) => Err(read_error(&error)),
        }
    }
}

impl Log for Felix {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        let page = self
            .bounded(self.client.read(
                &self.tenant,
                self.namespace_of(stream),
                &stream.name,
                SHARD,
                from,
                Some(end),
                u32::try_from(end.saturating_sub(from)).unwrap_or(u32::MAX),
            ))
            .await?;
        Ok(Page {
            records: page
                .records
                .into_iter()
                .map(|r| Rec {
                    offset: r.offset,
                    payload: r.payload.to_vec(),
                    publisher: r.publisher,
                    timestamp_micros: r.timestamp_micros,
                })
                .collect(),
            next: page.next_offset,
        })
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        let value = self
            .bounded(
                self.client
                    .cache_get(&self.tenant, &self.namespace, cache, key),
            )
            .await?;
        Ok(value.map(|v| v.to_vec()))
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        // A read from past any end is refused with the stream's tail, which
        // needs only the read grant. felixd 0.1's replay asks with a refused
        // conditional write instead, which needs a publish grant (I1).
        let read = self.client.read(
            &self.tenant,
            self.namespace_of(stream),
            &stream.name,
            SHARD,
            u64::MAX,
            None,
            1,
        );
        match tokio::time::timeout(self.timeout, read).await {
            Err(_) => Err(ReadError::Failed(format!(
                "no answer within {} seconds",
                self.timeout.as_secs()
            ))),
            Ok(Ok(page)) => Err(ReadError::Failed(format!(
                "reading {} past its end answered with a page to {}",
                stream.name, page.next_offset
            ))),
            Ok(Err(error)) => match error.downcast_ref::<SubscribeCursorError>() {
                Some(refused) if matches!(refused.reason, CursorErrorReason::InFuture) => {
                    Ok(refused.available)
                }
                _ => Err(read_error(&error)),
            },
        }
    }

    async fn offset_for_time(
        &self,
        stream: &StreamRef,
        micros: u64,
    ) -> Result<Option<u64>, ReadError> {
        self.bounded(self.client.offset_for_time(
            &self.tenant,
            self.namespace_of(stream),
            &stream.name,
            SHARD,
            micros,
        ))
        .await
    }
}

impl Felix {
    fn lists(&self) -> MutexGuard<'_, HashMap<String, Kept>> {
        self.lists.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lists `cache` and goes on following it. The client has no call that
    /// lists one, but a watch gives the entries there are first.
    async fn list(&self, cache: &str) -> Result<Kept, ReadError> {
        self.bounded(async {
            let changes = self
                .client
                .watch_cache_retained(
                    &self.tenant,
                    &self.namespace,
                    cache,
                    CacheWatchFilter::Prefix(String::new()),
                )
                .await?;
            changes
                .retained_count()
                .with_context(|| format!("{cache} did not say how many entries it holds"))?;
            let (tell, listed) = watch::channel(Listed::default());
            let mut kept = Kept {
                listed,
                broker: Arc::clone(changes.client()),
                task: tokio::spawn(keep(changes, tell)),
            };
            let whole = kept.listed.wait_for(|l| l.whole).await.map(drop);
            whole.with_context(|| format!("{cache} ended before its last entry"))?;
            Ok(kept)
        })
        .await
    }

    /// Whether `kept` is still current. A watch whose broker died can wait
    /// without ending, so the broker is asked.
    async fn current(&self, cache: &str, kept: &Kept) -> bool {
        let read = kept
            .broker
            .cache_get(&self.tenant, &self.namespace, cache, check::KEY);
        let answers = tokio::time::timeout(ANSWERS_WITHIN, read).await;
        matches!(answers, Ok(Ok(_))) && kept.listed.has_changed().is_ok()
    }
}

/// What a cache holds that could not be listed: nothing when nobody made it
/// yet. `Unassigned` does not say that, as a broker that just came up may
/// answer so for a cache that is full.
fn unlisted(error: ReadError) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
    match error {
        ReadError::NoStream => Ok(BTreeMap::new()),
        error => Err(error),
    }
}

impl Caches for Felix {
    async fn entries(&self, cache: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
        let held = self.lists().remove(cache);
        let kept = match held {
            Some(kept) if self.current(cache, &kept).await => kept,
            _ => match self.list(cache).await {
                Ok(kept) => kept,
                Err(error) => return unlisted(error),
            },
        };
        let entries = kept.listed.borrow().entries.clone();
        self.lists().insert(cache.to_owned(), kept);
        Ok(entries)
    }

    async fn version(&self, cache: &str, key: &str) -> Result<Option<u64>, ReadError> {
        let value = self
            .bounded(
                self.client
                    .cache_get_versioned(&self.tenant, &self.namespace, cache, key),
            )
            .await?;
        Ok(value.map(|v| v.version))
    }

    async fn storage_machines(&self) -> Result<Option<Machines>, ReadError> {
        let mut again = false;
        let up = loop {
            let broker = self.client.client().await;
            if !broker.supports_topology() {
                return Ok(None);
            }
            // Those that are up, not being drained, and say where clients
            // reach them.
            match self.bounded(broker.topology()).await {
                Ok(brokers) => break brokers.len(),
                Err(error) if again => return Err(error),
                Err(_) => again = true,
            }
            // Unlike the client's other calls this one is asked of a single
            // connection, which the broker may have closed while nothing was
            // sent on it, as when fx compiled a module. This one goes through
            // the same broker, and connects to another when it is gone. What
            // it answers doesn't matter.
            let connects = self
                .client
                .stream_shards(&self.tenant, &self.system, names::SPECS);
            let _ = self.bounded(connects).await;
        };
        Ok((up > 0).then(|| Machines {
            up: u32::try_from(up).unwrap_or(u32::MAX),
            named: self.named,
        }))
    }
}

#[cfg(test)]
mod tests {
    use felix_client::{ErrorDetail, RetryClass};

    use super::*;

    /// What a broker answers a read with, wrapped as felix-client does.
    fn refused(code: ErrorCode, reason: Option<&str>) -> ReadError {
        let mut broker = BrokerError::new(code, RetryClass::Retry, "in Felix's words");
        broker.detail = reason.map(|reason| ErrorDetail {
            reason: Some(reason.to_owned()),
            ..ErrorDetail::default()
        });
        read_error(&anyhow::Error::new(broker).context("gave up after 5 attempt(s)"))
    }

    /// Felix 0.8.1 says so of a stream that does not exist.
    #[test]
    fn a_stream_no_broker_was_given_is_told_from_one_not_served() {
        let shard = |reason| refused(ErrorCode::ShardUnavailable, reason);
        assert_eq!(shard(Some("not_assigned")), ReadError::Unassigned);
        for reason in [
            None,
            Some("owner_unavailable"),
            Some("not_ready"),
            Some("moving"),
        ] {
            let error = shard(reason);
            assert!(matches!(error, ReadError::NotReady(_)), "{error:?}");
        }
        // The reason counts with that code only.
        let gone = refused(ErrorCode::NotFound, Some("not_assigned"));
        assert_eq!(gone, ReadError::NoStream);
    }

    #[test]
    fn a_cache_no_broker_was_given_is_not_an_empty_one() {
        assert_eq!(unlisted(ReadError::NoStream), Ok(BTreeMap::new()));
        for error in [ReadError::Unassigned, ReadError::NotReady("moving".into())] {
            assert_eq!(unlisted(error.clone()), Err(error));
        }
    }

    #[test]
    fn i1_no_other_module_reaches_the_client() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut seen = 0;
        for entry in std::fs::read_dir(src).unwrap() {
            let path = entry.unwrap().path();
            let file = path.file_name().unwrap().to_string_lossy().into_owned();
            if file == "felix.rs" || !file.ends_with(".rs") {
                continue;
            }
            seen += 1;
            let source = std::fs::read_to_string(&path).unwrap();
            for name in ["felix_client", "felix::client", "felix::open"] {
                assert!(!source.contains(name), "{file} names {name}");
            }
        }
        assert!(seen > 10, "{seen}");
        // Handed out only by the two functions behind the feature.
        let code = include_str!("felix.rs");
        let code = code.split("#[cfg(test)]").next().unwrap();
        let gate = "#[cfg(feature = \"write\")]";
        assert_eq!(code.matches(gate).count(), 2);
        for line in ["pub async fn client(", "pub fn over("] {
            let at = code.find(line).unwrap();
            assert!(code[..at].trim_end().ends_with(gate), "{line}");
        }
        assert_eq!(code.matches("Arc<Client>").count(), 5);
    }

    #[test]
    fn i1_fx_calls_nothing_that_writes() {
        let source = include_str!("felix.rs");
        let code = source.split("#[cfg(test)]").next().unwrap();
        // Every method or field named after a `.`, but the publisher field.
        let named: Vec<&str> = code
            .split('.')
            .skip(1)
            .map(|rest| {
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                &rest[..end]
            })
            .filter(|name| *name != "publisher")
            .collect();
        for write in [
            "publish",
            "cache_put",
            "cache_delete",
            "cache_cas",
            "commit",
            "trim",
            "lease",
            "create",
            "delete",
            "manage",
            "admin",
            "group",
            "write",
        ] {
            assert!(
                !named.iter().any(|n| n.starts_with(write)),
                "felix.rs calls .{write}"
            );
        }
        // The only calls on the client are these, however rustfmt breaks
        // the lines.
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let calls: Vec<&str> = compact
            .match_indices("self.client.")
            .map(|(i, _)| {
                let rest = &compact[i + "self.client.".len()..];
                &rest[..rest.find('(').unwrap()]
            })
            .collect();
        assert_eq!(
            calls,
            [
                "subscribe",
                "read",
                "cache_get",
                "read",
                "offset_for_time",
                "watch_cache_retained",
                "cache_get_versioned",
                // The connection in use, which is asked for `topology`, and
                // the call that replaces it when it is gone.
                "client",
                "stream_shards"
            ]
        );
    }
}
