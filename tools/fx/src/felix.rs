//! The log, read from Felix as the person running fx.
//!
//! This is the only code that talks to Felix, and it calls only `read` and
//! `cache_get` (I1). A test fails if this file names a call that writes.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use felix_client::{
    BrokerError, Client, ClientConfig, ClientIdentity, CursorErrorReason, ErrorCode,
    ReconnectPolicy, Seed, SubscribeCursorError, TokenFuture, TokenProvider, quic_client_config,
    quic_client_config_with_identity, root_store_from_pem_file,
};

use crate::config::{Broker, Conn, read_token};
use crate::path::{Space, StreamRef};
use crate::walk::{Log, ReadError, Rec};

/// Streams have one shard, as felixd uses them.
const SHARD: u32 = 0;

/// The token file, read again each time Felix asks.
struct TokenFile(std::path::PathBuf);

impl TokenProvider for TokenFile {
    fn token(&self) -> TokenFuture<'_> {
        let token = read_token(&self.0).map_err(anyhow::Error::msg);
        Box::pin(async move { token })
    }
}

/// A read-only connection to one tenant's namespace and its system namespace.
pub(crate) struct Felix {
    client: Client,
    tenant: String,
    namespace: String,
    system: String,
    timeout: Duration,
}

impl Felix {
    pub(crate) async fn connect(conn: &Conn) -> Result<Felix> {
        // The CA file is the only trust root: fx never passes `None`, which
        // would mean the platform's roots.
        let roots = Arc::new(root_store_from_pem_file(&conn.ca_file)?);
        let quinn = match &conn.identity {
            Some((cert, key)) => quic_client_config_with_identity(
                Some(roots),
                ClientIdentity::from_pem_files(cert, key)?,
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
        Ok(Felix {
            client,
            tenant: conn.tenant.clone(),
            namespace: conn.namespace.clone(),
            system: format!("{}.sys", conn.namespace),
            timeout: conn.timeout,
        })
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

fn read_error(error: &anyhow::Error) -> ReadError {
    if let Some(cursor) = error.downcast_ref::<SubscribeCursorError>() {
        return match cursor.reason {
            CursorErrorReason::TooOld => ReadError::Trimmed {
                oldest: cursor.available,
            },
            _ => ReadError::NotWritten,
        };
    }
    if error
        .downcast_ref::<BrokerError>()
        .is_some_and(|b| b.code == ErrorCode::NotFound)
    {
        return ReadError::NoStream;
    }
    ReadError::Failed(format!("{error:#}"))
}

impl Log for Felix {
    async fn read(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Vec<Rec>, ReadError> {
        let namespace = match stream.space {
            Space::Workload => &self.namespace,
            Space::System => &self.system,
        };
        let mut records = Vec::new();
        let mut next = from;
        while next < end {
            let max = u32::try_from(end.saturating_sub(next)).unwrap_or(u32::MAX);
            let page = self
                .bounded(self.client.read(
                    &self.tenant,
                    namespace,
                    &stream.name,
                    SHARD,
                    next,
                    Some(end),
                    max,
                ))
                .await?;
            records.extend(page.records.into_iter().map(|r| Rec {
                offset: r.offset,
                payload: r.payload.to_vec(),
                publisher: r.publisher,
                timestamp_micros: r.timestamp_micros,
            }));
            if page.next_offset <= next {
                break;
            }
            next = page.next_offset;
        }
        Ok(records)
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
}

#[cfg(test)]
mod tests {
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
        // The only calls on the client are these two.
        let calls: Vec<&str> = code
            .match_indices("self.client")
            .map(|(i, _)| {
                let rest = &code[i + "self.client".len()..];
                let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '.');
                &rest[..rest.find('(').unwrap()]
            })
            .collect();
        assert_eq!(calls, ["read", "cache_get"]);
    }
}
