//! An example: a shop that sends its orders to the order fraud check, and
//! prints what the check decided about each (README.md).

#![deny(unsafe_code)]

mod orders;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use felix_client::{
    AckMode, Client, ClientConfig, ClientIdentity, ReconnectPolicy, Seed, TokenFuture,
    TokenProvider, quic_client_config, quic_client_config_with_identity, root_store_from_pem_file,
};
use serde_json::Value;
use tokio::time::{Instant, sleep};

const USAGE: &str = "order-shop [--orders <n>] [--order <dollars>] [--to <workload>]";
/// How long an order may go without a decision. When a machine dies, another
/// runs the check within seconds.
const PATIENCE: Duration = Duration::from_secs(60);

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let (mut count, mut one, mut check) = (60_usize, None, "order-check".to_owned());
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().context(USAGE)?;
        match flag.as_str() {
            "--orders" => count = value.parse().context(USAGE)?,
            "--order" => one = Some(value.parse::<f64>().context(USAGE)?),
            "--to" => check = value,
            _ => bail!(USAGE),
        }
    }
    let shop = Shop::open(check).await?;
    if let Some(total) = one {
        let id = new_id()?;
        shop.send(&orders::large(&id, total)).await?;
        return shop.tell(&id).await;
    }
    let mut waiting = Vec::new();
    for n in 0..count {
        let id = new_id()?;
        shop.send(&orders::order(n, &id)).await?;
        waiting.push(id);
        sleep(Duration::from_secs(1)).await;
        // Orders are taken while a decision is late: the check catches up.
        while let Some(id) = waiting.first() {
            let Some(decision) = shop.decision(id).await else {
                break;
            };
            println!("{}", said(&decision));
            waiting.remove(0);
        }
    }
    for id in waiting {
        shop.tell(&id).await?;
    }
    Ok(())
}

struct Shop {
    client: Client,
    tenant: String,
    namespace: String,
    /// The workload that decides.
    check: String,
}

impl Shop {
    /// Connects with the settings fx uses.
    async fn open(check: String) -> Result<Shop> {
        let roots = Some(Arc::new(root_store_from_pem_file(needed("FX_CA_FILE")?)?));
        let tls = match (var("FX_CERT_FILE"), var("FX_KEY_FILE")) {
            (Some(cert), Some(key)) => {
                let identity = ClientIdentity::from_pem_files(cert, key)?;
                quic_client_config_with_identity(roots, identity, true)?
            }
            _ => quic_client_config(roots, true)?,
        };
        let tenant = needed("FX_TENANT")?;
        let config = ClientConfig {
            auth_tenant_id: Some(tenant.clone()),
            token_provider: Some(Arc::new(TokenFile(needed("FX_TOKEN_FILE")?.into()))),
            ..ClientConfig::optimized_defaults(tls)
        };
        let brokers = needed("FX_BROKERS")?;
        let seed = |broker: &str| match broker.parse() {
            Ok(address) => Seed::Addr(address),
            Err(_) => Seed::Name(broker.to_owned()),
        };
        let seeds: Vec<Seed> = brokers.split(',').map(|b| seed(b.trim())).collect();
        let name = needed("FX_SERVER_NAME")?;
        let client = Client::connect_seeds(&seeds, &name, config, ReconnectPolicy::default());
        Ok(Shop {
            client: client.await.context("connect to Felix")?,
            tenant,
            namespace: var("FX_NAMESPACE").unwrap_or_else(|| "default".to_owned()),
            check,
        })
    }

    /// Sends `order` to the check's own stream, and again when Felix didn't
    /// answer. It may then arrive twice, and the check decides it once.
    async fn send(&self, order: &Value) -> Result<()> {
        let stream = format!("wl.{}.in", self.check);
        let until = Instant::now() + PATIENCE;
        loop {
            let record = order.to_string().into_bytes();
            let sent = self
                .client
                .publish(
                    &self.tenant,
                    &self.namespace,
                    &stream,
                    record,
                    AckMode::PerMessage,
                )
                .await;
            match sent {
                Ok(_) => return Ok(()),
                Err(why) if Instant::now() > until => {
                    return Err(why.context(format!("send an order to {stream}")));
                }
                Err(_) => sleep(Duration::from_millis(500)).await,
            }
        }
    }

    /// What the check decided about the order `id`, once it has: felixd keeps
    /// the newest of what a workload writes under each key in the cache
    /// `views`. Before the record are 10 bytes about where it came from.
    async fn decision(&self, id: &str) -> Option<Value> {
        let key = format!("{}/page/order/{id}", self.check);
        let kept = self
            .client
            .cache_get(&self.tenant, &self.namespace, "views", &key);
        let kept = kept.await.ok()??;
        serde_json::from_slice(kept.get(10..)?).ok()
    }

    /// Waits for the decision about the order `id`, and prints it.
    async fn tell(&self, id: &str) -> Result<()> {
        let until = Instant::now() + PATIENCE;
        loop {
            if let Some(decision) = self.decision(id).await {
                println!("{}", said(&decision));
                return Ok(());
            }
            if Instant::now() > until {
                bail!("{} has not decided order {id}: is it running?", self.check);
            }
            sleep(Duration::from_millis(250)).await;
        }
    }
}

/// A decision in one line.
fn said(decision: &Value) -> String {
    let text = |field: &str| decision.get(field).and_then(Value::as_str).unwrap_or("?");
    let total = decision
        .get("total")
        .and_then(Value::as_f64)
        .unwrap_or_default();
    let line = format!(
        "{}  {:8}  ${total:<8.2}  {}, {}",
        text("order"),
        text("decision"),
        text("items"),
        text("customer")
    );
    match text("decision") {
        "held" => format!("{line}\n             {}", text("why")),
        _ => line,
    }
}

/// An order's id, from the time, so a shop that is opened again has new ones.
fn new_id() -> Result<String> {
    let since = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(format!("A-{:09}", since.as_millis() % 1_000_000_000))
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn needed(name: &str) -> Result<String> {
    var(name).with_context(|| format!("{name} is not set; order-shop takes the settings of fx"))
}

/// The person's token, read again each time Felix asks, since it is renewed.
struct TokenFile(PathBuf);

impl TokenProvider for TokenFile {
    fn token(&self) -> TokenFuture<'_> {
        let token = std::fs::read_to_string(&self.0)
            .map(|token| token.trim().to_owned())
            .with_context(|| format!("read {}", self.0.display()));
        Box::pin(async move { token })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_card_has_too_many_orders_and_one_in_eight_is_odd() {
        let mut cards = std::collections::BTreeMap::new();
        for n in 0..160 {
            let order = orders::order(n, &format!("A-{n}"));
            *cards.entry(order["card"].to_string()).or_insert(0) += 1;
        }
        assert!(cards.values().all(|n| *n <= 3), "{cards:?}");
        assert_eq!(cards.keys().filter(|card| card.contains("A-")).count(), 20);
    }
}
