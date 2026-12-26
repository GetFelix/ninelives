//! [`Bus`] over Felix: the session streams in the plugin's namespace
//! (vm-console.md, "The session streams").

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use felix_client::{AckMode, Client, CursorErrorReason, SubscribeCursorError};
use nl_driver_host::felix::Felix;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::program::{History, Settings};
use crate::service::{Bus, Event};
use crate::session::{Out, Record, in_stream, out_stream, sessions_stream};
use crate::streams::Streams;

/// How long a watch waits before subscribing again after Felix dropped it.
const RESUBSCRIBE: Duration = Duration::from_secs(1);

/// How long it waits before it asks for a VM's streams again.
const MAKE_AGAIN: Duration = Duration::from_secs(5);

/// How many VMs' streams are made at once, when a machine starts with many.
const MAKING: usize = 4;

/// Records read a page.
const PAGE: u32 = 1000;

/// One connection to Felix as the proxy's own principal, which keeps itself
/// up, with `publishers` asked for so each `in` event carries who sent it
/// (C2). The token and the certificate are read again when they are used, so
/// renewed ones are taken without a restart.
pub async fn connect(settings: &Settings) -> Result<Client> {
    let brokers = settings.brokers.iter().map(|b| b.parse());
    let felix = Felix {
        brokers: brokers
            .collect::<Result<_, _>>()
            .map_err(|e| anyhow::anyhow!("FELIX_BROKERS: {e}"))?,
        server_name: settings.server_name.clone(),
        tenant: settings.tenant.clone(),
        token_file: settings.token_file.clone(),
        ca_file: settings.ca_file.clone(),
        identity: settings.identity.clone(),
    };
    felix.connect_with(true).await
}

/// The session streams of one machine.
pub struct FelixBus {
    client: Arc<Client>,
    tenant: String,
    namespace: String,
    machine: String,
    streams: Arc<Streams>,
    making: Arc<Semaphore>,
    say: fn(&str),
}

impl FelixBus {
    /// Over `client`, which [`connect`] made with the same settings.
    pub fn new(client: Client, settings: &Settings, namespace: &str, say: fn(&str)) -> Self {
        Self {
            client: Arc::new(client),
            tenant: settings.tenant.clone(),
            namespace: namespace.to_owned(),
            machine: settings.machine.clone(),
            streams: Arc::new(Streams::new(settings, namespace)),
            making: Arc::new(Semaphore::new(MAKING)),
            say,
        }
    }

    /// Every record that the sessions stream still has, oldest first: what a
    /// starting proxy reads for the sessions its machine left open.
    pub async fn sessions(&self) -> Result<Vec<Vec<u8>>> {
        let stream = sessions_stream(&self.machine);
        let mut out = Vec::new();
        let mut from = 0u64;
        loop {
            let page = self
                .client
                .read(&self.tenant, &self.namespace, &stream, 0, from, None, PAGE)
                .await;
            let page = match page {
                Ok(page) => page,
                Err(e) => {
                    // The oldest are gone after a while, by the stream's
                    // retention, and also while they are being read.
                    let gone = e.downcast_ref::<SubscribeCursorError>();
                    let gone = gone.filter(|c| c.reason == CursorErrorReason::TooOld);
                    match gone.map(|c| c.available).filter(|oldest| *oldest > from) {
                        Some(oldest) => from = oldest,
                        None => return Err(e),
                    }
                    continue;
                }
            };
            if page.records.is_empty() || page.next_offset <= from {
                return Ok(out);
            }
            out.extend(page.records.into_iter().map(|r| r.payload.to_vec()));
            from = page.next_offset;
        }
    }
}

/// Makes a VM's two streams, `out` first, so that whoever finds `in` gets an
/// answer. Doesn't come back until they are there.
async fn made(streams: Arc<Streams>, making: Arc<Semaphore>, names: [String; 2], say: fn(&str)) {
    let mut said = String::new();
    loop {
        let asked = (Arc::clone(&streams), names.clone());
        let made = {
            let _one = making.acquire().await;
            tokio::task::spawn_blocking(move || asked.1.iter().try_for_each(|n| asked.0.make(n)))
                .await
        };
        let why = match made {
            Ok(Ok(())) => return,
            Ok(Err(why)) => why,
            Err(why) => why.to_string(),
        };
        if why != said {
            say(&format!("{why}; trying again"));
            said = why;
        }
        tokio::time::sleep(MAKE_AGAIN).await;
    }
}

impl History for FelixBus {
    async fn sessions(&self) -> Result<Vec<Vec<u8>>, String> {
        FelixBus::sessions(self).await.map_err(|e| format!("{e:#}"))
    }
}

impl Bus for FelixBus {
    fn watch(&self, vm: String, events: mpsc::Sender<Event>) -> JoinHandle<()> {
        let client = Arc::clone(&self.client);
        let tenant = self.tenant.clone();
        let namespace = self.namespace.clone();
        let stream = in_stream(&self.machine, &vm);
        let out = out_stream(&self.machine, &vm);
        let streams = Arc::clone(&self.streams);
        let making = Arc::clone(&self.making);
        let say = self.say;
        tokio::spawn(async move {
            made(streams, making, [out, stream.clone()], say).await;
            // From the tail each time: `in` is in memory, and a person's
            // client sends `alive` and opens again after a gap.
            loop {
                if let Ok(mut sub) = client.subscribe(&tenant, &namespace, &stream).await {
                    while let Ok(Some(event)) = sub.next_event().await {
                        let input = Event::Input {
                            vm: vm.clone(),
                            publisher: event.publisher.map(|p| p.as_bytes().to_vec()),
                            bytes: event.payload.to_vec(),
                        };
                        if events.send(input).await.is_err() {
                            return;
                        }
                    }
                }
                tokio::time::sleep(RESUBSCRIBE).await;
            }
        })
    }

    async fn record(&self, record: Record) -> Result<(), String> {
        self.client
            .publish(
                &self.tenant,
                &self.namespace,
                &sessions_stream(&self.machine),
                record.encode(),
                AckMode::PerMessage,
            )
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    }

    async fn publish(&self, vm: String, message: Out) -> Result<(), String> {
        self.client
            .publish(
                &self.tenant,
                &self.namespace,
                &out_stream(&self.machine, &vm),
                message.encode(),
                AckMode::PerMessage,
            )
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    }
}
