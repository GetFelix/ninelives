//! `fx vm console`'s one write and its one read on Felix (I13): a publish of
//! one message on the VM's `in` stream in `system-consoles`, acknowledged, and a
//! subscription to its `out` stream from the tail (vm-console.md, "The
//! session streams"). Felix decides both by the person's `vm.console` grant
//! on the VM, which is exactly publish on the first and subscribe on the
//! second. Nothing else here writes.

use std::sync::Arc;
use std::time::Duration;

use felix_client::{AckMode, Client};
use ninelives_reader::conn::Conn;
use nl_vm_console::session::{NAMESPACE, in_stream, out_stream};
use tokio::sync::mpsc;

/// The write of `fx vm console`, and nothing else.
pub(crate) trait ConsoleInput {
    /// Publishes one message on the VM's `in` stream and waits for Felix's
    /// acknowledgement.
    async fn send_console(&self, message: Vec<u8>) -> Result<(), String>;
}

/// How many `out` events wait to be shown.
const FOLLOWING: usize = 64;

/// One VM's console streams on Felix, as the person.
pub(crate) struct Link {
    client: Arc<Client>,
    tenant: String,
    /// The VM's machine.
    host: String,
    vm: String,
    timeout: Duration,
}

impl Link {
    /// Over `client`, a connection [`ninelives_reader::felix::client`] made.
    pub(crate) fn over(client: Arc<Client>, conn: &Conn, host: &str, vm: &str) -> Link {
        Link {
            client,
            tenant: conn.tenant.clone(),
            host: host.to_owned(),
            vm: vm.to_owned(),
            timeout: conn.timeout,
        }
    }

    /// Follows the VM's `out` stream from its tail: each event's bytes, until
    /// Felix ends the subscription. Subscribed before anything is sent, so
    /// the answer to an `open` is not missed.
    pub(crate) async fn follow(&self) -> Result<mpsc::Receiver<Vec<u8>>, String> {
        let stream = out_stream(&self.host, &self.vm);
        let subscribed = self.client.subscribe(&self.tenant, NAMESPACE, &stream);
        let mut events = tokio::time::timeout(self.timeout, subscribed)
            .await
            .map_err(|_| format!("subscribing to {stream} took too long"))?
            .map_err(|e| format!("subscribing to {stream}: {e:#}"))?;
        let (tx, rx) = mpsc::channel(FOLLOWING);
        tokio::spawn(async move {
            while let Ok(Some(event)) = events.next_event().await {
                if tx.send(event.payload.to_vec()).await.is_err() {
                    return;
                }
            }
        });
        Ok(rx)
    }
}

impl ConsoleInput for Link {
    async fn send_console(&self, message: Vec<u8>) -> Result<(), String> {
        let stream = in_stream(&self.host, &self.vm);
        let publish = self.client.publish(
            &self.tenant,
            NAMESPACE,
            &stream,
            message,
            AckMode::PerMessage,
        );
        tokio::time::timeout(self.timeout, publish)
            .await
            .map_err(|_| format!("Felix took too long to take a message on {stream}"))?
            .map(|_| ())
            .map_err(|e| format!("{stream}: {e:#}"))
    }
}
