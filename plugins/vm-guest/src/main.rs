//! `nl-guest` daemon binary (`docs/components/app-runner.md`, "`nl-guest`").
//!
//! Connects to the VM driver's `/run/ninelives/vm-driver/app` socket, watches
//! running app VMs, opens each VM's virtio-serial channel (`Which::App`), and
//! publishes states, figures, and rate-limited logs to Felix streams
//! `plg.vm.app.<vm>.state` and `plg.vm.app.<vm>.log`.

#![deny(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use felix_client::Client;
use felix_wire::AckMode;
use nl_driver_host::felix::Felix;
use nl_vm_console::control::ControlPlane;
use nl_vm_console::driver::{APP_SOCKET, ask, running};
use nl_vm_console::wire::Which;
use nl_vm_guest::channel::{
    BROKEN_BACKOFF, ChannelFault, Sink, log_stream, serve_channel, state_stream,
};

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const RECONNECT_RETRY: Duration = Duration::from_secs(3);
/// Retention for per-VM app state and log streams (24 hours).
const APP_STREAM_RETENTION_SECS: u64 = 24 * 3600;

fn say(msg: &str) {
    let _ = io::stderr().write_all(b"nl-guest: ");
    let _ = io::stderr().write_all(msg.as_bytes());
    let _ = io::stderr().write_all(b"\n");
}

struct FelixSink {
    rt: tokio::runtime::Handle,
    client: Arc<Client>,
    tenant: String,
    namespace: String,
    control: Option<ControlPlane>,
    ensured: Mutex<BTreeSet<String>>,
}

impl Sink for FelixSink {
    fn publish_state(&self, vm: &str, payload: Vec<u8>) -> io::Result<()> {
        let stream = state_stream(vm)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid vm id"))?;
        self.publish(&stream, payload)
    }

    fn publish_log(&self, vm: &str, payload: Vec<u8>) -> io::Result<()> {
        let stream = log_stream(vm)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid vm id"))?;
        self.publish(&stream, payload)
    }
}

impl FelixSink {
    fn ensure_stream(&self, stream: &str) {
        let Some(control) = self.control.as_ref() else {
            return;
        };
        let already = self
            .ensured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(stream);
        if already {
            return;
        }
        match control.ensure_stream(
            &self.namespace,
            stream,
            true,
            Some(APP_STREAM_RETENTION_SECS),
        ) {
            Ok(()) => {
                self.ensured
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(stream.to_owned());
            }
            Err(e) => say(&format!("ensure stream {stream}: {e:#}")),
        }
    }

    fn publish(&self, stream: &str, payload: Vec<u8>) -> io::Result<()> {
        self.ensure_stream(stream);
        let client = self.client.clone();
        let tenant = self.tenant.clone();
        let namespace = self.namespace.clone();
        let stream_name = stream.to_owned();
        let res = self
            .rt
            .block_on(async move {
                client
                    .publish(
                        &tenant,
                        &namespace,
                        &stream_name,
                        payload,
                        AckMode::PerMessage,
                    )
                    .await
            })
            .map(|_| ())
            .map_err(|e| io::Error::other(e.to_string()));
        if res.is_err() {
            // Re-check stream existence on the next publish attempt.
            self.ensured
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(stream);
        }
        res
    }
}

fn main() -> ExitCode {
    let env = |k: &str| std::env::var(k).ok();
    let felix = match Felix::from_env(env) {
        Ok(f) => f,
        Err(why) => {
            say(&format!("config: {why}"));
            return ExitCode::from(2);
        }
    };
    let control = ControlPlane::from_env(
        env,
        &felix.tenant,
        &felix.token_file,
        &felix.ca_file,
        felix.identity.clone(),
    );
    let socket = std::env::var("NL_APP_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(APP_SOCKET));
    let namespace = std::env::var("NL_APP_NAMESPACE").unwrap_or_else(|_| "system".to_owned());

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            say(&format!("tokio: {e}"));
            return ExitCode::FAILURE;
        }
    };

    let client = rt.block_on(async {
        loop {
            match felix.connect().await {
                Ok(c) => return Arc::new(c),
                Err(e) => {
                    say(&format!("connect felix: {e:#}; retrying"));
                    tokio::time::sleep(RECONNECT_RETRY).await;
                }
            }
        }
    });

    let sink = Arc::new(FelixSink {
        rt: rt.handle().clone(),
        client,
        tenant: felix.tenant,
        namespace,
        control,
        ensured: Mutex::new(BTreeSet::new()),
    });
    let active: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let conn_seq = Arc::new(AtomicU64::new(1));

    say(&format!("watching app VMs on {}", socket.display()));

    loop {
        match running(&socket) {
            Ok(vms) => {
                for vm in vms {
                    let inserted = active
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(vm.clone());
                    if inserted {
                        let sock = socket.clone();
                        let sink = sink.clone();
                        let active = active.clone();
                        let seq = conn_seq.clone();
                        thread::spawn(move || {
                            watch_vm(&sock, &vm, sink.as_ref(), &seq);
                            active
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .remove(&vm);
                        });
                    }
                }
            }
            Err(e) => say(&format!("list running app VMs: {e}")),
        }
        thread::sleep(POLL_INTERVAL);
    }
}

fn watch_vm(socket: &Path, vm: &str, sink: &dyn Sink, conn_seq: &AtomicU64) {
    loop {
        let fd = match ask(socket, vm, Which::App) {
            Ok(fd) => fd,
            Err(e) => {
                say(&format!("{vm}: channel closed ({e})"));
                return;
            }
        };
        let mut file = File::from(fd);
        let id = conn_seq.fetch_add(1, Ordering::Relaxed);
        match serve_channel(vm, id, &mut file, sink) {
            Ok(()) => return,
            Err(ChannelFault::Broken(why)) => {
                say(&format!("{vm}: {why}; backing off 60s"));
                thread::sleep(BROKEN_BACKOFF);
            }
            Err(ChannelFault::Closed(why)) => {
                say(&format!("{vm}: {why}"));
                thread::sleep(RECONNECT_RETRY);
                return;
            }
        }
    }
}
