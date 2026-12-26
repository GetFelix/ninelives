//! `nl-storage-replicated`, `ninelives:storage-replicated`'s service on a
//! machine: its driver keeps the copies volume-copies places here, through
//! felixd-driver's reconcile loop (storage-replicated.md).
//!
//! The flags and environment are [`nl_storage_replicated_driver::service`]'s.
//! It does not return while it works. Exit 2 is a usage error, 1 a failure the
//! init restarts it after.

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use felix_client::{AckMode, Client};
use felixd_driver::desired::Place;
use felixd_driver::observed::events;
use nl_driver_host::felix::{Felix, Node};
use nl_driver_host::{Config, SYSTEM};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;

use nl_storage_replicated::keeper::Caller;
use nl_storage_replicated::store::Store;
use nl_storage_replicated_driver::book::Book;
use nl_storage_replicated_driver::disks::{self, Disks};
use nl_storage_replicated_driver::keeper;
use nl_storage_replicated_driver::plugin::{Asks, Copies, CopiesPlugin, Peer};
use nl_storage_replicated_driver::room::{Room, of_partition};
use nl_storage_replicated_driver::service::{Advertise, Args, RoomFlag, USAGE};
use nl_storage_replicated_driver::tls::TlsKeepers;
use nl_storage_replicated_driver::wire;
use nl_volume_copies::Ask;

/// How long after the host loop failed it starts again.
const AGAIN: Duration = Duration::from_secs(5);

/// The store, and the room it may promise from.
struct StoreCopies {
    store: Arc<Store>,
    room: Room,
}

impl Copies for StoreCopies {
    fn copy_id(&self, volume: &str) -> Result<Option<String>> {
        Ok(self.store.copy_id(volume)?)
    }
    fn kept(&self, volume: &str) -> bool {
        self.store.volumes().iter().any(|v| v == volume)
    }
    fn failed(&self, volume: &str) -> bool {
        self.store.has_failed(volume)
    }
    fn make(&self, volume: &str, length: u64) -> Result<String> {
        self.room.take(self.store.promised()?, length)?;
        Ok(self.store.make(volume, length)?)
    }
    fn adopt(&self, volume: &str, length: u64) -> Result<()> {
        Ok(self.store.adopt(volume, length)?)
    }
    fn delete(&self, volume: &str) -> Result<()> {
        self.store.delete(volume)?;
        // The room is back. If this can't be said now, the next report does.
        let _ = self.room();
        Ok(())
    }
    fn room(&self) -> Result<u64> {
        self.room.now(self.store.promised()?)
    }
}

/// The requests, on the plugin's event stream in `system`, as this machine's
/// service: volume-copies takes them only from its principal (0009).
#[derive(Clone)]
struct FelixAsks {
    client: Arc<Client>,
    tenant: String,
    host: String,
}

impl Asks for FelixAsks {
    async fn ask(&self, volume: &str, ask: &Ask, epoch: u64) -> Result<()> {
        let payload = wire::ask_event(&self.host, volume, ask, epoch)?;
        let resource = format!("{}{volume}", wire::ASK);
        let stream = events(wire::PLUGIN);
        self.client
            .publish_keyed(
                &self.tenant,
                SYSTEM,
                &stream,
                payload,
                bytes::Bytes::from(resource),
                AckMode::PerMessage,
            )
            .await
            .with_context(|| format!("a request about {volume}"))?;
        Ok(())
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .init();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match Args::parse(&argv) {
        Ok(a) => a,
        Err(why) => return usage(&why),
    };
    let env = |k: &str| std::env::var(k).ok();
    let node = match Node::from_env(env) {
        Ok(n) => n,
        Err(why) => return usage(&why),
    };
    let felix = match Felix::from_env(env) {
        Ok(f) => f,
        Err(why) => return usage(&why),
    };
    // No lengths yet: each copy is kept once its record is read. A session
    // is taken only from the holder its record names, as last read.
    let book = Arc::new(Book::default());
    let named = book.clone();
    let authorize = Box::new(move |volume: &str, ticket, caller: &dyn Caller| {
        named.authorize(volume, ticket, caller)
    });
    let store = match Store::open(&args.root, &BTreeMap::new(), authorize) {
        Ok(s) => Arc::new(s),
        Err(e) => return fail("the copies", &e),
    };
    // Said before anything here can fail for a while, since storage-local
    // promises nothing until it is.
    let copies = match room(&args).and_then(|room| {
        let store = store.clone();
        let copies = StoreCopies { store, room };
        let (found, bytes) = (copies.store.on_disk()?.len(), copies.room()?);
        say(&format!(
            "copies at {}: {found} found, {bytes} bytes of room",
            args.root.display()
        ));
        Ok(copies)
    }) {
        Ok(copies) => copies,
        Err(e) => return fail("the copies", &e),
    };
    let listener = match TcpListener::bind(args.listen) {
        Ok(l) => l,
        Err(e) => return fail(&format!("listening on {}", args.listen), &e),
    };
    // The VM driver's socket, on a machine that runs VMs.
    let attach = match args.vm_driver {
        None => None,
        Some(uid) => match disks::listen(&args.attach) {
            Ok(l) => Some((l, uid)),
            Err(e) => {
                return fail(
                    &format!("the VM driver's socket {}", args.attach.display()),
                    &e,
                );
            }
        },
    };
    let (data, kept) = (args.data.clone(), store.clone());
    let keeper = std::thread::spawn(move || keeper::serve(&listener, &data, kept));
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return fail("tokio", &e),
    };
    runtime.block_on(run(args, node, felix, (copies, book), (keeper, attach)))
}

async fn run(
    args: Args,
    node: Node,
    felix: Felix,
    (copies, book): (StoreCopies, Arc<Book>),
    (keeper, attach): (
        std::thread::JoinHandle<std::io::Result<()>>,
        Option<(UnixListener, u32)>,
    ),
) -> ExitCode {
    let client = loop {
        match felix.connect().await {
            Ok(c) => break Arc::new(c),
            Err(e) => {
                say(&format!("{e:#}; trying again"));
                tokio::time::sleep(AGAIN).await;
            }
        }
    };
    let asks = FelixAsks {
        client: client.clone(),
        tenant: felix.tenant.clone(),
        host: node.host.clone(),
    };
    let attached = attach.map(|(listener, uid)| {
        let disks = Arc::new(Disks::new(
            node.host.clone(),
            (book.clone(), copies.store.clone()),
            (
                Arc::new(asks.clone()),
                Arc::new(TlsKeepers {
                    data: args.data.clone(),
                }),
            ),
            tokio::runtime::Handle::current(),
            args.disks.clone(),
        ));
        std::thread::spawn(move || disks::serve(&listener, uid, &disks))
    });
    let plugin = Arc::new(CopiesPlugin {
        copies,
        asks,
        host: node.host.clone(),
        labels: args.labels.clone(),
        peer: match args.advertise {
            None => Peer::None,
            Some(Advertise::At(address)) => Peer::At(address),
            Some(Advertise::Own) => Peer::Own(felix.clone(), args.listen.port()),
        },
        book,
    });
    let config = Config {
        host: node.host,
        owner: owner(),
        incarnation: node.incarnation,
        tenant: felix.tenant.clone(),
        namespace: args.namespace.clone(),
        control: SYSTEM.to_owned(),
        // volume-copies' view: the machine's list and each volume's record.
        place: Place::View {
            controller: "volume-copies".to_owned(),
            view: "desired".to_owned(),
        },
        timing: felixd_core::lease::LeaseTiming::default(),
        state: args.state.clone(),
    };
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    loop {
        // Without the keeper, the other copies' holders can't write here.
        if keeper.is_finished() {
            say("the keeper's listener stopped");
            return ExitCode::FAILURE;
        }
        // Without it, no VM here gets a disk.
        if attached.as_ref().is_some_and(|a| a.is_finished()) {
            say("the VM driver's socket stopped");
            return ExitCode::FAILURE;
        }
        let ran = nl_driver_host::run(
            client.clone(),
            config.clone(),
            plugin.clone(),
            stopped.clone(),
        );
        match ran.await {
            Ok(()) => return ExitCode::SUCCESS,
            Err(e) => say(&format!("the host loop: {e:#}; starting it again")),
        }
        tokio::time::sleep(AGAIN).await;
    }
}

/// What copies may take, as the flags say.
fn room(args: &Args) -> Result<Room> {
    Ok(match &args.room {
        RoomFlag::Bytes(bytes) => Room::Given(*bytes),
        RoomFlag::Beside { own, other } => {
            let on =
                rustix::fs::statvfs(&args.root).with_context(|| args.root.display().to_string())?;
            Room::Shared {
                shared: nl_driver_host::room::Room::new(own.clone(), vec![other.clone()]),
                total: of_partition(on.f_blocks.saturating_mul(on.f_frsize)),
            }
        }
    })
}

/// This run's own id: the kernel's random UUID, new each time it starts.
fn owner() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/uuid")
        .map(|u| u.trim().replace('-', ""))
        .unwrap_or_else(|_| format!("{:x}", std::process::id()))
}

fn usage(why: &str) -> ExitCode {
    say(&format!("{why}\n{USAGE}"));
    ExitCode::from(2)
}

fn fail(what: &str, e: &dyn std::fmt::Display) -> ExitCode {
    say(&format!("{what}: {e}"));
    ExitCode::from(1)
}

/// A line for the init's log. Text from Felix may be in it, so what isn't
/// printable is escaped.
fn say(line: &str) {
    let mut out = String::from("nl-storage-replicated: ");
    for c in line.chars() {
        match c {
            '\n' | ' '..='~' => out.push(c),
            c => out.extend(c.escape_default()),
        }
    }
    out.push('\n');
    let _ = std::io::stderr().write_all(out.as_bytes());
}
