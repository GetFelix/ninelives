//! `nl-storage-local`, `ninelives:storage-local`'s service on a machine: its
//! driver runs the volumes vm-placement places here (through felixd-driver's
//! reconcile loop), and its attach socket hands their files to the VM
//! driver, both on one store in one process (storage-local.md).
//!
//! The flags and environment are [`nl_storage_local_driver::service`]'s. It
//! does not return while it works. Exit 2 is a usage error, 1 a failure the
//! init restarts it after.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use felix_client::Client;
use felixd_driver::desired::Place;
use nl_driver_host::felix::{Felix, Node};
use nl_driver_host::room::Room;
use nl_driver_host::{Config, SYSTEM, placement};
use nl_storage_local::attach::{Service, listen};
use nl_storage_local::tries::LOOK;
use nl_storage_local::{Beside, DEFAULT_IMAGE_LIMIT, Store};
use nl_storage_local_driver::backup::{self, BackupPlugin, Socket};
use nl_storage_local_driver::fetch::Fetcher;
use nl_storage_local_driver::passes;
use nl_storage_local_driver::plugin::{ImageVolumes, StoreVolumes, VolumePlugin, Volumes};
use nl_storage_local_driver::restore::Restorer;
use nl_storage_local_driver::service::{Args, USAGE, sizes};
use nl_storage_local_driver::source::{BackupStep, Links, Source};

/// How long after the host loop failed it starts again.
const AGAIN: Duration = Duration::from_secs(5);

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
    let total = match rustix::fs::statvfs(&args.root) {
        Ok(s) => s.f_blocks.saturating_mul(s.f_frsize),
        Err(e) => return fail(&args.root.display().to_string(), &e),
    };
    let (capacity, image_limit) =
        sizes(total, args.capacity, args.image_limit, DEFAULT_IMAGE_LIMIT);
    let store = match Store::open_with_images(&args.root, capacity, image_limit) {
        Ok(mut s) => {
            // What a crash kept of deletes: their room was given back already.
            match s.sweep() {
                Ok(0) => {}
                Ok(n) => say(&format!("removed {n} files that were deleted before")),
                Err(e) => say(&format!("removing what was deleted before: {e}")),
            }
            Arc::new(Mutex::new(s))
        }
        Err(e) => return fail("the store", &e),
    };
    // Said before anything here can fail for a while, since storage-replicated
    // promises nothing until it is. The images' limit is taken from the start.
    if let Some((own, other)) = args.shared.clone() {
        let room = Room::new(own, vec![other]);
        let beside = Beside::new(move |volumes| room.say(volumes.saturating_add(image_limit)));
        let mut store = store.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(e) = store.share(beside) {
            return fail("the partition's room", &e);
        }
    }
    say(&format!(
        "store at {}: {capacity} bytes for volumes, {image_limit} for images",
        args.root.display()
    ));
    let listener = match listen(&args.attach) {
        Ok(l) => l,
        Err(e) => return fail("the attach socket", &e),
    };
    let attach = Service::new(listener, args.vm_driver);
    let (missing_tx, mut missing_rx) = tokio::sync::mpsc::unbounded_channel::<(
        nl_vm_images::ImageId,
        nl_storage_local::VolumeId,
    )>();
    let shared = store.clone();
    let attached = std::thread::spawn(move || serve(attach, &shared, missing_tx));
    let shared = store.clone();
    std::thread::spawn(move || look(&shared));
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return fail("tokio", &e),
    };
    runtime.block_on(async {
        let client = connect(&felix).await;
        let volumes = StoreVolumes(store.clone());
        let Some(socket) = args.backup.clone() else {
            say("no --backup, so no image is fetched here");
            return run(args, node, felix, client, volumes, attached).await;
        };
        // What a backup's step asks of nl-links goes out over this connection.
        let felix_of_steps = Arc::new(passes::Felix {
            client: client.clone(),
            tenant: felix.tenant.clone(),
            namespace: SYSTEM.to_owned(),
            host: node.host.clone(),
            incarnation: node.incarnation.clone(),
        });
        let steps = || Socket {
            path: socket.clone(),
            felix: felix_of_steps.clone(),
        };
        // The backup steps the controller asks of this machine, beside the
        // volumes, on the same store.
        let plugin = Arc::new(BackupPlugin {
            store: store.clone(),
            steps: steps(),
            host: node.host.clone(),
            dir: backup::steps_dir(&args.state),
        });
        let config = Config {
            place: Place::View {
                controller: backup::PLUGIN.to_owned(),
                view: "desired".to_owned(),
            },
            // Each host loop keeps how far it has read its own controller's
            // list there: with the volumes' in the same place, a restart took
            // the one for the other, and whichever log was shorter stood still.
            state: backup::steps_dir(&args.state),
            ..config(&args, &node, &felix)
        };
        let backups = backups(client.clone(), config, plugin);
        let links = Links::new(client.clone(), felix.tenant.clone(), SYSTEM.to_owned());
        let source = Source {
            links,
            step: BackupStep {
                socket: socket.clone(),
            },
        };
        // On-demand image fetcher for shared read-only disks (`OpenImage` misses
        // such as `system/nl-runner` and container EROFS disks, app-runner.md).
        let on_demand = Arc::new(Fetcher::new(
            store.clone(),
            Source {
                links: Links::new(client.clone(), felix.tenant.clone(), SYSTEM.to_owned()),
                step: BackupStep {
                    socket: socket.clone(),
                },
            },
        ));
        tokio::spawn(async move {
            while let Some((image, namespace)) = missing_rx.recv().await {
                let fetcher = on_demand.clone();
                tokio::spawn(async move {
                    if let Err(e) = fetcher.fetch(&image, &namespace).await {
                        say(&format!("on-demand fetch {namespace}/{image}: {e}"));
                    }
                });
            }
        });
        let volumes = ImageVolumes {
            volumes,
            fetcher: Fetcher::new(store.clone(), source),
            restorer: Restorer::new(store, steps()),
        };
        // The backup loop never ends of itself; the volumes' says how the
        // program ends.
        tokio::select! {
            code = run(args, node, felix, client, volumes, attached) => code,
            () = backups => ExitCode::FAILURE,
        }
    })
}

/// The attach socket: waits without the store, then takes it only to answer
/// what is waiting, so the driver's steps never wait on an idle socket.
/// Returns when the socket fails.
fn serve(
    mut attach: Service,
    store: &Mutex<Store>,
    missing_tx: tokio::sync::mpsc::UnboundedSender<(
        nl_vm_images::ImageId,
        nl_storage_local::VolumeId,
    )>,
) {
    loop {
        match attach.wait(None) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(e) => {
                say(&format!("the attach socket: {e}"));
                return;
            }
        }
        let mut store = store.lock().unwrap_or_else(PoisonError::into_inner);
        let mut on_missing = |image: &nl_vm_images::ImageId,
                              namespace: &nl_storage_local::VolumeId| {
            let _ = missing_tx.send((*image, namespace.clone()));
        };
        if let Err(e) = attach.turn_with(&mut store, Some(Duration::ZERO), &mut on_missing) {
            say(&format!("the attach socket: {e}"));
            return;
        }
    }
}

/// Looks at the room while there is a copy made for a try, and ends those that
/// have to end (0035). A failed look is made again at the next.
fn look(store: &Mutex<Store>) {
    loop {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let looked = store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .look(now);
        match looked {
            Ok(verdict) if !verdict.end.is_empty() => {
                for (copy, why) in &verdict.end {
                    say(&format!("ended the copy {copy}: {why:?}"));
                }
                // More may have to go, and soon.
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            Ok(_) => {}
            Err(e) => say(&format!("looking at the copies: {e}")),
        }
        std::thread::sleep(LOOK);
    }
}

async fn connect(felix: &Felix) -> Arc<Client> {
    loop {
        match felix.connect().await {
            Ok(c) => return Arc::new(c),
            Err(e) => {
                say(&format!("{e:#}; trying again"));
                tokio::time::sleep(AGAIN).await;
            }
        }
    }
}

async fn run<V: Volumes + 'static>(
    args: Args,
    node: Node,
    felix: Felix,
    client: Arc<Client>,
    volumes: V,
    attached: std::thread::JoinHandle<()>,
) -> ExitCode {
    let plugin = Arc::new(VolumePlugin::new(volumes, node.host.clone()));
    let config = config(&args, &node, &felix);
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    loop {
        if attached.is_finished() {
            return ExitCode::FAILURE;
        }
        match nl_driver_host::run(
            client.clone(),
            config.clone(),
            plugin.clone(),
            stopped.clone(),
        )
        .await
        {
            Ok(()) => return ExitCode::SUCCESS,
            Err(e) => say(&format!("the host loop: {e:#}; starting it again")),
        }
        tokio::time::sleep(AGAIN).await;
    }
}

/// The host loop's settings for the volumes: vm-placement's view.
fn config(args: &Args, node: &Node, felix: &Felix) -> Config {
    Config {
        host: node.host.clone(),
        owner: owner(),
        incarnation: node.incarnation.clone(),
        tenant: felix.tenant.clone(),
        namespace: args.namespace.clone(),
        control: SYSTEM.to_owned(),
        place: placement(),
        timing: felixd_core::lease::LeaseTiming::default(),
        state: args.state.clone(),
    }
}

/// The backup steps' host loop, started again whenever it fails, for as long
/// as the program runs.
async fn backups(client: Arc<Client>, config: Config, plugin: Arc<BackupPlugin<Socket>>) {
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    loop {
        let ran = nl_driver_host::run(
            client.clone(),
            config.clone(),
            plugin.clone(),
            stopped.clone(),
        )
        .await;
        if let Err(e) = ran {
            say(&format!(
                "the backup steps' host loop: {e:#}; starting it again"
            ));
        }
        tokio::time::sleep(AGAIN).await;
    }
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
    let mut out = String::from("nl-storage-local: ");
    for c in line.chars() {
        match c {
            '\n' | ' '..='~' => out.push(c),
            c => out.extend(c.escape_default()),
        }
    }
    out.push('\n');
    let _ = std::io::stderr().write_all(out.as_bytes());
}
