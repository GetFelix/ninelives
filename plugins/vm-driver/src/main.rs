//! `nl-vm-driver`, `ninelives:vm-qemu`'s driver service: runs the VMs
//! vm-placement places on this machine, in slots of its child pool (0017),
//! with their volumes from storage-local's attach socket and their taps
//! from net-bridge's, and answers the console and app sockets.
//!
//! The flags and environment are [`nl_vm_driver::service`]'s. It does not
//! return while it works. Exit 2 is a usage error, 1 a failure the init
//! restarts it after: VMs already running stay in their slots, and the next
//! run adopts them.
//!
//! `SIGTERM` comes from the init only when the machine shuts down: the
//! driver stops its host loop, gives every guest the power button and
//! exits 0 once no QEMU runs. One that is still running at the service's
//! `stop_timeout_s` goes with the init's kill of the slots (0017).

#![deny(unsafe_code)]

use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use nl_driver_host::felix::{Felix, Node};
use nl_driver_host::{Config, SYSTEM, placement};
use nl_vm_console::driver::{APP_SOCKET, SOCKET as CONSOLE_SOCKET, listen, serve_one};
use nl_vm_driver::machine::Machine;
use nl_vm_driver::plugin::VmPlugin;
use nl_vm_driver::pool::Pool;
use nl_vm_driver::qemu::{AppHost, PoolLauncher, QemuHost, TEND};
use nl_vm_driver::service::{self, Args, USAGE};
use nl_vm_driver::taps::NetBridge;
use nl_vm_driver::volumes::{SERVED, StorageLocal};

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
    let machine = match Node::from_env(env) {
        Ok(m) => m,
        Err(why) => return usage(&why),
    };
    let felix = match Felix::from_env(env) {
        Ok(f) => f,
        Err(why) => return usage(&why),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return fail("tokio", &e),
    };
    runtime.block_on(run(args, machine, felix))
}

async fn run(args: Args, machine: Node, felix: Felix) -> ExitCode {
    let has = match what_vms_have(&args) {
        Ok(m) => m,
        Err(why) => return fail("the machine", &why),
    };
    if let Err(e) = std::fs::create_dir_all(&args.run) {
        return fail(&args.run.display().to_string(), &e);
    }
    // The pool socket the init passes as stdin (0017).
    let socket = match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(s) => s,
        Err(e) => return fail("the pool socket (stdin)", &e),
    };
    let (pool, _pool_task) = match Pool::spawn(socket, args.slots) {
        Ok(p) => p,
        Err(e) => return fail("the pool socket (stdin)", &e),
    };
    let launcher = PoolLauncher {
        pool,
        children: args.children.clone(),
        slots: args.slots,
    };
    let volumes = StorageLocal::with_template(&args.storage, &args.vars_template);
    let volumes = match volumes.keeping(args.run.join(SERVED)) {
        Ok(v) => v,
        Err(e) => return fail("the disks an earlier driver left open", &format!("{e:#}")),
    };
    let taps = NetBridge::new(&args.taps);
    // Nothing is started before the driver knows what an earlier one left
    // running (#474).
    let (host, adopted) = match QemuHost::open(launcher, volumes, taps, args.run.clone()).await {
        Ok(h) => h,
        Err(e) => return fail("adopting what an earlier driver left", &format!("{e:#}")),
    };
    let io_limit = match args.io.resolve() {
        service::ResolvedIo::Enabled(limit) => {
            say(&format!("per-VM io.max: {}", limit.to_line()));
            Some(limit)
        }
        service::ResolvedIo::Disabled => {
            say("per-VM io.max: disabled");
            None
        }
        service::ResolvedIo::Unavailable(why) => {
            say(&format!(
                "per-VM io.max unavailable ({why}); continuing without io.max"
            ));
            None
        }
    };
    let migrate_creds = felix.identity.as_ref().map(|(cert, key)| {
        nl_vm_driver::migrate_transport::CredentialSource::Files {
            cert: cert.clone(),
            key: key.clone(),
            ca: felix.ca_file.clone(),
        }
    });
    let host = host
        .with_io_limit(io_limit)
        .with_migrate_creds(migrate_creds.clone());
    let mut _migrate_listener = None;
    let advertised_migrate = if let (Some(bind_addr), Some(creds)) =
        (args.migrate_listen, migrate_creds)
    {
        match nl_vm_driver::migrate_transport::MigrationListener::spawn(
            bind_addr,
            creds,
            host.incoming_registry(),
        ) {
            Ok(listener) => {
                let bound = listener.local_addr();
                let advertised = if bound.ip().is_unspecified() {
                    match felix.own_address().await {
                        Ok(ip) => Some(std::net::SocketAddr::new(ip, bound.port())),
                        Err(e) => {
                            say(&format!(
                                "live migration listener on {bound}: own address unknown ({e:#})"
                            ));
                            None
                        }
                    }
                } else {
                    Some(bound)
                };
                say(&format!(
                    "live migration mTLS listener on {bound}{}",
                    advertised
                        .map(|a| format!(" (advertised as {a})"))
                        .unwrap_or_default()
                ));
                _migrate_listener = Some(listener);
                advertised
            }
            Err(e) => {
                say(&format!("live migration listener on {bind_addr}: {e:#}"));
                None
            }
        }
    } else {
        None
    };
    let has = has.with_migrate_addr(advertised_migrate);
    say(&format!("adopted {} VMs", adopted.len()));
    let plugin = Arc::new(VmPlugin::new(host, has));
    if let Some(uid) = args.console_proxy {
        serve(
            &plugin,
            &args.run.join(socket_name(CONSOLE_SOCKET)),
            uid,
            false,
        );
    }
    if let Some(uid) = args.app_peer {
        serve(&plugin, &args.run.join(socket_name(APP_SOCKET)), uid, true);
    }
    tend(&plugin);
    if let Some(addr) = args.metrics {
        let figures = plugin.clone();
        tokio::spawn(async move {
            let net = nl_vm_driver::metrics::sys_net();
            let read = move || {
                let (figures, net) = (figures.clone(), net.clone());
                async move { figures.host.figures(&net).await }
            };
            if let Err(e) = nl_vm_driver::metrics::serve(addr, read).await {
                // VMs go on without their figures; the port's absence is
                // what nl-figures reports.
                say(&format!("metrics port {addr}: {e}"));
            }
        });
    }
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(t) => t,
        Err(e) => return fail("SIGTERM", &e),
    };
    // On this thread, as the host loop's future holds what may not move
    // to another.
    let host_loop = host_loop(args, machine, felix, plugin.clone(), stopped);
    tokio::pin!(host_loop);
    tokio::select! {
        code = &mut host_loop => return code,
        _ = term.recv() => {}
    }
    // First the switch that keeps anything from starting, then the loop,
    // which lets each VM's loop go and acts on none.
    let asked = plugin.host.shut_down().await;
    let _ = stop.send(true);
    say(&format!(
        "shutting down: the power button for {} VMs",
        asked.len()
    ));
    let mut loop_ended = false;
    loop {
        if plugin.host.left().await.is_empty() {
            if !loop_ended {
                let _ = tokio::time::timeout(LOOP_WAIT, &mut host_loop).await;
            }
            say("every VM is off");
            return ExitCode::SUCCESS;
        }
        tokio::select! {
            _ = &mut host_loop, if !loop_ended => loop_ended = true,
            () = tokio::time::sleep(LOOK) => {}
        }
    }
}

/// How long a shutdown waits for the host loop to let its claims go, once
/// every VM is off.
const LOOP_WAIT: Duration = Duration::from_secs(5);

/// How often a shutdown looks whether the guests are off.
const LOOK: Duration = Duration::from_millis(500);

/// Connects to Felix and runs the host loop until `stopped`.
async fn host_loop(
    args: Args,
    machine: Node,
    felix: Felix,
    plugin: Arc<VmPlugin<Host>>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
) -> ExitCode {
    let client = loop {
        match felix.connect().await {
            Ok(c) => break Arc::new(c),
            Err(e) => {
                say(&format!("{e:#}; trying again"));
                if again_unless_stopped(&mut stopped).await {
                    return ExitCode::SUCCESS;
                }
            }
        }
    };
    let config = Config {
        host: machine.host,
        owner: owner(),
        incarnation: machine.incarnation,
        tenant: felix.tenant.clone(),
        namespace: args.namespace.clone(),
        control: SYSTEM.to_owned(),
        place: placement(),
        timing: felixd_core::lease::LeaseTiming::default(),
        state: args.state.clone(),
    };
    loop {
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
        if again_unless_stopped(&mut stopped).await {
            return ExitCode::SUCCESS;
        }
    }
}

/// Waits [`AGAIN`], and says whether `stopped` was set meanwhile.
async fn again_unless_stopped(stopped: &mut tokio::sync::watch::Receiver<bool>) -> bool {
    if *stopped.borrow_and_update() {
        return true;
    }
    tokio::select! {
        () = tokio::time::sleep(AGAIN) => *stopped.borrow(),
        _ = stopped.changed() => true,
    }
}

/// The console or app socket's name, under the driver's run directory.
fn socket_name(path: &str) -> &str {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
}

type Host = QemuHost<PoolLauncher, StorageLocal, NetBridge>;

/// Serves the console socket (`app` false) or the app socket on a thread of
/// its own, for `uid` alone: each answer may wait on QMP.
fn serve(plugin: &Arc<VmPlugin<Host>>, path: &Path, uid: u32, app: bool) {
    let listener = match listen(path) {
        Ok(l) => l,
        Err(e) => {
            say(&format!("{}: {e}; not served", path.display()));
            return;
        }
    };
    let plugin = plugin.clone();
    let name = path.display().to_string();
    std::thread::spawn(move || {
        loop {
            let served = if app {
                serve_one(&listener, uid, &AppHost(&plugin.host))
            } else {
                serve_one(&listener, uid, &plugin.host)
            };
            if let Err(e) = served {
                say(&format!("{name}: {e}"));
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    });
}

/// Looks every second whether a copy's VMs have to stand still for want of room.
fn tend(plugin: &Arc<VmPlugin<Host>>) {
    let plugin = plugin.clone();
    tokio::spawn(async move {
        let mut failed = false;
        loop {
            let looked = plugin.host.tend().await;
            // Once for each time that storage-local goes silent.
            if let (Err(e), false) = (&looked, failed) {
                say(&format!("whether copies have room: {e:#}"));
            }
            failed = looked.is_err();
            tokio::time::sleep(TEND).await;
        }
    });
}

/// What VMs may have of this machine: its online processors and memory, no
/// more than the pool's group may use, less what the image keeps.
fn what_vms_have(args: &Args) -> Result<Machine, String> {
    let read = |p: &Path| std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
    let processors = service::online(&read(Path::new("/sys/devices/system/cpu/online"))?)?;
    let meminfo = read(Path::new("/proc/meminfo"))?;
    // A VM can ask for a processor as it does for any other label.
    let mut labels = args.labels.clone();
    labels.insert(nl_vm_qemu::Board::HERE.processor().to_owned());
    let ceiling = service::memory_max(&read(&args.children.join("memory.max"))?)?;
    Machine::new(processors, &meminfo, ceiling, args.keep, labels)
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
    let mut out = String::from("nl-vm-driver: ");
    for c in line.chars() {
        match c {
            '\n' | ' '..='~' => out.push(c),
            c => out.extend(c.escape_default()),
        }
    }
    out.push('\n');
    let _ = std::io::stderr().write_all(out.as_bytes());
}
