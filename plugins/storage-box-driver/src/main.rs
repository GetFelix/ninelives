//! `nl-storage-box`, `ninelives:storage-box`'s service on a machine: its
//! driver sees to the volumes that vm-placement puts on a storage box and
//! names this machine for, through felixd-driver's reconcile loop, and its
//! attach socket offers them to their VMs (storage-box.md).
//!
//! The flags and environment are [`nl_storage_box_driver::service`]'s. It does
//! not return while it works. Exit 2 is a usage error, 1 a failure the init
//! restarts it after.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use nl_credentials::target::Service;
use nl_driver_host::felix::{Felix, Node};
use nl_driver_host::{Config, Reasons, SYSTEM, placement};
use nl_machine_felix::credentials::Asks;
use nl_storage_box_driver::book::Book;
use nl_storage_box_driver::boxes::{Network, NoPasswords, Passwords};
use nl_storage_box_driver::disks::{Disks, listen, serve};
use nl_storage_box_driver::plugin::BoxPlugin;
use nl_storage_box_driver::service::{Args, USAGE};
use nl_storage_box_driver::stored::Stored;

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
    // Steps wait on boxes for up to half a minute each, on threads of their own.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return fail("tokio", &e),
    };
    let passwords: Arc<dyn Passwords> = match asks(&args, &node, env) {
        Ok(None) => Arc::new(NoPasswords),
        Ok(Some((felix, asks))) => {
            let _on = runtime.enter();
            Arc::new(Stored::follow(felix, asks))
        }
        Err(why) => return usage(&why),
    };
    let boxes = Arc::new(Network {
        host: node.host.clone(),
        passwords,
    });
    let book = Arc::new(Book::default());
    let disks = Arc::new(Disks::new(
        node.host.clone(),
        book.clone(),
        boxes.clone(),
        args.disks.clone(),
    ));
    let listener = match listen(&args.attach) {
        Ok(l) => l,
        Err(e) => return fail("the attach socket", &e),
    };
    let (uid, asked) = (args.vm_driver, disks.clone());
    let attached = std::thread::spawn(move || {
        let e = serve(&listener, uid, &asked);
        say(&format!("the attach socket: {e}"));
    });
    let plugin = Arc::new(BoxPlugin {
        disks,
        book,
        boxes,
        host: node.host.clone(),
        reasons: Reasons::default(),
    });
    runtime.block_on(run(args, node, felix, plugin, attached))
}

/// Whom to ask for the boxes' passwords, and how they are reached.
fn asks(
    args: &Args,
    node: &Node,
    env: impl Fn(&str) -> Option<String>,
) -> Result<Option<(nl_machine_felix::Felix, Asks)>, String> {
    let Some(trust) = &args.trust else {
        return Ok(None);
    };
    let felix = nl_machine_felix::Felix::from(env)?;
    // An ask is signed with the certificate.
    if felix.identity.is_none() {
        return Err("--trust needs FELIX_CLIENT_CERT_FILE".to_owned());
    }
    let asks = Asks {
        node: node.host.clone(),
        incarnation: node.incarnation.clone(),
        service: Service::Storage,
        root: trust.join("credentials.pem"),
    };
    Ok(Some((felix, asks)))
}

async fn run(
    args: Args,
    node: Node,
    felix: Felix,
    plugin: Arc<BoxPlugin<Network<Arc<dyn Passwords>>>>,
    attached: std::thread::JoinHandle<()>,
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
    let config = Config {
        host: node.host,
        owner: owner(),
        incarnation: node.incarnation,
        tenant: felix.tenant.clone(),
        namespace: args.namespace.clone(),
        control: SYSTEM.to_owned(),
        place: placement(),
        timing: felixd_core::lease::LeaseTiming::default(),
        state: args.state.clone(),
    };
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    loop {
        // Without it, no VM here gets a disk.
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
    let mut out = String::from("nl-storage-box: ");
    for c in line.chars() {
        match c {
            '\n' | ' '..='~' => out.push(c),
            c => out.extend(c.escape_default()),
        }
    }
    out.push('\n');
    let _ = std::io::stderr().write_all(out.as_bytes());
}
