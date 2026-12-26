//! `nl-vm-console`, the VM console proxy (vm-console.md, #332): carries the
//! serial consoles and screens of the VMs this machine's driver runs between
//! QEMU and the people Felix lets publish on each VM's `in` stream. It
//! listens on nothing.
//!
//! The flags and environment are [`nl_vm_console::program`]'s. Consoles are
//! off unless the cluster's setting turns them on; off, it serves nothing
//! and never returns. It does not return while it works. Exit 2 is a usage error, 1 a failure the init
//! restarts it after; the next start closes the sessions this one left open.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nl_vm_console::felix::{FelixBus, connect};
use nl_vm_console::program::{self, Args, SWITCH, Settings, Start, USAGE};
use nl_vm_console::service::{Driver, POLL};

/// How long after a failed connection it tries again.
const AGAIN: Duration = Duration::from_secs(5);

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match Args::parse(&argv) {
        Ok(a) => a,
        Err(why) => return usage(&why),
    };
    let settings = match Start::from_env(|k| std::env::var(k).ok()) {
        Ok(Start::On(s)) => s,
        Ok(Start::Off) => return off(),
        Err(why) => return usage(&why),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            say(&format!("tokio: {e}"));
            return ExitCode::from(1);
        }
    };
    runtime.block_on(run(args, settings))
}

async fn run(args: Args, settings: Settings) -> ExitCode {
    let client = loop {
        match connect(&settings).await {
            Ok(c) => break Arc::new(c),
            Err(e) => {
                say(&format!("{e:#}; trying again"));
                tokio::time::sleep(AGAIN).await;
            }
        }
    };
    let bus = Arc::new(FelixBus {
        client,
        tenant: settings.tenant.clone(),
        namespace: args.namespace.clone(),
    });
    let consoles = Arc::new(Driver(args.socket.clone()));
    program::serve(
        bus,
        consoles,
        &settings.machine,
        Box::new(now_ms),
        POLL,
        say,
    )
    .await;
    say("the service stopped");
    ExitCode::from(1)
}

/// Consoles are off in this cluster: say so once and stay up serving
/// nothing, with no connection to Felix and none to the driver, so the init
/// does not restart it over and over.
fn off() -> ExitCode {
    say(&format!(
        "VM consoles are off in this cluster ({SWITCH} is not on); serving none"
    ));
    loop {
        std::thread::park();
    }
}

/// Milliseconds since the epoch, by this machine's clock.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn usage(why: &str) -> ExitCode {
    say(&format!("{why}\n{USAGE}"));
    ExitCode::from(2)
}

fn say(line: &str) {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "nl-vm-console: {line}");
}
