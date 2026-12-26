//! `nl-apps` (docs/components/apps.md). See the library.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use felixd_service::serve;
use ninelives_reader::conn::Conn;
use ninelives_reader::felix::Felix;
use ninelives_start::writes::Submitter;
use nl_apps_service::config::{Config, USAGE};
use nl_apps_service::service::{Connect, Open, Service};
use tokio::net::UnixListener;
use tokio::runtime::Handle;

/// Connects as this machine's service.
struct Cluster {
    felix: Conn,
    machines: String,
}

impl Connect for Cluster {
    type Log = Felix;
    type Intake = Submitter;

    async fn connect(&self) -> Result<Open<Felix, Submitter>, String> {
        let opened = ninelives_start::connect(&self.felix).await;
        let (log, intake) = opened.map_err(|why| format!("{why:#}"))?;
        let machines = log.beside(&self.machines);
        Ok(Open {
            log,
            machines,
            intake,
        })
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() -> ExitCode {
    let config = Config::from(std::env::args().skip(1), |key| std::env::var(key).ok());
    let config = match config {
        Ok(config) => config,
        Err(why) => {
            say(&format!("{why}\n\n{USAGE}"));
            return ExitCode::from(2);
        }
    };
    let listener = match listen(&config.socket) {
        Ok(listener) => listener,
        Err(why) => {
            say(&format!("{}: {why}", config.socket.display()));
            return ExitCode::FAILURE;
        }
    };
    let Conn {
        tenant, namespace, ..
    } = config.felix.clone();
    let service = Service::new(
        &tenant,
        &namespace,
        Cluster {
            felix: config.felix,
            machines: config.machines,
        },
        Handle::current(),
    );
    let ended = serve(listener, config.agent, Arc::new(service)).await;
    say(&format!("it stopped answering: {ended:?}"));
    ExitCode::FAILURE
}

/// The socket, in the place of one that an earlier run left. Anybody may connect
/// where the directory lets them, and only the agent's user is answered.
fn listen(path: &Path) -> std::io::Result<UnixListener> {
    match std::fs::remove_file(path) {
        Err(why) if why.kind() != std::io::ErrorKind::NotFound => return Err(why),
        _ => {}
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// A line for the init's log. Text from Felix may be in it, so what isn't
/// printable is escaped.
fn say(line: &str) {
    let mut out = String::from("nl-apps: ");
    for c in line.chars() {
        match c {
            '\n' | ' '..='~' => out.push(c),
            c => out.extend(c.escape_default()),
        }
    }
    out.push('\n');
    let _ = std::io::stderr().write_all(out.as_bytes());
}
