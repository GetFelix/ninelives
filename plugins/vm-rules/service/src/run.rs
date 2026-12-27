//! The two commands.

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use felix_client::{AckMode, Client};
use felixd_driver::desired::{self, Place, Tracker, Watch};
use felixd_driver::observed::{Event, Observed, events};
use nl_driver_host::felix::Felix;
use nl_guest_dhcp::source::host_key as placed_key;
use nl_vm_rules::bpf::{FROM_GUEST, Loaded, PORTS, Ports, TO_GUEST};
use nl_vm_rules_service::read::{Read, Reader, Vm};
use nl_vm_rules_service::{cards, keep, record};
use serde_json::json;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::sleep;

use super::say;

const USAGE: &str = "usage: nl-vm-rules load --dir PATH\n\
    usage: nl-vm-rules serve --dir PATH\n\
    `serve` has from the environment: FELIXD_NODE_ID, the machine's name, and \
    FELIX_BROKERS, FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE and \
    FELIX_CA_FILE (FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE together, if given).";

/// The namespace of NineLives' own programs, where both views are (0019).
const SYSTEM: &str = "system";
/// How often everything is read again with nothing waiting, and while
/// something is.
const AGAIN: Duration = Duration::from_secs(15);
const SOON: Duration = Duration::from_secs(1);
const RETRY: Duration = Duration::from_secs(5);

pub(crate) fn main(args: &[String]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (command, dir) = match args.as_slice() {
        [command @ ("load" | "serve"), "--dir", dir] if dir.starts_with('/') => {
            (*command, PathBuf::from(dir))
        }
        _ => {
            say(USAGE);
            return ExitCode::from(2);
        }
    };
    let done = match command {
        "load" => load(&dir).map_err(|e| format!("{}: {e}", dir.display())),
        _ => serve(&dir),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            say(&why);
            ExitCode::FAILURE
        }
    }
}

/// Loads the program and gives it and its maps their names, each in place of
/// one that an earlier try left. The directory's own bits say that what is
/// made in it is its group's, which net-bridge is in: that may open the
/// program, and not the maps.
fn load(dir: &Path) -> io::Result<()> {
    let loaded = Loaded::load()?;
    for old in fs::read_dir(dir)? {
        fs::remove_file(old?.path())?;
    }
    loaded.pin(dir)?;
    for program in [FROM_GUEST, TO_GUEST] {
        fs::set_permissions(dir.join(program), Permissions::from_mode(0o440))?;
    }
    Ok(())
}

fn serve(dir: &Path) -> Result<(), String> {
    let felix = Felix::from_env(|k| std::env::var(k).ok()).map_err(|e| format!("{e}\n{USAGE}"))?;
    let host = std::env::var("FELIXD_NODE_ID").unwrap_or_default();
    if host.is_empty() {
        return Err(format!("FELIXD_NODE_ID is not set\n{USAGE}"));
    }
    let map = Ports::open(&dir.join(PORTS)).map_err(|e| format!("the map of ports: {e}"))?;
    let watch = cards::Watch::open().map_err(|e| format!("watching ports: {e}"))?;
    let (tell, told) = unbounded_channel();
    std::thread::spawn(move || {
        loop {
            let next = watch.next();
            let failed = next.is_err();
            if tell.send(next).is_err() || failed {
                return;
            }
        }
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio: {e}"))?;
    runtime.block_on(keep(felix, host, map, told))
}

/// Keeps the map at what the views say, for good: read again when this
/// machine's list or one of its VMs' rules change and every [`AGAIN`], and
/// written when a port comes, too.
async fn keep(
    felix: Felix,
    host: String,
    map: Ports,
    mut port: UnboundedReceiver<io::Result<()>>,
) -> Result<(), String> {
    let client = loop {
        match felix.connect().await {
            Ok(client) => break Arc::new(client),
            Err(e) => {
                say(&format!("{e:#}; trying again"));
                sleep(RETRY).await;
            }
        }
    };
    let view = |controller: &str, view: &str| desired::Felix {
        client: client.clone(),
        tenant: felix.tenant.clone(),
        namespace: SYSTEM.to_owned(),
        place: Place::View {
            controller: controller.to_owned(),
            view: view.to_owned(),
        },
    };
    let (tell, mut changed) = unbounded_channel();
    for key in [placed_key(&host), record::host_key(&host)] {
        tokio::spawn(follow(view("vm-placement", "desired"), key, tell.clone()));
    }
    let mut reader = Reader::new(
        host.clone(),
        view("vm-placement", "desired"),
        view("ipam", "out"),
    );
    let mut last = Read::default();
    let mut told: BTreeMap<String, u64> = BTreeMap::new();
    loop {
        let wait = match reader.read().await {
            Ok(read) => {
                for why in read.left_out.iter().filter(|w| !last.left_out.contains(w)) {
                    say(why);
                }
                last = read;
                if last.waiting { SOON } else { AGAIN }
            }
            Err(e) => {
                say(&format!("reading the rules: {e:#}"));
                RETRY
            }
        };
        let Some(held) = settle(&map, &last.vms) else {
            sleep(SOON).await;
            continue;
        };
        for (vm, of) in held.iter().filter_map(|vm| Some((vm, last.vms.get(vm)?))) {
            if told.get(vm) == Some(&of.at) {
                continue;
            }
            match say_held(&client, &felix.tenant, &host, vm, of).await {
                Ok(()) => {
                    told.insert(vm.clone(), of.at);
                }
                Err(e) => say(&format!("saying what {vm} is held to: {e:#}")),
            }
        }
        told.retain(|vm, _| last.vms.contains_key(vm));
        tokio::select! {
            () = sleep(wait) => {}
            Some(()) = changed.recv() => while changed.try_recv().is_ok() {},
            next = port.recv() => {
                next.unwrap_or_else(|| Err(io::Error::other("ended")))
                    .map_err(|e| format!("watching ports: {e}"))?;
                while port.try_recv().is_ok() {}
                // Its rules are most often read already, and its guest waits.
                settle(&map, &last.vms);
            }
        }
    }
}

/// Writes the map; the VMs that are held to `vms`, unless it couldn't.
fn settle(map: &Ports, vms: &BTreeMap<String, Vm>) -> Option<Vec<String>> {
    let ports = cards::ports();
    match ports.and_then(|ports| keep::settle(map, &ports, vms)) {
        Ok(held) => Some(held),
        Err(e) => {
            say(&format!("writing the rules: {e}"));
            None
        }
    }
}

/// Says that every card of `vm` has a port here that is held to its rules, as
/// a driver says what it did (felixd's observed.rs). Nobody else writes about
/// a VM's rules on this machine, so there is no claim, and the epoch is 0.
async fn say_held(
    client: &Client,
    tenant: &str,
    host: &str,
    vm: &str,
    of: &Vm,
) -> anyhow::Result<()> {
    let rules = of.cards.iter().map(|(_, entry)| record::count(entry));
    let event = Event {
        resource: record::vm_key(vm),
        observed: Observed {
            status: json!({"rules": rules.collect::<Vec<_>>()}),
            acted_on: of.at,
            epoch: 0,
            host: host.to_owned(),
        },
    };
    let (stream, key) = (events("vm-rules"), Bytes::from(event.resource.clone()));
    client
        .publish_keyed(
            tenant,
            SYSTEM,
            &stream,
            event.encode(),
            key,
            AckMode::PerMessage,
        )
        .await?;
    Ok(())
}

/// Tells of each change of one key, for as long as somebody listens. What it
/// says is read by the reader, with everything else.
async fn follow(view: desired::Felix, key: String, tell: UnboundedSender<()>) {
    let mut watch = loop {
        match Watch::open(view.clone(), Tracker::new(&key)).await {
            Ok(watch) => break watch,
            Err(e) => say(&format!("watching {key}: {e:#}")),
        }
        sleep(RETRY).await;
    };
    loop {
        match watch.next().await {
            Ok(_) if tell.send(()).is_err() => return,
            Ok(_) => {}
            Err(e) => {
                say(&format!("watching {key}: {e:#}"));
                sleep(RETRY).await;
            }
        }
    }
}
