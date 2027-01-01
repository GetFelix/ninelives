//! `nl-guest-dhcp`, NineLives' guest DHCP responder (guest-network.md,
//! guest-leases.md): it reads the leases of the VMs on this machine from
//! Felix and answers their guests' DHCP and ARP on each VLAN's responder
//! tap, which `nl-net-bridge` hands it.
//!
//! ```text
//! nl-guest-dhcp --lease-seconds N [--taps PATH]
//! ```
//!
//! `--lease-seconds` is the image's `guest.lease_s`, the same number init's
//! firewall has and ipam's setting `lease-seconds`. From the environment:
//! `FELIXD_NODE_ID`, the machine's name as vm-placement places on it, and
//! Felix's settings as `nl_driver_host::felix` reads them, with the
//! responder's own token.
//!
//! It does not return while it works. Exit 2 is a usage error, 1 a failure
//! the init restarts it after.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod run {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use felixd_driver::desired::{self, Place, Tracker, Watch};
    use nl_driver_host::felix::{Client, Felix};
    use nl_guest_dhcp::leases::Wanted;
    use nl_guest_dhcp::links::LinkWatch;
    use nl_guest_dhcp::probe::{self, PROBE_EVERY, ProbeReport};
    use nl_guest_dhcp::service::{Service, TAPS_SOCKET, responder_tap};
    use nl_guest_dhcp::source::{Reader, host_key};
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

    use super::say;

    pub(crate) const USAGE: &str = "usage: nl-guest-dhcp --lease-seconds N [--taps PATH]\n\
        From the environment: FELIXD_NODE_ID, the machine's name, and FELIX_BROKERS, \
        FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE and FELIX_CA_FILE \
        (FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE together, if given).";

    /// The namespace of NineLives' own programs, where both views are (0019).
    const SYSTEM: &str = "system";
    /// How often everything is read again with nothing waiting, and while a
    /// lease or network is still being decided.
    const AGAIN: Duration = Duration::from_secs(15);
    const SOON: Duration = Duration::from_secs(2);
    /// How long the DHCP side waits in one turn, and before it asks
    /// net-bridge again for a tap it couldn't get.
    const TURN: Duration = Duration::from_secs(1);
    const RETRY: Duration = Duration::from_secs(5);

    pub(crate) struct Args {
        lease_secs: u32,
        taps: PathBuf,
    }

    pub(crate) fn args(argv: &[String]) -> Result<Args, String> {
        let mut lease_secs = None;
        let mut taps = None;
        let mut it = argv.iter();
        while let Some(flag) = it.next() {
            let value = it.next().ok_or(format!("{flag} needs a value"))?;
            match flag.as_str() {
                "--lease-seconds" if lease_secs.is_none() => {
                    lease_secs = Some(
                        value
                            .parse::<u32>()
                            .ok()
                            .filter(|s| (60..=86_400).contains(s))
                            .ok_or(format!("--lease-seconds {value}: 60 to 86400"))?,
                    );
                }
                "--taps" if taps.is_none() => {
                    let p = PathBuf::from(value);
                    if !p.is_absolute() {
                        return Err(format!("--taps {value}: an absolute path"));
                    }
                    taps = Some(p);
                }
                _ => return Err(format!("{flag}: not a flag, or given twice")),
            }
        }
        Ok(Args {
            lease_secs: lease_secs.ok_or("--lease-seconds is needed")?,
            taps: taps.unwrap_or_else(|| PathBuf::from(TAPS_SOCKET)),
        })
    }

    pub(crate) fn main(args: Args) -> ExitCode {
        let felix = match Felix::from_env(|k| std::env::var(k).ok()) {
            Ok(f) => f,
            Err(why) => {
                say(&format!("{why}\n{USAGE}"));
                return ExitCode::from(2);
            }
        };
        let Some(host) = std::env::var("FELIXD_NODE_ID")
            .ok()
            .filter(|h| !h.is_empty())
        else {
            say(&format!("FELIXD_NODE_ID is not set\n{USAGE}"));
            return ExitCode::from(2);
        };
        let (tx, rx) = channel();
        let (probe_tx, probe_rx) = unbounded_channel();
        let serve_host = host.clone();
        let dhcp = std::thread::spawn(move || {
            serve(&args.taps, args.lease_secs, serve_host, &rx, probe_tx)
        });
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                say(&format!("tokio: {e}"));
                return ExitCode::FAILURE;
            }
        };
        runtime.block_on(read(felix, host, tx, probe_rx, &dhcp));
        ExitCode::FAILURE
    }

    /// Reads what to serve, again after the host's entry changes and every
    /// [`AGAIN`] (or [`SOON`] while something is waited for), and hands each
    /// new set to the DHCP side. Also publishes VLAN reachability probe
    /// reports from the DHCP side to [`probe::STREAM`]. Ends only when the
    /// DHCP side has.
    async fn read(
        felix: Felix,
        host: String,
        tx: Sender<Wanted>,
        mut probe_rx: UnboundedReceiver<ProbeReport>,
        dhcp: &std::thread::JoinHandle<()>,
    ) {
        let client = loop {
            match felix.connect().await {
                Ok(c) => break Arc::new(c),
                Err(e) => {
                    say(&format!("{e:#}; trying again"));
                    tokio::time::sleep(RETRY).await;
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
        let mut reader = Reader::new(
            host.clone(),
            view("vm-placement", "desired"),
            view("ipam", "out"),
        );
        let mut watch: Option<Watch> = None;
        let mut last: Option<Wanted> = None;
        let mut probe_err: Option<String> = None;
        loop {
            if dhcp.is_finished() {
                return;
            }
            drain_probes(&felix, &client, &mut probe_rx, &mut probe_err).await;
            let wait = match reader.read().await {
                Ok(read) => {
                    if last.as_ref() != Some(&read.wanted) {
                        let before = last.as_ref().map(|w| w.left_out.as_slice()).unwrap_or(&[]);
                        for why in read.wanted.left_out.iter().filter(|w| !before.contains(w)) {
                            say(&format!("left out: {why}"));
                        }
                        if tx.send(read.wanted.clone()).is_err() {
                            return;
                        }
                        last = Some(read.wanted);
                    }
                    if read.waiting { SOON } else { AGAIN }
                }
                Err(e) => {
                    say(&format!("reading the leases: {e:#}"));
                    RETRY
                }
            };
            if watch.is_none() {
                match Watch::open(
                    view("vm-placement", "desired"),
                    Tracker::new(&host_key(&host)),
                )
                .await
                {
                    Ok(w) => watch = Some(w),
                    Err(e) => say(&format!("watching the host's entry: {e:#}")),
                }
            }
            let sleep = tokio::time::sleep(wait);
            tokio::pin!(sleep);
            loop {
                match watch.as_mut() {
                    Some(w) => {
                        tokio::select! {
                            changed = w.next() => {
                                if let Err(e) = changed {
                                    say(&format!("watching the host's entry: {e:#}"));
                                    tokio::time::sleep(RETRY).await;
                                }
                                break;
                            }
                            report = probe_rx.recv() => {
                                let Some(report) = report else {
                                    return;
                                };
                                publish_latest(&felix, &client, report, &mut probe_rx, &mut probe_err).await;
                            }
                            () = &mut sleep => break,
                        }
                    }
                    None => {
                        tokio::select! {
                            report = probe_rx.recv() => {
                                let Some(report) = report else {
                                    return;
                                };
                                publish_latest(&felix, &client, report, &mut probe_rx, &mut probe_err).await;
                            }
                            () = &mut sleep => break,
                        }
                    }
                }
            }
        }
    }

    async fn drain_probes(
        felix: &Felix,
        client: &Client,
        probe_rx: &mut UnboundedReceiver<ProbeReport>,
        last_err: &mut Option<String>,
    ) {
        let mut latest = None;
        while let Ok(report) = probe_rx.try_recv() {
            latest = Some(report);
        }
        if let Some(report) = latest {
            publish_report(felix, client, &report, last_err).await;
        }
    }

    async fn publish_latest(
        felix: &Felix,
        client: &Client,
        first: ProbeReport,
        probe_rx: &mut UnboundedReceiver<ProbeReport>,
        last_err: &mut Option<String>,
    ) {
        let mut latest = first;
        while let Ok(next) = probe_rx.try_recv() {
            latest = next;
        }
        publish_report(felix, client, &latest, last_err).await;
    }

    async fn publish_report(
        felix: &Felix,
        client: &Client,
        report: &ProbeReport,
        last_err: &mut Option<String>,
    ) {
        let payload = match serde_json::to_vec(report) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("encoding VLAN probe report: {e}");
                if last_err.as_deref() != Some(msg.as_str()) {
                    say(&msg);
                    *last_err = Some(msg);
                }
                return;
            }
        };
        match felix.publish(client, SYSTEM, probe::STREAM, payload).await {
            Ok(()) => {
                *last_err = None;
            }
            Err(e) => {
                let msg = format!("publishing VLAN probe report: {e:#}");
                if last_err.as_deref() != Some(msg.as_str()) {
                    say(&msg);
                    *last_err = Some(msg);
                }
            }
        }
    }

    /// The DHCP side: one poll over every VLAN's tap, with each new set from
    /// [`read`] put into it between turns. Returns when the taps' poll fails.
    fn serve(
        taps: &Path,
        lease_secs: u32,
        host: String,
        rx: &Receiver<Wanted>,
        probe_tx: UnboundedSender<ProbeReport>,
    ) {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos() ^ std::process::id());
        let mut service = Service::new(seed).with_probe(probe::random_token());
        match LinkWatch::open() {
            Ok(links) => service.watch_links(links),
            // The guests are still announced to every third of the lease.
            Err(e) => say(&format!("watching guest ports' carrier: {e}")),
        }
        let mut want = Wanted::default();
        let mut served: BTreeMap<u16, Ipv4Addr> = BTreeMap::new();
        let mut done = true;
        let mut tried = Instant::now();
        let mut said: Option<String> = None;
        let mut last_report: Option<ProbeReport> = None;
        let mut last_sent = Instant::now();
        loop {
            if let Err(e) = service.turn(Some(TURN), Instant::now) {
                say(&format!("the taps: {e}"));
                return;
            }
            loop {
                match rx.try_recv() {
                    Ok(w) => {
                        want = w;
                        done = false;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
                }
            }
            if !done && (tried.elapsed() >= RETRY || said.is_none()) {
                tried = Instant::now();
                let failed = apply(&mut service, taps, lease_secs, &want, &mut served);
                done = failed.is_none();
                if failed != said {
                    if let Some(why) = &failed {
                        say(why);
                    }
                    said = failed;
                }
            }
            if let Some(report) = service.probe_report(&host) {
                let changed = last_report.as_ref() != Some(&report);
                let heartbeat = !report.vlans.is_empty() && last_sent.elapsed() >= PROBE_EVERY;
                if (changed && (!report.vlans.is_empty() || last_report.is_some())) || heartbeat {
                    let _ = probe_tx.send(report.clone());
                    last_report = Some(report);
                    last_sent = Instant::now();
                }
            }
        }
    }

    /// Puts `want` into the service: a tap for each VLAN new to it, or whose
    /// responder address changed, then each VLAN's leases; a VLAN no longer
    /// wanted keeps its tap and serves no lease. What failed, if anything.
    fn apply(
        service: &mut Service,
        taps: &Path,
        lease_secs: u32,
        want: &Wanted,
        served: &mut BTreeMap<u16, Ipv4Addr>,
    ) -> Option<String> {
        let mut failed = Vec::new();
        for (vlan, v) in &want.vlans {
            if served.get(vlan) != Some(&v.responder) {
                let added = responder_tap(taps, *vlan).and_then(|tap| {
                    service.add_vlan(*vlan, tap, v.responder, lease_secs, Instant::now())
                });
                match added {
                    Ok(()) => {
                        served.insert(*vlan, v.responder);
                    }
                    Err(e) => {
                        failed.push(format!("VLAN {vlan}'s tap: {e}"));
                        continue;
                    }
                }
            }
            if let Err((at, why)) = service.set_leases(*vlan, v.leases.clone()) {
                failed.push(format!("VLAN {vlan}'s leases, the {at}th: {why:?}"));
            }
        }
        for vlan in served.keys().filter(|v| !want.vlans.contains_key(v)) {
            let _ = service.set_leases(*vlan, Vec::new());
        }
        (!failed.is_empty()).then(|| failed.join("; "))
    }
}

/// A line for the init's log. Text from Felix may be in it, so what isn't
/// printable is escaped.
fn say(line: &str) {
    let mut out = String::from("nl-guest-dhcp: ");
    for c in line.chars() {
        match c {
            '\n' | ' '..='~' => out.push(c),
            c => out.extend(c.escape_default()),
        }
    }
    out.push('\n');
    let _ = std::io::stderr().write_all(out.as_bytes());
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run::args(&argv) {
        Ok(args) => run::main(args),
        Err(why) => {
            say(&format!("{why}\n{}", run::USAGE));
            ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    say("runs on Linux only");
    ExitCode::from(1)
}
