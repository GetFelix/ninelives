//! `nl-net-bridge`, `ninelives:net-bridge`'s helper service
//! (net-bridge.md): it serves the taps socket, making each VM's guest
//! ports and the guest DHCP responder's taps, and the tunnel's key and
//! list of machines.
//!
//! ```text
//! nl-net-bridge --taps PATH --epochs DIR --driver UID --responder UID
//!               [--tunnel UID] [--uplink only|name:NAME|mac:MAC] [--max-learned N]
//! ```
//!
//! It does not return while it works. Exit 2 is a usage error, 1 a failure
//! the init restarts it after.

#![deny(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use std::path::Path;

    use nl_net_bridge::cli::{Args, USAGE, Uplink, uplink_name};
    use nl_net_bridge::devices::Netlink;
    use nl_net_bridge::taps::{self, Epochs, Service};

    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match Args::parse(&argv) {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(io::stderr(), "nl-net-bridge: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    // A MAC is looked up once, at the start: the init restarts the helper
    // if the NIC comes later, and a VLAN asked for meanwhile is refused
    // `no uplink`, which the VM driver tries again.
    let mut nl = match Netlink::open("", args.max_learned) {
        Ok(n) => n,
        Err(e) => return fail("netlink", &e),
    };
    let cards = match &args.uplink {
        Some(Uplink::Only) => match nl.cards() {
            Ok(cards) => cards,
            Err(e) => return fail("the network cards", &e),
        },
        _ => Vec::new(),
    };
    let uplink = match args
        .uplink
        .as_ref()
        .map(|u| uplink_name(u, Path::new("/sys/class/net"), &cards))
    {
        None => String::new(),
        Some(Ok(Some(name))) => name,
        Some(Ok(None)) => {
            let _ = writeln!(
                io::stdout(),
                "nl-net-bridge: no NIC is the uplink; VLANs are refused"
            );
            String::new()
        }
        // The machine's own network and the tunnel's need none.
        Some(Err(e)) if args.uplink == Some(Uplink::Only) => {
            let _ = writeln!(io::stderr(), "nl-net-bridge: {e}; VLANs are refused");
            String::new()
        }
        Some(Err(e)) => return fail("uplink", &e),
    };
    nl.set_uplink(&uplink);
    if let Some(dir) = &args.rules
        && let Err(e) = nl.set_rules(dir)
    {
        return fail("the program of the VMs' firewall rules", &e);
    }
    // The epochs' directory is the helper's own, under its directory in
    // /run: made the first time in a boot, kept when the helper restarts.
    {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o700).create(&args.epochs) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return fail("epochs", &e),
        }
    }
    let mut epochs = match Epochs::open(&args.epochs) {
        Ok(e) => e,
        Err(e) => return fail("epochs", &e),
    };
    let listener = match taps::listen(&args.taps) {
        Ok(l) => l,
        Err(e) => return fail("taps socket", &e),
    };
    // Any user may connect where the directory lets them in: the
    // directory's group is the peers' (net-bridge.md, "The taps socket"),
    // and a connection from any other uid is dropped (N4).
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&args.taps, std::fs::Permissions::from_mode(0o666))
        {
            return fail("taps socket", &e);
        }
    }
    let mut service = Service::new(listener, args.driver, args.responder);
    if let Some(uid) = args.tunnel {
        service = service.with_tunnel(uid);
    }
    let _ = writeln!(
        io::stdout(),
        "nl-net-bridge: serving {} (uplink {}, {} learned entries a bridge)",
        args.taps.display(),
        if uplink.is_empty() {
            "none"
        } else {
            uplink.as_str()
        },
        args.max_learned
    );
    match service.run(&mut nl, &mut epochs) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail("taps socket", &e),
    }
}

#[cfg(target_os = "linux")]
fn fail(what: &str, e: &dyn std::fmt::Display) -> ExitCode {
    let _ = writeln!(io::stderr(), "nl-net-bridge: {what}: {e}");
    ExitCode::from(1)
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    let _ = writeln!(io::stderr(), "nl-net-bridge runs on Linux only");
    ExitCode::from(1)
}
