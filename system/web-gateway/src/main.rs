//! `nl-web`: the NineLives edge web gateway daemon
//! (docs/components/web-gateway.md, #548).

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use nl_web_gateway::routes_file::{
    RoutesWatcher, load_routes_file, merge_vm_leases, parse_vm_lease_arg,
};
use nl_web_gateway::session::SessionKey;
use nl_web_gateway::tls::CertStore;
use nl_web_gateway::{Gateway, GatewayConfig, InMemoryCallLog};
use nl_web_routes::WebState;

const USAGE: &str = "\
usage: nl-web [--http-addr <ip:port>] [--https-addr <ip:port>]
              [--dev-http <ip:port> | --listen-http <ip:port>]
              [--routes <routes.json> | --routes-file <routes.json>]
              [--reload-ms <ms>] [--vm-lease <vm>:<port>=<ip:port>]...
              [--cert <host>=<combined.pem>]...
              [--session-key-file <path>] [--sign-in-host <host>]
              [--help | --version]
";

const DEFAULT_RELOAD_MS: u64 = 500;

#[derive(Debug, PartialEq, Eq)]
struct Cli {
    http_addr: Option<SocketAddr>,
    https_addr: Option<SocketAddr>,
    dev_http_addr: Option<SocketAddr>,
    routes_file: Option<PathBuf>,
    reload_ms: u64,
    vm_leases: BTreeMap<(String, u16), SocketAddr>,
    certs: Vec<(String, PathBuf)>,
    session_key_file: Option<PathBuf>,
    sign_in_host: Option<String>,
}

fn parse_args(args: &[String]) -> Result<Option<Cli>, String> {
    let mut http_addr = None;
    let mut https_addr = None;
    let mut dev_http_addr = None;
    let mut routes_file = None;
    let mut reload_ms = DEFAULT_RELOAD_MS;
    let mut vm_leases = BTreeMap::new();
    let mut certs = Vec::new();
    let mut session_key_file = None;
    let mut sign_in_host = None;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let mut val = || {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{arg} requires a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("nl-web {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--http-addr" => {
                let s = val()?;
                http_addr = Some(
                    s.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid --http-addr {s:?}: {e}"))?,
                );
            }
            "--https-addr" => {
                let s = val()?;
                https_addr = Some(
                    s.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid --https-addr {s:?}: {e}"))?,
                );
            }
            "--dev-http" | "--listen-http" => {
                let s = val()?;
                dev_http_addr = Some(
                    s.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid {arg} {s:?}: {e}"))?,
                );
            }
            "--routes" | "--routes-file" => routes_file = Some(PathBuf::from(val()?)),
            "--reload-ms" => {
                let s = val()?;
                reload_ms = s
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --reload-ms {s:?}: {e}"))?;
            }
            "--vm-lease" => {
                let raw = val()?;
                let (key, addr) = parse_vm_lease_arg(&raw)?;
                vm_leases.insert(key, addr);
            }
            "--cert" => {
                let raw = val()?;
                let (host, path) = raw
                    .split_once('=')
                    .ok_or("--cert must be <host>=<path/to/combined.pem>")?;
                certs.push((host.to_owned(), PathBuf::from(path)));
            }
            "--session-key-file" => session_key_file = Some(PathBuf::from(val()?)),
            "--sign-in-host" => sign_in_host = Some(val()?),
            other => return Err(format!("unknown argument {other:?}\n{USAGE}")),
        }
    }
    if http_addr.is_none() && https_addr.is_none() && dev_http_addr.is_none() {
        return Err(format!(
            "specify at least one of --http-addr, --https-addr, or --dev-http\n{USAGE}"
        ));
    }
    Ok(Some(Cli {
        http_addr,
        https_addr,
        dev_http_addr,
        routes_file,
        reload_ms,
        vm_leases,
        certs,
        session_key_file,
        sign_in_host,
    }))
}

fn load_session_key(path: &PathBuf) -> Result<SessionKey, String> {
    let bytes = fs::read(path).map_err(|e| format!("read session key {}: {e}", path.display()))?;
    let trimmed = bytes.trim_ascii();
    let raw: [u8; 32] = if trimmed.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(trimmed);
        out
    } else if trimmed.len() == 64 {
        let mut out = [0u8; 32];
        for (idx, chunk) in trimmed.as_chunks::<2>().0.iter().enumerate() {
            let s = std::str::from_utf8(chunk).map_err(|_| "invalid hex session key")?;
            let b = u8::from_str_radix(s, 16).map_err(|_| "invalid hex session key")?;
            if let Some(slot) = out.get_mut(idx) {
                *slot = b;
            }
        }
        out
    } else {
        return Err("session key file must contain 32 raw bytes or 64 hex characters".to_owned());
    };
    Ok(SessionKey::from_bytes(raw))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_args(&args) {
        Ok(Some(cli)) => cli,
        Ok(None) => return ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("nl-web: {why}");
            return ExitCode::from(2);
        }
    };

    let (state, file_leases) = match &cli.routes_file {
        Some(path) => match load_routes_file(path) {
            Ok(snap) => (snap.state, snap.vm_leases),
            Err(why) => {
                eprintln!("nl-web: {why}");
                return ExitCode::from(1);
            }
        },
        None => (WebState::new(), BTreeMap::new()),
    };
    let certs = Arc::new(CertStore::new());
    for (host, path) in &cli.certs {
        if let Err(why) = certs.load_combined_pem(host, path) {
            eprintln!("nl-web: load cert for {host}: {why}");
            return ExitCode::from(1);
        }
    }
    let session_key = match &cli.session_key_file {
        Some(path) => match load_session_key(path) {
            Ok(k) => Some(k),
            Err(why) => {
                eprintln!("nl-web: {why}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };

    let dev_mode = cli.dev_http_addr.is_some() && cli.https_addr.is_none();
    let gw = Gateway::new(GatewayConfig {
        state: Arc::new(RwLock::new(state)),
        certs,
        call_log: InMemoryCallLog::new(),
        session_key,
        jwks: None,
        sign_in_host: cli.sign_in_host,
        allow_http_origin: cli.dev_http_addr.is_some(),
        clock: None,
    });
    if dev_mode {
        gw.set_dev_mode(true);
    }
    gw.replace_vm_leases(merge_vm_leases(&cli.vm_leases, &file_leases));

    let _watcher = if let Some(path) = cli.routes_file
        && cli.reload_ms > 0
    {
        Some(RoutesWatcher::spawn(
            path,
            Arc::clone(&gw),
            cli.vm_leases,
            Duration::from_millis(cli.reload_ms),
        ))
    } else {
        None
    };

    let mut handles = Vec::new();
    if let Some(addr) = cli.http_addr {
        match gw.spawn_http(addr) {
            Ok(h) => {
                eprintln!(
                    "nl-web: HTTP (ACME HTTP-01 / HTTPS redirect) listening on {}",
                    h.local_addr()
                );
                handles.push(h);
            }
            Err(e) => {
                eprintln!("nl-web: bind HTTP {addr}: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if let Some(addr) = cli.https_addr {
        match gw.spawn_https(addr) {
            Ok(h) => {
                eprintln!("nl-web: HTTPS listening on {}", h.local_addr());
                handles.push(h);
            }
            Err(e) => {
                eprintln!("nl-web: bind HTTPS {addr}: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if let Some(addr) = cli.dev_http_addr {
        match gw.spawn_plain_app(addr) {
            Ok(h) => {
                eprintln!(
                    "nl-web: dev HTTP Host router listening on {}",
                    h.local_addr()
                );
                let hosts = gw.open_hosts();
                if !hosts.is_empty() {
                    let port = h.local_addr().port();
                    for host in hosts {
                        eprintln!("nl-web:   route -> http://{host}:{port}/");
                    }
                }
                handles.push(h);
            }
            Err(e) => {
                eprintln!("nl-web: bind dev HTTP {addr}: {e}");
                return ExitCode::from(1);
            }
        }
    }

    // Keep main alive until terminated.
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn parses_dev_http_and_routes_file_and_vm_leases() {
        let cli = parse_args(&s(&[
            "--dev-http",
            "127.0.0.1:8080",
            "--routes-file",
            "/tmp/routes.json",
            "--vm-lease",
            "openbao-vault:8200=127.0.0.1:41234",
            "--reload-ms",
            "250",
        ]));
        assert!(cli.is_ok());
        if let Ok(Some(cli)) = cli {
            assert_eq!(
                cli.dev_http_addr.map(|a| a.to_string()).as_deref(),
                Some("127.0.0.1:8080")
            );
            assert_eq!(cli.routes_file, Some(PathBuf::from("/tmp/routes.json")));
            assert_eq!(cli.reload_ms, 250);
            assert_eq!(cli.vm_leases.len(), 1);
        }

        let alias = parse_args(&s(&["--listen-http", "127.0.0.1:8081"]));
        assert!(matches!(
            alias,
            Ok(Some(Cli {
                dev_http_addr: Some(_),
                ..
            }))
        ));
    }

    #[test]
    fn requires_at_least_one_listener_and_rejects_bad_flags() {
        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["--unknown"])).is_err());
        assert!(parse_args(&s(&["--dev-http", "not-an-addr"])).is_err());
        assert!(parse_args(&s(&["--help"])).is_ok_and(|o| o.is_none()));
        assert!(parse_args(&s(&["--version"])).is_ok_and(|o| o.is_none()));
    }
}
