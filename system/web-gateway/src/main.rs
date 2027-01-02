//! `nl-web`: the NineLives edge web gateway daemon
//! (docs/components/web-gateway.md, #548).

#![deny(unsafe_code)]

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use nl_web_gateway::session::SessionKey;
use nl_web_gateway::tls::CertStore;
use nl_web_gateway::{Gateway, GatewayConfig, InMemoryCallLog};
use nl_web_routes::{OpenSpec, WebState};
use serde_json::Value;

const USAGE: &str = "\
usage: nl-web [--http-addr <ip:port>] [--https-addr <ip:port>]
              [--routes <routes.json>] [--cert <host>=<combined.pem>]...
              [--session-key-file <path>] [--sign-in-host <host>]
              [--help | --version]
";

struct Cli {
    http_addr: Option<SocketAddr>,
    https_addr: Option<SocketAddr>,
    routes_file: Option<PathBuf>,
    certs: Vec<(String, PathBuf)>,
    session_key_file: Option<PathBuf>,
    sign_in_host: Option<String>,
}

fn parse_args(args: &[String]) -> Result<Option<Cli>, String> {
    let mut http_addr = None;
    let mut https_addr = None;
    let mut routes_file = None;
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
            "--routes" => routes_file = Some(PathBuf::from(val()?)),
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
    if http_addr.is_none() && https_addr.is_none() {
        return Err(format!(
            "specify at least one of --http-addr or --https-addr\n{USAGE}"
        ));
    }
    Ok(Some(Cli {
        http_addr,
        https_addr,
        routes_file,
        certs,
        session_key_file,
        sign_in_host,
    }))
}

fn load_routes(path: &PathBuf) -> Result<WebState, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read routes file {}: {e}", path.display()))?;
    let val: Value = serde_json::from_str(&raw).map_err(|e| format!("parse routes JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or("routes file must be a JSON object mapping host -> web/open body")?;
    let mut state = WebState::new();
    for (host, body) in obj {
        let spec = OpenSpec::parse(body).map_err(|e| format!("invalid route for {host}: {e}"))?;
        state
            .apply_open(host, spec, "config", 0)
            .map_err(|e| format!("invalid host {host}: {e}"))?;
    }
    Ok(state)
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

    let state = match &cli.routes_file {
        Some(path) => match load_routes(path) {
            Ok(s) => s,
            Err(why) => {
                eprintln!("nl-web: {why}");
                return ExitCode::from(1);
            }
        },
        None => WebState::new(),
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

    let gw = Gateway::new(GatewayConfig {
        state: Arc::new(RwLock::new(state)),
        certs,
        call_log: InMemoryCallLog::new(),
        session_key,
        jwks: None,
        sign_in_host: cli.sign_in_host,
        allow_http_origin: false,
        clock: None,
    });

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

    // Keep main alive until terminated.
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}
