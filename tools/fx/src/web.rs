//! `fx web open|close|ls`: open, close, and list web addresses (`/web/<host>`)
//! (docs/components/web-gateway.md, ADR 0030, #548).
//!
//! `open` and `close` route through [`crate::typed`] as `ninelives:web/open@1`
//! and `ninelives:web/close@1` requests to admission (I13). `ls` reads open
//! `/web/<host>` bindings from admission's output stream and explicitly
//! surfaces when VM pass-through (`pages`) addresses do not record requests
//! per ADR 0030.

use std::fmt::Write as _;
use std::time::Duration;

use nl_web_routes::{AuthMode, CloseSpec, OpenSpec, TlsMode, valid_host};
use serde_json::{Map, Value, json};

use ninelives_reader::conn::Conn;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::web::{NAMESPACE as CONTROL, WebAddresses};

use crate::computed::web as computed_web;
use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped};
use crate::typed::{Ask, Given};

const USAGE: &str = "give fx web open <host> --app <app> [--site <sha256:...> | \
                     --call <path>=<to>:<what> | --live <path>=<program>:<view> | \
                     --vm <vm>:<port>] (--anyone | --people | --groups <g1,g2>) \
                     [--tls acme-http01|acme-dns01|cert-file] [--cert-file <path>], \
                     fx web close <host> [--reason <text>], or fx web ls";

/// `fx web ls`: list open `/web/<host>` bindings (read-only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct List {
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// Parses the words and flags after `fx web`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut anyone = false;
    let mut people = false;
    let mut once: Map<String, Value> = Map::new();
    let mut calls: Vec<String> = Vec::new();
    let mut live: Vec<String> = Vec::new();
    let mut groups: Vec<String> = Vec::new();
    let mut given: Vec<(&str, String)> = Vec::new();

    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--anyone" | "--public" => anyone = true,
            "--people" => people = true,
            "--call" => calls.push(value()?),
            "--live" => live.push(value()?),
            "--groups" => {
                for g in value()?.split(',') {
                    let trimmed = g.trim();
                    if !trimmed.is_empty() {
                        groups.push(trimmed.to_owned());
                    }
                }
            }
            flag @ ("--app" | "--site" | "--vm" | "--auth" | "--tls" | "--cert-file"
            | "--per-person-s" | "--body-kib" | "--reason" | "--wait-secs") => {
                if once.insert(flag.to_owned(), value()?.into()).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    let flag = escape(arg.as_bytes());
                    return Err(format!("unknown flag {flag:?} for fx web"));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }

    let mut take = |flag: &str| {
        once.remove(flag)
            .and_then(|v| v.as_str().map(str::to_owned))
    };

    let wait = match take("--wait-secs") {
        None => WAIT_SECS,
        Some(_) if matches!(words.first(), Some(&"ls" | &"list")) => {
            return Err("--wait-secs is not for fx web ls, which sends nothing".to_owned());
        }
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };

    let typed_ask = match words.as_slice() {
        ["open", host] => {
            if !valid_host(host) {
                return Err(format!(
                    "{} is not a valid lowercase RFC 1123 host name",
                    escape(host.as_bytes())
                ));
            }
            let body = build_open_body(&mut take, anyone, people, &groups, &calls, &live)?;
            Some(Ask::WebOpen {
                host: (*host).to_owned(),
                body,
            })
        }
        ["close", host] => {
            if !valid_host(host) {
                return Err(format!(
                    "{} is not a valid lowercase RFC 1123 host name",
                    escape(host.as_bytes())
                ));
            }
            if anyone || people || !groups.is_empty() || !calls.is_empty() || !live.is_empty() {
                return Err("fx web close takes only <host> and optional --reason".to_owned());
            }
            let mut map = Map::new();
            if let Some(reason) = take("--reason") {
                map.insert("reason".to_owned(), Value::String(reason));
            }
            let body = Value::Object(map);
            CloseSpec::parse(&body).map_err(|e| e.to_string())?;
            Some(Ask::WebClose {
                host: (*host).to_owned(),
                body,
            })
        }
        ["ls"] | ["list"] => {
            if anyone || people || !groups.is_empty() || !calls.is_empty() || !live.is_empty() {
                return Err("fx web ls takes no route or access flags".to_owned());
            }
            None
        }
        _ => return Err(USAGE.to_owned()),
    };

    if let Some(flag) = once.keys().next() {
        return Err(format!("{flag} is not valid for this fx web subcommand"));
    }

    let conn = conn(&given, env)?;
    match typed_ask {
        Some(ask) => Ok(Command::Typed(Box::new(Given {
            ask,
            wait: Duration::from_secs(wait),
            json,
            conn,
        }))),
        None => Ok(Command::Web(Box::new(List { json, conn }))),
    }
}

fn build_open_body(
    take: &mut dyn FnMut(&str) -> Option<String>,
    anyone: bool,
    people: bool,
    groups: &[String],
    calls: &[String],
    live: &[String],
) -> Result<Value, String> {
    let app = take("--app").ok_or("fx web open requires --app <app>")?;
    let mut map = Map::new();
    map.insert("app".to_owned(), Value::String(app));

    let auth_flag = match take("--auth") {
        None => None,
        Some(raw) => Some(AuthMode::parse(&raw).map_err(|e| e.to_string())?),
    };

    let who_count = [anyone, people, !groups.is_empty()]
        .into_iter()
        .filter(|&set| set)
        .count();
    if who_count > 1 {
        return Err("give at most one of --anyone, --people, or --groups".to_owned());
    }
    let who = if anyone {
        Value::String("anyone".to_owned())
    } else if people {
        json!({"people": true})
    } else if !groups.is_empty() {
        json!({"groups": groups})
    } else {
        match auth_flag {
            Some(AuthMode::Public) => Value::String("anyone".to_owned()),
            Some(AuthMode::Oidc) => json!({"people": true}),
            None => {
                return Err(
                    "specify who may reach this address with --anyone, --people, or --groups \
                     <g1,g2> (there is no default, W7)"
                        .to_owned(),
                );
            }
        }
    };
    map.insert("who".to_owned(), who);
    if let Some(auth) = auth_flag {
        map.insert("auth".to_owned(), Value::String(auth.as_str().to_owned()));
    }

    if let Some(tls_raw) = take("--tls") {
        let tls = TlsMode::parse(&tls_raw).map_err(|e| e.to_string())?;
        map.insert("tls".to_owned(), Value::String(tls.as_str().to_owned()));
    }
    if let Some(cert_file) = take("--cert-file") {
        map.insert("cert_file".to_owned(), Value::String(cert_file));
    }

    if let Some(vm_raw) = take("--vm") {
        let (vm, port_str) = vm_raw
            .rsplit_once(':')
            .ok_or("--vm must be <vm>:<port>, such as nextcloud:80")?;
        let port: u16 = port_str
            .parse()
            .ok()
            .filter(|&p| p >= 1)
            .ok_or("--vm port must be 1..=65535")?;
        map.insert("pages".to_owned(), json!({"to": vm, "port": port}));
        // ADR 0030: VM pass-through explicitly sets recorded = false.
        map.insert("recorded".to_owned(), Value::Bool(false));
    }
    if let Some(site) = take("--site") {
        map.insert("site".to_owned(), Value::String(site));
    }
    if !calls.is_empty() {
        let mut parsed = Vec::with_capacity(calls.len());
        for spec in calls {
            let (path, target) = spec.split_once('=').ok_or(
                "--call must be <path>=<program>:<what>, such as /api/=desk:receipts:desk/web@1",
            )?;
            let (to, what) = target.split_once(':').ok_or(
                "--call target must be <program>:<what>, such as desk:receipts:desk/web@1",
            )?;
            parsed.push(json!({"path": path, "to": to, "what": what}));
        }
        map.insert("calls".to_owned(), Value::Array(parsed));
    }
    if !live.is_empty() {
        let mut parsed = Vec::with_capacity(live.len());
        for spec in live {
            let (path, target) = spec.split_once('=').ok_or(
                "--live must be <path>=<program>:<view>, such as /live/totals=desk:totals",
            )?;
            let (program, view) = target
                .split_once(':')
                .ok_or("--live target must be <program>:<view>, such as desk:totals")?;
            parsed.push(json!({"path": path, "program": program, "view": view}));
        }
        map.insert("live".to_owned(), Value::Array(parsed));
    }

    let mut limits = Map::new();
    if let Some(raw) = take("--per-person-s") {
        let n: u32 = raw
            .parse()
            .map_err(|_| "--per-person-s must be a positive integer".to_owned())?;
        limits.insert("per_person_s".to_owned(), Value::from(n));
    }
    if let Some(raw) = take("--body-kib") {
        let n: u32 = raw
            .parse()
            .map_err(|_| "--body-kib must be an integer 1..=4096".to_owned())?;
        limits.insert("body_kib".to_owned(), Value::from(n));
    }
    if !limits.is_empty() {
        map.insert("limits".to_owned(), Value::Object(limits));
    }

    let body = Value::Object(map);
    let validated = OpenSpec::parse(&body).map_err(|e| e.to_string())?;
    Ok(validated.to_value())
}

/// Renders `fx web ls` as plain text.
pub(crate) fn list_text(found: &WebAddresses) -> String {
    if found.addresses.is_empty() {
        return format!("no open web addresses in {CONTROL}\n");
    }
    let mut out = String::new();
    for (host, addr) in &found.addresses {
        let _ = writeln!(
            out,
            "/web/{}  {}",
            escape(host.as_bytes()),
            computed_web::says(addr)
        );
    }
    out
}

/// Renders `fx web ls` as JSON.
pub(crate) fn list_json(found: &WebAddresses) -> String {
    let mut map = Map::new();
    for (host, addr) in &found.addresses {
        let mut entry = Map::new();
        entry.insert("path".to_owned(), Value::String(format!("/web/{host}")));
        entry.insert("opened_at".to_owned(), Value::from(addr.opened_at));
        entry.insert(
            "opened_by".to_owned(),
            Value::String(addr.opened_by.clone()),
        );
        entry.insert("recorded".to_owned(), Value::Bool(addr.is_recorded()));
        entry.insert(
            "recording_notice".to_owned(),
            Value::String(addr.recording_notice().to_owned()),
        );
        entry.insert("spec".to_owned(), addr.spec.to_value());
        map.insert(host.clone(), Value::Object(entry));
    }
    let val = json!({
        "command": "web ls",
        "namespace": CONTROL,
        "addresses": map,
    });
    escaped(val).to_string()
}

#[cfg(test)]
mod tests;
