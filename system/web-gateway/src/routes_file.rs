//! Routes file loading and live hot-reload watcher for `nl-web`.
//!
//! Supports both the flat format (`{ "<host>": <OpenSpec>, ... }`) and the
//! structured format:
//! ```json
//! {
//!   "routes": {
//!     "openbao.localhost": {
//!       "app": "openbao",
//!       "pages": { "to": "vault", "port": 8200 },
//!       "who": "anyone",
//!       "recorded": false
//!     }
//!   },
//!   "vm_leases": {
//!     "openbao-vault:8200": "127.0.0.1:41234"
//!   }
//! }
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nl_web_routes::{OpenSpec, WebState};
use serde_json::{Map, Value};

use crate::gateway::Gateway;

/// Parsed contents of a `--routes` / `--routes-file` JSON document.
#[derive(Clone, Debug, Default)]
pub struct RoutesSnapshot {
    pub state: WebState,
    pub vm_leases: BTreeMap<(String, u16), SocketAddr>,
}

/// Parses `<vm>:<port>` into `(vm, port)` with `1..=65535`.
pub fn parse_vm_lease_key(raw: &str) -> Result<(String, u16), String> {
    let (vm, port_str) = raw
        .rsplit_once(':')
        .ok_or_else(|| format!("VM lease key {raw:?} must be <vm>:<port>"))?;
    if vm.is_empty() {
        return Err(format!("VM lease key {raw:?} has empty VM name"));
    }
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| format!("VM lease key {raw:?} has invalid port"))?;
    Ok((vm.to_owned(), port))
}

/// Parses a CLI `--vm-lease <vm>:<port>=<ip:port>` argument.
pub fn parse_vm_lease_arg(raw: &str) -> Result<((String, u16), SocketAddr), String> {
    let (lhs, rhs) = raw
        .split_once('=')
        .ok_or_else(|| format!("--vm-lease {raw:?} must be <vm>:<port>=<ip:port>"))?;
    let key = parse_vm_lease_key(lhs)?;
    let addr = rhs
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid --vm-lease address {rhs:?}: {e}"))?;
    Ok((key, addr))
}

fn parse_routes_object(obj: &Map<String, Value>) -> Result<WebState, String> {
    let mut state = WebState::new();
    for (host, body) in obj {
        let spec = OpenSpec::parse(body).map_err(|e| format!("invalid route for {host}: {e}"))?;
        state
            .apply_open(host, spec, "config", 0)
            .map_err(|e| format!("invalid host {host}: {e}"))?;
    }
    Ok(state)
}

fn parse_vm_leases_object(
    obj: &Map<String, Value>,
) -> Result<BTreeMap<(String, u16), SocketAddr>, String> {
    let mut leases = BTreeMap::new();
    for (raw_key, raw_val) in obj {
        let key = parse_vm_lease_key(raw_key)?;
        let addr_str = raw_val
            .as_str()
            .ok_or_else(|| format!("VM lease for {raw_key} must be a \"<ip>:<port>\" string"))?;
        let addr = addr_str
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid VM lease address {addr_str:?} for {raw_key}: {e}"))?;
        leases.insert(key, addr);
    }
    Ok(leases)
}

/// Parses a routes JSON string in either flat or structured (`routes` +
/// `vm_leases`) format.
pub fn parse_routes_json(raw: &str) -> Result<RoutesSnapshot, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("parse routes JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or("routes file must be a JSON object mapping host -> web/open body")?;

    let is_structured = obj.contains_key("routes") || obj.contains_key("vm_leases");
    if is_structured {
        let state = match obj.get("routes") {
            Some(Value::Object(routes_obj)) => parse_routes_object(routes_obj)?,
            Some(_) => return Err("routes file \"routes\" field must be a JSON object".to_owned()),
            None => WebState::new(),
        };
        let vm_leases = match obj.get("vm_leases") {
            Some(Value::Object(leases_obj)) => parse_vm_leases_object(leases_obj)?,
            Some(_) => {
                return Err("routes file \"vm_leases\" field must be a JSON object".to_owned());
            }
            None => BTreeMap::new(),
        };
        return Ok(RoutesSnapshot { state, vm_leases });
    }

    let state = parse_routes_object(obj)?;
    Ok(RoutesSnapshot {
        state,
        vm_leases: BTreeMap::new(),
    })
}

/// Reads and parses a routes JSON file from disk.
pub fn load_routes_file(path: &Path) -> Result<RoutesSnapshot, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read routes file {}: {e}", path.display()))?;
    parse_routes_json(&raw)
}

/// Merges base CLI `--vm-lease` entries with leases loaded from a routes file.
pub fn merge_vm_leases(
    base: &BTreeMap<(String, u16), SocketAddr>,
    overlay: &BTreeMap<(String, u16), SocketAddr>,
) -> BTreeMap<(String, u16), SocketAddr> {
    let mut merged = base.clone();
    for (k, v) in overlay {
        merged.insert(k.clone(), *v);
    }
    merged
}

/// Background polling watcher that hot-reloads a `--routes-file` into a
/// running [`Gateway`] without dropping existing routes on transient errors.
pub struct RoutesWatcher {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl RoutesWatcher {
    /// Spawns a watcher thread polling `path` every `interval`.
    pub fn spawn(
        path: PathBuf,
        gateway: Arc<Gateway>,
        base_leases: BTreeMap<(String, u16), SocketAddr>,
        interval: Duration,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let initial_bytes = fs::read(&path).ok();
        let poll_step = Duration::from_millis(25);

        let thread = thread::spawn(move || {
            let mut last_applied = initial_bytes;
            let mut last_error: Option<String> = None;
            let mut elapsed = Duration::ZERO;
            while !stop_bg.load(Ordering::Relaxed) {
                let sleep_for = interval.saturating_sub(elapsed).min(poll_step);
                if !sleep_for.is_zero() {
                    thread::sleep(sleep_for);
                    elapsed = elapsed.saturating_add(sleep_for);
                }
                if elapsed < interval {
                    continue;
                }
                elapsed = Duration::ZERO;
                let Ok(bytes) = fs::read(&path) else {
                    continue;
                };
                if last_applied.as_deref() == Some(bytes.as_slice()) {
                    continue;
                }
                match std::str::from_utf8(&bytes)
                    .map_err(|_| "routes file is not valid UTF-8".to_owned())
                    .and_then(parse_routes_json)
                {
                    Ok(snap) => {
                        let leases = merge_vm_leases(&base_leases, &snap.vm_leases);
                        gateway.replace_state(snap.state);
                        gateway.replace_vm_leases(leases);
                        last_applied = Some(bytes);
                        last_error = None;
                    }
                    Err(why) => {
                        if last_error.as_deref() != Some(why.as_str()) {
                            eprintln!(
                                "nl-web: ignoring invalid routes reload from {}: {why}",
                                path.display()
                            );
                            last_error = Some(why);
                        }
                    }
                }
            }
        });

        Self {
            stop,
            thread: Some(thread),
        }
    }

    /// Stops the watcher thread cleanly and waits for it to exit.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RoutesWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flat_and_structured_routes_files() {
        let flat = r#"{
            "openbao.localhost": {
                "app": "openbao",
                "pages": {"to": "vault", "port": 8200},
                "who": "anyone",
                "recorded": false
            }
        }"#;
        let snap = parse_routes_json(flat);
        assert!(snap.is_ok());
        if let Ok(snap) = snap {
            assert!(snap.state.is_open("openbao.localhost"));
            assert!(snap.vm_leases.is_empty());
        }

        let structured = r#"{
            "routes": {
                "openbao.localhost": {
                    "app": "openbao",
                    "pages": {"to": "vault", "port": 8200},
                    "who": "anyone",
                    "recorded": false
                },
                "forgejo.localhost": {
                    "app": "repo",
                    "pages": {"to": "forgejo", "port": 3000},
                    "who": "anyone",
                    "recorded": false
                }
            },
            "vm_leases": {
                "openbao-vault:8200": "127.0.0.1:41234",
                "repo-forgejo:3000": "127.0.0.1:41235"
            }
        }"#;
        let snap2 = parse_routes_json(structured);
        assert!(snap2.is_ok());
        if let Ok(snap2) = snap2 {
            assert_eq!(snap2.state.len(), 2);
            assert_eq!(snap2.vm_leases.len(), 2);
            assert_eq!(
                snap2
                    .vm_leases
                    .get(&("openbao-vault".to_owned(), 8200))
                    .map(ToString::to_string)
                    .as_deref(),
                Some("127.0.0.1:41234")
            );
        }
    }

    #[test]
    fn parses_and_rejects_vm_lease_args() {
        let ok = parse_vm_lease_arg("openbao-vault:8200=127.0.0.1:41234");
        assert!(ok.is_ok());
        assert!(parse_vm_lease_arg("no-equals").is_err());
        assert!(parse_vm_lease_arg(":8200=127.0.0.1:41234").is_err());
        assert!(parse_vm_lease_arg("vm:0=127.0.0.1:41234").is_err());
        assert!(parse_vm_lease_arg("vm:8200=not-an-addr").is_err());
    }
}
