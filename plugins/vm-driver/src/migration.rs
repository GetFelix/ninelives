//! Per-host live migration coordination resource (`vm-qemu.migrate.<vm>.<host>`, `#337`).
//!
//! Mirrors [`crate::copy`]: `vm-placement` writes one coordination entry for
//! the source host (`role: "source"`) and one for the target host
//! (`role: "target"`), and lists each under `vm-qemu.host.<host>.migrations`.
//!
//! - On the **target** host, `vm-qemu` spawns the VM with `-incoming defer`,
//!   registers an epoch-fenced incoming ticket on its mTLS migration listener,
//!   reports `ready`, and reports `completed` only after the source hands over,
//!   the storage/network lease epoch advances, and QMP `cont` succeeds (or
//!   `failed` if aborted before resume).
//! - On the **source** host, `vm-qemu` holds the running VM (suppressing cold
//!   power-down while the migration is active), drives QMP `migrate` with
//!   `pause-before-switchover` over mTLS to the target, tears down the source
//!   cleanly after confirmed handover (`completed`), or cancels cleanly and
//!   reports `failed` so `vm-placement` rolls back with the source VM still
//!   running.

use std::net::SocketAddr;

use anyhow::{Context as _, Result, bail};
use felixd_driver::claim;
use felixd_driver::desired::Desired;
use felixd_driver::reconcile::Next;
use nl_vm_qemu::VmId;
use serde::Deserialize;

use crate::wire::{FORMAT, MAX_ENTRY, PLUGIN};

/// Default TCP port for inter-node mTLS live VM migration (`#337`), next to
/// `storage-replicated`'s `tcp/7439`.
pub const DEFAULT_MIGRATE_PORT: u16 = 7440;

/// Longest failure reason reported back to `vm-placement`.
const MAX_WHY: usize = 200;

/// Which side of a live migration this machine plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Source,
    Target,
}

/// What `vm-placement` asks of this machine for one live migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub vm: VmId,
    pub role: Role,
    pub from: String,
    pub to: String,
    /// Monotonic start/fencing generation allocated by `vm-placement`.
    pub start: u64,
    /// Cluster-reachable `IP:PORT` of the target's mTLS migration listener,
    /// when advertised by the target driver.
    pub target_addr: Option<SocketAddr>,
}

/// Local progress of this machine's side of a live migration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    New,
    /// Target has spawned `-incoming defer` and is listening for the source.
    Ready,
    /// Transfer and epoch-fenced handover completed cleanly.
    Completed,
    /// Transfer aborted or failed before target resumed; source stays running.
    Failed(String),
}

impl State {
    pub(crate) fn failed(why: impl ToString) -> Self {
        Self::Failed(why.to_string().chars().take(MAX_WHY).collect())
    }
}

/// What the driver currently sees of a migration coordination resource.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seen {
    pub state: State,
    pub start: u64,
    /// Whether this driver still holds live migration state (an incoming ticket
    /// or an active outgoing transfer) for this VM.
    pub active: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    format: u32,
    vm: String,
    role: Role,
    from: String,
    to: String,
    start: u64,
    #[serde(default)]
    target_addr: Option<String>,
}

/// The claim and desired key of `listed` (`<vm>.<host>`).
pub fn key(listed: &str) -> String {
    format!("{PLUGIN}.migrate.{listed}")
}

/// Whether `resource` is a live migration coordination key.
pub fn is(resource: &str) -> bool {
    resource
        .strip_prefix(PLUGIN)
        .is_some_and(|rest| rest.starts_with(".migrate."))
}

/// Whether a host entry's `migrations` list may name an item as `listed`.
pub(crate) fn listed(entry: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    entry.len() <= 256 && entry.contains('.') && entry.bytes().all(ok)
}

/// Reads a live migration coordination desired entry strictly.
pub fn read(bytes: &[u8]) -> Result<Ask> {
    if bytes.len() > MAX_ENTRY {
        bail!(
            "a migration entry is {} bytes, over {MAX_ENTRY}",
            bytes.len()
        );
    }
    let e: Wire = serde_json::from_slice(bytes).context("a migration entry")?;
    if e.format != FORMAT {
        bail!(
            "a migration entry format {}, this build reads {FORMAT}",
            e.format
        );
    }
    if e.start == 0 {
        bail!("migration start generation must be non-zero");
    }
    let vm = VmId::new(&e.vm).map_err(|err| anyhow::anyhow!("VM {:?}: {err}", e.vm))?;
    let from = VmId::new(&e.from)
        .map_err(|err| anyhow::anyhow!("from {:?}: {err}", e.from))?
        .as_str()
        .to_owned();
    let to = VmId::new(&e.to)
        .map_err(|err| anyhow::anyhow!("to {:?}: {err}", e.to))?
        .as_str()
        .to_owned();
    if from == to {
        bail!("migration source and target cannot be the same host ({from})");
    }
    let target_addr = e
        .target_addr
        .as_deref()
        .map(|s| {
            s.parse::<SocketAddr>()
                .with_context(|| format!("migration target_addr {s:?}"))
        })
        .transpose()?;
    Ok(Ask {
        vm,
        role: e.role,
        from,
        to,
        start: e.start,
        target_addr,
    })
}

/// Observed status JSON for a migration coordination resource, matching
/// `nl_vm_placement::read::input`.
pub fn status(seen: &Seen) -> serde_json::Value {
    use serde_json::json;
    let here = seen.active;
    match &seen.state {
        State::New => json!({"state": "new", "start": seen.start, "here": here}),
        State::Ready => json!({"state": "ready", "start": seen.start, "here": here}),
        State::Completed => json!({"state": "completed", "start": seen.start, "here": here}),
        State::Failed(why) => {
            json!({"state": "failed", "start": seen.start, "why": why, "here": here})
        }
    }
}

/// Pure next-step decision for a migration coordination resource.
pub fn decide(desired: Option<&Desired>, seen: &Seen, claim: &claim::State, placed: bool) -> Next {
    let value = match (placed, desired) {
        (false, _) | (true, Some(Desired::Deleted { .. })) => {
            return match (*seen == Seen::default(), placed) {
                (false, _) => Next::Step("forget-migration".to_owned()),
                (true, false) => Next::Release,
                (true, true) => Next::Wait,
            };
        }
        (true, None) => return Next::Wait,
        (true, Some(Desired::Set { value, .. })) => value,
    };
    let Ok(ask) = read(value) else {
        return Next::Wait;
    };
    if *claim != claim::State::Held {
        return Next::Wait;
    }
    if seen.start == ask.start && matches!(seen.state, State::Completed | State::Failed(_)) {
        return Next::Settled;
    }
    match (ask.role, &seen.state) {
        (Role::Target, State::Ready) if seen.start == ask.start => Next::Settled,
        (Role::Target, _) => Next::Step("migrate-prepare".to_owned()),
        (Role::Source, _) => Next::Step("migrate-source".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn entry(role: &str, start: u64, addr: Option<&str>) -> Desired {
        let mut v = serde_json::json!({
            "format": 1,
            "vm": "web-1",
            "role": role,
            "from": "node-a",
            "to": "node-b",
            "start": start,
        });
        if let Some(a) = addr {
            v["target_addr"] = serde_json::json!(a);
        }
        Desired::Set {
            version: 1,
            value: v.to_string().into_bytes(),
        }
    }

    #[test]
    fn parses_valid_and_rejects_invalid_entries() {
        let value = match entry("source", 7, Some("10.77.0.12:7440")) {
            Desired::Set { value, .. } => value,
            Desired::Deleted { .. } => panic!("expected Desired::Set"),
        };
        let ask = read(&value).unwrap();
        assert_eq!(ask.vm.as_str(), "web-1");
        assert_eq!(ask.role, Role::Source);
        assert_eq!(ask.from, "node-a");
        assert_eq!(ask.to, "node-b");
        assert_eq!(ask.start, 7);
        assert_eq!(ask.target_addr, Some("10.77.0.12:7440".parse().unwrap()));

        for bad in [
            r#"{"format":2,"vm":"web-1","role":"source","from":"a","to":"b","start":1}"#,
            r#"{"format":1,"vm":"web-1","role":"source","from":"a","to":"a","start":1}"#,
            r#"{"format":1,"vm":"web-1","role":"source","from":"a","to":"b","start":0}"#,
            r#"{"format":1,"vm":"web-1","role":"source","from":"a","to":"b","start":1,"target_addr":"not-an-addr"}"#,
            r#"{"format":1,"vm":"web-1","role":"other","from":"a","to":"b","start":1}"#,
        ] {
            assert!(read(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn decide_drives_target_and_source_lifecycle() {
        let held = claim::State::Held;
        let target = entry("target", 5, Some("10.0.0.2:7440"));
        let source = entry("source", 5, Some("10.0.0.2:7440"));

        assert_eq!(
            decide(Some(&target), &Seen::default(), &held, true),
            Next::Step("migrate-prepare".to_owned())
        );
        let ready = Seen {
            state: State::Ready,
            start: 5,
            active: true,
        };
        assert_eq!(decide(Some(&target), &ready, &held, true), Next::Settled);
        let done = Seen {
            state: State::Completed,
            start: 5,
            active: false,
        };
        assert_eq!(decide(Some(&target), &done, &held, true), Next::Settled);
        assert_eq!(
            decide(Some(&source), &Seen::default(), &held, true),
            Next::Step("migrate-source".to_owned())
        );
        assert_eq!(decide(Some(&source), &done, &held, true), Next::Settled);
        // Once unlisted, cleans up local state and then releases claim.
        assert_eq!(
            decide(Some(&source), &done, &held, false),
            Next::Step("forget-migration".to_owned())
        );
        assert_eq!(
            decide(Some(&source), &Seen::default(), &held, false),
            Next::Release
        );
    }

    #[test]
    fn key_and_listed_helpers() {
        assert!(listed("web-1.node-a"));
        assert!(!listed("web-1"));
        assert!(!listed("web-1/node-a"));
        assert_eq!(key("web-1.node-a"), "vm-qemu.migrate.web-1.node-a");
        assert!(is("vm-qemu.migrate.web-1.node-a"));
        assert!(!is("vm-qemu.vm.web-1"));
        assert!(!is("vm-qemu.copy.c1.node-a"));
    }
}
