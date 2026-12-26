//! Which VM is on which machine, whose it is, and which of the VMs of its name.
//!
//! `vm-placement` says so under the key `vm/<name>` of its output, where the
//! other system workloads read it, and with an empty value once the VM is
//! deleted. A name can be given again, so a VM is told from the one before it by
//! the offset of the decision that made it.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::is_name;

/// The stream of `vm-placement`'s output.
pub const STREAM: &str = "wl.vm-placement.out";

/// One VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vm {
    pub host: String,
    /// The principal that asked for it.
    pub owner: String,
    /// The offset of the decision that made it.
    pub made: u64,
}

impl Vm {
    /// What the keys of its views start with: `vm/<owner>/<name>/<made>`.
    pub fn of(&self, name: &str) -> String {
        format!("vm/{}/{name}/{}", segment(&self.owner), self.made)
    }
}

/// What the keys of a machine's views start with.
pub fn node(machine: &str) -> String {
    format!("node/{machine}")
}

/// A principal as one part of a key: each byte of `a-z`, `0-9`, `-` and `.` as
/// itself, and every other as `_` and two hex digits, as in the name service. So
/// a grant on a prefix is one owner's.
pub fn segment(principal: &str) -> String {
    let mut out = String::with_capacity(principal.len());
    for b in principal.bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.' {
            out.push(char::from(b));
        } else {
            // Writing to a String can't fail.
            let _ = write!(out, "_{b:02x}");
        }
    }
    out
}

/// What a record changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changed {
    /// A VM that wasn't known. The one that had its name before is gone, if
    /// there was one.
    Made {
        name: String,
        before: Option<Vm>,
    },
    Moved {
        name: String,
    },
    Gone {
        name: String,
        vm: Vm,
    },
}

/// The VMs there are, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Vms(BTreeMap<String, Vm>);

impl Vms {
    pub fn get(&self, name: &str) -> Option<&Vm> {
        self.0.get(name)
    }

    /// The VMs for a person, by name.
    pub(crate) fn inspect(&self) -> Value {
        let vm = |vm: &Vm| json!({"host": vm.host, "owner": vm.owner, "made": vm.made});
        let vms = self.0.iter().map(|(name, v)| (name.clone(), vm(v)));
        vms.collect::<Map<_, _>>().into()
    }

    /// Whether `name` is on `machine`.
    pub fn on(&self, machine: &str, name: &str) -> bool {
        self.get(name).is_some_and(|vm| vm.host == machine)
    }

    /// Takes a record of `vm-placement`'s output. `Ok(None)` for one that is
    /// about something else or changes nothing, and an error for one that should
    /// be about a VM and doesn't read.
    pub fn take(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Changed>, Unreadable> {
        let key = std::str::from_utf8(key).unwrap_or_default();
        let Some(name) = key.strip_prefix("vm/") else {
            return Ok(None);
        };
        if value.is_empty() {
            let gone = self.0.remove(name);
            return Ok(gone.map(|vm| Changed::Gone {
                name: name.to_owned(),
                vm,
            }));
        }
        let vm = read(value).filter(|_| is_name(name)).ok_or(Unreadable)?;
        let name = name.to_owned();
        let same = |old: &Vm| (old.made, &old.owner) == (vm.made, &vm.owner);
        let (moved, made) = (Changed::Moved { name: name.clone() }, vm.clone());
        let before = self.0.insert(name.clone(), vm.clone());
        Ok(match before {
            Some(old) if old == made => None,
            Some(old) if same(&old) => Some(moved),
            before => Some(Changed::Made { name, before }),
        })
    }
}

/// A record about a VM that isn't written as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

fn read(value: &[u8]) -> Option<Vm> {
    let value: Value = serde_json::from_slice(value).ok()?;
    if value.get("format").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
    Some(Vm {
        host: text("host").filter(|host| is_name(host))?,
        owner: text("owner").filter(|owner| !owner.is_empty())?,
        made: value.get("made").and_then(Value::as_u64)?,
    })
}
