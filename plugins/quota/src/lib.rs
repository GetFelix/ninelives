//! Quotas: how much of the cluster one person's things may take
//! (volumes-and-networks.md, "Who may do what").
//!
//! An operator sets one, for a person or for everyone, by a request that
//! admission decides. Two controllers keep to it, each for what it makes and
//! alone knows of: `vm-placement` for VMs and volumes and `nl-ipam` for
//! networks. Both read the request here, so they can't read it differently.
//!
//! A quota is held against what a request would add. One that is set below what
//! somebody has stops nothing and takes nothing away.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Sets the quota of the request's key, whole.
pub const SET: &str = "ninelives:quota/set@1";
/// Takes it away.
pub const DELETE: &str = "ninelives:quota/delete@1";
/// The key of the quota of everybody who has none of their own.
pub const EVERYONE: &str = "everyone";

/// The most that a quota says of anything. What people have stays far below it,
/// so sums of them are far below what a `u64` holds.
const MOST: u64 = 1 << 40;

/// Something that is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    Vms,
    Vcpus,
    MemoryMib,
    Volumes,
    VolumesGib,
    Networks,
}

impl What {
    pub const ALL: [Self; 6] = [
        Self::Vms,
        Self::Vcpus,
        Self::MemoryMib,
        Self::Volumes,
        Self::VolumesGib,
        Self::Networks,
    ];

    /// Its name in a request and in a record.
    pub fn name(self) -> &'static str {
        match self {
            Self::Vms => "vms",
            Self::Vcpus => "vcpus",
            Self::MemoryMib => "memory_mib",
            Self::Volumes => "volumes",
            Self::VolumesGib => "volumes_gib",
            Self::Networks => "networks",
        }
    }

    /// `n` of it, for a person.
    fn of(self, n: u64) -> String {
        let (one, many) = match self {
            Self::Vms => ("VM", "VMs"),
            Self::Vcpus => ("vCPU", "vCPUs"),
            Self::MemoryMib => return format!("{n} MiB of memory"),
            Self::Volumes => ("volume", "volumes"),
            Self::VolumesGib => return format!("{n} GiB of volumes"),
            Self::Networks => ("network", "networks"),
        };
        format!("{n} {}", if n == 1 { one } else { many })
    }
}

/// How much there is of each thing, or how much there may be.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Amounts<N> {
    pub vms: N,
    pub vcpus: N,
    pub memory_mib: N,
    pub volumes: N,
    pub volumes_gib: N,
    pub networks: N,
}

impl<N: Copy> Amounts<N> {
    pub fn get(&self, what: What) -> N {
        match what {
            What::Vms => self.vms,
            What::Vcpus => self.vcpus,
            What::MemoryMib => self.memory_mib,
            What::Volumes => self.volumes,
            What::VolumesGib => self.volumes_gib,
            What::Networks => self.networks,
        }
    }

    fn set(&mut self, what: What, n: N) {
        *match what {
            What::Vms => &mut self.vms,
            What::Vcpus => &mut self.vcpus,
            What::MemoryMib => &mut self.memory_mib,
            What::Volumes => &mut self.volumes,
            What::VolumesGib => &mut self.volumes_gib,
            What::Networks => &mut self.networks,
        } = n;
    }
}

/// What a person's things take.
pub type Used = Amounts<u64>;
/// The most they may take. Of what isn't there, there may be any amount.
pub type Quota = Amounts<Option<u64>>;

impl Used {
    fn with(mut self, other: &Self, by: impl Fn(u64, u64) -> u64) -> Self {
        for what in What::ALL {
            self.set(what, by(self.get(what), other.get(what)));
        }
        self
    }

    pub fn plus(self, other: &Self) -> Self {
        self.with(other, u64::saturating_add)
    }

    pub fn minus(self, other: &Self) -> Self {
        self.with(other, u64::saturating_sub)
    }

    pub fn is_none(&self) -> bool {
        *self == Self::default()
    }

    /// The record that says so, of the things in `of`, those that whoever writes
    /// it counts.
    pub fn record(&self, of: &[What]) -> Value {
        let counted = of
            .iter()
            .map(|w| (w.name().to_owned(), self.get(*w).into()));
        record(counted)
    }
}

fn record(fields: impl Iterator<Item = (String, Value)>) -> Value {
    let mut all = Map::new();
    all.insert("format".to_owned(), 1.into());
    all.extend(fields);
    Value::Object(all)
}

impl Quota {
    /// The body of [`SET`]: `{"vms": 5, "volumes_gib": 500}`, a whole number for
    /// each thing that is limited, at least one.
    pub fn read(body: &Value) -> Result<Self, NotAQuota> {
        let fields = body.as_object().ok_or(NotAQuota::NotAnObject)?;
        let mut quota = Self::default();
        for (name, value) in fields {
            let what = What::ALL.into_iter().find(|w| w.name() == name);
            let what = what.ok_or_else(|| NotAQuota::Unknown(name.clone()))?;
            let n = value.as_u64().filter(|n| *n <= MOST);
            quota.set(what, Some(n.ok_or(NotAQuota::NotANumber(what))?));
        }
        if fields.is_empty() {
            return Err(NotAQuota::Empty);
        }
        Ok(quota)
    }

    /// The body that [`Quota::read`] reads as this.
    pub fn body(&self) -> Value {
        Value::Object(self.fields().collect())
    }

    /// The record of it.
    pub fn record(&self) -> Value {
        record(self.fields())
    }

    fn fields(&self) -> impl Iterator<Item = (String, Value)> {
        let limited = |w: What| Some((w.name().to_owned(), self.get(w)?.into()));
        What::ALL.into_iter().filter_map(limited)
    }

    /// Whether somebody who has `used` may turn `was`, a part of that, into
    /// `now`. What doesn't become more is allowed, whatever they have.
    pub fn allows(&self, used: &Used, was: &Used, now: &Used) -> Result<(), Over> {
        for what in What::ALL {
            let Some(limit) = self.get(what) else {
                continue;
            };
            let (was, now) = (was.get(what), now.get(what));
            let rest = used.get(what).saturating_sub(was);
            let would = rest.saturating_add(now);
            if now > was && would > limit {
                return Err(Over { what, would, limit });
            }
        }
        Ok(())
    }
}

/// A request would take more than the quota lets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Over {
    pub what: What,
    /// What they would have with it.
    pub would: u64,
    pub limit: u64,
}

impl fmt::Display for Over {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (would, limit) = (self.what.of(self.would), self.limit);
        write!(f, "that would be {would} in all, over the quota of {limit}")
    }
}

/// Why a body isn't a quota.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotAQuota {
    NotAnObject,
    /// It would limit nothing. [`DELETE`] is for that.
    Empty,
    Unknown(String),
    NotANumber(What),
}

impl fmt::Display for NotAQuota {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAnObject => f.write_str("a quota is an object"),
            Self::Empty => f.write_str("the quota limits nothing"),
            Self::Unknown(name) => {
                let known = What::ALL.map(What::name).join(", ");
                write!(f, "a quota has no {name:?}, only {known}")
            }
            Self::NotANumber(what) => {
                write!(f, "{} is not a whole number from 0 to {MOST}", what.name())
            }
        }
    }
}

/// Whether `key` is [`EVERYONE`] or a person: a principal as Felix has it, a
/// SHA-256 in hex. A name that is mistyped would else be a quota of nobody.
pub fn key_ok(key: &str) -> bool {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    key == EVERYONE || (key.len() == 64 && key.bytes().all(hex))
}

/// Every quota there is, by [its key](key_ok).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quotas(BTreeMap<String, Quota>);

impl Quotas {
    /// What `person` may have. Their own quota stands in place of everyone's as a
    /// whole: what it doesn't limit isn't limited for them.
    pub fn of(&self, person: &str) -> Quota {
        let quota = self.0.get(person).or_else(|| self.0.get(EVERYONE));
        quota.copied().unwrap_or_default()
    }

    /// Takes an accepted request of the type `kind`. None if it isn't about
    /// quotas; else the quota that `key` has now.
    pub fn take(
        &mut self,
        kind: &str,
        key: &str,
        body: &Value,
    ) -> Option<Result<Option<Quota>, NotAQuota>> {
        match kind {
            SET => Some(Quota::read(body).map(|quota| {
                self.0.insert(key.to_owned(), quota);
                Some(quota)
            })),
            DELETE => {
                self.0.remove(key);
                Some(Ok(None))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
