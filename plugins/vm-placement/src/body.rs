//! The bodies of the VM requests admission accepts, as vm-placement reads
//! them from its decisions (plan-request-shapes, `ninelives:vm/*@1`). Read
//! strictly: an unknown field is an error, as in every entry NineLives reads.
//!
//! What a person may ask for is checked here against vm-qemu's own limits;
//! what the controller picks (a machine, MACs, volume ids, VLANs, the guest's
//! addresses) is never in a body.

use std::collections::BTreeSet;

use serde::Deserialize;

/// Largest disk, in GiB.
pub const MAX_DISK_GIB: u32 = 65_536;
/// Most labels a create may ask a machine for.
pub const MAX_LABELS: usize = 16;

/// Why a body was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyError {
    /// Not JSON of the type's shape, or an unknown field.
    Shape(String),
    /// Outside vm-qemu's limits, with which one.
    Limit(&'static str),
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shape(e) => write!(f, "not a VM request's body: {e}"),
            Self::Limit(what) => f.write_str(what),
        }
    }
}

/// One disk a person asks for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskAsk {
    pub size_gib: u32,
    /// A NineLives image to fill it from (#328), as `namespace/id`.
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub boot: bool,
    #[serde(default)]
    pub read_only: bool,
}

/// One NIC: the NineLives network it is on. Its VLAN is the network's.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NicAsk {
    pub network: String,
}

/// What a cloud image's cloud-init is told. Its networks are NineLives'
/// leases, so a person names none.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudInitAsk {
    pub user: String,
    #[serde(default)]
    pub ssh_keys: Vec<String>,
    /// The VM's name when left out.
    #[serde(default)]
    pub host_name: Option<String>,
}

/// The body of `vm/create@1` and `vm/reconfigure@1`, whole.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmAsk {
    pub vcpus: u16,
    pub memory_mib: u32,
    pub disks: Vec<DiskAsk>,
    #[serde(default)]
    pub nics: Vec<NicAsk>,
    #[serde(default)]
    pub cloud_init: Option<CloudInitAsk>,
    /// Labels the machine must carry.
    #[serde(default)]
    pub on: BTreeSet<String>,
}

/// How a stop is asked for. The first driver powers down and kills after
/// its own limit whatever this says; it is kept for the one that reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum How {
    Clean,
    Forced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopAsk {
    pub how: How,
    #[serde(default)]
    pub within_s: Option<u32>,
}

/// What happens to a deleted VM's volumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Volumes {
    Keep,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteAsk {
    pub volumes: Volumes,
}

/// A body with nothing in it: `vm/start@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

fn parse<'a, T: Deserialize<'a>>(value: &'a serde_json::Value) -> Result<T, BodyError> {
    T::deserialize(value).map_err(|e| BodyError::Shape(e.to_string()))
}

/// A create's or reconfigure's body, checked.
pub fn vm(value: &serde_json::Value) -> Result<VmAsk, BodyError> {
    let ask: VmAsk = parse(value)?;
    ask.check()?;
    Ok(ask)
}

pub fn stop(value: &serde_json::Value) -> Result<StopAsk, BodyError> {
    parse(value)
}

pub fn delete(value: &serde_json::Value) -> Result<DeleteAsk, BodyError> {
    parse(value)
}

pub fn start(value: &serde_json::Value) -> Result<Empty, BodyError> {
    parse(value)
}

fn name_ok(s: &str) -> bool {
    nl_vm_qemu::VmId::new(s).is_ok()
}

impl VmAsk {
    /// vm-qemu's limits (`VmSpec::check`), and what this controller needs
    /// on top. The spec it writes is checked again whole before it is.
    pub fn check(&self) -> Result<(), BodyError> {
        if self.vcpus == 0 || self.vcpus > 64 {
            return Err(BodyError::Limit("vcpus is not 1 to 64"));
        }
        if !(128..=1 << 20).contains(&self.memory_mib) || !self.memory_mib.is_multiple_of(2) {
            return Err(BodyError::Limit(
                "memory_mib is not 128 to 1048576, a multiple of 2",
            ));
        }
        let seed = usize::from(self.cloud_init.is_some());
        if self.disks.is_empty() || self.disks.len().saturating_add(seed) > nl_vm_qemu::MAX_DISKS {
            return Err(BodyError::Limit(
                "not 1 to 8 disks, counting the cloud-init seed as one",
            ));
        }
        if self.disks.iter().filter(|d| d.boot).count() != 1 {
            return Err(BodyError::Limit("not exactly one boot disk"));
        }
        if self
            .disks
            .iter()
            .any(|d| d.size_gib == 0 || d.size_gib > MAX_DISK_GIB)
        {
            return Err(BodyError::Limit("a disk's size_gib is not 1 to 65536"));
        }
        if self.disks.iter().any(|d| {
            d.image.as_deref().is_some_and(|i| {
                i.split_once('/')
                    .is_none_or(|(n, id)| !name_ok(n) || !name_ok(id))
            })
        }) {
            return Err(BodyError::Limit("a disk's image is not namespace/id"));
        }
        if self.nics.len() > nl_vm_qemu::MAX_NICS {
            return Err(BodyError::Limit("more than 4 NICs"));
        }
        if self.nics.iter().any(|n| !name_ok(&n.network)) {
            return Err(BodyError::Limit("a NIC's network is not a name"));
        }
        if self.on.len() > MAX_LABELS || self.on.iter().any(|l| !name_ok(l)) {
            return Err(BodyError::Limit("more than 16 labels, or one not a name"));
        }
        if let Some(c) = &self.cloud_init
            && c.host_name.as_deref().is_some_and(|h| !name_ok(h))
        {
            return Err(BodyError::Limit("cloud_init.host_name is not a name"));
        }
        Ok(())
    }

    /// The room on a machine this asks for: vCPUs, MiB and pool bytes.
    pub fn need(&self) -> Need {
        Need {
            vcpus: u32::from(self.vcpus),
            memory_mib: u64::from(self.memory_mib),
            pool_bytes: self
                .disks
                .iter()
                .map(|d| gib(d.size_gib))
                .fold(crate::VARS_BYTES, u64::saturating_add),
        }
    }
}

/// `n` GiB in bytes.
pub fn gib(n: u32) -> u64 {
    u64::from(n).saturating_mul(1 << 30)
}

/// Room on a machine: what a VM takes, or what is left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Need {
    pub vcpus: u32,
    pub memory_mib: u64,
    pub pool_bytes: u64,
}

impl Need {
    pub fn plus(self, o: Need) -> Need {
        Need {
            vcpus: self.vcpus.saturating_add(o.vcpus),
            memory_mib: self.memory_mib.saturating_add(o.memory_mib),
            pool_bytes: self.pool_bytes.saturating_add(o.pool_bytes),
        }
    }

    pub fn minus(self, o: Need) -> Need {
        Need {
            vcpus: self.vcpus.saturating_sub(o.vcpus),
            memory_mib: self.memory_mib.saturating_sub(o.memory_mib),
            pool_bytes: self.pool_bytes.saturating_sub(o.pool_bytes),
        }
    }
}

#[cfg(test)]
mod tests;
