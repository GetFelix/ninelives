//! The bodies of the VM requests admission accepts, as vm-placement reads
//! them from its decisions (plan-request-shapes, `ninelives:vm/*@1`). Read
//! strictly: an unknown field is an error, as in every entry NineLives reads.
//!
//! What a person may ask for is checked here against vm-qemu's own limits;
//! what the controllers pick (a machine, MACs, volume ids, VLANs) is never in a
//! body.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

mod firewall;
mod storage;

pub use firewall::{
    FirewallActionAsk, FirewallDirectionAsk, FirewallProtocolAsk, FirewallRuleAsk,
    check_nic_firewall_ask,
};
pub use storage::{
    CephEncryption, OnStorage, OsdPorts, Storage, iqn_ok, iscsi_target_ok, nfs_path_ok, storage,
};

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

/// Longest volume name, the same as a VM's: each is one segment of a path, and a
/// path takes no longer one.
pub const MAX_VOLUME_NAME: usize = 64;

/// One disk a person asks for (volumes-and-networks.md, "Attaching"): a new
/// volume made for the VM (`size_gib`, with `image` and `name`), or one that
/// exists (`volume`), never both.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiskAsk {
    #[serde(default)]
    pub size_gib: Option<u32>,
    /// A volume that exists, by its name.
    #[serde(default)]
    pub volume: Option<String>,
    /// The new volume's name; [`default_name`] when left out.
    #[serde(default)]
    pub name: Option<String>,
    /// A NineLives image to fill a new volume from (#328), as `namespace/name`,
    /// or `namespace/id`.
    #[serde(default)]
    pub image: Option<String>,
    /// The storage box that a new volume is on, in place of a machine.
    #[serde(default)]
    pub storage: Option<OnStorage>,
    /// What the guest sees, `/dev/disk/by-id/virtio-<serial>`: 1 to 20 of
    /// `A-Z`, `a-z`, `0-9` and `-`. The volume's name when that fits, else the
    /// `disk<n>` a default name ends in, else the volume's id.
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub boot: bool,
    #[serde(default)]
    pub read_only: bool,
    /// The bus the guest sees it on: `virtio` when left out, or `scsi` or
    /// `sata` for a system installed elsewhere without virtio's driver
    /// (vm-import.md, "Disks and firmware").
    // Never skipped when it's the default: the controller's snapshot is
    // postcard, which reads fields by place, not by name.
    #[serde(default)]
    pub bus: BusAsk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BusAsk {
    #[default]
    Virtio,
    Scsi,
    Sata,
}

/// `uefi` when left out, or `bios` for a system installed without UEFI
/// (SeaBIOS: no variable store).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FirmwareAsk {
    #[default]
    Uefi,
    Bios,
}

fn yes() -> bool {
    true
}

/// Where a volume made by itself goes, when the person decides early.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnAsk {
    #[serde(default)]
    pub machine: Option<String>,
    #[serde(default)]
    pub labels: BTreeSet<String>,
}

/// The body of `volume/create@1`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeAsk {
    pub size_gib: u32,
    #[serde(default)]
    pub image: Option<String>,
    /// A snapshot to copy in place of an image, as `volume/snapshot`
    /// ([`snapshot_of`]).
    #[serde(default)]
    pub from: Option<String>,
    /// One disk of a backup to fill it from, in place of an image or a
    /// snapshot (vm-backup.md, "Restore"): a restore always makes a new
    /// volume.
    #[serde(default)]
    pub backup: Option<BackupAsk>,
    /// How many machines hold it: 1, and 2 once replicated volumes are
    /// measured (0022).
    #[serde(default = "one")]
    pub copies: u8,
    #[serde(default)]
    pub on: Option<OnAsk>,
    /// The storage box that it is on, in place of a machine.
    #[serde(default)]
    pub storage: Option<OnStorage>,
}

fn one() -> u8 {
    1
}

/// One disk of a VM's backup: the VM by name, the backup's id as
/// vm-backup's record has it, and the disk's place in the backup, from 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupAsk {
    pub vm: String,
    pub id: String,
    pub disk: u8,
}

/// The most disks a backup has, as a VM has (vm-qemu).
pub const MAX_BACKUP_DISKS: u8 = 8;

/// The body of `volume/grow@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrowAsk {
    pub size_gib: u32,
}

/// The body of `volume/snapshot@1`, `volume/rollback@1` and
/// `volume/delete-snapshot@1`: the snapshot's name, which it has among its
/// volume's.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotAsk {
    pub name: String,
}

/// One NIC: the NineLives network it is on. Its VLAN is the network's, and its
/// address is one that ipam gives it, or `address` if it asks for one
/// (volumes-and-networks.md, "Networks"). Whether it can have that one is ipam's
/// to say, which knows the network's range and who holds what.
///
/// An imported VM may also name its card's `mac` (vm-import.md, "The request";
/// requires `vm.import` in admission and must not collide with another VM's MAC).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NicAsk {
    pub network: String,
    // Always written: a snapshot has no names, only places.
    #[serde(default)]
    pub address: Option<Ipv4Addr>,
    // Always written: a snapshot has no names, only places.
    #[serde(default)]
    pub mac: Option<String>,
    /// Named security groups attached to this NIC (#340).
    // Always written: a snapshot has no names, only places.
    #[serde(default)]
    pub security_groups: Vec<String>,
    /// Explicit per-NIC firewall rules evaluated in order (#340).
    // Always written: a snapshot has no names, only places.
    #[serde(default)]
    pub firewall: Vec<FirewallRuleAsk>,
}

/// Source format of an imported VM (vm-import.md, "The request"; #341).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FromKind {
    Proxmox,
    Ovf,
}

impl FromKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxmox => "proxmox",
            Self::Ovf => "ovf",
        }
    }
}

/// Provenance of an imported VM (vm-import.md, "The request"; #341): where it
/// came from, recorded once on create and carried unchanged in the VM's
/// description. Has no effect on placement or scheduling.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FromAsk {
    pub kind: FromKind,
    /// Source VM id (for Proxmox, e.g. `"104"`).
    #[serde(default)]
    pub id: Option<String>,
    /// Original VM name before normalization or renaming.
    #[serde(default)]
    pub name: Option<String>,
    /// Backup or export timestamp in Unix seconds.
    #[serde(default)]
    pub taken: Option<i64>,
    /// Archive SHA-256 digest (`sha256:<64 hex>` or 64 lowercase hex digits).
    #[serde(default)]
    pub sha256: Option<String>,
    /// Source archive or configuration basename (never a directory path).
    #[serde(default)]
    pub file: Option<String>,
    /// Properties that differed when translated to NineLives.
    #[serde(default)]
    pub differs: Vec<String>,
    /// Properties left behind during import.
    #[serde(default)]
    pub stays: Vec<String>,
}

/// Bounds for [`FromAsk`] strings and lists.
pub const MAX_FROM_NOTES: usize = 64;

impl FromAsk {
    fn check(&self) -> Result<(), BodyError> {
        let printable = |s: &str, max: usize| {
            !s.is_empty() && s.len() <= max && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
        };
        if self.id.as_deref().is_some_and(|s| !printable(s, 64)) {
            return Err(BodyError::Limit(
                "from.id is not 1 to 64 printable ASCII bytes",
            ));
        }
        if self.name.as_deref().is_some_and(|s| !printable(s, 128)) {
            return Err(BodyError::Limit(
                "from.name is not 1 to 128 printable ASCII bytes",
            ));
        }
        if let Some(sum) = &self.sha256 {
            let hex = sum.strip_prefix("sha256:").unwrap_or(sum.as_str());
            if hex.len() != 64
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(BodyError::Limit(
                    "from.sha256 is not 64 lowercase hex digits (with optional sha256: prefix)",
                ));
            }
        }
        if let Some(file) = &self.file
            && (!printable(file, 255)
                || file.contains('/')
                || file.contains('\\')
                || file == "."
                || file == "..")
        {
            return Err(BodyError::Limit(
                "from.file is not a plain basename of 1 to 255 printable ASCII bytes",
            ));
        }
        if self.differs.len() > MAX_FROM_NOTES || self.differs.iter().any(|s| !printable(s, 256)) {
            return Err(BodyError::Limit(
                "from.differs has more than 64 entries or a non-printable entry over 256 bytes",
            ));
        }
        if self.stays.len() > MAX_FROM_NOTES || self.stays.iter().any(|s| !printable(s, 256)) {
            return Err(BodyError::Limit(
                "from.stays has more than 64 entries or a non-printable entry over 256 bytes",
            ));
        }
        Ok(())
    }
}

/// Parses a lowercase colon-separated unicast non-zero MAC address (`aa:bb:cc:dd:ee:ff`).
#[must_use]
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut bytes = [0u8; 6];
    let mut parts = text.split(':');
    for slot in &mut bytes {
        let oct = parts.next()?;
        if oct.len() != 2
            || !oct
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        *slot = u8::from_str_radix(oct, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    nl_vm_qemu::Mac::new(bytes).ok()?;
    Some(bytes)
}

/// What a cloud image's cloud-init is told. Its networks are NineLives'
/// leases, so a person names none.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CloudInitAsk {
    pub user: String,
    #[serde(default)]
    pub ssh_keys: Vec<String>,
    /// The VM's name when left out.
    #[serde(default)]
    pub host_name: Option<String>,
}

/// Failover restart priority (`vm-ha.md`): higher-priority VMs claim surviving
/// host capacity first when a machine is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Low,
    #[default]
    Normal,
    High,
    Critical,
}

impl Priority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Longest per-VM failover grace period a person may ask for: 24 hours.
pub const MAX_GRACE_S: u32 = 86_400;

/// App runner container-in-VM description (`docs/components/app-runner.md`),
/// held in place of `cloud_init` and written to the read-only `serial=app` disk.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppAsk {
    pub format: u32,
    pub containers: Vec<AppContainerAsk>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub generate: Vec<AppGenerateAsk>,
    #[serde(default)]
    pub answers: Vec<AppAnswerAsk>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppContainerAsk {
    pub name: String,
    pub disk: String,
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub user: String,
    #[serde(default = "app_root")]
    pub dir: String,
    #[serde(default)]
    pub volumes: BTreeMap<String, String>,
    #[serde(default)]
    pub check: Option<AppCheckAsk>,
}

fn app_root() -> String {
    "/".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppCheckAsk {
    pub http: u16,
    pub path: String,
    pub every_s: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppGenerateAsk {
    pub name: String,
    pub bytes: u32,
    pub file: String,
    #[serde(rename = "for")]
    pub for_: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppAnswerAsk {
    pub what: String,
    pub container: String,
    pub method: String,
    pub port: u16,
    pub path: String,
    pub within_ms: u32,
}

impl AppAsk {
    fn check(&self) -> Result<(), BodyError> {
        if self.format != 1 {
            return Err(BodyError::Limit("app.format is not 1"));
        }
        if self.containers.is_empty() || self.containers.len() > 4 {
            return Err(BodyError::Limit("app.containers is not 1 to 4"));
        }
        let mut vols = BTreeSet::new();
        for v in &self.volumes {
            if !name_ok(v) || v.len() > 18 || !vols.insert(v.as_str()) {
                return Err(BodyError::Limit(
                    "app.volumes has a duplicate or name not 1 to 18 of a-z, 0-9, '-'",
                ));
            }
        }
        let mut names = BTreeSet::new();
        let mut disks = BTreeSet::new();
        for c in &self.containers {
            if !name_ok(&c.name) || !names.insert(c.name.as_str()) {
                return Err(BodyError::Limit(
                    "app.containers has a duplicate or invalid name",
                ));
            }
            if !matches!(c.disk.as_str(), "c0" | "c1" | "c2" | "c3")
                || !disks.insert(c.disk.as_str())
            {
                return Err(BodyError::Limit(
                    "app container disk is not a unique c0..c3",
                ));
            }
            if c.args.is_empty()
                || c.args.len() > 256
                || c.args.iter().any(|a| a.len() > 4096 || a.contains('\0'))
            {
                return Err(BodyError::Limit(
                    "app container args is not 1 to 256 strings without NUL",
                ));
            }
            if c.env.len() > 256
                || c.env.iter().any(|(k, v)| {
                    k.is_empty()
                        || k.len() > 256
                        || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        || v.len() > 32 * 1024
                        || v.contains('\0')
                })
            {
                return Err(BodyError::Limit("app container env is invalid"));
            }
            if !c.dir.starts_with('/') || c.dir.contains('\0') || c.dir.contains("..") {
                return Err(BodyError::Limit(
                    "app container dir is not an absolute path",
                ));
            }
            for (v, target) in &c.volumes {
                if !vols.contains(v.as_str())
                    || !target.starts_with('/')
                    || target == "/"
                    || target.contains('\0')
                    || target.contains("..")
                {
                    return Err(BodyError::Limit("app container volume mount is invalid"));
                }
            }
            if let Some(ch) = &c.check
                && (ch.http == 0
                    || !ch.path.starts_with('/')
                    || ch.path.contains('?')
                    || ch.path.contains('\0')
                    || !(1..=3600).contains(&ch.every_s))
            {
                return Err(BodyError::Limit("app container check is invalid"));
            }
        }
        if !self.generate.is_empty() && self.volumes.is_empty() {
            return Err(BodyError::Limit(
                "app.generate requires at least one volume",
            ));
        }
        let mut gen_names = BTreeSet::new();
        for g in &self.generate {
            if !name_ok(&g.name)
                || !gen_names.insert(g.name.as_str())
                || !(16..=4096).contains(&g.bytes)
                || !g.file.starts_with('/')
                || g.file == "/"
                || g.file.contains('\0')
                || g.file.contains("..")
                || g.for_.is_empty()
                || !g.for_.iter().all(|c| names.contains(c.as_str()))
            {
                return Err(BodyError::Limit("app.generate entry is invalid"));
            }
        }
        if self.answers.len() > 32 {
            return Err(BodyError::Limit("app.answers has more than 32 entries"));
        }
        let mut whats = BTreeSet::new();
        for a in &self.answers {
            if a.what.is_empty()
                || !whats.insert(a.what.as_str())
                || !names.contains(a.container.as_str())
                || !matches!(
                    a.method.as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
                )
                || a.port == 0
                || !a.path.starts_with('/')
                || a.path.contains('\0')
                || !(1..=600_000).contains(&a.within_ms)
            {
                return Err(BodyError::Limit("app.answers entry is invalid"));
            }
        }
        let bytes = serde_json::to_vec(self)
            .map_err(|_| BodyError::Limit("app description could not be serialized"))?;
        if bytes.len() > nl_vm_qemu::MAX_DESCRIPTION {
            return Err(BodyError::Limit("app description exceeds 64 KiB"));
        }
        Ok(())
    }
}

/// The body of `vm/create@1` and `vm/reconfigure@1`, whole.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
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
    /// The firmware it boots with. A reconfigure may change it; it takes
    /// effect at the VM's next start, as the rest does.
    #[serde(default)]
    pub firmware: FirmwareAsk,
    /// A create's: false makes the VM and leaves it off, as an import
    /// does until it is looked at (vm-import.md). A reconfigure has none.
    #[serde(default = "yes")]
    pub start: bool,
    /// ISO images in CD drives, read-only, on the SATA controller's ports
    /// (vm-images.md, "A VM names an image"): an installer boots from one.
    // Never skipped: the controller's snapshot is postcard.
    #[serde(default)]
    pub cds: Vec<CdAsk>,
    /// The machine it runs on, and no other (vm-placement.md, "Where a VM
    /// goes").
    #[serde(default)]
    pub machine: Option<String>,
    /// VMs of one owner with the same `spread` run on different machines.
    #[serde(default)]
    pub spread: Option<String>,
    /// Failover restart priority: `critical`, `high`, `normal` (default), or `low`.
    // Never skipped: the controller's snapshot is postcard.
    #[serde(default)]
    pub priority: Priority,
    /// Seconds after a machine loses its lease before `vm-ha` moves this VM.
    /// `None` uses `vm-ha`'s default.
    // Never skipped: the controller's snapshot is postcard.
    #[serde(default)]
    pub grace_s: Option<u32>,
    /// App runner description (`docs/components/app-runner.md`), in place of
    /// `cloud_init`.
    // Never skipped: the controller's snapshot is postcard.
    #[serde(default)]
    pub app: Option<Box<AppAsk>>,
    /// Provenance of an imported VM (`docs/components/vm-import.md`, #341).
    // Never skipped: the controller's snapshot is postcard.
    #[serde(default)]
    pub from: Option<Box<FromAsk>>,
}

/// The most CD drives a VM has.
pub const MAX_CDS: usize = 2;

/// An ISO image in a CD drive.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CdAsk {
    /// `namespace/name`, or `namespace/id`, of an image of kind `iso`.
    pub image: String,
    /// It is the one the VM boots from, as an installer's.
    #[serde(default)]
    pub boot: bool,
}

/// The most VMs of one copy: an app has no more programs.
pub const MAX_COPIED: usize = 32;

/// The body of `vm/copy@1`: all the VMs of an app's copy, since their volumes
/// are of one moment (copies-and-undo.md). Its key is the copy's name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyAsk {
    /// When it ends, in seconds since 1970.
    pub ends: u64,
    /// Each new VM, by its name.
    pub vms: BTreeMap<String, CopiedAsk>,
    /// The network that stands for each of the app's own. A card on any other is
    /// there with its cable out.
    #[serde(default)]
    pub networks: BTreeMap<String, String>,
}

/// One VM of a copy.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopiedAsk {
    /// The VM it is a copy of.
    pub of: String,
    /// Less than the original has, where there isn't as much to spare.
    #[serde(default)]
    pub vcpus: Option<u16>,
    #[serde(default)]
    pub memory_mib: Option<u32>,
}

/// How a stop is asked for: the power button, then a kill after
/// `within_s` (the driver's own 120 s without it), or the plug at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum How {
    Clean,
    Forced,
}

/// The longest a stop may give a guest: an hour, as vm-qemu reads it.
pub const MAX_STOP_S: u32 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StopAsk {
    pub how: How,
    #[serde(default)]
    pub within_s: Option<u32>,
}

/// What happens to a deleted VM's volumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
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

/// Provenance recorded in a `vm/create@1` or `vm/reconfigure@1` body by
/// `fx undo` (copies-and-undo.md, "Rules"): `{"to": <request>}` naming the
/// `sys.intake` offset it puts the VM back to, or `{"time": "<rfc3339>"}`
/// when reverting to a timestamp with no prior request number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoMeta {
    pub to: Option<u64>,
    pub time: Option<String>,
}

/// Reads the optional `undo` metadata field from a VM request body.
pub fn undo_meta(value: &serde_json::Value) -> Result<Option<UndoMeta>, BodyError> {
    let Some(fields) = value.as_object() else {
        return Err(BodyError::Shape("the body is not an object".to_owned()));
    };
    match fields.get("undo") {
        None => Ok(None),
        Some(undo) => parse_undo(undo).map(Some),
    }
}

fn parse_undo(value: &serde_json::Value) -> Result<UndoMeta, BodyError> {
    let Some(fields) = value.as_object() else {
        return Err(BodyError::Shape(
            r#"undo is not {"to": <request>}"#.to_owned(),
        ));
    };
    let mut rest = fields.clone();
    let to = match rest.remove("to") {
        None => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n),
            None => {
                return Err(BodyError::Shape(
                    "undo.to is not a request offset".to_owned(),
                ));
            }
        },
    };
    let time = match rest.remove("time") {
        None => None,
        Some(serde_json::Value::String(s))
            if !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| (0x20..=0x7e).contains(&b)) =>
        {
            Some(s)
        }
        Some(_) => {
            return Err(BodyError::Limit(
                "undo.time is not 1 to 64 printable ASCII bytes",
            ));
        }
    };
    if let Some(field) = rest.keys().next() {
        return Err(BodyError::Shape(format!(
            "undo.{field:?} is not a field this build knows"
        )));
    }
    if to.is_none() && time.is_none() {
        return Err(BodyError::Shape(
            r#"undo must name "to" or "time""#.to_owned(),
        ));
    }
    Ok(UndoMeta { to, time })
}

fn parse<'a, T: Deserialize<'a>>(value: &'a serde_json::Value) -> Result<T, BodyError> {
    T::deserialize(value).map_err(|e| BodyError::Shape(e.to_string()))
}

/// A create's or reconfigure's body, checked. Optional `undo` provenance is
/// validated strictly and stripped before building [`VmAsk`], so undo does
/// not alter the controller's state or subsequent undo diffs.
pub fn vm(value: &serde_json::Value) -> Result<VmAsk, BodyError> {
    let ask: VmAsk = if let Some(fields) = value.as_object()
        && let Some(undo) = fields.get("undo")
    {
        parse_undo(undo)?;
        let mut stripped = fields.clone();
        stripped.remove("undo");
        let cleaned = serde_json::Value::Object(stripped);
        parse(&cleaned)?
    } else {
        parse(value)?
    };
    ask.check()?;
    Ok(ask)
}

/// A reconfigure's body: a create's without `start`, since a running VM
/// takes its new spec at its next start and a stopped one stays stopped.
pub fn reconfigure(value: &serde_json::Value) -> Result<VmAsk, BodyError> {
    if value.get("start").is_some() {
        return Err(BodyError::Limit("start is a create's"));
    }
    vm(value)
}

/// A copy's body, checked.
pub fn copy(value: &serde_json::Value) -> Result<CopyAsk, BodyError> {
    let ask: CopyAsk = parse(value)?;
    if ask.vms.is_empty() || ask.vms.len() > MAX_COPIED {
        return Err(BodyError::Limit("a copy has 1 to 32 VMs"));
    }
    let named = ask
        .vms
        .iter()
        .all(|(name, vm)| name_ok(name) && name_ok(&vm.of));
    let networks = ask.networks.iter().flat_map(|(of, to)| [of, to]);
    if !named || !networks.into_iter().all(|n| name_ok(n)) {
        return Err(BodyError::Limit("a name in it isn't one"));
    }
    let of: BTreeSet<&String> = ask.vms.values().map(|vm| &vm.of).collect();
    if of.len() != ask.vms.len() || ask.networks.len() > MAX_COPIED {
        return Err(BodyError::Limit("a VM is copied once in a copy"));
    }
    Ok(ask)
}

pub fn stop(value: &serde_json::Value) -> Result<StopAsk, BodyError> {
    let ask: StopAsk = parse(value)?;
    if ask.within_s.is_some_and(|w| w > MAX_STOP_S) {
        return Err(BodyError::Limit("within_s is over 3600"));
    }
    Ok(ask)
}

impl StopAsk {
    /// Whether the driver needs to be told: a forced stop or a time of its
    /// own. Anything else is the default, which an entry leaves out, so a
    /// driver from before stops were told reads it as it did.
    #[must_use]
    pub fn told(self) -> bool {
        self.how == How::Forced || self.within_s.is_some()
    }
}

pub fn delete(value: &serde_json::Value) -> Result<DeleteAsk, BodyError> {
    parse(value)
}

pub fn start(value: &serde_json::Value) -> Result<Empty, BodyError> {
    parse(value)
}

/// What `vm/migrate@1` asks for: an optional destination machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrateAsk {
    /// Destination machine; when omitted, `vm-placement` chooses the best
    /// eligible peer with current copies / storage-box access and room.
    #[serde(default)]
    pub to: Option<String>,
}

pub fn migrate(value: &serde_json::Value) -> Result<MigrateAsk, BodyError> {
    let ask: MigrateAsk = parse(value)?;
    if ask.to.as_deref().is_some_and(|m| !name_ok(m)) {
        return Err(BodyError::Limit(
            "to is not a machine's name: 1 to 64 of a-z, 0-9 and '-'",
        ));
    }
    Ok(ask)
}

/// A `volume/create@1` body, checked.
pub fn volume(value: &serde_json::Value) -> Result<VolumeAsk, BodyError> {
    let ask: VolumeAsk = parse(value)?;
    size_ok(ask.size_gib)?;
    if ask.image.as_deref().is_some_and(|i| !image_ok(i)) {
        return Err(BodyError::Limit("image is not namespace/name"));
    }
    if let Some(from) = &ask.from {
        if snapshot_of(from).is_none() {
            return Err(BodyError::Limit("from is not volume/snapshot"));
        }
        if ask.image.is_some() {
            return Err(BodyError::Limit("a volume is of an image or a snapshot"));
        }
    }
    if let Some(b) = &ask.backup {
        if ask.image.is_some() || ask.from.is_some() {
            return Err(BodyError::Limit(
                "a volume is of an image, a snapshot or a backup",
            ));
        }
        if !vm_name_ok(&b.vm) || !backup_id_ok(&b.id) || b.disk >= MAX_BACKUP_DISKS {
            return Err(BodyError::Limit(
                "backup is {vm, id, disk}: a VM's name, a backup's id, a disk from 0 to 7",
            ));
        }
    }
    if !(1..=2).contains(&ask.copies) {
        return Err(BodyError::Limit("copies is not 1 or 2"));
    }
    if let Some(on) = &ask.on
        && (on.machine.as_deref().is_some_and(|m| !name_ok(m))
            || on.labels.len() > MAX_LABELS
            || on.labels.iter().any(|l| !label_ok(l)))
    {
        return Err(BodyError::Limit(
            "on.machine is not a name, or more than 16 labels or one not a name",
        ));
    }
    if let Some(on) = &ask.on
        && crate::pick::exclusive_conflict(&on.labels).is_some()
    {
        return Err(BodyError::Limit(
            "conflicting tenant, trust, or dedicated labels",
        ));
    }
    if let Some(storage) = &ask.storage {
        storage.check()?;
        if ask.on.is_some() || ask.copies != 1 {
            return Err(BodyError::Limit(
                "a volume on a storage box is on no machine, and has no copies",
            ));
        }
        if ask.from.is_some() || ask.backup.is_some() {
            return Err(BodyError::Limit(
                "a volume on a storage box is not filled from a snapshot or a backup",
            ));
        }
    }
    Ok(ask)
}

/// A `volume/grow@1` body, checked.
pub fn grow(value: &serde_json::Value) -> Result<GrowAsk, BodyError> {
    let ask: GrowAsk = parse(value)?;
    size_ok(ask.size_gib)?;
    Ok(ask)
}

/// A `volume/snapshot@1`, `volume/rollback@1` or `volume/delete-snapshot@1`
/// body, checked.
pub fn snapshot(value: &serde_json::Value) -> Result<SnapshotAsk, BodyError> {
    let ask: SnapshotAsk = parse(value)?;
    if !volume_name_ok(&ask.name) {
        return Err(BodyError::Limit(
            "a snapshot's name is 1 to 64 of a-z, 0-9 and -",
        ));
    }
    Ok(ask)
}

/// The volume and the snapshot that `volume/snapshot` names.
pub fn snapshot_of(from: &str) -> Option<(&str, &str)> {
    let (volume, snapshot) = from.split_once('/')?;
    (volume_name_ok(volume) && volume_name_ok(snapshot)).then_some((volume, snapshot))
}

/// A `volume/delete@1` body: nothing.
pub fn empty(value: &serde_json::Value) -> Result<Empty, BodyError> {
    parse(value)
}

/// The most labels a machine is given by `machine/labels@1`, and so the most
/// one request names: as many as its image may give it.
pub const MAX_MACHINE_LABELS: usize = 64;

/// The body of `machine/labels@1` (vm-placement.md, "Labels an operator
/// sets"): for each label named, `true` when the machine carries it, `false`
/// when it doesn't whatever its image says, and `null` to take back what was
/// set, so that the image's word counts again. A label it doesn't name stays
/// as it was.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelsAsk {
    pub labels: BTreeMap<String, Option<bool>>,
}

/// A `machine/labels@1` body, checked: 1 to 64 labels, each a name or
/// `key=value` label as a VM's `on` and a machine's image name them.
pub fn labels(value: &serde_json::Value) -> Result<LabelsAsk, BodyError> {
    let ask: LabelsAsk = parse(value)?;
    if ask.labels.is_empty() || ask.labels.len() > MAX_MACHINE_LABELS {
        return Err(BodyError::Limit("labels names 1 to 64 labels"));
    }
    if ask.labels.keys().any(|l| !label_ok(l)) {
        return Err(BodyError::Limit(
            "a label is not 1 to 64 of a-z, 0-9 and '-' (or key=value of those)",
        ));
    }
    Ok(ask)
}

/// A placement label: either a single name (`ssd`) or `key=value`
/// (`tenant=acme`, `trust=untrusted`, `site=dc1`), at most 64 bytes total.
pub fn label_ok(s: &str) -> bool {
    if s.len() > 64 {
        return false;
    }
    match s.split_once('=') {
        Some((k, v)) => name_ok(k) && name_ok(v),
        None => name_ok(s),
    }
}

fn name_ok(s: &str) -> bool {
    nl_vm_qemu::VmId::new(s).is_ok()
}

/// A VM's name: 1 to 64 of `a-z`, `0-9` and `-`.
pub fn vm_name_ok(s: &str) -> bool {
    name_ok(s)
}

/// A backup's id, as nl-backup takes one: 1 to 128 of ASCII letters,
/// digits, `-`, `_` and `.`, and not `.` or `..`.
pub fn backup_id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && s != "."
        && s != ".."
}

/// A volume's name: 1 to 64 of `a-z`, `0-9` and `-`.
pub fn volume_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_VOLUME_NAME
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The name of a VM's `n`th disk that wasn't given one: `<vm>-disk<n>`, with as
/// much of a long VM's name as fits.
pub fn default_name(vm: &str, n: usize) -> String {
    let end = format!("-disk{n}");
    let room = MAX_VOLUME_NAME.saturating_sub(end.len());
    let mut name: String = vm.chars().take(room).collect();
    name.push_str(&end);
    name
}

/// A disk serial vm-qemu takes.
pub fn serial_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// An image as `namespace/name` or `namespace/id`. A name is 1 to 64 of `a-z`,
/// `0-9`, `-` and `.` (vm-images.md), as an id is.
fn image_ok(i: &str) -> bool {
    let of = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.');
    i.split_once('/').is_some_and(|(n, name)| {
        name_ok(n) && (1..=64).contains(&name.len()) && name.bytes().all(of)
    })
}

fn size_ok(gib: u32) -> Result<(), BodyError> {
    if gib == 0 || gib > MAX_DISK_GIB {
        return Err(BodyError::Limit("size_gib is not 1 to 65536"));
    }
    Ok(())
}

/// Takes out of an object, and out of what is in it, each field that is null.
fn without_nulls(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(fields) => {
            fields.retain(|_, v| !v.is_null());
            fields.values_mut().for_each(without_nulls);
        }
        serde_json::Value::Array(all) => all.iter_mut().for_each(without_nulls),
        _ => {}
    }
}

impl VmAsk {
    /// The body as a request has it, without what isn't asked for. The derived
    /// form writes every field, since a snapshot of the controller needs each
    /// in its place.
    pub fn write(&self) -> serde_json::Value {
        let mut body = serde_json::to_value(self).unwrap_or_default();
        without_nulls(&mut body);
        // Nor what a request that leaves them out means.
        if let Some(fields) = body.as_object_mut() {
            fields.retain(|k, v| match k.as_str() {
                "firmware" => v != "uefi",
                "start" => v != true,
                "cds" => v.as_array().is_some_and(|a| !a.is_empty()),
                _ => true,
            });
            if let Some(serde_json::Value::Array(disks)) = fields.get_mut("disks") {
                for disk in disks
                    .iter_mut()
                    .filter_map(serde_json::Value::as_object_mut)
                {
                    disk.retain(|k, v| k != "bus" || v != "virtio");
                }
            }
            if let Some(serde_json::Value::Array(nics)) = fields.get_mut("nics") {
                for nic in nics.iter_mut().filter_map(serde_json::Value::as_object_mut) {
                    nic.retain(|k, v| match k.as_str() {
                        "security_groups" | "firewall" => {
                            v.as_array().is_some_and(|a| !a.is_empty())
                        }
                        _ => true,
                    });
                }
            }
            if let Some(serde_json::Value::Object(from)) = fields.get_mut("from") {
                from.retain(|k, v| match k.as_str() {
                    "differs" | "stays" => v.as_array().is_some_and(|a| !a.is_empty()),
                    _ => true,
                });
            }
        }
        body
    }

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
        if self.cloud_init.is_some() && self.app.is_some() {
            return Err(BodyError::Limit(
                "a VM has either cloud_init or app, not both",
            ));
        }
        let seed = usize::from(self.cloud_init.is_some() || self.app.is_some());
        let all = self.disks.len().saturating_add(self.cds.len());
        if self.disks.is_empty() || all.saturating_add(seed) > nl_vm_qemu::MAX_DISKS {
            return Err(BodyError::Limit(
                "not 1 to 8 disks, counting the CDs and the cloud-init seed or app description",
            ));
        }
        if self.cds.len() > MAX_CDS {
            return Err(BodyError::Limit("more than 2 CDs"));
        }
        let boots = self.disks.iter().filter(|d| d.boot).count();
        if boots.saturating_add(self.cds.iter().filter(|c| c.boot).count()) != 1 {
            return Err(BodyError::Limit("not exactly one boot disk or CD"));
        }
        let sata = || self.disks.iter().filter(|d| d.bus == BusAsk::Sata);
        let ports = sata().count().saturating_add(self.cds.len());
        if ports > nl_vm_qemu::MAX_SATA || sata().any(|d| d.read_only) {
            return Err(BodyError::Limit(
                "more than 6 SATA disks and CDs, or a SATA disk read-only: SATA has no read-only disk",
            ));
        }
        if self.cds.iter().any(|c| !image_ok(&c.image)) {
            return Err(BodyError::Limit("a CD's image is not namespace/name"));
        }
        let mut named = BTreeSet::new();
        for d in &self.disks {
            match (d.size_gib, &d.volume) {
                (Some(gib), None) => size_ok(gib)?,
                (None, Some(v)) => {
                    if !volume_name_ok(v) {
                        return Err(BodyError::Limit("a disk's volume is not a volume name"));
                    }
                    if d.image.is_some() || d.name.is_some() || d.storage.is_some() {
                        return Err(BodyError::Limit(
                            "a disk that names a volume has no image, name or storage of its own",
                        ));
                    }
                }
                (None, None) if d.image.is_some() && d.read_only => {
                    if d.name.is_some() || d.storage.is_some() {
                        return Err(BodyError::Limit(
                            "a read-only shared image disk has no volume name or storage",
                        ));
                    }
                }
                _ => {
                    return Err(BodyError::Limit(
                        "a disk is not one of size_gib, volume, or a read-only image",
                    ));
                }
            }
            if let Some(n) = d.volume.as_ref().or(d.name.as_ref()) {
                if !volume_name_ok(n) {
                    return Err(BodyError::Limit("a disk's name is not a volume name"));
                }
                if !named.insert(n) {
                    return Err(BodyError::Limit("a volume is named twice"));
                }
            }
            if let Some(storage) = &d.storage {
                storage.check()?;
            }
            if d.image.as_deref().is_some_and(|i| !image_ok(i)) {
                return Err(BodyError::Limit("a disk's image is not namespace/name"));
            }
            if d.serial.as_deref().is_some_and(|s| !serial_ok(s)) {
                return Err(BodyError::Limit(
                    "a disk's serial is not 1 to 20 of A-Z, a-z, 0-9 and '-'",
                ));
            }
            if self.app.is_some() && d.serial.as_deref() == Some("app") {
                return Err(BodyError::Limit(
                    "serial 'app' is reserved for the app description disk",
                ));
            }
        }
        if self.nics.len() > nl_vm_qemu::MAX_NICS {
            return Err(BodyError::Limit("more than 4 NICs"));
        }
        if self.nics.iter().any(|n| !name_ok(&n.network)) {
            return Err(BodyError::Limit("a NIC's network is not a name"));
        }
        let mut fixed = BTreeSet::new();
        for n in self.nics.iter().filter(|n| n.address.is_some()) {
            if !fixed.insert((&n.network, n.address)) {
                return Err(BodyError::Limit("two NICs ask for one address"));
            }
        }
        let mut macs = BTreeSet::new();
        for n in &self.nics {
            if let Some(mac) = &n.mac {
                let Some(parsed) = parse_mac(mac) else {
                    return Err(BodyError::Limit(
                        "a NIC's mac is not a unicast non-zero aa:bb:cc:dd:ee:ff",
                    ));
                };
                if !macs.insert(parsed) {
                    return Err(BodyError::Limit("two NICs ask for one MAC"));
                }
            }
            check_nic_firewall_ask(&n.security_groups, &n.firewall)?;
        }
        if self.on.len() > MAX_LABELS || self.on.iter().any(|l| !label_ok(l)) {
            return Err(BodyError::Limit("more than 16 labels, or one not a name"));
        }
        if crate::pick::exclusive_conflict(&self.on).is_some() {
            return Err(BodyError::Limit(
                "conflicting tenant, trust, or dedicated labels",
            ));
        }
        if self.machine.as_deref().is_some_and(|m| !name_ok(m)) {
            return Err(BodyError::Limit("machine is not a name"));
        }
        if self
            .spread
            .as_deref()
            .is_some_and(|s| !name_ok(s) || s.len() > 32)
        {
            return Err(BodyError::Limit(
                "spread is not 1 to 32 of a-z, 0-9 and '-'",
            ));
        }
        if self.grace_s.is_some_and(|g| g > MAX_GRACE_S) {
            return Err(BodyError::Limit("grace_s is more than 86400 seconds"));
        }
        if self.machine.is_some() && self.grace_s.is_some() {
            return Err(BodyError::Limit(
                "a VM pinned to a machine does not fail over; drop grace_s or machine",
            ));
        }
        if let Some(c) = &self.cloud_init
            && c.host_name.as_deref().is_some_and(|h| !name_ok(h))
        {
            return Err(BodyError::Limit("cloud_init.host_name is not a name"));
        }
        if let Some(app) = &self.app {
            app.check()?;
        }
        if let Some(from) = &self.from {
            from.check()?;
        }
        Ok(())
    }

    /// The room on a machine this asks for beside the volumes it names:
    /// vCPUs, MiB, and the pool bytes of its variable store and new disks.
    pub fn need(&self) -> Need {
        self.disks
            .iter()
            .filter(|d| d.storage.is_none())
            .filter_map(|d| d.size_gib.map(|g| Need::volume(gib(g))))
            .fold(self.base(), Need::plus)
    }

    /// Whether it asks for what an Arm machine hasn't got: BIOS, or a disk on
    /// SATA. A CD drive is on another controller there (vm-qemu).
    pub fn needs_pc(&self) -> bool {
        self.firmware == FirmwareAsk::Bios || self.disks.iter().any(|d| d.bus == BusAsk::Sata)
    }

    /// What the VM itself takes, its volumes aside: vCPUs, MiB and its
    /// variable store. An Arm machine's is longer ([`crate::pick::more_on`]).
    pub fn base(&self) -> Need {
        Need {
            vcpus: u32::from(self.vcpus),
            memory_mib: u64::from(self.memory_mib),
            pool_bytes: crate::VARS_BYTES,
            files: 1,
        }
    }
}

/// `n` GiB in bytes.
pub fn gib(n: u32) -> u64 {
    u64::from(n).saturating_mul(1 << 30)
}

/// Room on a machine: what a VM takes, or what is left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct Need {
    pub vcpus: u32,
    pub memory_mib: u64,
    pub pool_bytes: u64,
    /// Files in storage-local's pool: one per volume, and a VM's variable store.
    pub files: u32,
}

impl Need {
    /// What a volume of `bytes` takes.
    pub fn volume(bytes: u64) -> Need {
        Need {
            pool_bytes: bytes,
            files: 1,
            ..Need::default()
        }
    }

    pub fn plus(self, o: Need) -> Need {
        Need {
            vcpus: self.vcpus.saturating_add(o.vcpus),
            memory_mib: self.memory_mib.saturating_add(o.memory_mib),
            pool_bytes: self.pool_bytes.saturating_add(o.pool_bytes),
            files: self.files.saturating_add(o.files),
        }
    }

    pub fn minus(self, o: Need) -> Need {
        Need {
            vcpus: self.vcpus.saturating_sub(o.vcpus),
            memory_mib: self.memory_mib.saturating_sub(o.memory_mib),
            pool_bytes: self.pool_bytes.saturating_sub(o.pool_bytes),
            files: self.files.saturating_sub(o.files),
        }
    }
}

#[cfg(test)]
mod tests;
