//! What the VM driver reads from the placement controller's view `desired`,
//! as JSON, and what it writes as a VM's status in its observed entry.
//!
//! Three kinds of desired entry concern it:
//!
//! - `vm-qemu.host.<host>`, which the placement controller writes: the VMs
//!   placed on the host, by id. The driver follows this one key and claims
//!   each VM it lists, so it needs no listing of the cache.
//! - `vm-qemu.vm.<id>`, one per VM: its power state and spec.
//! - `vm-qemu.copy.<copy>.<host>`, this host's part of a copy ([`crate::copy`]).
//!
//! All are read strictly: an unknown field, a format other than this
//! build's, or a spec `VmSpec::check` refuses is an error, and the driver
//! acts on nothing from that entry.

use std::net::Ipv4Addr;

use anyhow::{Context as _, Result, bail};
use nl_vm_qemu::{
    Addressing, App, Bus, CloudInit, Desired, Disk, Firmware, Mac, Nic, Power, Provider, Qemu,
    Source, Stop, VmId, VmSpec,
};
use serde::Deserialize;

/// The format of both entries this build reads.
pub const FORMAT: u32 = 1;
/// The plugin's stream name, the first part of every key it claims.
pub const PLUGIN: &str = "vm-qemu";
/// Most VMs one host's entry lists.
pub const MAX_VMS: usize = 4096;
/// Longest desired entry read: a VM's spec with a full seed is a few KiB, a
/// host's list of 4096 ids under 300 KiB.
pub const MAX_ENTRY: usize = 512 * 1024;

/// The desired entry listing a host's VMs.
pub fn host_key(host: &str) -> String {
    format!("{PLUGIN}.host.{host}")
}

/// A VM's desired entry and claim key.
pub fn vm_key(id: &VmId) -> String {
    format!("{PLUGIN}.vm.{}", id.as_str())
}

/// The VM a claim key names, if it is one.
pub fn vm_of(key: &str) -> Option<VmId> {
    key.strip_prefix(&format!("{PLUGIN}.vm."))
        .and_then(|id| VmId::new(id).ok())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostEntry {
    format: u32,
    vms: Vec<String>,
    /// This machine's part of copies being made ([`crate::copy`]), each as its
    /// key has it.
    #[serde(default)]
    copies: Vec<String>,
    /// This machine's part of active live migrations ([`crate::migration`]),
    /// each as `<vm>.<host>`.
    #[serde(default)]
    migrations: Vec<String>,
}

/// The copies a host's entry lists, by key.
pub fn host_copies(bytes: &[u8]) -> Result<Vec<String>> {
    let copies = host_entry(bytes)?.copies;
    if copies.len() > MAX_VMS {
        bail!("host entry lists {} copies, over {MAX_VMS}", copies.len());
    }
    let one = |copy: &String| {
        anyhow::ensure!(crate::copy::listed(copy), "{copy:?} is no copy");
        Ok(crate::copy::key(copy))
    };
    copies.iter().map(one).collect()
}

/// The active live migration coordination entries a host's entry lists, by key.
pub fn host_migrations(bytes: &[u8]) -> Result<Vec<String>> {
    let migrations = host_entry(bytes)?.migrations;
    if migrations.len() > MAX_VMS {
        bail!(
            "host entry lists {} migrations, over {MAX_VMS}",
            migrations.len()
        );
    }
    let one = |item: &String| {
        anyhow::ensure!(
            crate::migration::listed(item),
            "{item:?} is no migration key"
        );
        Ok(crate::migration::key(item))
    };
    migrations.iter().map(one).collect()
}

/// The VMs a host's entry lists, sorted, each once.
pub fn host_vms(bytes: &[u8]) -> Result<Vec<VmId>> {
    let e = host_entry(bytes)?;
    if e.vms.len() > MAX_VMS {
        bail!("host entry lists {} VMs, over {MAX_VMS}", e.vms.len());
    }
    let mut vms = e
        .vms
        .iter()
        .map(|v| VmId::new(v).map_err(|e| anyhow::anyhow!("VM id {v:?}: {e}")))
        .collect::<Result<Vec<_>>>()?;
    vms.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    vms.dedup();
    Ok(vms)
}

fn host_entry(bytes: &[u8]) -> Result<HostEntry> {
    if bytes.len() > MAX_ENTRY {
        bail!("host entry is {} bytes, over {MAX_ENTRY}", bytes.len());
    }
    let e: HostEntry = serde_json::from_slice(bytes).context("a host entry")?;
    if e.format != FORMAT {
        bail!("host entry format {}, this build reads {FORMAT}", e.format);
    }
    Ok(e)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum PowerWire {
    On,
    Off,
}

/// The longest a stop may give a guest to power down: an hour.
pub const MAX_STOP_S: u32 = 3600;

/// vm/stop@1's `how` and `within_s`, which vm-placement writes beside an
/// off power only when the stop asked for either.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopWire {
    how: HowWire,
    #[serde(default)]
    within_s: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum HowWire {
    Clean,
    Forced,
}

/// `uefi` where the entry says nothing, as every entry did before there was
/// a choice.
#[derive(Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum FirmwareWire {
    #[default]
    Uefi,
    Bios,
}

/// `virtio` where the entry says nothing.
#[derive(Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum BusWire {
    #[default]
    Virtio,
    Scsi,
    Sata,
    /// A CD drive with an ISO in it (vm-images.md).
    Cd,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskWire {
    /// A volume the VM owns, or
    #[serde(default)]
    volume: Option<String>,
    /// an image of kind `disk`, read-only (app-runner.md). Exactly one.
    #[serde(default)]
    image: Option<String>,
    /// The image's namespace, the VM's own or `system`, which the
    /// controller checked; only with `image`.
    #[serde(default)]
    namespace: Option<String>,
    /// The service that opens the volume, with the start it is opened for:
    /// `storage-replicated` for one of two copies, `storage-box` for one on a
    /// storage box (vm-placement.md). None for storage-local's.
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    start: Option<u64>,
    #[serde(default)]
    bus: BusWire,
    serial: String,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    boot: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FirewallRuleWire {
    direction: String,
    action: String,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    ports: Option<String>,
    #[serde(default)]
    cidr: Option<String>,
    #[serde(default)]
    comment: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NicWire {
    mac: String,
    /// `null` is a card with its cable out. It has to be there: an entry that
    /// says nothing is a mistake.
    #[serde(deserialize_with = "number_or_null")]
    vlan: Option<u16>,
    #[serde(default)]
    security_groups: Vec<String>,
    #[serde(default)]
    firewall: Vec<FirewallRuleWire>,
}

fn number_or_null<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    Option::deserialize(d)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, untagged)]
enum NetWire {
    Dhcp {
        dhcp: bool,
    },
    Static {
        /// `a.b.c.d/prefix`.
        address: String,
        #[serde(default)]
        gateway: Option<Ipv4Addr>,
        #[serde(default)]
        dns: Vec<Ipv4Addr>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CloudInitWire {
    user: String,
    #[serde(default)]
    ssh_keys: Vec<String>,
    host_name: String,
    #[serde(default)]
    instance: Option<String>,
    networks: Vec<NetWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecWire {
    vcpus: u16,
    memory_mib: u32,
    #[serde(default)]
    firmware: FirmwareWire,
    /// The variable store's volume, with `uefi` only.
    #[serde(default)]
    vars: Option<String>,
    disks: Vec<DiskWire>,
    #[serde(default)]
    nics: Vec<NicWire>,
    #[serde(default)]
    cloud_init: Option<CloudInitWire>,
    /// The app runner's description, as admission checked it
    /// (app-runner.md, "The description").
    #[serde(default)]
    app: Option<serde_json::Value>,
}

/// Active live migration metadata emitted on a target VM's desired entry (`#337`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmMigration {
    pub from: String,
    pub to: String,
    pub start: u64,
    pub target_addr: Option<std::net::SocketAddr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MigrationWire {
    from: String,
    to: String,
    start: u64,
    #[serde(default)]
    target_addr: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VmEntry {
    format: u32,
    power: PowerWire,
    spec: SpecWire,
    #[serde(default)]
    stop: Option<StopWire>,
    /// How many restarts were asked for: a QEMU started from an entry with
    /// fewer is stopped by `stop` and started again.
    #[serde(default)]
    restarts: u64,
    /// Present while a planned live migration (`#337`) is in flight so the
    /// target spawns QEMU with `-incoming defer`.
    #[serde(default)]
    migration: Option<MigrationWire>,
}

fn firewall_rule(r: &FirewallRuleWire) -> Result<nl_vm_qemu::FirewallRule> {
    let direction = nl_vm_qemu::FirewallDirection::parse(&r.direction)
        .map_err(|e| anyhow::anyhow!("firewall direction {:?}: {e}", r.direction))?;
    let action = nl_vm_qemu::FirewallAction::parse(&r.action)
        .map_err(|e| anyhow::anyhow!("firewall action {:?}: {e}", r.action))?;
    let protocol = match &r.protocol {
        None => nl_vm_qemu::FirewallProtocol::Any,
        Some(p) => nl_vm_qemu::FirewallProtocol::parse(p)
            .map_err(|e| anyhow::anyhow!("firewall protocol {p:?}: {e}"))?,
    };
    let ports = r
        .ports
        .as_deref()
        .map(|p| {
            nl_vm_qemu::PortRange::parse(p)
                .map_err(|e| anyhow::anyhow!("firewall ports {p:?}: {e}"))
        })
        .transpose()?;
    let cidr = r
        .cidr
        .as_deref()
        .map(|c| {
            nl_vm_qemu::CidrV4::parse(c).map_err(|e| anyhow::anyhow!("firewall cidr {c:?}: {e}"))
        })
        .transpose()?;
    let rule = nl_vm_qemu::FirewallRule {
        direction,
        action,
        protocol,
        ports,
        cidr,
        comment: r.comment.clone(),
    };
    rule.check()
        .map_err(|e| anyhow::anyhow!("firewall rule: {e}"))?;
    Ok(rule)
}

fn mac(s: &str) -> Result<Mac> {
    let parts: Vec<&str> = s.split(':').collect();
    let mut b = [0u8; 6];
    if parts.len() != 6 {
        bail!("MAC {s:?} is not six bytes");
    }
    for (o, p) in b.iter_mut().zip(parts) {
        if p.len() != 2 {
            bail!("MAC {s:?} is not six two-digit bytes");
        }
        *o = u8::from_str_radix(p, 16).with_context(|| format!("MAC {s:?}"))?;
    }
    Mac::new(b).map_err(|e| anyhow::anyhow!("MAC {s:?}: {e}"))
}

fn addressing(n: NetWire) -> Result<Addressing> {
    Ok(match n {
        NetWire::Dhcp { dhcp: true } => Addressing::Dhcp,
        NetWire::Dhcp { dhcp: false } => bail!("a network is DHCP or has an address"),
        NetWire::Static {
            address,
            gateway,
            dns,
        } => {
            let (a, p) = address
                .split_once('/')
                .with_context(|| format!("address {address:?} has no prefix"))?;
            Addressing::Static {
                address: a.parse().with_context(|| format!("address {address:?}"))?,
                prefix: p
                    .parse()
                    .with_context(|| format!("prefix of {address:?}"))?,
                gateway,
                dns,
            }
        }
    })
}

/// A VM's desired entry at `version`, for the VM `id` its key names.
pub fn vm_desired(id: &VmId, version: u64, bytes: &[u8]) -> Result<Desired> {
    if bytes.len() > MAX_ENTRY {
        bail!("VM entry is {} bytes, over {MAX_ENTRY}", bytes.len());
    }
    let e: VmEntry = serde_json::from_slice(bytes).context("a VM entry")?;
    if e.format != FORMAT {
        bail!("VM entry format {}, this build reads {FORMAT}", e.format);
    }
    let cloud_init = match e.spec.cloud_init {
        None => None,
        Some(c) => Some(CloudInit {
            user: c.user,
            ssh_keys: c.ssh_keys,
            host_name: c.host_name,
            instance: c
                .instance
                .map(|i| VmId::new(&i).map_err(|e| anyhow::anyhow!("instance {i:?}: {e}")))
                .transpose()?,
            networks: c
                .networks
                .into_iter()
                .map(addressing)
                .collect::<Result<_>>()?,
        }),
    };
    let spec = VmSpec {
        id: id.clone(),
        vcpus: e.spec.vcpus,
        memory_mib: e.spec.memory_mib,
        disks: e
            .spec
            .disks
            .into_iter()
            .map(|d| {
                let source = match (d.volume, d.image, d.namespace) {
                    (Some(volume), None, None) => {
                        let by = d.provider.as_deref().map(Provider::named);
                        match (by, d.start) {
                            (None, None) => Source::Volume(volume),
                            (Some(Some(by)), Some(start)) => Source::Served { by, volume, start },
                            _ => bail!(
                                "disk {:?}: a provider this driver doesn't know, or one without its start",
                                d.serial
                            ),
                        }
                    }
                    (None, Some(id), Some(namespace)) if d.provider.is_none() && d.start.is_none() => {
                        Source::Image { id, namespace }
                    }
                    _ => bail!(
                        "disk {:?} names neither or both of a volume and an image, \
                         or an image without its namespace",
                        d.serial
                    ),
                };
                Ok(Disk {
                    source,
                    bus: match d.bus {
                        BusWire::Virtio => Bus::Virtio,
                        BusWire::Scsi => Bus::Scsi,
                        BusWire::Sata => Bus::Sata,
                        BusWire::Cd => Bus::Cd,
                    },
                    serial: d.serial,
                    read_only: d.read_only,
                    boot: d.boot,
                })
            })
            .collect::<Result<_>>()?,
        nics: e
            .spec
            .nics
            .iter()
            .map(|n| {
                let mac = mac(&n.mac)?;
                let firewall = n
                    .firewall
                    .iter()
                    .map(firewall_rule)
                    .collect::<Result<Vec<_>>>()?;
                Ok(Nic {
                    mac,
                    vlan: n.vlan,
                    security_groups: n.security_groups.clone(),
                    firewall,
                })
            })
            .collect::<Result<_>>()?,
        firmware: match (e.spec.firmware, e.spec.vars) {
            (FirmwareWire::Uefi, Some(vars)) => Firmware::Uefi { vars },
            (FirmwareWire::Bios, None) => Firmware::Bios,
            (FirmwareWire::Uefi, None) => bail!("a VM with UEFI has a volume for its variables"),
            (FirmwareWire::Bios, Some(_)) => bail!("a VM with BIOS has no variables to keep"),
        },
        cloud_init,
        // Written back as serde_json writes a value: no spaces, keys in
        // order, so the bytes the guest reads follow from the entry alone.
        app: e
            .spec
            .app
            .map(|a| serde_json::to_vec(&a).map(|description| App { description }))
            .transpose()
            .context("the app description")?,
    };
    spec.check()
        .map_err(|e| anyhow::anyhow!("VM {}: {e}", id.as_str()))?;
    let stop = match e.stop {
        None => Stop::default(),
        Some(s) => {
            if s.within_s.is_some_and(|w| w > MAX_STOP_S) {
                bail!("VM {}: a stop's within_s is over {MAX_STOP_S}", id.as_str());
            }
            Stop {
                forced: matches!(s.how, HowWire::Forced),
                within_ms: s.within_s.map(|w| u64::from(w).saturating_mul(1000)),
            }
        }
    };
    Ok(Desired {
        version,
        power: match e.power {
            PowerWire::On => Power::On,
            PowerWire::Off => Power::Off,
        },
        spec,
        stop,
        restarts: e.restarts,
    })
}

/// Reads the optional live migration metadata from a VM's desired entry,
/// telling the target host to start QEMU with `-incoming defer` (`#337`).
pub fn vm_migration(bytes: &[u8]) -> Result<Option<VmMigration>> {
    if bytes.len() > MAX_ENTRY {
        bail!("VM entry is {} bytes, over {MAX_ENTRY}", bytes.len());
    }
    let e: VmEntry = serde_json::from_slice(bytes).context("a VM entry")?;
    if e.format != FORMAT {
        bail!("VM entry format {}, this build reads {FORMAT}", e.format);
    }
    let Some(m) = e.migration else {
        return Ok(None);
    };
    if m.start == 0 {
        bail!("VM migration start generation must be non-zero");
    }
    let from = VmId::new(&m.from)
        .map_err(|err| anyhow::anyhow!("migration from {:?}: {err}", m.from))?
        .as_str()
        .to_owned();
    let to = VmId::new(&m.to)
        .map_err(|err| anyhow::anyhow!("migration to {:?}: {err}", m.to))?
        .as_str()
        .to_owned();
    if from == to {
        bail!("VM migration source and target cannot be the same host ({from})");
    }
    let target_addr = m
        .target_addr
        .as_deref()
        .map(|s| {
            s.parse::<std::net::SocketAddr>()
                .with_context(|| format!("migration target_addr {s:?}"))
        })
        .transpose()?;
    Ok(Some(VmMigration {
        from,
        to,
        start: m.start,
        target_addr,
    }))
}

/// A VM's status for its observed entry: what QEMU is doing, the desired
/// version it runs, and whether anything of it is on this machine (`here`:
/// a QEMU, a fence or open volumes), which the placement controller waits
/// for to be false before it deletes the VM's volumes. `stands` says that it is
/// a copy's and stands still for want of room (0035), as `"paused": "room"`;
/// `full`, that a write failed with no room on the machine and QEMU holds the
/// guest still until there is (`"paused": "disk-full"`); `by_guest`, that its
/// guest powered itself off (`"by": "guest"`), which vm-placement takes as a
/// stop. No times: when something was seen is the log's order.
pub fn status(
    qemu: Qemu,
    here: bool,
    stands: bool,
    full: bool,
    by_guest: bool,
) -> serde_json::Value {
    status_with_crash(qemu, here, stands, full, by_guest, 0, None)
}

/// [`status`], plus crash count and last unexpected exit code/signal when QEMU
/// exited without being asked.
pub fn status_with_crash(
    qemu: Qemu,
    here: bool,
    stands: bool,
    full: bool,
    by_guest: bool,
    crashes: u32,
    last_exit: Option<&str>,
) -> serde_json::Value {
    use serde_json::json;
    let crashed = matches!(qemu, Qemu::Exited { asked: false, .. });
    let mut v = match qemu {
        Qemu::Absent => json!({ "state": "stopped" }),
        Qemu::Starting { version, .. } => json!({ "state": "starting", "version": version }),
        Qemu::Running { version } => json!({ "state": "running", "version": version }),
        Qemu::Stopping { .. } => json!({ "state": "stopping" }),
        Qemu::Exited { asked: true, .. } => json!({ "state": "stopped" }),
        Qemu::Exited { asked: false, .. } => json!({ "state": "crashed" }),
        Qemu::Fenced => json!({ "state": "fenced" }),
    };
    if let Some(map) = v.as_object_mut() {
        map.insert("here".to_owned(), json!(here));
        if full {
            map.insert("paused".to_owned(), json!("disk-full"));
        } else if stands {
            map.insert("paused".to_owned(), json!("room"));
        }
        if by_guest {
            map.insert("by".to_owned(), json!("guest"));
        }
        if crashed {
            if crashes > 0 {
                map.insert("crashes".to_owned(), json!(crashes));
            }
            if let Some(exit) = last_exit {
                map.insert("exit".to_owned(), json!(exit));
            }
        }
    }
    v
}

#[cfg(test)]
mod tests;
