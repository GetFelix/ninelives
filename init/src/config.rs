//! The init's config, `/usr/lib/ninelives/init.toml` (init.md, "The
//! config"), and the checks `init check` runs on it.
//!
//! Parsing is strict: every table names the keys it allows and any other key
//! is an error, so a typo cannot silently drop a limit. The checks after
//! parsing are the ones init.md assigns to `init check`. Every problem is
//! reported, not just the first, so one CI run shows all of them.
//!
//! Pure: no file or system access here. `cli` reads the file.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use toml::{Table, Value};

use crate::config_partition;
use crate::privilege::{INIT_GID, INIT_UID, INSPECT_GID, STOP_GID};
use crate::watchdog;

/// The config is a few kilobytes; anything near this is not one. The cap
/// bounds what the parser is handed before the drop.
pub(crate) const MAX_BYTES: usize = 64 * 1024;

const VERSION: i64 = 1;

/// Paths no `[[mount]]` or the data partition may cover, sit under or sit
/// above: the early mounts, and the read-only root's program and config
/// trees, which dm-verity vouches for.
const PROTECTED_PATHS: [&str; 7] = [
    "/dev",
    "/proc",
    "/sys",
    "/sys/fs/cgroup",
    "/run",
    "/usr",
    "/etc",
];

/// The cgroup tree, which no service's Landlock rules may let it write.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The only services that hold a capability, the phase each runs in, and
/// the most each may hold (init.md, "Programs it starts" and "What each
/// service keeps"). Everything else holds none. The firewall holds its
/// capability during early boot only, so it must be phase 0.
pub(crate) const CAPABILITIES: [(&str, u8, &[&str]); 5] = [
    ("firewall", 0, &["CAP_NET_ADMIN"]),
    ("time", 1, &["CAP_SYS_TIME"]),
    // In `time`'s place where the host vouches for its RTC (`ptp`).
    ("time-host", 1, &["CAP_SYS_TIME"]),
    // The DHCP applier (network.md): `CAP_NET_RAW` only until its packet
    // sockets are open, which it drops itself; no port to bind, so no
    // `CAP_NET_BIND_SERVICE`. Its parser holds nothing.
    ("network", 1, &["CAP_NET_ADMIN", "CAP_NET_RAW"]),
    // net-bridge's helper on a compute machine (net-bridge.md): bridges,
    // VLANs, the tunnel's port and taps. It opens /dev/net/tun as its
    // group's (`group_devices`); creating a tap still needs the capability.
    ("net-bridge", 4, &["CAP_NET_ADMIN"]),
];

/// Directories on the data partition that belong to the init and the join
/// (init.md and join.md), so no service may take one as its `state_dir`.
/// `children` holds the slots' directories of every pool (0017).
const RESERVED_STATE_DIRS: [&str; 6] = ["init", "join", "credentials", "trust", "children", "tpm"];

/// The join's role file, beneath `$DATA` (I24): its absence is a first
/// boot, which also opens the config partition for the join.
pub(crate) const ROLE_FILE: &str = "join/role";

/// Names the cgroup tree and the init use for themselves (init.md,
/// "cgroups"), and the kernel log's file beside the services' output.
const RESERVED_NAMES: [&str; 6] = ["init", "system", "felix", "launcher", "run", "kernel"];

/// glibc's list of variables it drops for secure-execution programs
/// (`UNSECURE_ENVVARS`), less the `LD_` prefix handled separately. The image
/// has no setuid programs, so glibc never drops them itself.
const UNSAFE_ENV: [&str; 13] = [
    "GCONV_PATH",
    "GETCONF_DIR",
    "GLIBC_TUNABLES",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "LOCPATH",
    "MALLOC_TRACE",
    "NIS_PATH",
    "NLSPATH",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "TMPDIR",
    "TZDIR",
];

/// The highest uid or gid a service may have. 65534 is `nobody`, and
/// 4294967295 is -1 to `setresuid`, which means "leave unchanged".
const MAX_ID: u32 = 65_533;
/// The test image's inspector, the one service that may be in `nl-inspect`.
const INSPECTOR: &str = "nl-inspect";
/// The test image's sysctl probe, the one service outside [`CAPABILITIES`]
/// that may hold a capability, and only in a test-image init: it holds
/// `CAP_NET_ADMIN` to show `/proc/sys` refuses even that (I19).
#[cfg(feature = "test-image")]
const SYSCTL_PROBE: (&str, [&str; 3]) = (
    "probe-sysctl",
    ["/usr/lib/ninelives/init", "probe", "sysctl"],
);

/// Resource limits a service may set (`setrlimit` names, lower case).
const RLIMITS: [&str; 6] = ["nofile", "nproc", "memlock", "core", "stack", "fsize"];

/// The kernel's default `fs.nr_open`, the most `RLIMIT_NOFILE` can be.
const MAX_NOFILE: u64 = 1 << 20;

/// Phases run 0 to 9; the design uses 0 to 5.
const MAX_PHASE: u8 = 9;

const MAX_PATH: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Role {
    Core,
    Storage,
    Worker,
    /// The issuer machine's (issuer.md, "Where it runs"): fixed by the
    /// image's `machine.role`, never by the join, which does not assign it.
    Issuer,
}

/// The roles the join assigns, which `$DATA/join/role` may name. A service
/// that lists all of them runs on every joined machine whatever its role.
pub(crate) const ALL_ROLES: [Role; 3] = [Role::Core, Role::Storage, Role::Worker];

impl Role {
    /// The role as `init.toml` names it. `$DATA/join/role` may name only
    /// [`ALL_ROLES`] (`select::parse_role`).
    pub(crate) fn from_name(name: &str) -> Option<Role> {
        match name {
            "core" => Some(Role::Core),
            "storage" => Some(Role::Storage),
            "worker" => Some(Role::Worker),
            "issuer" => Some(Role::Issuer),
            _ => None,
        }
    }
    pub(crate) fn name(self) -> &'static str {
        match self {
            Role::Core => "core",
            Role::Storage => "storage",
            Role::Worker => "worker",
            Role::Issuer => "issuer",
        }
    }
    /// Whether the join assigns it.
    pub(crate) fn joined(self) -> bool {
        ALL_ROLES.contains(&self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    LongRunning,
    Once,
}

/// The transport a packet filter rule names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Proto {
    Tcp,
    Udp,
}

/// One port of one transport, as `connect` and `listen` write it:
/// `"tcp/7443"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Port {
    pub(crate) proto: Proto,
    pub(crate) number: u16,
}

/// The port cloud metadata services answer on (plain HTTP on every
/// provider NineLives targets).
pub(crate) const METADATA_PORT: Port = Port {
    proto: Proto::Tcp,
    number: 80,
};

/// NTS Key Establishment (RFC 8915, section 4): TLS over TCP/4460 (S15, #59).
pub(crate) const NTS_KE_PORT: Port = Port {
    proto: Proto::Tcp,
    number: 4460,
};

/// NTP time exchange (RFC 5905 / RFC 8915): UDP/123 (S15, #59).
pub(crate) const NTP_PORT: Port = Port {
    proto: Proto::Udp,
    number: 123,
};

/// A memory value as cgroup v2 takes it: bytes, or no limit.
/// Ordered: any number of bytes is below `Max`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Memory {
    Bytes(u64),
    Max,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) machine: Machine,
    /// `[guest]`: only in the image of a machine that runs VMs.
    pub(crate) guest: Option<Guest>,
    /// `[lan]`: in every image of a cluster that has guests on the machines'
    /// own network, issuers' too.
    pub(crate) lan: Option<Lan>,
    pub(crate) mounts: Vec<MountEntry>,
    pub(crate) services: Vec<Service>,
}

/// S16: encryption policy for the data partition (`[machine].data_encryption`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DataEncryption {
    /// Pre-M4 plaintext mount (default when omitted).
    Off,
    /// Production S16: LUKS2 encrypted, key sealed to TPM 2.0 PCR policy.
    Tpm,
    /// Explicit dev-only fallback: uses TPM when present (never bypassing PCR
    /// mismatch), falls back to an explicit keyfile only when no TPM exists.
    DevFallback,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Machine {
    pub(crate) init_uid: u32,
    pub(crate) init_gid: u32,
    pub(crate) data_partition: String,
    pub(crate) data_fstype: String,
    pub(crate) data_mount: String,
    pub(crate) data_wait_s: u32,
    /// S16: data partition encryption mode (`"off"`, `"tpm"`, `"dev-fallback"`).
    pub(crate) data_encryption: DataEncryption,
    /// S16: SHA-256 PCR indices bound when sealing to TPM (default `[7, 11, 12, 13]`).
    pub(crate) data_encryption_pcrs: Vec<u8>,
    /// S16: explicit dev-only fallback keyfile path (allowed only with `"dev-fallback"`).
    pub(crate) data_encryption_dev_keyfile: Option<String>,
    /// S16 / ADR 0037: whether LUKS2 enables `hmac-sha256` dm-integrity under dm-crypt.
    pub(crate) data_encryption_integrity: bool,
    pub(crate) hostname: String,
    pub(crate) watchdog_s: u32,
    /// 0 means the platform sets no limit.
    pub(crate) shutdown_budget_s: u32,
    /// The cloud metadata service's addresses; empty where the platform
    /// has none. Only the service with `metadata = true` reaches them
    /// (S18).
    pub(crate) metadata: Vec<IpAddr>,
    /// Bare-metal NTS (RFC 8915) server addresses (S15, #59); empty where
    /// the platform has a hypervisor clock. Only the `time` service with
    /// `nts = true` reaches them, on TCP/4460 (NTS-KE) and UDP/123
    /// (authenticated NTP).
    pub(crate) nts_servers: Vec<IpAddr>,
    /// `role`: the machine's role when the image fixes it, so PID 1 never
    /// reads `$DATA/join/role` and runs no join. Only `issuer` (issuer.md,
    /// "Where it runs"); `None` on a machine the join gives its role.
    pub(crate) role: Option<Role>,
}

impl Machine {
    /// Converts `[machine]` encryption fields into a validated S16 policy.
    pub(crate) fn encryption_policy(
        &self,
    ) -> Result<crate::data::crypt::EncryptionPolicy, crate::data::crypt::CryptError> {
        use crate::data::crypt::{CryptError, EncryptionPolicy};
        use crate::data::tpm_seal::PcrPolicy;
        match self.data_encryption {
            DataEncryption::Off => Ok(EncryptionPolicy::Off),
            DataEncryption::Tpm => Ok(EncryptionPolicy::TpmRequired {
                pcrs: PcrPolicy::new(&self.data_encryption_pcrs)?,
                integrity: self.data_encryption_integrity,
            }),
            DataEncryption::DevFallback => {
                let path = self
                    .data_encryption_dev_keyfile
                    .as_ref()
                    .filter(|p| !p.is_empty())
                    .ok_or(CryptError::InvalidPolicy)?
                    .clone();
                Ok(EncryptionPolicy::DevFallback {
                    pcrs: PcrPolicy::new(&self.data_encryption_pcrs)?,
                    keyfile_path: path,
                    integrity: self.data_encryption_integrity,
                })
            }
        }
    }
}

/// What the guests' filter needs to know (guest-network.md, "The rules").
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Guest {
    /// The ranges guests have addresses in. Nothing from one reaches the
    /// host, whatever interface it comes in on.
    pub(crate) subnets: Vec<Net>,
    /// The networks the machines, Felix and its operators are on. A guest
    /// sends nothing to them.
    pub(crate) machines: Vec<Net>,
    /// How long the guest DHCP responder leases an address, and so how long
    /// a pin lasts after the last ACK.
    pub(crate) lease_s: u32,
}

/// Guests on the machines' own network (guest-network.md, "On the machines' own
/// network"). On a machine with `[guest]` they are among its own; on any other,
/// they are only somebody it takes nothing from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Lan {
    /// The ranges set aside for them in the network's router. No machine has an
    /// address in one.
    pub(crate) guests: Vec<Net>,
}

/// An IPv4 network, with no bits set past its prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Net {
    pub(crate) addr: Ipv4Addr,
    pub(crate) prefix: u8,
}

impl Net {
    /// `10.20.0.0/16`, as `init.toml` writes one.
    fn read(text: &str) -> Option<Net> {
        let (addr, prefix) = text.split_once('/')?;
        let plain = !prefix.is_empty()
            && prefix.bytes().all(|b| b.is_ascii_digit())
            && (prefix.len() == 1 || !prefix.starts_with('0'));
        let net = Net {
            addr: addr.parse().ok()?,
            prefix: prefix
                .parse()
                .ok()
                .filter(|p| plain && (8..=32).contains(p))?,
        };
        (net.addr.to_bits() & !net.mask() == 0).then_some(net)
    }

    pub(crate) fn mask(self) -> u32 {
        u32::MAX
            .checked_shl(32u32.saturating_sub(self.prefix.into()))
            .unwrap_or(0)
    }

    fn overlaps(self, other: Net) -> bool {
        let mask = self.mask() & other.mask();
        self.addr.to_bits() & mask == other.addr.to_bits() & mask
    }

    /// Whether `inner` is a part of it, and not all of it.
    pub(crate) fn holds(self, inner: Net) -> bool {
        self.prefix < inner.prefix && self.overlaps(inner)
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MountEntry {
    pub(crate) target: String,
    pub(crate) fstype: String,
    pub(crate) options: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct Landlock {
    pub(crate) read: Vec<String>,
    pub(crate) execute: Vec<String>,
    pub(crate) write: Vec<String>,
    pub(crate) devices: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cgroup {
    pub(crate) cpu_weight: u16,
    pub(crate) memory_min: Memory,
    pub(crate) memory_low: Memory,
    pub(crate) memory_max: Memory,
    pub(crate) io_weight: u16,
    pub(crate) pids_max: u32,
}

/// A service's own directory under `/run/ninelives`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RunDir {
    /// 0o700, 0o750 or 0o755.
    pub(crate) mode: u32,
    /// The directory's group: who may enter it besides the service.
    pub(crate) gid: u32,
}

/// `env_unless`: a file beneath the data partition that, when PID 1 finds
/// it at boot, before the launchers are forked, makes every start of the
/// service that boot leave the `drop` names out of its environment, whether
/// they come from `env` or `join_env` (init.md, "The config"). Another
/// service records a choice this way that the image cannot know: `nl-form`
/// writes `form/bootstrap-off` once the cluster is formed, and the control
/// plane then starts without its bootstrap listener (formation.md). The
/// file is read once a boot, so a start never waits on the disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EnvUnless {
    /// The file's absolute path, in a service's `state_dir`.
    pub(crate) file: String,
    pub(crate) drop: Vec<String>,
}

impl EnvUnless {
    /// The file's path beneath the data partition mounted at `data`.
    pub(crate) fn beneath<'a>(&'a self, data: &str) -> Option<&'a str> {
        self.file
            .strip_prefix(data)
            .and_then(|rest| rest.strip_prefix('/'))
    }
}

/// The modes a `run_dir` may have: the service's alone, its group's too,
/// or anyone's, for a socket whose peer it checks itself.
pub(crate) const RUN_DIR_MODES: [u32; 3] = [0o700, 0o750, 0o755];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Service {
    pub(crate) name: String,
    pub(crate) roles: Vec<Role>,
    pub(crate) phase: u8,
    pub(crate) kind: Kind,
    pub(crate) exec: Vec<String>,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) state_dir: Option<String>,
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) join_env: Vec<String>,
    /// `brokers_file = "<path>"`: where the service's renewal helper keeps
    /// the storage brokers as they are now, read by the launcher at each
    /// start in place of the join's `FELIX_BROKERS` ([`crate::brokers`]).
    pub(crate) brokers_file: Option<String>,
    /// `env_unless = { file = "<path>", drop = ["NAME", ...] }`: names the
    /// service's starts leave out of its environment on a boot that finds
    /// `file` ([`EnvUnless`]).
    pub(crate) env_unless: Option<EnvUnless>,
    pub(crate) ambient: Vec<String>,
    pub(crate) seccomp: String,
    pub(crate) landlock: Landlock,
    pub(crate) stop_timeout_s: u32,
    pub(crate) run_timeout_s: Option<u32>,
    pub(crate) rlimits: BTreeMap<String, u64>,
    pub(crate) oom_score_adj: i16,
    pub(crate) cgroup: Cgroup,
    pub(crate) quota: Option<u64>,
    pub(crate) first_boot: bool,
    /// `config_partition = "<file>"`: the service, not the join, that gets
    /// the config partition on fd 3 while `$DATA/<file>` is absent
    /// (init.md, "The config partition for provisioning"). The file is
    /// in its own `state_dir`.
    pub(crate) config_partition: Option<String>,
    /// `partition_label = "<GPT name>"`: which provisioning partition the
    /// `config_partition` service holds, one of
    /// `config_partition::LABELS` (init.md, "The config partition for
    /// provisioning"). Absent is `ninelives-config`.
    pub(crate) partition_label: Option<String>,
    pub(crate) renews: Option<String>,
    /// `state_of = "<service>"`: a long-running service that works in the
    /// `config_partition` service's `state_dir`, at its uid and gid, once
    /// that service has provisioned (init.md, "The config partition for
    /// provisioning"). It has no `state_dir` of its own.
    pub(crate) state_of: Option<String>,
    /// `role_variant_of = "<service>"`: the same program as that service,
    /// configured for other roles (init.md, "Role variants"): it runs as
    /// that service's user, uid and gid, with its credential directory and
    /// its renewal helper, on roles none of the service's other forms run
    /// on, so no machine ever runs two of them. Its env, ports, Landlock
    /// rules and `state_dir` are its own.
    pub(crate) role_variant_of: Option<String>,
    /// Where the service may open connections to (S18).
    pub(crate) connect: Vec<Port>,
    /// What the service accepts from other machines (S7).
    pub(crate) listen: Vec<Port>,
    /// Ports it binds for this machine alone, on loopback: its Landlock
    /// rules let it bind them, and the packet filter opens nothing for
    /// them, since it accepts loopback already (#272).
    pub(crate) listen_local: Vec<Port>,
    /// TCP ports it connects to on this machine alone, on loopback: its
    /// Landlock rules let it connect to them, and the packet filter's line
    /// for them names the output interface `lo`, so it can reach no other
    /// machine on them (the formation's `nl-form`, formation.md).
    pub(crate) connect_local: Vec<Port>,
    /// Whether it may reach `machine.metadata`.
    pub(crate) metadata: bool,
    /// Whether the `time` service may reach `machine.nts_servers` on
    /// TCP/4460 (NTS-KE) and UDP/123 (authenticated NTP) (S15, #59).
    pub(crate) nts: bool,
    /// `on_launcher_loss = "reboot"`: a lost launcher reboots the machine,
    /// within I23's limit, instead of leaving the service `failed`.
    pub(crate) reboot_on_loss: bool,
    /// Whether its stdio is the kernel console instead of an output pipe:
    /// only the development image's serial shell (image.md, "Variants").
    pub(crate) console: bool,
    /// The service's child pool (decision 0017), if it has one.
    pub(crate) children: Option<pool::Pool>,
    /// `run_dir = { mode = 0o750, gid = N }`: `/run/ninelives/<name>`, the
    /// service's own, made by PID 1 at boot with this mode and group, for
    /// its sockets (init.md, "Runtime directories").
    pub(crate) run_dir: Option<RunDir>,
    /// `volumes_dir = true`: `/var/lib/ninelives-volumes/<name>`, the
    /// service's own, 0700, made by PID 1 once the volumes partition is
    /// mounted (volumes-partition.md).
    pub(crate) volumes_dir: bool,
    /// `restart_fifo = true`: `/run/ninelives/init/restart-<name>`, a FIFO
    /// on which any byte restarts the running service (init.md, "Signals
    /// and requests"): the init's, group the service's gid, 0620, so only
    /// the service and its renewal helper can write it. A role variant's
    /// is its family's, named after the service it varies.
    pub(crate) restart_fifo: bool,
    /// `groups = [N, ...]`: supplementary groups the service runs with, at
    /// most [`crate::privilege::MAX_GROUPS`], each the group of another
    /// service's `run_dir`, so it can enter that directory (init.md, "The
    /// config").
    pub(crate) groups: Vec<u32>,
    /// `group_devices = ["/dev/net/tun"]`: devices PID 1 gives the
    /// service's gid, 0660, before any service runs (`devices`).
    pub(crate) group_devices: Vec<String>,
}

impl Service {
    /// A service that runs on fewer than every role needs the role, which
    /// only the join provides.
    pub(crate) fn role_gated(&self) -> bool {
        ALL_ROLES.iter().any(|r| !self.roles.contains(r))
    }

    /// The name its restart FIFO is made under, `restart-<family>`, where
    /// the family is the service a role variant varies, or the service's
    /// own name: every variant of one program shares one FIFO, so its
    /// renewal helper need not know which variant runs. `None` without
    /// `restart_fifo`.
    pub(crate) fn restart_family(&self) -> Option<&str> {
        self.restart_fifo
            .then(|| self.role_variant_of.as_deref().unwrap_or(&self.name))
    }

    /// The GPT name of the partition its launcher gets when boot opens it,
    /// and so whether it holds one: `ninelives-config` for the
    /// join, its `partition_label` (or `ninelives-config`) for a
    /// `config_partition` service, and `None` for every other service.
    pub(crate) fn config_label(&self) -> Option<&str> {
        if self.first_boot {
            Some(config_partition::LABEL)
        } else if self.config_partition.is_some() {
            Some(
                self.partition_label
                    .as_deref()
                    .unwrap_or(config_partition::LABEL),
            )
        } else {
            None
        }
    }
}

/// One provisioning partition a service holds, and the file beneath
/// `$DATA` whose absence makes boot open it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Gate<'a> {
    /// The holder, as `init.toml` names it.
    pub(crate) service: &'a str,
    /// The partition's GPT name.
    pub(crate) label: &'a str,
    /// `join/role` for the join, or the `config_partition` service's file.
    pub(crate) file: &'a str,
    /// The holder is the join.
    pub(crate) first_boot: bool,
}

impl Config {
    /// Every partition boot may open, in the config's order, each for the
    /// one service that holds it: the join's, or each `config_partition`
    /// service's. Empty when no service holds one.
    pub(crate) fn config_partition_gates(&self) -> Vec<Gate<'_>> {
        self.services
            .iter()
            .filter_map(|s| {
                let label = s.config_label()?;
                let file = if s.first_boot {
                    ROLE_FILE
                } else {
                    s.config_partition.as_deref()?
                };
                Some(Gate {
                    service: s.name.as_str(),
                    label,
                    file,
                    first_boot: s.first_boot,
                })
            })
            .collect()
    }
}

/// Every problem found, each naming where it is.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Problems(pub(crate) Vec<String>);

impl Problems {
    pub(crate) fn add(&mut self, at: &str, what: impl AsRef<str>) {
        self.0.push(format!("{at}: {}", what.as_ref()));
    }
}

/// Parses and checks a config. `Ok` only when nothing at all is wrong.
pub(crate) fn load(bytes: &[u8]) -> Result<Config, Problems> {
    let mut p = Problems::default();
    if bytes.len() > MAX_BYTES {
        p.add("init.toml", format!("larger than {MAX_BYTES} bytes"));
        return Err(p);
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        p.add("init.toml", "not UTF-8");
        return Err(p);
    };
    let table: Table = match text.parse() {
        Ok(t) => t,
        Err(e) => {
            // The parser's message carries the line and column.
            p.add("init.toml", e.to_string().trim_end());
            return Err(p);
        }
    };
    let config = parse(&table, &mut p);
    if let Some(c) = &config {
        check(c, &mut p);
    }
    match config {
        Some(c) if p.0.is_empty() => Ok(c),
        _ => Err(p),
    }
}

// ---------------------------------------------------------------- parsing

/// Reads one table: refuses keys outside `allowed`, then hands out values.
/// A getter that finds a wrong value records it and returns `None`.
struct Fields<'a> {
    table: &'a Table,
    at: String,
}

impl<'a> Fields<'a> {
    fn new(table: &'a Table, at: impl Into<String>, allowed: &[&str], p: &mut Problems) -> Self {
        let at = at.into();
        for key in table.keys() {
            if !allowed.contains(&key.as_str()) {
                p.add(&at, format!("unknown key `{key}`"));
            }
        }
        Fields { table, at }
    }

    fn at(&self, key: &str) -> String {
        format!("{}.{key}", self.at)
    }

    fn value(&self, key: &str, required: bool, p: &mut Problems) -> Option<&'a Value> {
        let v = self.table.get(key);
        if v.is_none() && required {
            p.add(&self.at, format!("missing `{key}`"));
        }
        v
    }

    fn string(&self, key: &str, required: bool, p: &mut Problems) -> Option<String> {
        match self.value(key, required, p)? {
            Value::String(s) if s.contains('\0') => {
                p.add(&self.at(key), "contains NUL");
                None
            }
            Value::String(s) => Some(s.clone()),
            _ => {
                p.add(&self.at(key), "must be a string");
                None
            }
        }
    }

    fn int<T: TryFrom<i64>>(&self, key: &str, required: bool, p: &mut Problems) -> Option<T> {
        match self.value(key, required, p)? {
            Value::Integer(i) => match T::try_from(*i) {
                Ok(v) => Some(v),
                Err(_) => {
                    p.add(&self.at(key), format!("{i} is out of range"));
                    None
                }
            },
            _ => {
                p.add(&self.at(key), "must be an integer");
                None
            }
        }
    }

    fn boolean(&self, key: &str, p: &mut Problems) -> Option<bool> {
        match self.value(key, false, p)? {
            Value::Boolean(b) => Some(*b),
            _ => {
                p.add(&self.at(key), "must be true or false");
                None
            }
        }
    }

    fn strings(&self, key: &str, required: bool, p: &mut Problems) -> Option<Vec<String>> {
        let Value::Array(items) = self.value(key, required, p)? else {
            p.add(&self.at(key), "must be an array of strings");
            return None;
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            match item {
                Value::String(s) if !s.contains('\0') => out.push(s.clone()),
                _ => {
                    p.add(&self.at(key), "must hold only strings without NUL");
                    return None;
                }
            }
        }
        Some(out)
    }

    fn table(&self, key: &str, required: bool, p: &mut Problems) -> Option<&'a Table> {
        match self.value(key, required, p)? {
            Value::Table(t) => Some(t),
            _ => {
                p.add(&self.at(key), "must be a table");
                None
            }
        }
    }

    fn tables(&self, key: &str, p: &mut Problems) -> Vec<&'a Table> {
        let Some(v) = self.value(key, false, p) else {
            return Vec::new();
        };
        let Value::Array(items) = v else {
            p.add(&self.at(key), "must be an array of tables");
            return Vec::new();
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            match item {
                Value::Table(t) => out.push(t),
                _ => p.add(&self.at(key), "must be an array of tables"),
            }
        }
        out
    }
}

fn parse(t: &Table, p: &mut Problems) -> Option<Config> {
    let top = Fields::new(
        t,
        "init.toml",
        &["version", "machine", "guest", "lan", "mount", "service"],
        p,
    );
    match top.int::<i64>("version", true, p) {
        Some(VERSION) | None => {}
        Some(v) => p.add("init.toml.version", format!("{v} is not {VERSION}")),
    }
    let machine = top
        .table("machine", true, p)
        .and_then(|m| parse_machine(m, p));
    let guest = top.table("guest", false, p).map(|g| parse_guest(g, p));
    let lan = top.table("lan", false, p).map(|l| {
        let f = Fields::new(l, "lan", &["guests"], p);
        parse_nets(&f, "guests", p).map(|guests| Lan { guests })
    });
    let mounts: Vec<_> = top
        .tables("mount", p)
        .into_iter()
        .enumerate()
        .filter_map(|(i, m)| parse_mount(m, i, p))
        .collect();
    let services: Vec<_> = top
        .tables("service", p)
        .into_iter()
        .enumerate()
        .filter_map(|(i, s)| parse_service(s, i, p))
        .collect();
    Some(Config {
        machine: machine?,
        guest: match guest {
            None => None,
            Some(guest) => Some(guest?),
        },
        lan: match lan {
            None => None,
            Some(lan) => Some(lan?),
        },
        mounts,
        services,
    })
}

fn parse_machine(t: &Table, p: &mut Problems) -> Option<Machine> {
    let f = Fields::new(
        t,
        "machine",
        &[
            "init_uid",
            "init_gid",
            "data_partition",
            "data_fstype",
            "data_mount",
            "data_wait_s",
            "data_encryption",
            "data_encryption_pcrs",
            "data_encryption_dev_keyfile",
            "data_encryption_integrity",
            "hostname",
            "watchdog_s",
            "shutdown_budget_s",
            "metadata",
            "nts_servers",
            "role",
        ],
        p,
    );
    // Every field is read before any is required, so all problems show.
    let init_uid = f.int("init_uid", true, p);
    let init_gid = f.int("init_gid", true, p);
    let data_partition = f.string("data_partition", true, p);
    let data_fstype = f.string("data_fstype", true, p);
    let data_mount = f.string("data_mount", true, p);
    let data_wait_s = f.int("data_wait_s", true, p);
    let data_encryption = match f.string("data_encryption", false, p).as_deref() {
        None | Some("off") => Some(DataEncryption::Off),
        Some("tpm") => Some(DataEncryption::Tpm),
        Some("dev-fallback") => Some(DataEncryption::DevFallback),
        Some(other) => {
            p.add(
                "machine.data_encryption",
                format!("`{other}` is not valid: expected `off`, `tpm`, or `dev-fallback`"),
            );
            None
        }
    };
    let explicit_pcrs = t.contains_key("data_encryption_pcrs");
    let data_encryption_pcrs = parse_pcrs(&f, "data_encryption_pcrs", p);
    let data_encryption_dev_keyfile = f.string("data_encryption_dev_keyfile", false, p);
    let explicit_integrity = t.contains_key("data_encryption_integrity");
    let data_encryption_integrity = f.boolean("data_encryption_integrity", p).unwrap_or(false);
    let hostname = f.string("hostname", true, p);
    let watchdog_s = f.int("watchdog_s", true, p);
    let shutdown_budget_s = f.int("shutdown_budget_s", true, p);
    let metadata = parse_addresses(&f, "metadata", p);
    let nts_servers = parse_addresses(&f, "nts_servers", p);
    let role = match f.string("role", false, p).as_deref() {
        None => Some(None),
        Some("issuer") => Some(Some(Role::Issuer)),
        Some(other) => {
            p.add(
                "machine.role",
                format!("`{other}` cannot be fixed: only `issuer`, which the join never gives"),
            );
            None
        }
    };
    if data_encryption == Some(DataEncryption::Off) {
        if explicit_pcrs {
            p.add(
                "machine.data_encryption_pcrs",
                "set while `machine.data_encryption` is off",
            );
        }
        if explicit_integrity {
            p.add(
                "machine.data_encryption_integrity",
                "set while `machine.data_encryption` is off",
            );
        }
    }
    Some(Machine {
        init_uid: init_uid?,
        init_gid: init_gid?,
        data_partition: data_partition?,
        data_fstype: data_fstype?,
        data_mount: data_mount?,
        data_wait_s: data_wait_s?,
        data_encryption: data_encryption?,
        data_encryption_pcrs: data_encryption_pcrs?,
        data_encryption_dev_keyfile,
        data_encryption_integrity,
        hostname: hostname?,
        watchdog_s: watchdog_s?,
        shutdown_budget_s: shutdown_budget_s?,
        metadata: metadata?,
        nts_servers: nts_servers?,
        role: role?,
    })
}

/// Parses `[machine].data_encryption_pcrs`, defaulting to
/// `crate::data::tpm_seal::DEFAULT_PCRS` when absent.
fn parse_pcrs(f: &Fields<'_>, key: &str, p: &mut Problems) -> Option<Vec<u8>> {
    let Some(v) = f.value(key, false, p) else {
        return Some(crate::data::tpm_seal::DEFAULT_PCRS.to_vec());
    };
    let Value::Array(items) = v else {
        p.add(&f.at(key), "must be an array of PCR indices (0..=23)");
        return None;
    };
    if items.is_empty() {
        p.add(&f.at(key), "must list at least one PCR");
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    let mut ok = true;
    for item in items {
        match item {
            Value::Integer(n) if (0..24).contains(n) => {
                let pcr = u8::try_from(*n).unwrap_or(24);
                if out.contains(&pcr) {
                    p.add(&f.at(key), format!("duplicate PCR {pcr}"));
                    ok = false;
                } else {
                    out.push(pcr);
                }
            }
            _ => {
                p.add(&f.at(key), "every entry must be an integer 0..=23");
                ok = false;
            }
        }
    }
    ok.then_some(out)
}

fn parse_guest(t: &Table, p: &mut Problems) -> Option<Guest> {
    let f = Fields::new(t, "guest", &["subnets", "machines", "lease_s"], p);
    let subnets = parse_nets(&f, "subnets", p);
    let machines = parse_nets(&f, "machines", p);
    let lease_s = f.int("lease_s", true, p);
    Some(Guest {
        subnets: subnets?,
        machines: machines?,
        lease_s: lease_s?,
    })
}

/// At least one IPv4 network, none twice.
fn parse_nets(f: &Fields<'_>, key: &str, p: &mut Problems) -> Option<Vec<Net>> {
    let items = f.strings(key, true, p)?;
    let at = f.at(key);
    let mut out = Vec::with_capacity(items.len());
    for item in &items {
        match Net::read(item) {
            Some(net) if out.contains(&net) => p.add(&at, format!("`{item}` listed twice")),
            Some(net) => out.push(net),
            None => p.add(
                &at,
                format!(
                    "`{item}` is not an IPv4 network of /8 to /32 with no bits after its prefix"
                ),
            ),
        }
    }
    if items.is_empty() {
        p.add(&at, "names no network");
    }
    (!out.is_empty() && out.len() == items.len()).then_some(out)
}

fn parse_mount(t: &Table, i: usize, p: &mut Problems) -> Option<MountEntry> {
    let f = Fields::new(
        t,
        format!("mount[{i}]"),
        &["target", "fstype", "options"],
        p,
    );
    let target = f.string("target", true, p);
    let fstype = f.string("fstype", true, p);
    let options = f.string("options", true, p);
    Some(MountEntry {
        target: target?,
        fstype: fstype?,
        options: options?,
    })
}

const SERVICE_KEYS: [&str; 41] = [
    "name",
    "roles",
    "phase",
    "kind",
    "exec",
    "uid",
    "gid",
    "state_dir",
    "env",
    "join_env",
    "brokers_file",
    "env_unless",
    "ambient",
    "seccomp",
    "landlock",
    "stop_timeout_s",
    "run_timeout_s",
    "rlimits",
    "oom_score_adj",
    "cgroup",
    "quota",
    "first_boot",
    "config_partition",
    "partition_label",
    "renews",
    "state_of",
    "role_variant_of",
    "connect",
    "listen",
    "listen_local",
    "connect_local",
    "metadata",
    "nts",
    "on_launcher_loss",
    "console",
    "children",
    "run_dir",
    "volumes_dir",
    "restart_fifo",
    "groups",
    "group_devices",
];

fn parse_service(t: &Table, i: usize, p: &mut Problems) -> Option<Service> {
    // Name the service in every problem once its name is known.
    let at = match t.get("name") {
        Some(Value::String(n)) => format!("service {n}"),
        _ => format!("service[{i}]"),
    };
    let f = Fields::new(t, at.clone(), &SERVICE_KEYS, p);

    let name = f.string("name", true, p);
    let roles = f
        .strings("roles", true, p)
        .and_then(|r| parse_roles(&r, &f.at("roles"), p));
    let phase = f.int("phase", true, p);
    let kind = match f.string("kind", true, p).as_deref() {
        Some("long-running") => Some(Kind::LongRunning),
        Some("once") => Some(Kind::Once),
        Some(other) => {
            p.add(
                &f.at("kind"),
                format!("`{other}` is not long-running or once"),
            );
            None
        }
        None => None,
    };
    let exec = f.strings("exec", true, p);
    let uid = f.int("uid", true, p);
    let gid = f.int("gid", true, p);
    let state_dir = f.string("state_dir", false, p);
    let env = parse_env(&f, p);
    let join_env = f.strings("join_env", false, p).unwrap_or_default();
    let brokers_file = f.string("brokers_file", false, p);
    let env_unless = f
        .table("env_unless", false, p)
        .and_then(|t| parse_env_unless(t, &f.at("env_unless"), p));
    let ambient = f.strings("ambient", false, p).unwrap_or_default();
    let seccomp = f.string("seccomp", true, p);
    let landlock = f
        .table("landlock", true, p)
        .map(|l| parse_landlock(l, &f.at("landlock"), p));
    let stop_timeout_s = f.int("stop_timeout_s", true, p);
    let run_timeout_s = f.int("run_timeout_s", false, p);
    let rlimits = parse_rlimits(&f, p);
    let oom_score_adj = f.int("oom_score_adj", false, p).unwrap_or(0);
    let cgroup = f
        .table("cgroup", true, p)
        .and_then(|c| parse_cgroup(c, &f.at("cgroup"), p));
    let quota = f
        .string("quota", false, p)
        .and_then(|q| parse_size(&q, &f.at("quota"), p));
    let first_boot = f.boolean("first_boot", p).unwrap_or(false);
    let config_partition = f.string("config_partition", false, p);
    let partition_label = f.string("partition_label", false, p);
    let renews = f.string("renews", false, p);
    let state_of = f.string("state_of", false, p);
    let role_variant_of = f.string("role_variant_of", false, p);
    let connect = parse_ports(&f, "connect", p);
    let listen = parse_ports(&f, "listen", p);
    let listen_local = parse_ports(&f, "listen_local", p);
    let connect_local = parse_ports(&f, "connect_local", p);
    let metadata = f.boolean("metadata", p).unwrap_or(false);
    let nts = f.boolean("nts", p).unwrap_or(false);
    let console = f.boolean("console", p).unwrap_or(false);
    let children = f
        .table("children", false, p)
        .and_then(|c| pool::parse(c, &f.at("children"), p));
    let run_dir = f
        .table("run_dir", false, p)
        .and_then(|r| parse_run_dir(r, &f.at("run_dir"), p));
    let volumes_dir = f.boolean("volumes_dir", p).unwrap_or(false);
    let restart_fifo = f.boolean("restart_fifo", p).unwrap_or(false);
    let groups = parse_groups(&f, p);
    let group_devices = f.strings("group_devices", false, p).unwrap_or_default();
    let reboot_on_loss = match f.string("on_launcher_loss", false, p).as_deref() {
        Some("reboot") => true,
        Some("fail") | None => false,
        Some(other) => {
            p.add(
                &f.at("on_launcher_loss"),
                format!("`{other}` is not reboot or fail"),
            );
            false
        }
    };

    Some(Service {
        name: name?,
        roles: roles?,
        phase: phase?,
        kind: kind?,
        exec: exec?,
        uid: uid?,
        gid: gid?,
        state_dir,
        env,
        join_env,
        brokers_file,
        env_unless,
        ambient,
        seccomp: seccomp?,
        landlock: landlock?,
        stop_timeout_s: stop_timeout_s?,
        run_timeout_s,
        rlimits,
        oom_score_adj,
        cgroup: cgroup?,
        quota,
        first_boot,
        config_partition,
        partition_label,
        renews,
        state_of,
        role_variant_of,
        connect: connect?,
        listen: listen?,
        listen_local: listen_local?,
        connect_local: connect_local?,
        metadata,
        nts,
        reboot_on_loss,
        console,
        children,
        run_dir,
        volumes_dir,
        restart_fifo,
        groups: groups?,
        group_devices,
    })
}

/// `group_devices`, a service's or a pool's: each a device PID 1 may give
/// (`devices::KNOWN`), once, and in the same sandbox's Landlock `devices`,
/// since a device the sandbox cannot open needs no group.
pub(crate) fn check_group_devices(
    list: &[String],
    landlock: &[String],
    at: &str,
    p: &mut Problems,
) {
    let mut seen = BTreeSet::new();
    for d in list {
        if crate::devices::known(d).is_none() {
            let known: Vec<&str> = crate::devices::KNOWN.iter().map(|k| k.0).collect();
            p.add(
                at,
                format!(
                    "`group_devices` has {d}, which is not one of {}",
                    known.join(", ")
                ),
            );
        }
        if !seen.insert(d.as_str()) {
            p.add(at, format!("`group_devices` has {d} twice"));
        }
        if !landlock.contains(d) {
            p.add(
                at,
                format!("`group_devices` has {d}, which its Landlock `devices` does not list"),
            );
        }
    }
}

/// `groups`: gids, as numbers. Absent is none.
fn parse_groups(f: &Fields<'_>, p: &mut Problems) -> Option<Vec<u32>> {
    let Some(value) = f.value("groups", false, p) else {
        return Some(Vec::new());
    };
    let at = f.at("groups");
    let Value::Array(items) = value else {
        p.add(&at, "must be a list of gids");
        return None;
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item.as_integer().and_then(|n| u32::try_from(n).ok()) {
            Some(n) => out.push(n),
            None => {
                p.add(&at, "must be a list of gids");
                return None;
            }
        }
    }
    Some(out)
}

fn parse_env_unless(t: &Table, at: &str, p: &mut Problems) -> Option<EnvUnless> {
    let f = Fields::new(t, at, &["file", "drop"], p);
    let file = f.string("file", true, p);
    let drop = f.strings("drop", true, p);
    Some(EnvUnless {
        file: file?,
        drop: drop?,
    })
}

fn parse_run_dir(t: &Table, at: &str, p: &mut Problems) -> Option<RunDir> {
    let f = Fields::new(t, at, &["mode", "gid"], p);
    let mode = f.int("mode", true, p);
    let gid = f.int("gid", true, p);
    Some(RunDir {
        mode: mode?,
        gid: gid?,
    })
}

/// `"tcp/7443"` or `"udp/123"`, each listed once. Absent is empty.
fn parse_ports(f: &Fields<'_>, key: &str, p: &mut Problems) -> Option<Vec<Port>> {
    if !f.table.contains_key(key) {
        return Some(Vec::new());
    }
    let items = f.strings(key, false, p)?;
    let at = f.at(key);
    let mut out = Vec::with_capacity(items.len());
    let mut ok = true;
    for item in &items {
        let port = item.split_once('/').and_then(|(proto, n)| {
            let proto = match proto {
                "tcp" => Proto::Tcp,
                "udp" => Proto::Udp,
                _ => return None,
            };
            // Digits only: no sign, no leading zero, 1 to 65535.
            let number = (n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0'))
                .then(|| n.parse::<u16>().ok())
                .flatten()?;
            Some(Port { proto, number })
        });
        match port {
            Some(port) if out.contains(&port) => {
                p.add(&at, format!("`{item}` listed twice"));
                ok = false;
            }
            Some(port) => out.push(port),
            None => {
                p.add(
                    &at,
                    format!("`{item}` is not tcp/N or udp/N with N 1 to 65535"),
                );
                ok = false;
            }
        }
    }
    ok.then_some(out)
}

/// Literal IPv4 or IPv6 addresses, each listed once. Absent is empty.
fn parse_addresses(f: &Fields<'_>, key: &str, p: &mut Problems) -> Option<Vec<IpAddr>> {
    if !f.table.contains_key(key) {
        return Some(Vec::new());
    }
    let items = f.strings(key, false, p)?;
    let at = f.at(key);
    let mut out = Vec::with_capacity(items.len());
    let mut ok = true;
    for item in &items {
        match item.parse::<IpAddr>() {
            Ok(a) if out.contains(&a) => {
                p.add(&at, format!("`{item}` listed twice"));
                ok = false;
            }
            Ok(a) => out.push(a),
            Err(_) => {
                p.add(&at, format!("`{item}` is not an IPv4 or IPv6 address"));
                ok = false;
            }
        }
    }
    ok.then_some(out)
}

fn parse_roles(names: &[String], at: &str, p: &mut Problems) -> Option<Vec<Role>> {
    let mut roles = Vec::with_capacity(names.len());
    for n in names {
        let Some(role) = Role::from_name(n) else {
            p.add(at, format!("unknown role `{n}`"));
            return None;
        };
        if roles.contains(&role) {
            p.add(at, format!("`{n}` listed twice"));
            return None;
        }
        roles.push(role);
    }
    if roles.is_empty() {
        p.add(at, "names no role");
        return None;
    }
    roles.sort();
    Some(roles)
}

fn parse_env(f: &Fields<'_>, p: &mut Problems) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let Some(t) = f.table("env", false, p) else {
        return env;
    };
    for (k, v) in t {
        match v {
            Value::String(s) if !s.contains('\0') => {
                env.insert(k.clone(), s.clone());
            }
            _ => p.add(&f.at("env"), format!("`{k}` must be a string without NUL")),
        }
    }
    env
}

fn parse_landlock(t: &Table, at: &str, p: &mut Problems) -> Landlock {
    let f = Fields::new(t, at, &["read", "execute", "write", "devices"], p);
    Landlock {
        read: f.strings("read", false, p).unwrap_or_default(),
        execute: f.strings("execute", false, p).unwrap_or_default(),
        write: f.strings("write", false, p).unwrap_or_default(),
        devices: f.strings("devices", false, p).unwrap_or_default(),
    }
}

fn parse_rlimits(f: &Fields<'_>, p: &mut Problems) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let Some(t) = f.table("rlimits", false, p) else {
        return out;
    };
    let r = Fields::new(t, f.at("rlimits"), &RLIMITS, p);
    for key in t.keys() {
        if RLIMITS.contains(&key.as_str())
            && let Some(v) = r.int::<u64>(key, true, p)
        {
            out.insert(key.clone(), v);
        }
    }
    out
}

fn parse_cgroup(t: &Table, at: &str, p: &mut Problems) -> Option<Cgroup> {
    let f = Fields::new(
        t,
        at,
        &[
            "cpu_weight",
            "memory_min",
            "memory_low",
            "memory_max",
            "io_weight",
            "pids_max",
        ],
        p,
    );
    let memory = |key: &str, p: &mut Problems| {
        f.string(key, true, p)
            .and_then(|s| parse_memory(&s, &f.at(key), p))
    };
    let cpu_weight = f.int("cpu_weight", true, p);
    let memory_min = memory("memory_min", p);
    let memory_low = memory("memory_low", p);
    let memory_max = memory("memory_max", p);
    let io_weight = f.int("io_weight", true, p);
    let pids_max = f.int("pids_max", true, p);
    Some(Cgroup {
        cpu_weight: cpu_weight?,
        memory_min: memory_min?,
        memory_low: memory_low?,
        memory_max: memory_max?,
        io_weight: io_weight?,
        pids_max: pids_max?,
    })
}

fn parse_memory(s: &str, at: &str, p: &mut Problems) -> Option<Memory> {
    if s == "max" {
        return Some(Memory::Max);
    }
    parse_size(s, at, p).map(Memory::Bytes)
}

/// Bytes with an optional binary suffix: `0`, `4096`, `512M`, `2G`.
fn parse_size(s: &str, at: &str, p: &mut Problems) -> Option<u64> {
    let (digits, shift) = match s.strip_suffix(['K', 'M', 'G', 'T']) {
        Some(d) => (d, suffix_shift(s)),
        None => (s, 0),
    };
    let parsed = if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        digits
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(1u64.checked_shl(shift)?))
    } else {
        None
    };
    if parsed.is_none() {
        p.add(
            at,
            format!("`{s}` is not a size (bytes, or a number with K, M, G or T)"),
        );
    }
    parsed
}

fn suffix_shift(s: &str) -> u32 {
    match s.chars().last() {
        Some('K') => 10,
        Some('M') => 20,
        Some('G') => 30,
        Some('T') => 40,
        _ => 0,
    }
}

// --------------------------------------------------------------- checking

fn check(c: &Config, p: &mut Problems) {
    check_machine(&c.machine, p);
    check_mounts(c, p);

    let mut names = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    for s in &c.services {
        if !names.insert(s.name.as_str()) {
            p.add(&format!("service {}", s.name), "name used twice");
        }
        // Each quota is a project quota on one directory; two services
        // sharing it would share the quota and each other's files.
        if let Some(dir) = &s.state_dir
            && !dirs.insert(dir.as_str())
        {
            p.add(
                &format!("service {}", s.name),
                format!("`state_dir` `{dir}` is used by another service"),
            );
        }
        check_service(c, s, p);
    }
    if c.services.iter().filter(|s| s.console).count() > 1 {
        p.add("services", "more than one `console` service");
    }
    // A device goes to one group: a second would open it to both.
    let mut given = BTreeSet::new();
    for s in &c.services {
        let pool = s.children.iter().flat_map(|c| c.group_devices.iter());
        for d in s.group_devices.iter().chain(pool) {
            if !given.insert(d.as_str()) {
                p.add(
                    &format!("service {}", s.name),
                    format!("`group_devices` has {d}, which another service or pool is given"),
                );
            }
        }
    }
    // Nor does it go to a group that lets other services in: one with a
    // `run_dir` that others enter gives that a group of its own.
    for s in &c.services {
        let pool = s.children.iter().map(|p| (&p.group_devices, p.gid));
        for (devices, gid) in std::iter::once((&s.group_devices, s.gid)).chain(pool) {
            if !devices.is_empty()
                && let Some(o) = c.services.iter().find(|o| o.groups.contains(&gid))
            {
                p.add(
                    &format!("service {}", s.name),
                    format!(
                        "`group_devices` go to {gid}, which {} has in its `groups`",
                        o.name
                    ),
                );
            }
        }
    }
    // One partition, one holder: the join on a cluster machine, or each
    // provisioning service on an issuer, each with its own label.
    let partitions: Vec<&str> = c
        .services
        .iter()
        .filter(|s| s.config_partition.is_some())
        .filter_map(Service::config_label)
        .collect();
    let labels: BTreeSet<&str> = partitions.iter().copied().collect();
    if labels.len() < partitions.len() {
        p.add(
            "services",
            "two `config_partition` services would hold one partition label",
        );
    }
    if !partitions.is_empty() && c.services.iter().any(|s| s.first_boot) {
        p.add(
            "services",
            "a `config_partition` service and a `first_boot` service would share one partition",
        );
    }
    check_ids(c, p);
    pool::check_all(&c.services, &[c.machine.init_gid, STOP_GID, INSPECT_GID], p);
    check_projects(c, p);
    match c.machine.role {
        Some(role) => check_fixed_role(c, role, p),
        None => check_join_and_roles(c, p),
    }
    check_network(c, p);
}

/// The guests' network helper, by its name or by the program it runs, so a
/// service of another name that runs it counts too.
fn is_net_bridge(s: &Service) -> bool {
    s.name == "net-bridge"
        || s.exec
            .first()
            .is_some_and(|e| e.rsplit('/').next() == Some("nl-net-bridge"))
}

/// The packet filter's inputs (firewall.md): who connects where (S18), what
/// is open to other machines (S7), and who reaches cloud metadata.
fn check_network(c: &Config, p: &mut Problems) {
    for (field, addrs) in [
        ("machine.metadata", &c.machine.metadata),
        ("machine.nts_servers", &c.machine.nts_servers),
    ] {
        for a in addrs {
            let mapped = matches!(a, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
            if a.is_unspecified() || a.is_loopback() || a.is_multicast() || mapped {
                p.add(
                    field,
                    format!("`{a}` is not a unicast address on the network"),
                );
            }
        }
    }
    if let Some(guest) = &c.guest {
        // The host drops what comes from a guest subnet, so a machine in one
        // would be cut off from the others.
        for (subnet, machines) in guest
            .subnets
            .iter()
            .flat_map(|s| guest.machines.iter().map(move |m| (s, m)))
        {
            if subnet.overlaps(*machines) {
                p.add(
                    "guest.subnets",
                    format!("{subnet} overlaps {machines}, which `machines` lists"),
                );
            }
        }
        if !(60..=86_400).contains(&guest.lease_s) {
            p.add("guest.lease_s", "a lease is 60 to 86400 seconds");
        }
        if c.machine.role.is_some() {
            p.add(
                "guest",
                "a machine whose role the image fixes runs no guests",
            );
        }
        // The guests' range is a part of a network that the machines are on, and
        // the rest of it is theirs: they take nothing from the part.
        for range in c.lan.iter().flat_map(|l| &l.guests) {
            if !guest.machines.iter().any(|m| m.holds(*range)) {
                p.add(
                    "lan.guests",
                    format!("{range} is no part of a network that `guest.machines` lists"),
                );
            }
        }
    }
    // net-bridge makes the bridges, VLANs and taps that guests' frames cross,
    // and only the guests' table (`[guest]`) keeps those frames in their
    // place: without it a guest would reach every machine and service on the
    // network the machine is on, and its own host.
    if c.guest.is_none() {
        for s in c.services.iter().filter(|s| is_net_bridge(s)) {
            p.add(
                &format!("service {}", s.name),
                "net-bridge makes guests' devices, so the image needs the `[guest]` rules",
            );
        }
    }
    // Each port with the service that listens on it, and the service whose
    // role variants share its ports.
    let mut listened: BTreeMap<Port, (&str, &str)> = BTreeMap::new();
    for s in &c.services {
        let at = format!("service {}", s.name);
        // Phase 0 runs before any interface is configured, and the packet
        // filter itself is phase 0: nothing there has a network to use.
        let listens = !s.listen.is_empty() || !s.listen_local.is_empty();
        let connects = !s.connect.is_empty() || !s.connect_local.is_empty();
        if s.phase == 0 && (connects || listens || s.metadata || s.nts) {
            p.add(
                &at,
                "a phase 0 service has no `connect`, `connect_local`, `listen`, `listen_local`, `metadata` or `nts`",
            );
        }
        // Landlock's connect right is TCP's alone, so it could not hold a
        // service to a UDP port here.
        if s.connect_local.iter().any(|port| port.proto != Proto::Tcp) {
            p.add(&at, "`connect_local` takes TCP ports only");
        }
        // One port is reached either from anywhere or on loopback alone.
        for port in &s.connect_local {
            if s.connect.contains(port) {
                p.add(
                    &at,
                    format!(
                        "connects to {} in both `connect` and `connect_local`",
                        show_port(*port)
                    ),
                );
            }
        }
        if listens && s.kind == Kind::Once {
            p.add(
                &at,
                "only a long-running service may `listen` or `listen_local`",
            );
        }
        // One port is one listener, whether the network or only this
        // machine reaches it. A service and its role variants may listen on
        // one port: they never run on one machine.
        let family = s.role_variant_of.as_deref().unwrap_or(&s.name);
        for port in s.listen.iter().chain(&s.listen_local) {
            if let Some((other, theirs)) = listened.insert(*port, (&s.name, family)) {
                let whose = if other == s.name {
                    "in both `listen` and `listen_local`".to_string()
                } else if theirs == family {
                    continue;
                } else {
                    format!("as service {other} does")
                };
                p.add(&at, format!("listens on {} {whose}", show_port(*port)));
            }
        }
        if s.metadata {
            if !s.first_boot {
                p.add(
                    &at,
                    "only the `first_boot` service (the join) may reach `metadata`",
                );
            }
            if c.machine.metadata.is_empty() {
                p.add(
                    &at,
                    "`metadata` is true but `machine.metadata` lists no address",
                );
            }
        }
        if s.nts {
            if s.name != crate::ptp::SERVICE {
                p.add(&at, "only the `time` service may enable `nts`");
            }
            if c.machine.nts_servers.is_empty() {
                p.add(
                    &at,
                    "`nts` is true but `machine.nts_servers` lists no address",
                );
            }
            if s.connect.contains(&NTP_PORT) {
                p.add(
                    &at,
                    "`nts` pins udp/123 to `machine.nts_servers`; do not also list udp/123 in `connect`",
                );
            }
        }
    }
}

pub(crate) fn show_port(port: Port) -> String {
    let proto = match port.proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    };
    format!("{proto}/{}", port.number)
}

fn check_machine(m: &Machine, p: &mut Problems) {
    // PID 1 drops to the constants in privilege.rs; a config that says
    // otherwise describes a different init.
    if m.init_uid != INIT_UID {
        p.add(
            "machine.init_uid",
            format!("must be {INIT_UID}, the uid the init drops to"),
        );
    }
    if m.init_gid != INIT_GID {
        p.add(
            "machine.init_gid",
            format!("must be {INIT_GID}, the gid the init drops to"),
        );
    }
    // GPT partition names are at most 36 UTF-16 units; the init matches
    // PARTNAME exactly, so keep it plain.
    if m.data_partition.is_empty()
        || m.data_partition.len() > 36
        || !m.data_partition.bytes().all(|b| b.is_ascii_graphic())
    {
        p.add(
            "machine.data_partition",
            "must be 1 to 36 printable ASCII characters",
        );
    }
    if m.data_fstype.is_empty() {
        p.add("machine.data_fstype", "is empty");
    }
    check_path(&m.data_mount, "machine.data_mount", p);
    if overlaps_protected(&m.data_mount) {
        p.add(
            "machine.data_mount",
            "must not be /, or at, under or above an early mount, /usr or /etc",
        );
    }
    if !valid_hostname(&m.hostname) {
        p.add(
            "machine.hostname",
            "must be 1 to 63 of a-z, 0-9 and -, not starting or ending with -",
        );
    }
    if m.data_wait_s == 0 {
        p.add("machine.data_wait_s", "must be at least 1");
    }
    if !(watchdog::MIN_TIMEOUT_S..=watchdog::MAX_TIMEOUT_S).contains(&m.watchdog_s) {
        p.add("machine.watchdog_s", "must be 10 to 3600");
    }
    match (m.data_encryption, &m.data_encryption_dev_keyfile) {
        (DataEncryption::DevFallback, Some(path)) => {
            check_path(path, "machine.data_encryption_dev_keyfile", p);
            if overlaps(path, &m.data_mount) {
                p.add(
                    "machine.data_encryption_dev_keyfile",
                    "must not lie inside `machine.data_mount` (not mounted yet before unlock)",
                );
            }
        }
        (DataEncryption::DevFallback, None) => {
            p.add(
                "machine.data_encryption_dev_keyfile",
                "required when `machine.data_encryption` is `dev-fallback`",
            );
        }
        (DataEncryption::Off | DataEncryption::Tpm, Some(_)) => {
            p.add(
                "machine.data_encryption_dev_keyfile",
                "allowed only when `machine.data_encryption` is `dev-fallback`",
            );
        }
        (DataEncryption::Off | DataEncryption::Tpm, None) => {}
    }
}

/// Mount flags, as `mount(8)` spells them, other than `nosuid`, `nodev` and
/// `noexec`. The init passes every other option to the filesystem, which
/// would refuse these.
const MOUNT_FLAGS_NOT_SET: [&str; 18] = [
    "ro",
    "rw",
    "suid",
    "dev",
    "exec",
    "noatime",
    "atime",
    "nodiratime",
    "diratime",
    "relatime",
    "norelatime",
    "strictatime",
    "lazytime",
    "sync",
    "async",
    "dirsync",
    "bind",
    "remount",
];

fn check_mounts(c: &Config, p: &mut Problems) {
    let mut targets = BTreeSet::new();
    for (i, m) in c.mounts.iter().enumerate() {
        let at = format!("mount[{i}]");
        check_path(&m.target, &format!("{at}.target"), p);
        if overlaps_protected(&m.target) || overlaps(&m.target, &c.machine.data_mount) {
            p.add(
                &at,
                format!(
                    "`{}` is at, under or above what the init mounts itself, /usr or /etc",
                    m.target
                ),
            );
        }
        // S24: nothing mounted later may carry setuid files or devices.
        let opts: Vec<&str> = m.options.split(',').collect();
        for needed in ["nosuid", "nodev"] {
            if !opts.contains(&needed) {
                p.add(&format!("{at}.options"), format!("must include `{needed}`"));
            }
        }
        // The init sets only these three flags; any other option goes to
        // the filesystem as is, so a flag there would fail the boot.
        for o in &opts {
            if MOUNT_FLAGS_NOT_SET.contains(o) {
                p.add(
                    &format!("{at}.options"),
                    format!("`{o}` is a mount flag the init does not set"),
                );
            }
        }
        if !targets.insert(m.target.as_str()) {
            p.add(&at, format!("`{}` mounted twice", m.target));
        }
        if m.fstype.is_empty() {
            p.add(&format!("{at}.fstype"), "is empty");
        }
    }
}

fn check_service(c: &Config, s: &Service, p: &mut Problems) {
    let at = format!("service {}", s.name);
    let at = at.as_str();

    if !valid_name(&s.name) {
        p.add(
            at,
            "name must be 1 to 32 of a-z, 0-9 and -, starting with a letter",
        );
    }
    if RESERVED_NAMES.contains(&s.name.as_str()) {
        p.add(at, "this name is the init's own");
    }
    if s.groups.len() > crate::privilege::MAX_GROUPS {
        p.add(
            at,
            format!("`groups` lists more than {}", crate::privilege::MAX_GROUPS),
        );
    }
    check_group_devices(&s.group_devices, &s.landlock.devices, at, p);
    let mut seen = BTreeSet::new();
    for g in &s.groups {
        if [0, c.machine.init_gid, STOP_GID, INSPECT_GID].contains(g) {
            p.add(
                at,
                format!("`groups` has {g}: root's, the init's or one of the init's groups"),
            );
        }
        if *g == s.gid || !seen.insert(*g) {
            p.add(
                at,
                format!("`groups` has {g} twice, or the service's own gid"),
            );
        }
        // The group another service gives its `run_dir`: groups are for
        // entering such a directory, and for nothing else, so a service
        // never runs in a group a device or another service's files are
        // given to.
        if !c
            .services
            .iter()
            .any(|o| o.name != s.name && o.run_dir.is_some_and(|d| d.gid == *g))
        {
            p.add(
                at,
                format!("`groups` has {g}, which no other service's `run_dir` has"),
            );
        }
    }
    if let Some(dir) = s.run_dir {
        if !RUN_DIR_MODES.contains(&dir.mode) {
            p.add(at, "`run_dir.mode` is 0o700, 0o750 or 0o755");
        }
        if [0, c.machine.init_gid, STOP_GID, INSPECT_GID].contains(&dir.gid) {
            p.add(
                at,
                "`run_dir.gid` is root's, the init's or one of the init's groups",
            );
        }
        // The socket directories the init makes for these by name.
        if [crate::runtime::TPM_DIR, crate::runtime::NETWORK_DIR]
            .iter()
            .any(|d| d.strip_prefix("ninelives/") == Some(s.name.as_str()))
        {
            p.add(
                at,
                "`/run/ninelives/<name>` is the init's own for this name",
            );
        }
    }
    if s.phase > MAX_PHASE {
        p.add(at, format!("phase {} is above {MAX_PHASE}", s.phase));
    }
    if s.phase == 0 && s.kind != Kind::Once {
        p.add(at, "phase 0 allows only `once` services");
    }
    match (s.kind, s.run_timeout_s) {
        (Kind::Once, None) => p.add(at, "a `once` service needs `run_timeout_s`"),
        (Kind::Once, Some(0)) => p.add(at, "`run_timeout_s` must be at least 1"),
        (Kind::LongRunning, Some(_)) => p.add(at, "`run_timeout_s` is only for `once` services"),
        _ => {}
    }
    if s.stop_timeout_s == 0 {
        p.add(at, "`stop_timeout_s` must be at least 1");
    }

    match s.exec.first() {
        None => p.add(at, "`exec` is empty"),
        Some(program) => check_path(program, &format!("{at}.exec[0]"), p),
    }
    check_path(&s.seccomp, &format!("{at}.seccomp"), p);

    if let Some(dir) = &s.state_dir {
        if !valid_name(dir) {
            p.add(
                at,
                "`state_dir` must be one directory name under the data partition",
            );
        }
        if RESERVED_STATE_DIRS.contains(&dir.as_str()) {
            p.add(
                at,
                format!("`state_dir` `{dir}` belongs to the init or the join"),
            );
        }
        match s.quota {
            None => p.add(at, "a `state_dir` needs a `quota`"),
            Some(q) if q < crate::data::MIN_QUOTA => {
                p.add(at, "`quota` must be at least 1M");
            }
            Some(_) => {}
        }
    } else if s.quota.is_some() {
        p.add(at, "`quota` applies to `state_dir`, which is not set");
    }

    check_env(s, at, p);
    if let Some(unless) = &s.env_unless {
        check_env_unless(c, s, unless, at, p);
    }
    felix::check(s, at, p);
    check_ambient(s, at, p);
    check_landlock(s, at, p);

    // The kernel's never-kill value would let this service starve the
    // machine, Felix included.
    if s.oom_score_adj == -1000 {
        p.add(at, "`oom_score_adj` -1000 is refused");
    } else if !(-999..=1000).contains(&s.oom_score_adj) {
        p.add(at, "`oom_score_adj` must be -999 to 1000");
    }

    let cg = &s.cgroup;
    if !(1..=10_000).contains(&cg.cpu_weight) {
        p.add(at, "`cgroup.cpu_weight` must be 1 to 10000");
    }
    if !(1..=10_000).contains(&cg.io_weight) {
        p.add(at, "`cgroup.io_weight` must be 1 to 10000");
    }
    if cg.pids_max == 0 {
        p.add(at, "`cgroup.pids_max` must be at least 1");
    }
    if !(cg.memory_min <= cg.memory_low && cg.memory_low <= cg.memory_max) {
        p.add(at, "`cgroup` needs memory_min <= memory_low <= memory_max");
    }
    // The init sets the hard core limit to 0 (no core dumps, kernel.md), so
    // a higher one would fail at start, not here.
    if s.rlimits.get("core").is_some_and(|&v| v != 0) {
        p.add(at, "`rlimits.core` must be 0");
    }
    // The init raises its own hard limit to the largest `nofile`, and the
    // kernel refuses one above `fs.nr_open`, which the image leaves at its
    // default.
    if s.rlimits.get("nofile").is_some_and(|&v| v > MAX_NOFILE) {
        p.add(at, "`rlimits.nofile` must be at most 1048576");
    }

    if let Some(target) = &s.renews {
        check_renewal(c, s, target, at, p);
    }
    if s.name == crate::tpm::SIGNER {
        check_signer(c, s, at, p);
    }
    if s.name == crate::runtime::NETWORK_PARSER {
        check_parser(c, s, at, p);
    }
    if s.first_boot && s.kind != Kind::Once {
        p.add(at, "`first_boot` is only for a `once` service");
    }
    // I23: only Felix, felixd and their renewal helpers, which are
    // long-running, hold no capability and start after the join (below).
    // A time or network service that could reboot the machine would let a
    // process that kills its launcher take every node down.
    if s.reboot_on_loss && s.kind != Kind::LongRunning {
        p.add(
            at,
            "`on_launcher_loss = \"reboot\"` is only for a long-running service",
        );
    }
    if s.reboot_on_loss && !s.ambient.is_empty() {
        p.add(
            at,
            "`on_launcher_loss = \"reboot\"` is refused on a service with capabilities",
        );
    }
    if s.console {
        check_console(s, at, p);
    }
    if let Some(file) = &s.config_partition {
        check_config_partition(s, file, at, p);
    }
    if let Some(label) = &s.partition_label {
        check_partition_label(s, label, at, p);
    }
    if let Some(target) = &s.state_of {
        check_state_of(c, s, target, at, p);
    }
    if let Some(target) = &s.role_variant_of {
        check_role_variant(c, s, target, at, p);
    }
    if let Some(children) = &s.children {
        pool::check(s, children, at, p);
    }
    check_restart_fifo(c, s, at, p);
}

/// `restart_fifo` (renew.md, "The service's restart"): for a
/// long-running service a renewal helper can ask to restart, and for every
/// form of it or none, so the one FIFO of a role variant's family restarts
/// whichever form runs. Not on a helper itself, the join or the console's
/// shell: none of them reads a certificate that a restart would load.
fn check_restart_fifo(c: &Config, s: &Service, at: &str, p: &mut Problems) {
    if s.restart_fifo
        && (s.kind != Kind::LongRunning || s.first_boot || s.renews.is_some() || s.console)
    {
        p.add(
            at,
            "`restart_fifo` is only for a long-running service that is not a renewal helper or the console",
        );
    }
    let family = s.role_variant_of.as_deref().unwrap_or(&s.name);
    let split = c.services.iter().any(|o| {
        o.name != s.name
            && o.restart_fifo != s.restart_fifo
            && (o.name == family || o.role_variant_of.as_deref() == Some(family))
    });
    if split {
        p.add(
            at,
            format!("`restart_fifo` is the same for {family} and each of its role variants"),
        );
    }
}

/// The config partition is the one block device a service gets, so only a
/// one-shot step with nothing else that matters to the machine holds it,
/// the way the join does: no capability, no value from writable state, not
/// the console's shell, and not in phase 0, where the firewall runs. The
/// file that closes it lies in the service's own `state_dir`, so only that
/// service and the init can make or remove it.
fn check_config_partition(s: &Service, file: &str, at: &str, p: &mut Problems) {
    if s.kind != Kind::Once {
        p.add(at, "`config_partition` is only for a `once` service");
    }
    if s.phase == 0 {
        p.add(at, "`config_partition` is refused on phase 0");
    }
    if s.first_boot {
        p.add(
            at,
            "`config_partition` is refused on the join, which `first_boot` gives the partition",
        );
    }
    if !s.ambient.is_empty() || !s.join_env.is_empty() || s.console {
        p.add(
            at,
            "`config_partition` is refused with `ambient`, `join_env` or `console`",
        );
    }
    match &s.state_dir {
        None => p.add(at, "`config_partition` needs a `state_dir` for its file"),
        Some(dir) if !in_state_dir(file, dir) => p.add(
            at,
            format!("`config_partition` `{file}` is not a plain relative path under `{dir}/`"),
        ),
        Some(_) => {}
    }
}

/// A provisioning partition is found by its GPT name alone, so a service
/// may name only one the image lays out for provisioning, never the data
/// partition, a root slot or the ESP, which boot would then open read and
/// write and hand to it.
fn check_partition_label(s: &Service, label: &str, at: &str, p: &mut Problems) {
    if s.config_partition.is_none() {
        p.add(
            at,
            "`partition_label` is only for a `config_partition` service",
        );
    }
    if !config_partition::LABELS.contains(&label) {
        p.add(
            at,
            format!(
                "`partition_label` `{label}` is not a provisioning partition ({})",
                config_partition::LABELS.join(", ")
            ),
        );
    }
}

/// `file` is `<dir>/` then one or more plain components: relative, no
/// empty, `.` or `..` component, no trailing slash. (Strings never hold
/// NUL: the parser refuses it.)
fn in_state_dir(file: &str, dir: &str) -> bool {
    file.len() <= MAX_PATH
        && file
            .strip_prefix(dir)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|rest| {
                rest.split('/')
                    .all(|c| !c.is_empty() && c != "." && c != "..")
            })
}

/// The console service is a person's shell on the serial console, so it
/// gets none of what makes a service matter to the machine: no
/// capability, no value from writable state, no reboot on its launcher's
/// loss, and it is neither the join nor in phase 0. It is long-running,
/// so a shell that exits is started again.
fn check_console(s: &Service, at: &str, p: &mut Problems) {
    if s.kind != Kind::LongRunning {
        p.add(at, "`console` is only for a long-running service");
    }
    if s.phase == 0 || s.first_boot {
        p.add(at, "`console` is refused on phase 0 and the join");
    }
    if !s.ambient.is_empty() || !s.join_env.is_empty() {
        p.add(at, "`console` is refused with `ambient` or `join_env`");
    }
    if s.reboot_on_loss {
        p.add(
            at,
            "`console` is refused with `on_launcher_loss = \"reboot\"`",
        );
    }
}

/// init.md, "The config", on `env` and `join_env`: names only, disjoint, no
/// loader variables, and nothing from writable state reaches a process that
/// holds a capability.
fn check_env(s: &Service, at: &str, p: &mut Problems) {
    for name in s.env.keys().chain(s.join_env.iter()) {
        if !valid_env_name(name) {
            p.add(at, format!("`{name}` is not an environment variable name"));
        }
        if name.starts_with("LD_") || UNSAFE_ENV.contains(&name.as_str()) {
            p.add(
                at,
                format!("`{name}` changes how programs load and is refused"),
            );
        }
    }
    let mut seen = BTreeSet::new();
    for name in &s.join_env {
        if !seen.insert(name.as_str()) {
            p.add(at, format!("`join_env` lists `{name}` twice"));
        }
        if s.env.contains_key(name) {
            p.add(at, format!("`{name}` is in both `env` and `join_env`"));
        }
    }
    if !s.join_env.is_empty() && !s.ambient.is_empty() {
        p.add(at, "`join_env` is refused on a service with capabilities");
    }
    check_brokers_file(s, at, p);
    // Every value goes to the launcher in one `start` datagram.
    if crate::launch::start_max_len(&s.join_env) > crate::launch::MAX_DATAGRAM {
        p.add(
            at,
            format!(
                "`join_env` is too long: at 1 KiB a value, a start would not fit in {} bytes",
                crate::launch::MAX_DATAGRAM
            ),
        );
    }
}

/// `env_unless`: the file is a plain path in a service's `state_dir` on
/// the data partition, so only that service and the init can make it, and
/// boot looks for it beneath `$DATA` as it does for the join's files. The
/// names are ones the service sets, each once, and none an S10 setting:
/// leaving one of those out could leave a listener without its client CA.
/// Not on phase 0, which runs before anything could record a choice there,
/// and not on the join, which runs only on a first boot.
fn check_env_unless(c: &Config, s: &Service, unless: &EnvUnless, at: &str, p: &mut Problems) {
    let file = &unless.file;
    let in_a_state_dir = unless.beneath(&c.machine.data_mount).is_some_and(|rest| {
        c.services.iter().any(|o| {
            o.state_dir
                .as_deref()
                .is_some_and(|dir| in_state_dir(rest, dir))
        })
    });
    if !in_a_state_dir {
        p.add(
            at,
            format!(
                "`env_unless.file` `{file}` is not a plain path in a service's `state_dir` under `{}`",
                c.machine.data_mount
            ),
        );
    }
    if unless.drop.is_empty() {
        p.add(at, "`env_unless.drop` is empty");
    }
    let mut seen = BTreeSet::new();
    for name in &unless.drop {
        if !seen.insert(name.as_str()) {
            p.add(at, format!("`env_unless.drop` lists `{name}` twice"));
        }
        if !s.env.contains_key(name) && !s.join_env.contains(name) {
            p.add(
                at,
                format!(
                    "`env_unless.drop` lists `{name}`, which is in neither `env` nor `join_env`"
                ),
            );
        }
        if felix::ruled(name) {
            p.add(
                at,
                format!("`env_unless.drop` lists `{name}`, an S10 setting the image always sets"),
            );
        }
    }
    if s.phase == 0 || s.first_boot {
        p.add(at, "`env_unless` is refused on phase 0 and on the join");
    }
}

/// `brokers_file` is `brokers` in a directory of credentials that the
/// service itself reads, so the launcher, inside the service's Landlock
/// rules, can read it too; and only a service that takes the join's list has
/// one to replace.
fn check_brokers_file(s: &Service, at: &str, p: &mut Problems) {
    let Some(file) = &s.brokers_file else { return };
    if !s.join_env.iter().any(|n| n == crate::brokers::NAME) {
        p.add(
            at,
            "`brokers_file` replaces `FELIX_BROKERS`, which is not in `join_env`",
        );
    }
    let mut rules = s.landlock.read.iter().chain(&s.landlock.write);
    let own = file
        .strip_suffix(crate::brokers::FILE)
        .and_then(|dir| dir.strip_suffix('/'))
        .is_some_and(|dir| dir.contains("/credentials/") && rules.any(|r| r == dir));
    if !own {
        p.add(
            at,
            "`brokers_file` must be `brokers` in a credentials directory that `landlock` lets it read",
        );
    }
}

fn check_ambient(s: &Service, at: &str, p: &mut Problems) {
    if s.ambient.is_empty() {
        return;
    }
    // Exactly the test image's sysctl probe: its name, this init's own
    // `probe sysctl` and nothing else, `CAP_NET_ADMIN` alone, run once. A
    // production init is built without the feature and refuses it.
    #[cfg(feature = "test-image")]
    if s.name == SYSCTL_PROBE.0
        && s.exec == SYSCTL_PROBE.1
        && s.ambient == ["CAP_NET_ADMIN"]
        && s.kind == Kind::Once
    {
        return;
    }
    let entry = CAPABILITIES.iter().find(|(name, _, _)| *name == s.name);
    let Some((_, phase, allowed)) = entry else {
        p.add(
            at,
            "only the firewall, time, network and net-bridge services may hold capabilities",
        );
        return;
    };
    if s.phase != *phase {
        p.add(at, format!("holds capabilities only in phase {phase}"));
    }
    if s.name == "firewall" && s.kind != Kind::Once {
        p.add(
            at,
            "the firewall holds its capability in early boot only, so it is `once`",
        );
    }
    let mut seen = BTreeSet::new();
    for cap in &s.ambient {
        if !allowed.contains(&cap.as_str()) {
            p.add(at, format!("`{cap}` is not allowed for {}", s.name));
        }
        if !seen.insert(cap.as_str()) {
            p.add(at, format!("`{cap}` listed twice"));
        }
    }
}

fn check_landlock(s: &Service, at: &str, p: &mut Problems) {
    let l = &s.landlock;
    let lists = [
        ("read", &l.read),
        ("execute", &l.execute),
        ("write", &l.write),
        ("devices", &l.devices),
    ];
    for (list, paths) in lists {
        for path in paths {
            check_path(path, &format!("{at}.landlock.{list}"), p);
        }
    }
    // Without one the launcher's `execve` is refused on the machine, and
    // the service fails for good at its first start.
    if let Some(program) = s.exec.first()
        && !l.execute.iter().any(|dir| under(program, dir))
    {
        p.add(
            at,
            format!("no Landlock `execute` rule covers its program `{program}`"),
        );
    }
    for path in &l.write {
        // A rule covers everything below it, so `/` would grant /proc too.
        if overlaps(path, "/proc") {
            p.add(
                at,
                format!("Landlock write rule `{path}` is at, under or above /proc"),
            );
        }
        // A service's uid owns its own `<service>/cgroup.procs` and
        // `run/cgroup.procs`, so ownership alone would let it move its
        // launcher into `run/`, where a `cgroup.kill` or an OOM kill takes
        // it; only Landlock stops that (init.md, "Cgroups").
        // The one exception: a pool's service writes its slots' limit
        // files and `run/cgroup.kill` (0017), which it owns, so it gets a
        // write rule on exactly its own `children/` group. Everything else
        // there stays root's, the slots' or the init's, so ownership still
        // refuses it every other file.
        let pool_group = s
            .children
            .as_ref()
            .map(|_| format!("{CGROUP_ROOT}/{}", crate::cgroups::children(&s.name)));
        if overlaps(path, CGROUP_ROOT) && pool_group.as_deref() != Some(path.as_str()) {
            p.add(
                at,
                format!("Landlock write rule `{path}` is at, under or above {CGROUP_ROOT}"),
            );
        }
    }
    for path in &l.devices {
        if !under(path, "/dev") || path == "/dev" {
            p.add(
                at,
                format!("Landlock device `{path}` is not a file under /dev"),
            );
        }
    }
}

/// `nl-tpm` (attested-join.md, "Who opens the TPM"): a long-running service
/// on core machines whose `--callers` are exactly the uids of the renewal
/// helpers that run there, so the config stays the one place the list is
/// written. A helper of the workers' services alone has nothing it signs.
fn check_signer(c: &Config, s: &Service, at: &str, p: &mut Problems) {
    if s.first_boot || s.kind != Kind::LongRunning || s.roles != [Role::Core] {
        p.add(at, "nl-tpm is a long-running service on core machines only");
    }
    let mut helpers: Vec<u32> = c
        .services
        .iter()
        .filter(|h| h.renews.is_some() && h.roles.iter().any(|r| s.roles.contains(r)))
        .map(|h| h.uid)
        .collect();
    helpers.sort_unstable();
    helpers.dedup();
    let given = s
        .exec
        .iter()
        .position(|a| a == "--callers")
        .and_then(|i| s.exec.get(i.saturating_add(1)))
        .and_then(|list| {
            let mut uids = Vec::new();
            for part in list.split(',') {
                uids.push(part.parse::<u32>().ok()?);
            }
            Some(uids)
        });
    let Some(mut given) = given else {
        p.add(at, "nl-tpm needs `--callers` and a list of uids");
        return;
    };
    given.sort_unstable();
    if helpers.is_empty() || given != helpers {
        let want: Vec<String> = helpers.iter().map(u32::to_string).collect();
        p.add(
            at,
            format!(
                "nl-tpm's `--callers` must be the uids of its machines' renewal helpers, `{}`",
                want.join(",")
            ),
        );
    }
}

/// `network-parse` (network.md, "Two services, one socket"): a
/// long-running service with a uid of its own whose `--caller` is the
/// `network` service's uid, so it answers the applier alone and the config
/// stays the one place the uid is written.
fn check_parser(c: &Config, s: &Service, at: &str, p: &mut Problems) {
    if s.first_boot || s.kind != Kind::LongRunning {
        p.add(at, "network-parse is a long-running service");
    }
    let Some(applier) = c
        .services
        .iter()
        .find(|a| a.name == crate::runtime::NETWORK)
        .map(|a| a.uid)
    else {
        p.add(
            at,
            "network-parse needs the `network` service, the one caller it answers",
        );
        return;
    };
    if s.uid == applier {
        p.add(
            at,
            "network-parse needs a uid of its own, not the applier's",
        );
    }
    let given: Vec<&String> = s
        .exec
        .iter()
        .enumerate()
        .filter(|(_, a)| a.as_str() == "--caller")
        .filter_map(|(i, _)| s.exec.get(i.saturating_add(1)))
        .collect();
    if given.len() != 1 || given.first().and_then(|v| v.parse::<u32>().ok()) != Some(applier) {
        p.add(
            at,
            format!(
                "network-parse's `--caller` must be once, the network service's uid, `{applier}`"
            ),
        );
    }
}

/// A renewal helper runs at its service's uid and may write only that
/// service's credential directory. It renews the service, never one of its
/// role variants, which share the service's credentials, and runs on every
/// role any of them runs on.
fn check_renewal(c: &Config, s: &Service, target: &str, at: &str, p: &mut Problems) {
    let Some(t) = c.services.iter().find(|t| t.name == target) else {
        p.add(at, format!("renews `{target}`, which is not a service"));
        return;
    };
    if t.renews.is_some() || t.name == s.name {
        p.add(
            at,
            format!("renews `{target}`, which is itself a renewal helper"),
        );
    }
    if let Some(of) = &t.role_variant_of {
        p.add(
            at,
            format!("renews `{target}`, a role variant: a helper renews `{of}`, whose credentials it uses"),
        );
    }
    // The join's uid never runs again after it succeeds (T71), and helpers
    // renew long-running services only.
    if t.first_boot || t.kind != Kind::LongRunning {
        p.add(
            at,
            format!("renews `{target}`, which is not a long-running service"),
        );
    }
    if s.first_boot || s.kind != Kind::LongRunning {
        p.add(at, "a renewal helper is a long-running service");
    }
    if s.uid != t.uid || s.gid != t.gid {
        p.add(
            at,
            format!("a renewal helper runs at {target}'s uid and gid"),
        );
    }
    let mut roles: Vec<Role> = c
        .services
        .iter()
        .filter(|v| v.name == target || v.role_variant_of.as_deref() == Some(target))
        .flat_map(|v| v.roles.iter().copied())
        .collect();
    roles.sort();
    roles.dedup();
    if s.roles != roles {
        p.add(
            at,
            format!(
                "a renewal helper runs on exactly {target}'s roles, its role variants' included"
            ),
        );
    }
    let dir = format!("{}/credentials/{target}", c.machine.data_mount);
    // And its service's restart FIFO, where it has one, to ask for the
    // restart that loads what it renewed (renew.md, "The service's
    // restart").
    let fifo = t
        .restart_fifo
        .then(|| format!("/run/{}", crate::runtime::restart_path(target)));
    let allowed = match &fifo {
        Some(fifo) => {
            s.landlock.write == [dir.clone()] || s.landlock.write == [dir.clone(), fifo.clone()]
        }
        None => s.landlock.write == [dir.clone()],
    };
    if !allowed {
        let also = fifo.map_or(String::new(), |f| format!(", or that and \"{f}\""));
        p.add(
            at,
            format!("a renewal helper's Landlock write list must be exactly [\"{dir}\"]{also}"),
        );
    }
}

/// A `state_of` service is the one long-running service that takes over the
/// `config_partition` service's state once it has provisioned (issuer.md:
/// `nl-issuer serve` after `nl-issuer provision`). It runs at that
/// service's uid and gid, on its roles, in a later phase, so it starts only
/// after provisioning has exited 0 (I6), and it gets nothing the
/// provisioning service is refused: no partition, no capability, no value
/// from writable state, not the console. Its own `state_dir` would be a
/// second directory for the same files, so it has none. At most one service
/// takes any one service's state.
fn check_state_of(c: &Config, s: &Service, target: &str, at: &str, p: &mut Problems) {
    match c.services.iter().find(|t| t.name == target) {
        None => p.add(at, format!("`state_of` `{target}` is not a service")),
        Some(t) => {
            if t.config_partition.is_none() || t.name == s.name {
                p.add(
                    at,
                    format!("`state_of` `{target}` is not the `config_partition` service"),
                );
            }
            if s.uid != t.uid || s.gid != t.gid {
                p.add(
                    at,
                    format!("a `state_of` service runs at {target}'s uid and gid"),
                );
            }
            if s.roles != t.roles {
                p.add(
                    at,
                    format!("a `state_of` service runs on exactly {target}'s roles"),
                );
            }
            if s.phase <= t.phase {
                p.add(
                    at,
                    format!(
                        "a `state_of` service starts in a later phase than {target} ({})",
                        t.phase
                    ),
                );
            }
        }
    }
    if c.services
        .iter()
        .filter(|o| o.state_of.as_deref() == Some(target))
        .count()
        > 1
    {
        p.add(
            at,
            format!("more than one service takes `{target}`'s state"),
        );
    }
    if s.kind != Kind::LongRunning {
        p.add(at, "a `state_of` service is long-running");
    }
    if s.state_dir.is_some() {
        p.add(at, "a `state_of` service has no `state_dir` of its own");
    }
    if s.config_partition.is_some()
        || s.first_boot
        || s.renews.is_some()
        || s.console
        || !s.ambient.is_empty()
        || !s.join_env.is_empty()
    {
        p.add(
            at,
            "`state_of` is refused with `config_partition`, `first_boot`, `renews`, `console`, `ambient` or `join_env`",
        );
    }
}

/// A role variant (init.md, "Role variants") is its service on other
/// roles: the same program under the same filter, of the same kind and
/// phase, at its uid and gid, so it shares the service's account, its
/// credential directory, which the join writes under the service's name,
/// and its renewal helper. Its roles are its own and meet neither the
/// service's nor another variant's, so no machine runs two of them and a
/// uid is still one service's on any one machine. It varies one service,
/// never another variant, a helper or a provisioning step, and holds
/// nothing a single machine's service may not share: no capability, no
/// partition, no console and no pool.
fn check_role_variant(c: &Config, s: &Service, target: &str, at: &str, p: &mut Problems) {
    let Some(t) = c.services.iter().find(|t| t.name == target) else {
        p.add(at, format!("`role_variant_of` `{target}` is not a service"));
        return;
    };
    if t.name == s.name
        || t.role_variant_of.is_some()
        || t.renews.is_some()
        || t.state_of.is_some()
        || t.first_boot
        || t.config_partition.is_some()
    {
        p.add(
            at,
            format!("`role_variant_of` `{target}` is not a service a role variant can vary"),
        );
    }
    if s.uid != t.uid || s.gid != t.gid {
        p.add(at, format!("a role variant runs at {target}'s uid and gid"));
    }
    if s.exec != t.exec || s.seccomp != t.seccomp {
        p.add(
            at,
            format!("a role variant runs {target}'s `exec` under its `seccomp`"),
        );
    }
    if s.kind != t.kind || s.phase != t.phase {
        p.add(
            at,
            format!("a role variant has {target}'s `kind` and `phase`"),
        );
    }
    let overlaps = c
        .services
        .iter()
        .filter(|o| {
            o.name != s.name && (o.name == target || o.role_variant_of.as_deref() == Some(target))
        })
        .any(|o| o.roles.iter().any(|r| s.roles.contains(r)));
    if overlaps {
        p.add(
            at,
            format!("a role variant runs on no role {target} or another of its variants runs on"),
        );
    }
    if s.first_boot
        || s.config_partition.is_some()
        || s.renews.is_some()
        || s.state_of.is_some()
        || s.console
        || s.children.is_some()
        || !s.ambient.is_empty()
    {
        p.add(
            at,
            "`role_variant_of` is refused with `first_boot`, `config_partition`, `renews`, `state_of`, `console`, `children` or `ambient`",
        );
    }
}

/// No service uid or gid may be 0, the init's, or another service's, except
/// a renewal helper's, which is its service's, a `state_of` service's,
/// which is its provisioning service's, and a role variant's, which is the
/// service's it varies.
fn check_ids(c: &Config, p: &mut Problems) {
    let mut uids: BTreeMap<u32, &str> = BTreeMap::new();
    let mut gids: BTreeMap<u32, &str> = BTreeMap::new();
    for s in &c.services {
        let at = format!("service {}", s.name);
        if s.uid == 0 || s.gid == 0 {
            p.add(&at, "uid and gid must not be 0");
        }
        if s.uid > MAX_ID || s.gid > MAX_ID {
            p.add(&at, format!("uid and gid must be at most {MAX_ID}"));
        }
        if s.uid == c.machine.init_uid || s.gid == c.machine.init_gid {
            p.add(&at, "uid and gid must not be the init's");
        }
        // A service in `nl-stop` could stop the machine (I17). Only the
        // development image's console shell may: a person at the console,
        // who could pull the power anyway.
        if s.gid == STOP_GID && !s.console {
            p.add(
                &at,
                format!("gid {STOP_GID} is nl-stop's, the request FIFO's group"),
            );
        }
        // A service in `nl-inspect` sees every process in `/proc`. Only the
        // test image's inspector may be, and with no capabilities.
        if s.gid == INSPECT_GID && (s.name != INSPECTOR || !s.ambient.is_empty()) {
            p.add(
                &at,
                format!(
                    "gid {INSPECT_GID} is nl-inspect's, which sees every process; \
                     only a service named {INSPECTOR} with no ambient capabilities may have it"
                ),
            );
        }
        if s.renews.is_some() || s.state_of.is_some() || s.role_variant_of.is_some() {
            continue;
        }
        if let Some(other) = uids.insert(s.uid, &s.name) {
            p.add(&at, format!("uid {} is also {other}'s", s.uid));
        }
        if let Some(other) = gids.insert(s.gid, &s.name) {
            p.add(&at, format!("gid {} is also {other}'s", s.gid));
        }
    }
}

/// Each directory on the data partition is its own ext4 project, keyed by
/// a hash of its path (`data::project_id`); two that meet would share one
/// quota, and 0 is the project of everything else.
fn check_projects(c: &Config, p: &mut Problems) {
    let mut seen: BTreeMap<u32, String> = BTreeMap::new();
    for d in crate::data::dirs(c) {
        if d.path.is_empty() {
            continue;
        }
        let at = format!("directory {}", d.path);
        if d.project == 0 {
            p.add(&at, "its project id is 0; rename it");
        } else if let Some(other) = seen.insert(d.project, d.path.clone()) {
            p.add(&at, format!("its project id is also {other}'s; rename one"));
        }
    }
}

/// A machine whose image fixes its role (`machine.role`, the issuer) has no
/// join: every service runs on exactly that role, and nothing may wait on
/// what the join writes. PID 1 never reads `$DATA/join/role` there, so the
/// role is known before phase 0 and I24 holds without a join.
fn check_fixed_role(c: &Config, role: Role, p: &mut Problems) {
    for s in &c.services {
        let at = format!("service {}", s.name);
        if s.roles != [role] {
            p.add(
                &at,
                format!(
                    "`machine.role` is `{}`, so every service runs on exactly that role",
                    role.name()
                ),
            );
        }
        if s.first_boot {
            p.add(
                &at,
                "`first_boot` is refused: a fixed-role machine has no join",
            );
        }
        if !s.join_env.is_empty() {
            p.add(
                &at,
                "`join_env` is refused: a fixed-role machine has no join to write it",
            );
        }
        if s.renews.is_some() {
            p.add(
                &at,
                "`renews` is refused: a fixed-role machine has no join to write the certificate",
            );
        }
    }
}

/// The role comes from `$DATA/join/role`, which the join writes, so a
/// role-gated service must start in a later phase than the join (I24).
/// Only the roles the join gives are allowed here.
fn check_join_and_roles(c: &Config, p: &mut Problems) {
    for s in &c.services {
        if let Some(r) = s.roles.iter().find(|r| !r.joined()) {
            p.add(
                &format!("service {}", s.name),
                format!(
                    "`{}` is never given by the join; it needs `machine.role = \"{}\"`",
                    r.name(),
                    r.name()
                ),
            );
        }
    }
    let joins: Vec<&Service> = c.services.iter().filter(|s| s.first_boot).collect();
    if joins.len() > 1 {
        p.add("services", "more than one `first_boot` service");
    }
    let join = joins.first();
    if let Some(j) = join
        && j.role_gated()
    {
        p.add(
            &format!("service {}", j.name),
            "the join runs on every role",
        );
    }
    if let Some(j) = join {
        check_join_args(c, j, p);
    }
    for s in &c.services {
        let Some(why) = needs_join(s) else { continue };
        let at = format!("service {}", s.name);
        match join {
            None => p.add(
                &at,
                format!("{why}, but no `first_boot` service runs the join"),
            ),
            Some(j) if s.phase <= j.phase => p.add(
                &at,
                format!("{why}, so its phase must be after the join's ({})", j.phase),
            ),
            Some(_) => {}
        }
    }
}

/// The join's arguments (join.md, "Decided, for the binary"): `--data` is
/// the data partition's mount, and `--join-env` lists every name any
/// service takes from the join, once each, in byte order, or is left out
/// when no service takes any. The join trusts
/// that list to decide which env names the issuer's answer may carry, so it
/// must be exactly the services' own.
fn check_join_args(c: &Config, j: &Service, p: &mut Problems) {
    let mut names: Vec<&str> = c
        .services
        .iter()
        .flat_map(|s| s.join_env.iter().map(String::as_str))
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut want = vec!["--data".to_owned(), c.machine.data_mount.clone()];
    if !names.is_empty() {
        want.push("--join-env".to_owned());
        want.push(names.join(","));
    }
    if j.exec.get(1..) != Some(&want[..]) {
        p.add(
            &format!("service {}", j.name),
            format!("the join's `exec` must end with `{}`", want.join(" ")),
        );
    }
}

/// Why a service can only start once the join has run: it needs the role,
/// values the join writes, or the certificate it renews.
fn needs_join(s: &Service) -> Option<&'static str> {
    if s.role_gated() {
        Some("runs on some roles only")
    } else if !s.join_env.is_empty() {
        Some("takes values from the join (`join_env`)")
    } else if s.renews.is_some() {
        Some("renews a certificate the join writes")
    } else if s.reboot_on_loss {
        Some("reboots the machine when its launcher is lost")
    } else {
        None
    }
}

// ------------------------------------------------------------------ shapes

/// One path is the other, or under or above it.
fn overlaps(a: &str, b: &str) -> bool {
    under(a, b) || under(b, a) || a == "/" || b == "/"
}

fn overlaps_protected(path: &str) -> bool {
    PROTECTED_PATHS.iter().any(|q| overlaps(path, q))
}

/// Absolute, no `.` or `..` or empty components, no trailing slash.
fn check_path(path: &str, at: &str, p: &mut Problems) {
    let Some(rest) = path.strip_prefix('/') else {
        p.add(at, format!("`{path}` is not an absolute path"));
        return;
    };
    if path.len() > MAX_PATH {
        p.add(at, "path too long");
        return;
    }
    if path == "/" {
        return;
    }
    if rest
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        p.add(
            at,
            format!("`{path}` is not a plain path (empty, . or .. component)"),
        );
    }
}

/// `path` is `dir` or below it, by components.
fn under(path: &str, dir: &str) -> bool {
    path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub(crate) fn valid_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && s.len() <= 32
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether a value for `name` may come from writable state, as a
/// `join_env` name's may: a plain name, nothing that changes how programs
/// load, and no S10 setting, which comes from the image alone. The test
/// image's `init probe planted` holds the names it adds to the same rules,
/// but for one: the smoke test's control planes know each other by a shared
/// peer token, which no image's config may set.
#[cfg(feature = "test-image")]
pub(crate) fn writable_env_name(name: &str) -> bool {
    valid_env_name(name)
        && !name.starts_with("LD_")
        && !UNSAFE_ENV.contains(&name)
        && (!felix::ruled(name) || name == "FELIX_RAFT_PEER_TOKEN")
}

fn valid_env_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

mod felix;
pub(crate) mod pool;

#[cfg(test)]
pub(crate) mod tests;
