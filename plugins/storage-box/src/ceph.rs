//! Ceph RBD external storage backend types, ADR 0040 egress policy, in-memory
//! CephX secret handling, config generation, epoch fencing, and mockable
//! control/data-path traits (`docs/decisions/0040-ceph-rbd-storage.md`,
//! `docs/components/storage-ceph.md`).
//!
//! Nothing here runs `rbd.ko` (`krbd`), shells out to `ceph-common`, or writes
//! CephX secrets to disk, argv, or environment variables.

pub mod mock;

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};

use crate::held::Connect;
use crate::{Fail, Remote};

/// Required Ceph msgr2 monitor port (msgr1 port 6789 is refused).
pub const MSGR2_PORT: u16 = 3300;
/// Maximum monitor endpoints for one Ceph cluster.
pub const MAX_MONITORS: usize = 5;
/// Maximum OSD CIDRs for one Ceph backend.
pub const MAX_OSD_CIDRS: usize = 8;
/// Lower bound of Ceph's `ms_bind_port_min..=max` window.
pub const OSD_PORT_MIN: u16 = 6800;
/// Default upper bound of Ceph's OSD port window.
pub const OSD_PORT_DEFAULT_MAX: u16 = 7300;
/// Hard ceiling of Ceph's OSD port window (enforced in eBPF and userspace).
pub const OSD_PORT_MAX: u16 = 7568;
/// Shortest allowed IPv4 OSD CIDR prefix.
pub const MIN_V4_PREFIX: u8 = 8;
/// Shortest allowed IPv6 OSD CIDR prefix.
pub const MIN_V6_PREFIX: u8 = 32;
/// Maximum length of Ceph pool, RADOS namespace, image, snapshot, or user id.
pub const MAX_IDENT: usize = 128;
/// Default RADOS blocklist TTL in seconds during failover fencing (`storage-ceph.md`).
pub const DEFAULT_BLOCKLIST_TTL_SECS: u32 = 3600;
/// RADOS header omap key storing the monotonic fencing epoch.
pub const RBD_EPOCH_OMAP_KEY: &str = "ninelives.start";
/// RBD v2 default feature bitmask: `RBD_FEATURE_LAYERING (1) | RBD_FEATURE_EXCLUSIVE_LOCK (4)`.
pub const RBD_DEFAULT_FEATURES: u64 = 5;
/// Fixed secret-free command line for jailed `qemu-storage-daemon` slots (ADR 0040).
pub const QSD_ARGV: &[&str] = &[
    "--chardev",
    "socket,id=qmp,fd=3",
    "--monitor",
    "chardev=qmp",
];

/// Ceph msgr2 on-wire encryption mode (`ms_client_mode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Encryption {
    /// `ms_client_mode = secure` (default: msgr2.1 on-wire encryption).
    #[default]
    Secure,
    /// `ms_client_mode = crc` (opt-in cleartext with CRC integrity).
    Crc,
}

impl Encryption {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secure => "secure",
            Self::Crc => "crc",
        }
    }
}

/// Bounded Ceph OSD TCP port window (`6800..=7568`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsdPorts {
    pub min: u16,
    pub max: u16,
}

impl Default for OsdPorts {
    fn default() -> Self {
        Self {
            min: OSD_PORT_MIN,
            max: OSD_PORT_DEFAULT_MAX,
        }
    }
}

impl OsdPorts {
    pub fn validate(self) -> Result<Self, Fail> {
        if self.min < OSD_PORT_MIN || self.max > OSD_PORT_MAX || self.min > self.max {
            return Err(Fail::Refused(format!(
                "invalid Ceph osd_ports {}..={}: must lie within {OSD_PORT_MIN}..={OSD_PORT_MAX}",
                self.min, self.max
            )));
        }
        Ok(self)
    }

    /// Defense-in-depth clamping matching the kernel cgroup-connect eBPF hook.
    pub fn clamped(self) -> (u16, u16) {
        let min = self.min.clamp(OSD_PORT_MIN, OSD_PORT_MAX);
        let max = self.max.clamp(OSD_PORT_MIN, OSD_PORT_MAX);
        (min, max)
    }

    pub fn contains(self, port: u16) -> bool {
        let (min, max) = self.clamped();
        min <= max && (min..=max).contains(&port)
    }
}

/// A canonical IPv4 or IPv6 CIDR block used for per-slot OSD egress confinement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cidr {
    V4 { net: Ipv4Addr, prefix: u8 },
    V6 { net: Ipv6Addr, prefix: u8 },
}

impl Cidr {
    /// Parses a canonical `<ip>/<prefix>` CIDR without rejecting reserved
    /// ranges (useful for host `guest_subnets` overlap checks).
    pub fn parse_any(raw: &str) -> Result<Self, Fail> {
        let (addr_str, prefix_str) = raw.split_once('/').ok_or_else(|| {
            Fail::Refused(format!("invalid CIDR {raw:?}: expected <ip>/<prefix>"))
        })?;
        let addr: IpAddr = addr_str.parse().map_err(|_| {
            Fail::Refused(format!(
                "invalid CIDR {raw:?}: expected literal IPv4 or IPv6 address"
            ))
        })?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| Fail::Refused(format!("invalid CIDR prefix in {raw:?}")))?;
        match addr {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(Fail::Refused(format!("IPv4 prefix /{prefix} exceeds /32")));
                }
                let bits = u32::from(v4);
                let mask = v4_mask(prefix);
                if (bits & mask) != bits {
                    return Err(Fail::Refused(format!(
                        "CIDR {raw:?} has host bits set; use canonical network address"
                    )));
                }
                Ok(Self::V4 { net: v4, prefix })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(Fail::Refused(format!("IPv6 prefix /{prefix} exceeds /128")));
                }
                let bits = u128::from(v6);
                let mask = v6_mask(prefix);
                if (bits & mask) != bits {
                    return Err(Fail::Refused(format!(
                        "CIDR {raw:?} has host bits set; use canonical network address"
                    )));
                }
                Ok(Self::V6 { net: v6, prefix })
            }
        }
    }

    /// Parses and enforces ADR 0040 `osd_cidrs` safety rules:
    /// IPv4 `/8..=/32`, IPv6 `/32..=/128`, canonical network address, and zero
    /// overlap with loopback, link-local, multicast, unspecified, or IPv4-mapped ranges.
    pub fn parse_osd(raw: &str) -> Result<Self, Fail> {
        let cidr = Self::parse_any(raw)?;
        match cidr {
            Self::V4 { net, prefix } => {
                if prefix < MIN_V4_PREFIX {
                    return Err(Fail::Refused(format!(
                        "IPv4 osd_cidr {raw:?} prefix /{prefix} is shorter than /{MIN_V4_PREFIX}"
                    )));
                }
                let forbidden = [
                    Self::V4 {
                        net: Ipv4Addr::new(0, 0, 0, 0),
                        prefix: 8,
                    },
                    Self::V4 {
                        net: Ipv4Addr::new(127, 0, 0, 0),
                        prefix: 8,
                    },
                    Self::V4 {
                        net: Ipv4Addr::new(169, 254, 0, 0),
                        prefix: 16,
                    },
                    Self::V4 {
                        net: Ipv4Addr::new(224, 0, 0, 0),
                        prefix: 4,
                    },
                    Self::V4 {
                        net: Ipv4Addr::new(240, 0, 0, 0),
                        prefix: 4,
                    },
                ];
                if forbidden.iter().any(|f| cidr.overlaps(f)) {
                    return Err(Fail::Refused(format!(
                        "osd_cidr {net}/{prefix} overlaps a forbidden range (loopback/link-local/multicast/unspecified)"
                    )));
                }
                Ok(cidr)
            }
            Self::V6 { net, prefix } => {
                if prefix < MIN_V6_PREFIX {
                    return Err(Fail::Refused(format!(
                        "IPv6 osd_cidr {raw:?} prefix /{prefix} is shorter than /{MIN_V6_PREFIX}"
                    )));
                }
                let forbidden = [
                    Self::V6 {
                        net: Ipv6Addr::UNSPECIFIED,
                        prefix: 128,
                    },
                    Self::V6 {
                        net: Ipv6Addr::LOCALHOST,
                        prefix: 128,
                    },
                    Self::V6 {
                        net: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
                        prefix: 10,
                    },
                    Self::V6 {
                        net: Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
                        prefix: 8,
                    },
                    Self::V6 {
                        net: Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0),
                        prefix: 96,
                    },
                ];
                if forbidden.iter().any(|f| cidr.overlaps(f)) {
                    return Err(Fail::Refused(format!(
                        "osd_cidr {net}/{prefix} overlaps a forbidden IPv6 range"
                    )));
                }
                Ok(cidr)
            }
        }
    }

    /// Whether `ip` (after IPv4-mapped IPv6 canonicalization) falls in `self`.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (Self::V4 { net, prefix }, IpAddr::V4(v4)) => {
                let m = v4_mask(*prefix);
                (u32::from(*net) & m) == (u32::from(v4) & m)
            }
            (Self::V6 { net, prefix }, IpAddr::V6(v6)) => {
                let m = v6_mask(*prefix);
                (u128::from(*net) & m) == (u128::from(v6) & m)
            }
            _ => false,
        }
    }

    /// Whether two CIDRs share at least one IP address.
    pub fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::V4 { net: a, prefix: ap }, Self::V4 { net: b, prefix: bp }) => {
                let m = v4_mask((*ap).min(*bp));
                (u32::from(*a) & m) == (u32::from(*b) & m)
            }
            (Self::V6 { net: a, prefix: ap }, Self::V6 { net: b, prefix: bp }) => {
                let m = v6_mask((*ap).min(*bp));
                (u128::from(*a) & m) == (u128::from(*b) & m)
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 { net, prefix } => write!(f, "{net}/{prefix}"),
            Self::V6 { net, prefix } => write!(f, "{net}/{prefix}"),
        }
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX
            .checked_shl(32_u32.saturating_sub(u32::from(prefix)))
            .unwrap_or(0)
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX
            .checked_shl(128_u32.saturating_sub(u32::from(prefix)))
            .unwrap_or(0)
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn ip_disallowed(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_link_local(ip)
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.octets()[0] == 0)
}

/// Validates a Ceph pool, RADOS namespace, image, snapshot, or user identifier.
pub fn ident_ok(s: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    !s.is_empty() && s.len() <= MAX_IDENT && !s.starts_with('-') && s.bytes().all(ok)
}

/// Per-slot egress confinement policy matching ADR 0040's phase-0
/// `BPF_CGROUP_INET{4,6}_CONNECT` hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    pub monitors: Vec<SocketAddr>,
    pub osd_cidrs: Vec<Cidr>,
    pub osd_ports: OsdPorts,
}

impl EgressPolicy {
    /// Checks whether a TCP `connect()` to `dst` is permitted by this slot's
    /// confinement policy.
    ///
    /// Normalizes IPv4-mapped IPv6 addresses (`::ffff:0:0/96`), unconditionally
    /// denies loopback/unspecified/link-local/multicast, and allows only an
    /// exact configured monitor endpoint or an IP in `osd_cidrs` on the
    /// clamped `osd_ports` window (`6800..=7568`).
    pub fn allows_tcp_connect(&self, dst: SocketAddr) -> bool {
        let ip = dst.ip().to_canonical();
        if ip_disallowed(ip) {
            return false;
        }
        let canonical = SocketAddr::new(ip, dst.port());
        if self.monitors.contains(&canonical) {
            return true;
        }
        self.osd_ports.contains(dst.port()) && self.osd_cidrs.iter().any(|c| c.contains(ip))
    }

    /// Returns the first `(osd_cidr, guest_subnet)` pair that overlaps, if any.
    pub fn overlaps_guest_subnets<'a>(
        &'a self,
        guest_subnets: &'a [Cidr],
    ) -> Option<(&'a Cidr, &'a Cidr)> {
        for osd in &self.osd_cidrs {
            for guest in guest_subnets {
                if osd.overlaps(guest) {
                    return Some((osd, guest));
                }
            }
        }
        None
    }
}

/// An in-memory CephX secret key. Never printed in `Debug` or `Display`, and
/// zeroized on `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct CephKey(Vec<u8>);

impl CephKey {
    /// Wraps raw secret bytes retrieved from `nl-credentials`.
    /// Rejects empty secrets or control characters/newlines to prevent
    /// config/QMP injection.
    pub fn new(bytes: Vec<u8>) -> Result<Self, Fail> {
        let trimmed = trim_ascii_whitespace(&bytes);
        if trimmed.is_empty()
            || trimmed
                .iter()
                .any(|&b| !b.is_ascii_graphic() || b == b'"' || b == b'\\')
        {
            return Err(Fail::SignIn(
                "CephX credential is empty or contains invalid characters".to_owned(),
            ));
        }
        Ok(Self(trimmed.to_vec()))
    }

    /// Accesses the secret string solely for in-memory delivery (QMP `secret`
    /// object or `nl-ceph-ctl` socketpair payload). Never log this value.
    pub fn as_str(&self) -> Result<&str, Fail> {
        std::str::from_utf8(&self.0)
            .map_err(|_| Fail::SignIn("CephX credential is not valid UTF-8".to_owned()))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

impl fmt::Debug for CephKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CephKey(<redacted>)")
    }
}

impl Drop for CephKey {
    fn drop(&mut self) {
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Target Ceph RBD image and cluster coordinates for one NineLives volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    pub monitors: Vec<SocketAddr>,
    pub osd_cidrs: Vec<Cidr>,
    pub osd_ports: OsdPorts,
    pub pool: String,
    pub rados_namespace: Option<String>,
    pub image: String,
    /// Bare CephX client id (without `client.` prefix).
    pub user: String,
    pub encryption: Encryption,
}

impl Cluster {
    /// Validates every field against ADR 0040 rules and returns the derived
    /// per-slot [`EgressPolicy`].
    pub fn validate(&self) -> Result<EgressPolicy, Fail> {
        if self.monitors.is_empty() || self.monitors.len() > MAX_MONITORS {
            return Err(Fail::Refused(format!(
                "Ceph monitors must have 1..={MAX_MONITORS} entries"
            )));
        }
        let mut monitors = Vec::with_capacity(self.monitors.len());
        let mut seen_mons = BTreeSet::new();
        for &m in &self.monitors {
            if m.port() != MSGR2_PORT {
                return Err(Fail::Refused(format!(
                    "Ceph monitor {m} must use msgr2 port {MSGR2_PORT}"
                )));
            }
            let ip = m.ip().to_canonical();
            if ip_disallowed(ip) {
                return Err(Fail::Refused(format!(
                    "Ceph monitor {m} uses a disallowed address"
                )));
            }
            let canonical = SocketAddr::new(ip, MSGR2_PORT);
            if !seen_mons.insert(canonical) {
                return Err(Fail::Refused(format!("duplicate Ceph monitor {canonical}")));
            }
            monitors.push(canonical);
        }
        monitors.sort_unstable();

        if self.osd_cidrs.is_empty() || self.osd_cidrs.len() > MAX_OSD_CIDRS {
            return Err(Fail::Refused(format!(
                "Ceph osd_cidrs must have 1..={MAX_OSD_CIDRS} entries"
            )));
        }
        let mut seen_cidrs = BTreeSet::new();
        let mut osd_cidrs = Vec::with_capacity(self.osd_cidrs.len());
        for &c in &self.osd_cidrs {
            // Re-validate via `parse_osd` to guarantee safety even if constructed directly.
            let checked = Cidr::parse_osd(&c.to_string())?;
            if !seen_cidrs.insert(checked) {
                return Err(Fail::Refused(format!("duplicate Ceph osd_cidr {checked}")));
            }
            osd_cidrs.push(checked);
        }

        let osd_ports = self.osd_ports.validate()?;
        if !ident_ok(&self.pool) {
            return Err(Fail::Refused(format!("invalid Ceph pool {:?}", self.pool)));
        }
        if let Some(ns) = &self.rados_namespace
            && !ident_ok(ns)
        {
            return Err(Fail::Refused(format!("invalid RADOS namespace {ns:?}")));
        }
        if !ident_ok(&self.image) {
            return Err(Fail::Refused(format!("invalid RBD image {:?}", self.image)));
        }
        if !ident_ok(&self.user) || self.user.starts_with("client.") {
            return Err(Fail::Refused(format!(
                "invalid CephX user {:?} (must be bare client id without client. prefix)",
                self.user
            )));
        }

        Ok(EgressPolicy {
            monitors,
            osd_cidrs,
            osd_ports,
        })
    }

    /// Generates the minimal in-memory `ceph.conf` passed to `qemu-storage-daemon`
    /// via sealed `memfd` (`add-fd`) or to `nl-ceph-ctl` over its socketpair.
    /// Contains zero paths on disk and zero secrets.
    pub fn render_conf(&self) -> String {
        format!(
            "[global]\n\
             ms_client_mode = {}\n\
             ms_bind_msgr1 = false\n\
             ms_bind_msgr2 = true\n\
             rbd_default_features = {RBD_DEFAULT_FEATURES}\n\
             rbd_blacklist_on_break_lock = true\n\
             rbd_cache = false\n\
             mon_client_hunt_interval_max_multiple = 2\n",
            self.encryption.as_str()
        )
    }

    /// Human-readable pool/namespace/image identifier for logs (secret-free).
    pub fn image_spec(&self) -> String {
        match &self.rados_namespace {
            Some(ns) => format!("{}/{}/{}", self.pool, ns, self.image),
            None => format!("{}/{}", self.pool, self.image),
        }
    }
}

/// An active RBD exclusive-lock holder returned by `rbd_list_lockers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locker {
    pub client: String,
    pub cookie: String,
    pub address: String,
}

/// Observed metadata of an RBD image from `nl-ceph-ctl stat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageInfo {
    pub length: u64,
    pub epoch: u64,
    pub snapshots: Vec<String>,
    pub lockers: Vec<Locker>,
}

/// Result of an atomic epoch CAS + RADOS blocklist fencing operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceOutcome {
    pub epoch: u64,
    pub blocklisted: Vec<String>,
    pub broke_locks: usize,
}

/// Native RBD snapshot or clone operation planned for a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotOp {
    Create {
        name: String,
    },
    Rollback {
        name: String,
    },
    Remove {
        name: String,
    },
    Clone {
        snapshot: String,
        target_image: String,
    },
}

/// Control-plane operations executed by jailed `nl-ceph-ctl` slots linking
/// `librados2`/`librbd1` (or a mock in tests).
pub trait RbdCtl: Send + Sync {
    /// Checks image existence, byte length, current `ninelives.start` epoch,
    /// snapshots, and active lockers.
    fn stat(&self, cluster: &Cluster, key: &CephKey) -> Result<Option<ImageInfo>, Fail>;

    /// Creates RBD v2 image (`layering,exclusive-lock`) if absent (idempotent
    /// on exact size; refuses shrinking) and initializes `ninelives.start = 0`.
    fn create(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail>;

    /// Grows an existing RBD image to at least `length` bytes (refuses shrink).
    fn resize(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail>;

    /// Deletes an RBD image after verifying `expected_epoch` (when given);
    /// refuses while snapshots or dependent clones exist.
    fn remove(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        expected_epoch: Option<u64>,
    ) -> Result<(), Fail>;

    /// Atomic RADOS omap CAS on `ninelives.start`:
    /// - If stored epoch `> epoch`, refuses with [`Fail::Fenced`].
    /// - If stored epoch `< epoch`, raises it to `epoch`, issues
    ///   `osd blocklist add <addr> <blocklist_ttl_secs>` for every prior locker,
    ///   and breaks their exclusive lock.
    fn fence(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        epoch: u64,
        blocklist_ttl_secs: u32,
    ) -> Result<FenceOutcome, Fail>;

    /// Creates a native RBD snapshot, fenced by `epoch`.
    fn snap_create(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        name: &str,
        epoch: u64,
    ) -> Result<(), Fail>;

    /// Rolls an RBD image back to `name`, fenced by `epoch`.
    fn snap_rollback(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        name: &str,
        epoch: u64,
    ) -> Result<(), Fail>;

    /// Removes snapshot `name` (refused while clones depend on it), fenced by `epoch`.
    fn snap_remove(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        name: &str,
        epoch: u64,
    ) -> Result<(), Fail>;

    /// Creates a CoW clone `target_image` from `snapshot`, fenced by `epoch`.
    fn clone_image(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        snapshot: &str,
        target_image: &str,
        epoch: u64,
    ) -> Result<(), Fail>;
}

/// Data-path opener backed by a jailed `qemu-storage-daemon` slot (or a mock).
pub trait RbdDataPath: Send + Sync {
    fn open_data(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        length: u64,
        epoch: u64,
    ) -> Result<Box<dyn Remote>, Fail>;
}

/// Wrapper implementing [`Remote`] over a boxed Ceph RBD data-path handle.
pub struct CephRemote(Box<dyn Remote>);

impl CephRemote {
    pub fn new(inner: Box<dyn Remote>) -> Self {
        Self(inner)
    }
}

impl Remote for CephRemote {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), Fail> {
        self.0.read(offset, data)
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), Fail> {
        self.0.write(offset, data)
    }

    fn flush(&mut self) -> Result<(), Fail> {
        self.0.flush()
    }
}

/// High-level Ceph RBD backend coordinator enforcing ADR 0040 validation,
/// guest-subnet non-overlap, atomic epoch fencing + blocklisting, and full
/// volume/snapshot/clone lifecycle operations.
pub struct CephClient<C, D> {
    ctl: Arc<C>,
    data: Arc<D>,
    guest_subnets: Vec<Cidr>,
    blocklist_ttl_secs: u32,
}

impl<C: RbdCtl, D: RbdDataPath> CephClient<C, D> {
    pub fn new(ctl: Arc<C>, data: Arc<D>) -> Self {
        Self {
            ctl,
            data,
            guest_subnets: Vec::new(),
            blocklist_ttl_secs: DEFAULT_BLOCKLIST_TTL_SECS,
        }
    }

    pub fn with_guest_subnets(mut self, guest_subnets: Vec<Cidr>) -> Self {
        self.guest_subnets = guest_subnets;
        self
    }

    pub fn with_blocklist_ttl(mut self, ttl_secs: u32) -> Self {
        self.blocklist_ttl_secs = ttl_secs.max(1);
        self
    }

    fn check_policy(&self, cluster: &Cluster) -> Result<EgressPolicy, Fail> {
        let policy = cluster.validate()?;
        if let Some((osd, guest)) = policy.overlaps_guest_subnets(&self.guest_subnets) {
            return Err(Fail::Refused(format!(
                "osd_cidr_denied: Ceph osd_cidr {osd} overlaps host guest subnet {guest}"
            )));
        }
        Ok(policy)
    }

    pub fn stat(&self, cluster: &Cluster, key: &CephKey) -> Result<Option<ImageInfo>, Fail> {
        self.check_policy(cluster)?;
        self.ctl.stat(cluster, key)
    }

    pub fn create(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail> {
        self.check_policy(cluster)?;
        if length == 0 || !length.is_multiple_of(512) {
            return Err(Fail::Refused(format!(
                "RBD image length {length} must be a non-zero multiple of 512"
            )));
        }
        self.ctl.create(cluster, key, length)
    }

    pub fn resize(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail> {
        self.check_policy(cluster)?;
        if length == 0 || !length.is_multiple_of(512) {
            return Err(Fail::Refused(format!(
                "RBD image length {length} must be a non-zero multiple of 512"
            )));
        }
        self.ctl.resize(cluster, key, length)
    }

    pub fn remove(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        expected_epoch: Option<u64>,
    ) -> Result<(), Fail> {
        self.check_policy(cluster)?;
        self.ctl.remove(cluster, key, expected_epoch)
    }

    pub fn snapshot(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        op: &SnapshotOp,
        epoch: u64,
    ) -> Result<(), Fail> {
        self.check_policy(cluster)?;
        match op {
            SnapshotOp::Create { name } => {
                check_snap_name(name)?;
                self.ctl.snap_create(cluster, key, name, epoch)
            }
            SnapshotOp::Rollback { name } => {
                check_snap_name(name)?;
                self.ctl.snap_rollback(cluster, key, name, epoch)
            }
            SnapshotOp::Remove { name } => {
                check_snap_name(name)?;
                self.ctl.snap_remove(cluster, key, name, epoch)
            }
            SnapshotOp::Clone {
                snapshot,
                target_image,
            } => {
                check_snap_name(snapshot)?;
                if !ident_ok(target_image) {
                    return Err(Fail::Refused(format!(
                        "invalid clone target image {target_image:?}"
                    )));
                }
                self.ctl
                    .clone_image(cluster, key, snapshot, target_image, epoch)
            }
        }
    }

    /// Fences the volume at monotonic `epoch` (when `epoch > 0`) via atomic
    /// RADOS omap CAS + `osd blocklist add` + `rbd_break_lock`, verifies the
    /// image is large enough, and opens the data path.
    pub fn open_fenced(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        length: u64,
        epoch: u64,
    ) -> Result<(CephRemote, Option<FenceOutcome>), Fail> {
        self.check_policy(cluster)?;
        let outcome = if epoch > 0 {
            Some(
                self.ctl
                    .fence(cluster, key, epoch, self.blocklist_ttl_secs)?,
            )
        } else {
            None
        };
        let remote = self.data.open_data(cluster, key, length, epoch)?;
        Ok((CephRemote::new(remote), outcome))
    }
}

fn check_snap_name(name: &str) -> Result<(), Fail> {
    if !ident_ok(name) {
        return Err(Fail::Refused(format!("invalid RBD snapshot name {name:?}")));
    }
    Ok(())
}

/// [`Connect`] adapter allowing a Ceph RBD volume to be served directly by
/// [`crate::held::Held`]. Re-fetches the CephX key via `fetch_key` on each
/// reconnect (supporting live key rotation) and runs epoch fencing on open.
pub struct CephConnect<C, D, K> {
    pub client: Arc<CephClient<C, D>>,
    pub cluster: Cluster,
    pub length: u64,
    pub epoch: u64,
    pub fetch_key: K,
}

impl<C, D, K> Connect for CephConnect<C, D, K>
where
    C: RbdCtl + 'static,
    D: RbdDataPath + 'static,
    K: FnMut() -> Result<CephKey, Fail> + Send,
{
    type Remote = CephRemote;

    fn connect(&mut self) -> Result<Self::Remote, Fail> {
        let key = (self.fetch_key)()?;
        let (remote, _) = self
            .client
            .open_fenced(&self.cluster, &key, self.length, self.epoch)?;
        Ok(remote)
    }
}

#[cfg(test)]
mod tests;
