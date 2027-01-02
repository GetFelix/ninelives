//! The body of `storage/add@1`, a storage box put on record
//! (storage-box.md), and how a volume names one.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{BodyError, name_ok, parse};

/// iSCSI's own port.
const ISCSI: u16 = 3260;
/// Ceph msgr2's required monitor port (ADR 0040 / storage-ceph.md).
const CEPH_MSGR2_PORT: u16 = 3300;
/// Most monitors a Ceph backend may name.
const MAX_CEPH_MONITORS: usize = 5;
/// Most OSD CIDRs a Ceph backend may declare for eBPF egress confinement.
const MAX_CEPH_OSD_CIDRS: usize = 8;
/// Default and allowed Ceph OSD port window (`ms_bind_port_min..=max`).
const CEPH_OSD_PORT_MIN: u16 = 6800;
const CEPH_OSD_PORT_DEFAULT_MAX: u16 = 7300;
const CEPH_OSD_PORT_MAX: u16 = 7568;
/// Shortest allowed OSD CIDR prefix length per address family.
const MIN_V4_PREFIX: u8 = 8;
const MIN_V6_PREFIX: u8 = 32;
/// Longest Ceph pool, namespace, or user identifier.
const MAX_CEPH_IDENT: usize = 128;
/// The longest path, target or user.
const MAX_TEXT: usize = 1024;
/// A target has no more disks than this.
const MAX_LUN: u16 = (1 << 14) - 1;

/// Ceph msgr2 on-wire encryption mode (ADR 0040 / storage-ceph.md).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CephEncryption {
    /// `ms_client_mode = secure` (default: msgr2.1 on-wire encryption).
    #[default]
    Secure,
    /// `ms_client_mode = crc` (opt-in cleartext with CRC integrity).
    Crc,
}

impl CephEncryption {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secure => "secure",
            Self::Crc => "crc",
        }
    }
}

/// Bounded Ceph OSD TCP port range (`6800..=7568`, default `6800..=7300`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OsdPorts {
    pub min: u16,
    pub max: u16,
}

impl Default for OsdPorts {
    fn default() -> Self {
        Self {
            min: CEPH_OSD_PORT_MIN,
            max: CEPH_OSD_PORT_DEFAULT_MAX,
        }
    }
}

/// The box that a new volume is on: `{"name": "nas"}`, or
/// `{"name": "san", "lun": 3}` for a disk that a target has.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OnStorage {
    pub name: String,
    #[serde(default)]
    pub lun: Option<u16>,
}

impl OnStorage {
    pub fn check(&self) -> Result<(), BodyError> {
        if !name_ok(&self.name) {
            return Err(BodyError::Limit("storage.name is not a name"));
        }
        if self.lun.is_some_and(|l| l > MAX_LUN) {
            return Err(BodyError::Limit("storage.lun is over 16383"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Wire {
    Nfs {
        address: IpAddr,
        path: String,
        #[serde(default)]
        user: u32,
        #[serde(default)]
        group: u32,
    },
    Iscsi {
        address: IpAddr,
        #[serde(default)]
        port: Option<u16>,
        target: String,
        #[serde(default)]
        initiator: Option<String>,
        #[serde(default)]
        user: Option<String>,
        #[serde(default)]
        credential: Option<String>,
    },
    Ceph {
        monitors: Vec<SocketAddr>,
        osd_cidrs: Vec<String>,
        #[serde(default)]
        osd_ports: OsdPorts,
        pool: String,
        #[serde(default)]
        rados_namespace: Option<String>,
        user: String,
        credential: String,
        #[serde(default)]
        encryption: CephEncryption,
    },
}

/// Where a box is, as the controller keeps it: the state's form has no names,
/// which the body's tag needs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub enum Storage {
    Nfs {
        address: IpAddr,
        path: String,
        user: u32,
        group: u32,
    },
    Iscsi {
        address: SocketAddr,
        target: String,
        /// Optional explicit initiator IQN override for target ACLs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initiator: Option<String>,
        /// The user, and the name of the credential with the password.
        sign_in: Option<(String, String)>,
    },
    Ceph {
        /// Sorted, deduplicated msgr2 monitor endpoints (`port == 3300`).
        monitors: Vec<SocketAddr>,
        /// Canonical OSD subnets allowed by per-slot egress confinement.
        osd_cidrs: Vec<String>,
        osd_ports: OsdPorts,
        pool: String,
        rados_namespace: Option<String>,
        /// Bare CephX client id (without `client.` prefix).
        user: String,
        /// Mandatory NineLives credential name bound to `ceph=<monitors>`.
        credential: String,
        encryption: CephEncryption,
    },
}

impl Storage {
    /// The credential it names, which whoever adds the box has to be allowed
    /// to use.
    pub fn credential(&self) -> Option<&str> {
        match self {
            Self::Iscsi {
                sign_in: Some((_, credential)),
                ..
            } => Some(credential),
            Self::Ceph { credential, .. } => Some(credential),
            _ => None,
        }
    }

    /// What a person sees of it.
    pub fn shown(&self) -> Value {
        match self {
            Self::Nfs {
                address,
                path,
                user,
                group,
            } => json!({"kind": "nfs", "address": address, "path": path, "user": user,
                "group": group}),
            Self::Iscsi {
                address,
                target,
                initiator,
                sign_in,
            } => {
                let mut shown = json!({"kind": "iscsi", "address": address.ip(),
                    "port": address.port(), "target": target});
                if let Some(map) = shown.as_object_mut() {
                    if let Some(init) = initiator {
                        map.insert("initiator".to_owned(), init.as_str().into());
                    }
                    if let Some((user, credential)) = sign_in {
                        map.insert("user".to_owned(), user.as_str().into());
                        map.insert("credential".to_owned(), credential.as_str().into());
                    }
                }
                shown
            }
            Self::Ceph {
                monitors,
                osd_cidrs,
                osd_ports,
                pool,
                rados_namespace,
                user,
                credential,
                encryption,
            } => {
                let mons: Vec<String> = monitors.iter().map(SocketAddr::to_string).collect();
                let mut shown = json!({
                    "kind": "ceph",
                    "monitors": mons,
                    "osd_cidrs": osd_cidrs,
                    "osd_ports": {"min": osd_ports.min, "max": osd_ports.max},
                    "pool": pool,
                    "user": user,
                    "credential": credential,
                    "encryption": encryption.as_str(),
                });
                if let (Some(ns), Some(map)) = (rados_namespace, shown.as_object_mut()) {
                    map.insert("rados_namespace".to_owned(), ns.as_str().into());
                }
                shown
            }
        }
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn ip_disallowed_for_box(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_link_local(ip)
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.octets()[0] == 0)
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

fn v4_overlaps(a_net: u32, a_pre: u8, b_net: u32, b_pre: u8) -> bool {
    let m = v4_mask(a_pre.min(b_pre));
    (a_net & m) == (b_net & m)
}

fn v6_overlaps(a_net: u128, a_pre: u8, b_net: u128, b_pre: u8) -> bool {
    let m = v6_mask(a_pre.min(b_pre));
    (a_net & m) == (b_net & m)
}

fn parse_ceph_cidr(raw: &str) -> Result<String, BodyError> {
    let (addr_str, prefix_str) = raw
        .split_once('/')
        .ok_or(BodyError::Limit("osd_cidrs entries must be <ip>/<prefix>"))?;
    let addr: IpAddr = addr_str.parse().map_err(|_| {
        BodyError::Limit("osd_cidrs entries must use literal IPv4 or IPv6 addresses")
    })?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| BodyError::Limit("osd_cidrs prefix length is not a valid number"))?;
    match addr {
        IpAddr::V4(v4) => {
            if !(MIN_V4_PREFIX..=32).contains(&prefix) {
                return Err(BodyError::Limit(
                    "IPv4 osd_cidrs prefix length must be between /8 and /32",
                ));
            }
            let bits = u32::from(v4);
            let mask = v4_mask(prefix);
            if (bits & mask) != bits {
                return Err(BodyError::Limit(
                    "osd_cidrs must use a canonical network address with no host bits set",
                ));
            }
            let forbidden: [(Ipv4Addr, u8); 5] = [
                (Ipv4Addr::new(0, 0, 0, 0), 8),
                (Ipv4Addr::new(127, 0, 0, 0), 8),
                (Ipv4Addr::new(169, 254, 0, 0), 16),
                (Ipv4Addr::new(224, 0, 0, 0), 4),
                (Ipv4Addr::new(240, 0, 0, 0), 4),
            ];
            if forbidden
                .iter()
                .any(|&(f, p)| v4_overlaps(bits, prefix, u32::from(f), p))
            {
                return Err(BodyError::Limit(
                    "osd_cidrs must not overlap loopback, link-local, multicast, or unspecified ranges",
                ));
            }
            Ok(format!("{v4}/{prefix}"))
        }
        IpAddr::V6(v6) => {
            if !(MIN_V6_PREFIX..=128).contains(&prefix) {
                return Err(BodyError::Limit(
                    "IPv6 osd_cidrs prefix length must be between /32 and /128",
                ));
            }
            let bits = u128::from(v6);
            let mask = v6_mask(prefix);
            if (bits & mask) != bits {
                return Err(BodyError::Limit(
                    "osd_cidrs must use a canonical network address with no host bits set",
                ));
            }
            let forbidden: [(Ipv6Addr, u8); 5] = [
                (Ipv6Addr::UNSPECIFIED, 128),
                (Ipv6Addr::LOCALHOST, 128),
                (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
                (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
                (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
            ];
            if forbidden
                .iter()
                .any(|&(f, p)| v6_overlaps(bits, prefix, u128::from(f), p))
            {
                return Err(BodyError::Limit(
                    "osd_cidrs must not overlap loopback, link-local, multicast, unspecified, or IPv4-mapped ranges",
                ));
            }
            Ok(format!("{v6}/{prefix}"))
        }
    }
}

fn ceph_ident_ok(s: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    !s.is_empty() && s.len() <= MAX_CEPH_IDENT && !s.starts_with('-') && s.bytes().all(ok)
}

/// Maximum byte length of an iSCSI IQN / target name (RFC 3720 §3.2.6.1).
const MAX_IQN_LEN: usize = 223;

/// Strict RFC 3720 IQN (`iqn.YYYY-MM.<reverse-domain>[:<id>]`).
pub fn iqn_ok(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_IQN_LEN
        || !name.is_ascii()
        || name.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Some(rest) = name.strip_prefix("iqn.") else {
        return false;
    };
    let bytes = rest.as_bytes();
    if bytes.len() < 9
        || !bytes
            .get(0..4)
            .is_some_and(|y| y.iter().all(u8::is_ascii_digit))
        || bytes.get(4) != Some(&b'-')
        || !bytes
            .get(5..7)
            .is_some_and(|m| m.iter().all(u8::is_ascii_digit))
        || bytes.get(7) != Some(&b'.')
    {
        return false;
    }
    let month: u8 = rest.get(5..7).and_then(|m| m.parse().ok()).unwrap_or(0);
    if !(1..=12).contains(&month) {
        return false;
    }
    let after_date = rest.get(8..).unwrap_or_default();
    let (domain, suffix) = match after_date.split_once(':') {
        Some((d, s)) => (d, Some(s)),
        None => (after_date, None),
    };
    if domain.is_empty() {
        return false;
    }
    for label in domain.split('.') {
        let valid_label = !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid_label {
            return false;
        }
    }
    if let Some(id) = suffix {
        let valid_id = !id.is_empty()
            && id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':')
            });
        if !valid_id {
            return false;
        }
    }
    true
}

/// Validates an iSCSI target name: strict IQN, EUI-64 (`eui.<16hex>`), or NAA (`naa.<16|32hex>`).
pub fn iscsi_target_ok(name: &str) -> bool {
    if name.starts_with("iqn.") {
        return iqn_ok(name);
    }
    if let Some(hex) = name.strip_prefix("eui.") {
        return hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(hex) = name.strip_prefix("naa.") {
        return (hex.len() == 16 || hex.len() == 32) && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Strict NFS export path: absolute `/...`, no whitespace/control chars, no `//`, no `.` or `..`.
pub fn nfs_path_ok(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_TEXT
        && path.starts_with('/')
        && !path.chars().any(|c| c.is_control() || c.is_whitespace())
        && !path.contains("//")
        && path.split('/').all(|seg| seg != "." && seg != "..")
}

/// A `storage/add@1` body, checked.
pub fn storage(value: &Value) -> Result<Storage, BodyError> {
    let text = |s: &str| !s.is_empty() && s.len() <= MAX_TEXT && !s.chars().any(char::is_control);
    let (storage, address) = match parse(value)? {
        Wire::Nfs {
            address,
            path,
            user,
            group,
        } => {
            if !nfs_path_ok(&path) {
                return Err(BodyError::Limit(
                    "path must be an absolute share path starting with / with no .., //, whitespace, or control characters",
                ));
            }
            let nfs = Storage::Nfs {
                address,
                path,
                user,
                group,
            };
            (nfs, address)
        }
        Wire::Iscsi {
            address,
            port,
            target,
            initiator,
            user,
            credential,
        } => {
            if port == Some(0) {
                return Err(BodyError::Limit("port must be 1 to 65535"));
            }
            if !iscsi_target_ok(&target) {
                return Err(BodyError::Limit(
                    "target must be a valid iSCSI IQN (iqn.YYYY-MM.<domain>[:<id>]), EUI, or NAA name",
                ));
            }
            if let Some(init) = &initiator
                && !iqn_ok(init)
            {
                return Err(BodyError::Limit(
                    "initiator must be a valid iSCSI IQN (iqn.YYYY-MM.<domain>[:<id>])",
                ));
            }
            let sign_in = match (user, credential) {
                (None, None) => None,
                (Some(u), Some(c)) if text(&u) && name_ok(&c) => Some((u, c)),
                _ => {
                    return Err(BodyError::Limit(
                        "a sign-in is a user, and the name of the credential with the password",
                    ));
                }
            };
            let iscsi = Storage::Iscsi {
                address: SocketAddr::new(address, port.unwrap_or(ISCSI)),
                target,
                initiator,
                sign_in,
            };
            (iscsi, address)
        }
        Wire::Ceph {
            monitors,
            osd_cidrs,
            osd_ports,
            pool,
            rados_namespace,
            user,
            credential,
            encryption,
        } => {
            if monitors.is_empty() || monitors.len() > MAX_CEPH_MONITORS {
                return Err(BodyError::Limit(
                    "monitors must list 1 to 5 Ceph monitor endpoints",
                ));
            }
            let mut canonical_monitors = Vec::with_capacity(monitors.len());
            let mut seen_monitors = BTreeSet::new();
            for m in monitors {
                if m.port() != CEPH_MSGR2_PORT {
                    return Err(BodyError::Limit(
                        "Ceph monitors must use msgr2 port 3300 (legacy msgr1 port 6789 is not supported)",
                    ));
                }
                let ip = m.ip().to_canonical();
                if ip_disallowed_for_box(ip) {
                    return Err(BodyError::Limit(
                        "Ceph monitor address must not be loopback, unspecified, link-local, or multicast",
                    ));
                }
                let canonical = SocketAddr::new(ip, CEPH_MSGR2_PORT);
                if !seen_monitors.insert(canonical) {
                    return Err(BodyError::Limit("monitors must not contain duplicates"));
                }
                canonical_monitors.push(canonical);
            }
            canonical_monitors.sort_unstable();

            if osd_cidrs.is_empty() || osd_cidrs.len() > MAX_CEPH_OSD_CIDRS {
                return Err(BodyError::Limit(
                    "osd_cidrs must declare 1 to 8 OSD subnets",
                ));
            }
            let mut canonical_cidrs = Vec::with_capacity(osd_cidrs.len());
            let mut seen_cidrs = BTreeSet::new();
            for raw in osd_cidrs {
                let cidr = parse_ceph_cidr(&raw)?;
                if !seen_cidrs.insert(cidr.clone()) {
                    return Err(BodyError::Limit("osd_cidrs must not contain duplicates"));
                }
                canonical_cidrs.push(cidr);
            }

            if osd_ports.min < CEPH_OSD_PORT_MIN
                || osd_ports.max > CEPH_OSD_PORT_MAX
                || osd_ports.min > osd_ports.max
            {
                return Err(BodyError::Limit(
                    "osd_ports must satisfy 6800 <= min <= max <= 7568",
                ));
            }
            if !ceph_ident_ok(&pool) {
                return Err(BodyError::Limit(
                    "pool must be 1 to 128 ASCII characters of [A-Za-z0-9._-] without a leading -",
                ));
            }
            if let Some(ns) = &rados_namespace
                && !ceph_ident_ok(ns)
            {
                return Err(BodyError::Limit(
                    "rados_namespace must be 1 to 128 ASCII characters of [A-Za-z0-9._-] without a leading -",
                ));
            }
            if !ceph_ident_ok(&user) || user.starts_with("client.") {
                return Err(BodyError::Limit(
                    "user must be a bare CephX client id (no client. prefix), 1 to 128 of [A-Za-z0-9._-]",
                ));
            }
            if !name_ok(&credential) {
                return Err(BodyError::Limit(
                    "credential must be a valid NineLives credential name",
                ));
            }
            return Ok(Storage::Ceph {
                monitors: canonical_monitors,
                osd_cidrs: canonical_cidrs,
                osd_ports,
                pool,
                rados_namespace,
                user,
                credential,
                encryption,
            });
        }
    };
    // It would be another box on each machine: the machine itself or link-local/multicast.
    if ip_disallowed_for_box(address) {
        return Err(BodyError::Limit("address is not one that a box can have"));
    }
    Ok(storage)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn valid_ceph() -> Value {
        json!({
            "kind": "ceph",
            "monitors": ["10.10.0.12:3300", "10.10.0.11:3300"],
            "osd_cidrs": ["10.10.0.0/24"],
            "pool": "vms",
            "user": "nl-vms",
            "credential": "ceph-vms"
        })
    }

    #[test]
    fn a_box_as_it_is_asked_for() {
        let nas = json!({"kind": "nfs", "address": "10.0.0.5", "path": "/volume1/vms"});
        let read = storage(&nas).unwrap();
        assert_eq!(read.credential(), None);
        assert_eq!(read.shown()["user"], 0);
        let san = json!({
            "kind": "iscsi",
            "address": "fd00::6",
            "target": "iqn.2005-10.org.freenas.ctl:vms",
            "initiator": "iqn.2026-12.io.github.getfelix:cluster-a",
            "user": "nl",
            "credential": "san-login"
        });
        let read = storage(&san).unwrap();
        assert_eq!(read.credential(), Some("san-login"));
        assert_eq!(read.shown()["port"], 3260);
        assert_eq!(read.shown()["address"], "fd00::6");
        assert_eq!(
            read.shown()["initiator"],
            "iqn.2026-12.io.github.getfelix:cluster-a"
        );

        let eui_san = json!({
            "kind": "iscsi",
            "address": "10.0.0.7",
            "port": 3261,
            "target": "eui.02004567A425678D"
        });
        let read = storage(&eui_san).unwrap();
        assert_eq!(read.shown()["port"], 3261);
        assert!(read.shown().get("initiator").is_none());

        let ceph = valid_ceph();
        let read = storage(&ceph).unwrap();
        assert_eq!(read.credential(), Some("ceph-vms"));
        let shown = read.shown();
        assert_eq!(shown["kind"], "ceph");
        assert_eq!(
            shown["monitors"],
            json!(["10.10.0.11:3300", "10.10.0.12:3300"])
        );
        assert_eq!(shown["osd_cidrs"], json!(["10.10.0.0/24"]));
        assert_eq!(shown["osd_ports"], json!({"min": 6800, "max": 7300}));
        assert_eq!(shown["pool"], "vms");
        assert_eq!(shown["user"], "nl-vms");
        assert_eq!(shown["credential"], "ceph-vms");
        assert_eq!(shown["encryption"], "secure");
        assert!(shown.get("rados_namespace").is_none());

        let ceph_v6 = json!({
            "kind": "ceph",
            "monitors": ["[fd00:10::11]:3300"],
            "osd_cidrs": ["fd00:10::/48"],
            "osd_ports": {"min": 6800, "max": 7568},
            "pool": "vms.prod",
            "rados_namespace": "tenant_a",
            "user": "nl-vms",
            "credential": "ceph-v6",
            "encryption": "crc"
        });
        let read = storage(&ceph_v6).unwrap();
        let shown = read.shown();
        assert_eq!(shown["rados_namespace"], "tenant_a");
        assert_eq!(shown["encryption"], "crc");
        assert_eq!(shown["osd_ports"], json!({"min": 6800, "max": 7568}));
    }

    #[test]
    fn what_no_box_is() {
        let nfs = |k: &str, v: Value| {
            let mut b = json!({"kind": "nfs", "address": "10.0.0.5", "path": "/vms"});
            b[k] = v;
            b
        };
        let iscsi = |k: &str, v: Value| {
            let mut b = json!({
                "kind": "iscsi",
                "address": "10.0.0.6",
                "target": "iqn.2026-12.org.example:vms"
            });
            b[k] = v;
            b
        };
        let ceph = |k: &str, v: Value| {
            let mut b = valid_ceph();
            b[k] = v;
            b
        };
        for bad in [
            // NFS validation.
            nfs("address", json!("nas.lan")),
            nfs("address", json!("127.0.0.1")),
            nfs("address", json!("169.254.169.254")),
            nfs("address", json!("fe80::1")),
            nfs("address", json!("::")),
            nfs("path", json!("vms")),
            nfs("path", json!("/v\nms")),
            nfs("path", json!("/volume1/../etc")),
            nfs("path", json!("/volume1/./vms")),
            nfs("path", json!("/volume1//vms")),
            nfs("path", json!("/volume1/my vms")),
            nfs("password", json!("x")),
            nfs("secret", json!("x")),
            // iSCSI validation.
            iscsi("address", json!("127.0.0.1")),
            iscsi("address", json!("169.254.1.1")),
            iscsi("address", json!("fe80::1")),
            iscsi("port", json!(0)),
            iscsi("user", json!("nl")),
            iscsi("credential", json!("san-login")),
            iscsi("target", json!("")),
            iscsi("target", json!("not-an-iqn")),
            iscsi("target", json!("iqn.2026-13.org.example:vms")),
            iscsi("target", json!("iqn.2026-12.ORG.EXAMPLE:vms")),
            iscsi("target", json!("iqn.2026-12.org.example:has space")),
            iscsi("initiator", json!("not-an-iqn")),
            iscsi("initiator", json!("eui.02004567A425678D")),
            iscsi("password", json!("plaintext")),
            iscsi("chap_password", json!("plaintext")),
            iscsi("secret", json!("plaintext")),
            iscsi("kind", json!("gluster")),
            // Ceph monitors validation.
            ceph("monitors", json!([])),
            ceph(
                "monitors",
                json!([
                    "10.10.0.1:3300",
                    "10.10.0.2:3300",
                    "10.10.0.3:3300",
                    "10.10.0.4:3300",
                    "10.10.0.5:3300",
                    "10.10.0.6:3300"
                ]),
            ),
            ceph("monitors", json!(["mon1.lan:3300"])),
            ceph("monitors", json!(["10.10.0.11:6789"])),
            ceph("monitors", json!(["127.0.0.1:3300"])),
            ceph("monitors", json!(["[::1]:3300"])),
            ceph("monitors", json!(["169.254.1.1:3300"])),
            ceph("monitors", json!(["[fe80::1]:3300"])),
            ceph("monitors", json!(["224.0.0.1:3300"])),
            ceph("monitors", json!(["0.0.0.0:3300"])),
            ceph("monitors", json!(["10.10.0.11:3300", "10.10.0.11:3300"])),
            // Ceph osd_cidrs validation.
            ceph("osd_cidrs", json!([])),
            ceph("osd_cidrs", json!(["0.0.0.0/0"])),
            ceph("osd_cidrs", json!(["10.0.0.0/7"])),
            ceph("osd_cidrs", json!(["fd00::/16"])),
            ceph("osd_cidrs", json!(["10.10.0.1/24"])),
            ceph("osd_cidrs", json!(["127.0.0.0/8"])),
            ceph("osd_cidrs", json!(["127.0.1.0/24"])),
            ceph("osd_cidrs", json!(["169.254.0.0/16"])),
            ceph("osd_cidrs", json!(["224.0.0.0/8"])),
            ceph("osd_cidrs", json!(["::1/128"])),
            ceph("osd_cidrs", json!(["fe80::/64"])),
            ceph("osd_cidrs", json!(["::ffff:10.0.0.0/104"])),
            ceph("osd_cidrs", json!(["10.10.0.0/24", "10.10.0.0/24"])),
            // Ceph osd_ports validation.
            ceph("osd_ports", json!({"min": 6799, "max": 7300})),
            ceph("osd_ports", json!({"min": 6800, "max": 7569})),
            ceph("osd_ports", json!({"min": 7100, "max": 7000})),
            // Ceph identifiers and credentials.
            ceph("pool", json!("")),
            ceph("pool", json!("-vms")),
            ceph("pool", json!("vms/sub")),
            ceph("rados_namespace", json!("-ns")),
            ceph("rados_namespace", json!("ns with space")),
            ceph("user", json!("client.nl-vms")),
            ceph("user", json!("-nl")),
            ceph("credential", json!("BAD_CRED")),
            ceph("encryption", json!("none")),
            // Zero plaintext secrets allowed in storage/add body.
            ceph("key", json!("AQA==")),
            ceph("secret", json!("AQA==")),
            ceph("keyring", json!("[client.nl-vms]\nkey = AQA==")),
        ] {
            assert!(storage(&bad).is_err(), "{bad}");
        }
    }
}
