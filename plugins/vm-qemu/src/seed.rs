//! cloud-init's NoCloud seed for a VM (#329): the user, SSH public keys,
//! host name and network config a cloud image needs to be usable without a
//! console, written as the three files cloud-init reads (`meta-data`,
//! `user-data`, `network-config`) on a small ISO 9660 image labelled
//! `cidata`. The driver puts the image in a sealed memfd and passes it read
//! only, so no seed touches a disk.
//!
//! Only public keys and plain names go in: no password, hash or private key
//! can, so none reaches the spec or the log (S8). Every field is checked to
//! characters that need no escaping, and the YAML is written here rather
//! than by a serializer, so what the guest reads is exactly what the tests
//! show.

use std::fmt::{self, Write as _};
use std::net::Ipv4Addr;

use crate::spec::{Nic, VmId};

/// Most SSH keys a user gets.
pub const MAX_KEYS: usize = 16;
/// Longest SSH public key line: a 16384-bit RSA key is about 2.8 KiB.
pub const MAX_KEY_LEN: usize = 8192;
/// Longest all keys together, so a VM's spec stays under the 64 KiB a
/// backup's manifest carries of it (vm-backup).
pub const MAX_KEYS_LEN: usize = 32 * 1024;
/// Most DNS servers per NIC.
pub const MAX_DNS: usize = 4;

/// The key types OpenSSH takes as public keys.
const KEY_TYPES: [&str; 7] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Why a seed was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedError {
    User,
    HostName,
    /// The n-th key, and what is wrong with it.
    Key(usize, &'static str),
    /// Not one network entry per NIC.
    Networks,
    /// The n-th NIC's addressing.
    Address(usize),
}

impl fmt::Display for SeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User => f.write_str(
                "user is not 1 to 32 of a-z, 0-9, '_' and '-', starting with a letter or '_', or is root or default",
            ),
            Self::HostName => f.write_str("host name is not a lower-case DNS name"),
            Self::Key(i, why) => write!(f, "SSH key {i}: {why}"),
            Self::Networks => f.write_str("not one network entry per NIC"),
            Self::Address(i) => write!(f, "NIC {i}: address, prefix, gateway or DNS not usable"),
        }
    }
}

impl std::error::Error for SeedError {}

/// How one NIC gets its address in the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addressing {
    /// From NineLives' guest DHCP responder (guest-network.md).
    Dhcp,
    /// Set in the guest. The address must still be one NineLives handed out,
    /// or the guest bridge drops its packets (guest-network.md).
    Static {
        address: Ipv4Addr,
        prefix: u8,
        gateway: Option<Ipv4Addr>,
        dns: Vec<Ipv4Addr>,
    },
}

/// What cloud-init is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudInit {
    pub user: String,
    /// OpenSSH public key lines: type, base64 and an optional comment.
    pub ssh_keys: Vec<String>,
    pub host_name: String,
    /// Which VM cloud-init takes this to be: the VM's id if there is none. A
    /// copy says its original's, so that its guest does nothing of a first boot
    /// again, such as making other SSH host keys (copies-and-undo.md).
    pub instance: Option<VmId>,
    /// One per NIC, in the spec's order.
    pub networks: Vec<Addressing>,
}

/// `root` can't log in, and cloud-init takes `default` for the image's own
/// default user, whatever that is called.
fn user_ok(s: &str) -> bool {
    let mut b = s.bytes();
    let first = b.next();
    !s.is_empty()
        && s.len() <= 32
        && !matches!(s, "root" | "default")
        && first.is_some_and(|c| c.is_ascii_lowercase() || c == b'_')
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

fn host_ok(s: &str) -> bool {
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    };
    !s.is_empty() && s.len() <= 253 && s.split('.').all(label_ok)
}

/// How key data of type `kind` starts: a public key's own bytes are its
/// type's length and name, then the key. A private key's, or another type's,
/// start otherwise. Only whole groups of three bytes, which stand alone in
/// base64.
fn blob_start(kind: &str) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = u32::try_from(kind.len())
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    bytes.extend_from_slice(kind.as_bytes());
    let mut out = String::new();
    for &[a, b, c] in bytes.as_chunks::<3>().0 {
        for six in [
            a >> 2,
            (a & 3) << 4 | b >> 4,
            (b & 15) << 2 | c >> 6,
            c & 63,
        ] {
            out.extend(DIGITS.get(usize::from(six)).copied().map(char::from));
        }
    }
    out
}

fn key_problem(line: &str) -> Option<&'static str> {
    if line.len() > MAX_KEY_LEN {
        return Some("too long");
    }
    if line.contains("PRIVATE KEY") {
        return Some("a private key, never accepted");
    }
    let mut parts = line.splitn(3, ' ');
    let (kind, blob) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !KEY_TYPES.contains(&kind) {
        return Some("not an OpenSSH public key type");
    }
    let b64 = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=');
    if blob.len() < 16 || !blob.bytes().all(b64) {
        return Some("key data is not base64");
    }
    if !blob.starts_with(&blob_start(kind)) {
        return Some("key data is not a public key of its type");
    }
    if let Some(comment) = parts.next()
        && !comment
            .bytes()
            .all(|c| (0x20..0x7f).contains(&c) && c != b'"' && c != b'\\')
    {
        return Some("comment has a quote, backslash or non-ASCII character");
    }
    None
}

impl CloudInit {
    /// Checks every field against the VM's NICs.
    pub fn check(&self, nics: &[Nic]) -> Result<(), SeedError> {
        if !user_ok(&self.user) {
            return Err(SeedError::User);
        }
        if !host_ok(&self.host_name) {
            return Err(SeedError::HostName);
        }
        if self.ssh_keys.len() > MAX_KEYS {
            return Err(SeedError::Key(MAX_KEYS, "too many keys"));
        }
        let mut total = 0usize;
        for (i, k) in self.ssh_keys.iter().enumerate() {
            if let Some(why) = key_problem(k) {
                return Err(SeedError::Key(i, why));
            }
            total = total.saturating_add(k.len());
            if total > MAX_KEYS_LEN {
                return Err(SeedError::Key(i, "too long with the keys before it"));
            }
        }
        if self.networks.len() != nics.len() {
            return Err(SeedError::Networks);
        }
        for (i, n) in self.networks.iter().enumerate() {
            if let Addressing::Static {
                address,
                prefix,
                gateway,
                dns,
            } = n
            {
                let usable = |a: &Ipv4Addr| {
                    !a.is_unspecified()
                        && !a.is_broadcast()
                        && !a.is_multicast()
                        && !a.is_loopback()
                };
                let host_bits = u32::MAX.checked_shr(u32::from(*prefix)).unwrap_or(0);
                let host = address.to_bits() & host_bits;
                // The subnet's own address and its broadcast, but for /31
                // and /32, which have neither.
                let reserved = *prefix < 31 && (host == 0 || host == host_bits);
                // A gateway elsewhere would leave the guest with no route
                // and no way in to see why.
                let near = |g: &Ipv4Addr| (g.to_bits() ^ address.to_bits()) & !host_bits == 0;
                let ok = (1..=32).contains(prefix)
                    && usable(address)
                    && !reserved
                    && gateway
                        .as_ref()
                        .is_none_or(|g| usable(g) && g != address && near(g))
                    && dns.len() <= MAX_DNS
                    && dns.iter().all(usable);
                if !ok {
                    return Err(SeedError::Address(i));
                }
            }
        }
        Ok(())
    }

    /// `meta-data`: the instance id, so cloud-init's once-per-instance steps run
    /// once per VM, and the host name.
    pub fn meta_data(&self, id: &VmId) -> String {
        format!(
            "instance-id: \"{}\"\nlocal-hostname: \"{}\"\n",
            self.instance.as_ref().unwrap_or(id).as_str(),
            self.host_name
        )
    }

    /// `user-data`: one user with the keys, no password, and password
    /// log-in off.
    pub fn user_data(&self) -> String {
        let mut s = String::from("#cloud-config\n");
        s.push_str("disable_root: true\nssh_pwauth: false\n");
        s.push_str("users:\n");
        let _ = writeln!(s, "  - name: \"{}\"", self.user);
        s.push_str("    lock_passwd: true\n");
        s.push_str("    shell: /bin/bash\n");
        s.push_str("    sudo: \"ALL=(ALL) NOPASSWD:ALL\"\n");
        if self.ssh_keys.is_empty() {
            s.push_str("    ssh_authorized_keys: []\n");
        } else {
            s.push_str("    ssh_authorized_keys:\n");
            for k in &self.ssh_keys {
                let _ = writeln!(s, "      - \"{k}\"");
            }
        }
        s
    }

    /// `network-config`, version 2: each NIC matched by its MAC and named
    /// `nic<n>` in the spec's order. cloud-init's ENI and networkd
    /// renderers rename the NIC to its entry's id anyway; `set-name` makes
    /// netplan do the same, so the name is the same in every guest.
    pub fn network_config(&self, nics: &[Nic]) -> String {
        let mut s = String::from("version: 2\nethernets:\n");
        for (i, (nic, net)) in nics.iter().zip(&self.networks).enumerate() {
            let _ = writeln!(s, "  nic{i}:");
            let _ = writeln!(s, "    match:\n      macaddress: \"{}\"", nic.mac);
            let _ = writeln!(s, "    set-name: \"nic{i}\"");
            match net {
                Addressing::Dhcp => s.push_str("    dhcp4: true\n"),
                Addressing::Static {
                    address,
                    prefix,
                    gateway,
                    dns,
                } => {
                    s.push_str("    dhcp4: false\n");
                    let _ = writeln!(s, "    addresses: [\"{address}/{prefix}\"]");
                    if let Some(g) = gateway {
                        let _ = writeln!(
                            s,
                            "    routes:\n      - to: \"0.0.0.0/0\"\n        via: \"{g}\""
                        );
                    }
                    if !dns.is_empty() {
                        let list: Vec<String> = dns.iter().map(|d| format!("\"{d}\"")).collect();
                        let _ = writeln!(
                            s,
                            "    nameservers:\n      addresses: [{}]",
                            list.join(", ")
                        );
                    }
                }
            }
        }
        s
    }

    /// The seed image: the three files on ISO 9660 labelled `cidata`.
    pub fn image(&self, id: &VmId, nics: &[Nic]) -> Vec<u8> {
        iso9660(
            "cidata",
            &[
                ("META-DATA", self.meta_data(id).into_bytes()),
                ("NETWORK-CONFIG", self.network_config(nics).into_bytes()),
                ("USER-DATA", self.user_data().into_bytes()),
            ],
        )
    }
}

const SECTOR: usize = 2048;

fn both16(v: u16) -> [u8; 4] {
    let [a, b] = v.to_le_bytes();
    [a, b, b, a]
}

fn both32(v: u32) -> [u8; 8] {
    let le = v.to_le_bytes();
    let be = v.to_be_bytes();
    [le[0], le[1], le[2], le[3], be[0], be[1], be[2], be[3]]
}

/// A directory record: `extent` and `length` of the entry, `dir` for a
/// directory, `name` as stored.
fn record(extent: u32, length: u32, dir: bool, name: &[u8]) -> Vec<u8> {
    let name_len = u8::try_from(name.len()).unwrap_or(0);
    let base = 33usize.saturating_add(name.len());
    let len = base.saturating_add(base % 2);
    let mut r = Vec::with_capacity(len);
    r.push(u8::try_from(len).unwrap_or(0));
    r.push(0);
    r.extend_from_slice(&both32(extent));
    r.extend_from_slice(&both32(length));
    // Recorded 1970-01-01 00:00 UTC: a seed has no time of its own, and a
    // fixed one keeps the image the same for the same spec.
    r.extend_from_slice(&[70, 1, 1, 0, 0, 0, 0]);
    r.push(if dir { 2 } else { 0 });
    r.extend_from_slice(&[0, 0]);
    r.extend_from_slice(&both16(1));
    r.push(name_len);
    r.extend_from_slice(name);
    r.resize(len, 0);
    r
}

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    if let Some(dst) = buf.get_mut(at..at.saturating_add(bytes.len())) {
        dst.copy_from_slice(bytes);
    }
}

fn padded(s: &str, len: usize) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.resize(len, b' ');
    v
}

fn sectors(len: usize) -> usize {
    len.div_ceil(SECTOR).max(1)
}

/// An ISO 9660 image with one root directory holding `files`, each name in
/// capitals, which Linux shows in lower case with no `;1` (`map=normal`).
/// Names must be sorted. Small seeds only: the root directory is one
/// sector, which holds 40 or so entries.
fn iso9660(label: &str, files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    // 0-15 system area, 16 the primary descriptor, 17 the terminator, 18
    // and 19 the two path tables, 20 the root directory, files after.
    let root = 20usize;
    let mut extents = Vec::new();
    let mut next = root.saturating_add(1);
    for (_, data) in files {
        extents.push(next);
        next = next.saturating_add(sectors(data.len()));
    }
    let total = next;
    let mut img = vec![0u8; total.saturating_mul(SECTOR)];
    let u32_of = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);

    let mut dir = Vec::new();
    dir.extend(record(u32_of(root), u32_of(SECTOR), true, &[0]));
    dir.extend(record(u32_of(root), u32_of(SECTOR), true, &[1]));
    for ((name, data), extent) in files.iter().zip(&extents) {
        let stored = format!("{name};1");
        dir.extend(record(
            u32_of(*extent),
            u32_of(data.len()),
            false,
            stored.as_bytes(),
        ));
    }
    put(&mut img, root.saturating_mul(SECTOR), &dir);
    for ((_, data), extent) in files.iter().zip(&extents) {
        put(&mut img, extent.saturating_mul(SECTOR), data);
    }

    // Path tables: the root alone, little-endian then big-endian.
    let path = |extent: [u8; 4]| {
        let mut p = vec![1u8, 0];
        p.extend_from_slice(&extent);
        p.extend_from_slice(&1u16.to_le_bytes());
        p.extend_from_slice(&[0, 0]);
        p
    };
    let l = path(u32_of(root).to_le_bytes());
    let mut m = path(u32_of(root).to_be_bytes());
    if let Some(parent) = m.get_mut(6..8) {
        parent.copy_from_slice(&1u16.to_be_bytes());
    }
    put(&mut img, 18 * SECTOR, &l);
    put(&mut img, 19 * SECTOR, &m);

    let pvd = 16 * SECTOR;
    put(&mut img, pvd, &[1]);
    put(&mut img, pvd + 1, b"CD001");
    put(&mut img, pvd + 6, &[1]);
    put(&mut img, pvd + 8, &padded("", 32));
    put(&mut img, pvd + 40, &padded(label, 32));
    put(&mut img, pvd + 80, &both32(u32_of(total)));
    put(&mut img, pvd + 120, &both16(1));
    put(&mut img, pvd + 124, &both16(1));
    put(&mut img, pvd + 128, &both16(2048));
    put(&mut img, pvd + 132, &both32(u32_of(l.len())));
    put(&mut img, pvd + 140, &18u32.to_le_bytes());
    put(&mut img, pvd + 148, &19u32.to_be_bytes());
    put(
        &mut img,
        pvd + 156,
        &record(u32_of(root), u32_of(SECTOR), true, &[0]),
    );
    for (at, len) in [
        (190, 128),
        (318, 128),
        (446, 128),
        (574, 128),
        (702, 37),
        (739, 37),
        (776, 37),
    ] {
        put(&mut img, pvd.saturating_add(at), &padded("", len));
    }
    // Creation, modification, expiry and effective dates: not specified.
    for at in [813, 830, 847, 864] {
        put(&mut img, pvd.saturating_add(at), b"0000000000000000\0");
    }
    put(&mut img, pvd + 881, &[1]);

    let term = 17 * SECTOR;
    put(&mut img, term, &[255]);
    put(&mut img, term + 1, b"CD001");
    put(&mut img, term + 6, &[1]);
    img
}

#[cfg(test)]
mod tests;
