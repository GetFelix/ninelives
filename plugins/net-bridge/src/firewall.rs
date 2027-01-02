//! Per-VM NIC firewall enforcement for `nl-net-bridge` (#340).
//!
//! Generates deterministic `bridge` family nftables rulesets in a dedicated
//! `table bridge nl_vm_fw` alongside existing bridge FDB anti-spoofing and the
//! host's `inet ninelives` packet filter (which is never modified).
//!
//! Each filtered tap receives two chains (`in_<tap>` for VM ingress on bridge
//! `oifname`, `out_<tap>` for VM egress on bridge `iifname`) dispatched via
//! O(1) `ifname : verdict` maps (`in_ports`, `out_ports`). Applying or updating
//! a tap's rules runs as a single atomic `nft -f -` transaction; tap removal
//! deletes the map elements and chains cleanly.

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::names::{IFNAMSIZ, Mac};

/// Dedicated bridge-family nftables table for per-VM NIC firewall rules.
pub const TABLE: &str = "nl_vm_fw";
/// Most explicit firewall rules on a single NIC.
pub const MAX_RULES: usize = 64;
/// Most named security groups on a single NIC.
pub const MAX_SECURITY_GROUPS: usize = 16;
/// Longest optional comment on a rule.
pub const MAX_COMMENT: usize = 128;

/// Traffic direction relative to the VM NIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    Ingress,
    Egress,
}

impl Direction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }
}

/// Verdict applied when a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Allow,
    Drop,
}

impl Action {
    #[must_use]
    pub const fn as_nft(self) -> &'static str {
        match self {
            Self::Allow => "accept",
            Self::Drop => "drop",
        }
    }
}

/// Layer-4 protocol matched by a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Protocol {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
}

impl Protocol {
    #[must_use]
    pub const fn takes_ports(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }
}

/// Inclusive destination port or port range (`1..=65535`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self, FirewallError> {
        if start == 0 || start > end {
            return Err(FirewallError::Ports);
        }
        Ok(Self { start, end })
    }

    #[must_use]
    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

/// Canonical IPv4 CIDR block (`0 <= prefix <= 32`, zero host bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CidrV4 {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl CidrV4 {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, FirewallError> {
        if prefix > 32 {
            return Err(FirewallError::Cidr);
        }
        let mask = prefix_mask(prefix);
        if u32::from(addr) & !mask != 0 {
            return Err(FirewallError::CidrHostBits);
        }
        Ok(Self { addr, prefix })
    }

    #[must_use]
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        let mask = prefix_mask(self.prefix);
        (u32::from(ip) & mask) == (u32::from(self.addr) & mask)
    }
}

const fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX.wrapping_shl(32u32.saturating_sub(prefix as u32))
    }
}

impl fmt::Display for CidrV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// One ordered firewall rule on a VM NIC.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FirewallRule {
    pub direction: Direction,
    pub action: Action,
    pub protocol: Protocol,
    pub ports: Option<PortRange>,
    pub cidr: Option<CidrV4>,
    pub comment: Option<String>,
}

impl FirewallRule {
    pub fn check(&self) -> Result<(), FirewallError> {
        if let Some(ports) = self.ports {
            if !self.protocol.takes_ports() {
                return Err(FirewallError::PortsWithoutTransport);
            }
            PortRange::new(ports.start, ports.end)?;
        }
        if let Some(cidr) = self.cidr {
            CidrV4::new(cidr.addr, cidr.prefix)?;
        }
        if let Some(comment) = &self.comment
            && !comment_ok(comment)
        {
            return Err(FirewallError::Comment);
        }
        Ok(())
    }

    fn matches(&self, pkt: &Packet) -> bool {
        if self.direction != pkt.direction {
            return false;
        }
        if let Some(cidr) = self.cidr {
            let peer = match pkt.direction {
                Direction::Ingress => pkt.src_ip,
                Direction::Egress => pkt.dst_ip,
            };
            if !cidr.contains(peer) {
                return false;
            }
        }
        match self.protocol {
            Protocol::Any => true,
            Protocol::Icmp => pkt.protocol == Protocol::Icmp,
            Protocol::Tcp | Protocol::Udp => {
                if pkt.protocol != self.protocol {
                    return false;
                }
                match self.ports {
                    None => true,
                    Some(range) => pkt.dst_port.is_some_and(|p| range.contains(p)),
                }
            }
        }
    }
}

/// Complete per-NIC firewall configuration carried over the taps wire.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NicFirewall {
    pub security_groups: Vec<String>,
    pub rules: Vec<FirewallRule>,
}

impl NicFirewall {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.security_groups.is_empty() && self.rules.is_empty()
    }

    pub fn check(&self) -> Result<(), FirewallError> {
        if self.security_groups.len() > MAX_SECURITY_GROUPS {
            return Err(FirewallError::TooManySecurityGroups);
        }
        let mut seen = BTreeSet::new();
        for sg in &self.security_groups {
            if !sg_name_ok(sg) {
                return Err(FirewallError::SecurityGroupName);
            }
            if !seen.insert(sg.as_str()) {
                return Err(FirewallError::DuplicateSecurityGroup);
            }
        }
        if self.rules.len() > MAX_RULES {
            return Err(FirewallError::TooManyRules);
        }
        for rule in &self.rules {
            rule.check()?;
        }
        Ok(())
    }

    /// Ordered rules enforced on the tap: explicit per-NIC rules first (so a
    /// narrow deny or override takes precedence), followed by rules expanded
    /// from built-in named security groups.
    #[must_use]
    pub fn effective_rules(&self) -> Vec<FirewallRule> {
        let mut out = self.rules.clone();
        for sg in &self.security_groups {
            out.extend(expand_security_group(sg));
        }
        out
    }
}

/// Expands a built-in named security group into concrete rules.
#[must_use]
pub fn expand_security_group(name: &str) -> Vec<FirewallRule> {
    let any_v4 = Some(CidrV4 {
        addr: Ipv4Addr::UNSPECIFIED,
        prefix: 0,
    });
    match name {
        "web" => vec![
            FirewallRule {
                direction: Direction::Ingress,
                action: Action::Allow,
                protocol: Protocol::Tcp,
                ports: Some(PortRange { start: 80, end: 80 }),
                cidr: any_v4,
                comment: Some("sg:web http".to_owned()),
            },
            FirewallRule {
                direction: Direction::Ingress,
                action: Action::Allow,
                protocol: Protocol::Tcp,
                ports: Some(PortRange {
                    start: 443,
                    end: 443,
                }),
                cidr: any_v4,
                comment: Some("sg:web https".to_owned()),
            },
        ],
        "ssh" => vec![FirewallRule {
            direction: Direction::Ingress,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            ports: Some(PortRange { start: 22, end: 22 }),
            cidr: any_v4,
            comment: Some("sg:ssh".to_owned()),
        }],
        "icmp" => vec![FirewallRule {
            direction: Direction::Ingress,
            action: Action::Allow,
            protocol: Protocol::Icmp,
            ports: None,
            cidr: any_v4,
            comment: Some("sg:icmp".to_owned()),
        }],
        "dns-egress" => vec![
            FirewallRule {
                direction: Direction::Egress,
                action: Action::Allow,
                protocol: Protocol::Udp,
                ports: Some(PortRange { start: 53, end: 53 }),
                cidr: any_v4,
                comment: Some("sg:dns-egress udp".to_owned()),
            },
            FirewallRule {
                direction: Direction::Egress,
                action: Action::Allow,
                protocol: Protocol::Tcp,
                ports: Some(PortRange { start: 53, end: 53 }),
                cidr: any_v4,
                comment: Some("sg:dns-egress tcp".to_owned()),
            },
        ],
        "egress-all" => vec![FirewallRule {
            direction: Direction::Egress,
            action: Action::Allow,
            protocol: Protocol::Any,
            ports: None,
            cidr: any_v4,
            comment: Some("sg:egress-all".to_owned()),
        }],
        "isolated" => vec![
            FirewallRule {
                direction: Direction::Ingress,
                action: Action::Drop,
                protocol: Protocol::Any,
                ports: None,
                cidr: None,
                comment: Some("sg:isolated ingress".to_owned()),
            },
            FirewallRule {
                direction: Direction::Egress,
                action: Action::Drop,
                protocol: Protocol::Any,
                ports: None,
                cidr: None,
                comment: Some("sg:isolated egress".to_owned()),
            },
        ],
        _ => Vec::new(),
    }
}

#[must_use]
pub fn comment_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_COMMENT
        && s.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

#[must_use]
pub fn sg_name_ok(s: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    !s.is_empty() && s.len() <= 64 && !s.starts_with('-') && s.bytes().all(ok)
}

#[must_use]
fn tap_name_ok(tap: &str) -> bool {
    !tap.is_empty()
        && tap.len() <= IFNAMSIZ
        && tap
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Deterministic chain names (`in_<tap>`, `out_<tap>`) for a guest tap.
pub fn tap_chain_names(tap: &str) -> Result<(String, String), FirewallError> {
    if !tap_name_ok(tap) {
        return Err(FirewallError::TapName);
    }
    Ok((format!("in_{tap}"), format!("out_{tap}")))
}

/// Why a firewall spec or ruleset generation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallError {
    TapName,
    Ports,
    PortsWithoutTransport,
    Cidr,
    CidrHostBits,
    Comment,
    TooManyRules,
    TooManySecurityGroups,
    SecurityGroupName,
    DuplicateSecurityGroup,
}

impl fmt::Display for FirewallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TapName => "invalid tap interface name",
            Self::Ports => "invalid port range",
            Self::PortsWithoutTransport => "ports require tcp or udp protocol",
            Self::Cidr => "invalid IPv4 CIDR",
            Self::CidrHostBits => "IPv4 CIDR has non-zero host bits",
            Self::Comment => "invalid firewall comment",
            Self::TooManyRules => "too many firewall rules on a NIC",
            Self::TooManySecurityGroups => "too many security groups on a NIC",
            Self::SecurityGroupName => "invalid security group name",
            Self::DuplicateSecurityGroup => "duplicate security group on a NIC",
        })
    }
}

impl std::error::Error for FirewallError {}

/// Renders a deterministic, atomic nftables batch script (`nft -f -`) enforcing
/// `fw` on guest tap `tap` with pinned MAC `mac`.
pub fn render_tap_ruleset(tap: &str, mac: Mac, fw: &NicFirewall) -> Result<String, FirewallError> {
    fw.check()?;
    let (in_chain, out_chain) = tap_chain_names(tap)?;
    let rules = fw.effective_rules();
    let ingress: Vec<&FirewallRule> = rules
        .iter()
        .filter(|r| r.direction == Direction::Ingress)
        .collect();
    let egress: Vec<&FirewallRule> = rules
        .iter()
        .filter(|r| r.direction == Direction::Egress)
        .collect();

    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "add table bridge {TABLE}");
    let _ = writeln!(
        out,
        "add map bridge {TABLE} in_ports {{ type ifname : verdict; }}"
    );
    let _ = writeln!(
        out,
        "add map bridge {TABLE} out_ports {{ type ifname : verdict; }}"
    );
    let _ = writeln!(
        out,
        "add chain bridge {TABLE} forward_in {{ type filter hook forward priority 0; policy accept; }}"
    );
    let _ = writeln!(out, "flush chain bridge {TABLE} forward_in");
    let _ = writeln!(
        out,
        "add rule bridge {TABLE} forward_in oifname vmap @in_ports"
    );
    let _ = writeln!(
        out,
        "add chain bridge {TABLE} forward_out {{ type filter hook forward priority 0; policy accept; }}"
    );
    let _ = writeln!(out, "flush chain bridge {TABLE} forward_out");
    let _ = writeln!(
        out,
        "add rule bridge {TABLE} forward_out iifname vmap @out_ports"
    );

    // VM ingress chain (traffic forwarded out of bridge to `<tap>`).
    let _ = writeln!(out, "add chain bridge {TABLE} {in_chain}");
    let _ = writeln!(out, "flush chain bridge {TABLE} {in_chain}");
    let _ = writeln!(
        out,
        "add rule bridge {TABLE} {in_chain} ether type arp accept comment \"allow-arp\""
    );
    let _ = writeln!(
        out,
        "add rule bridge {TABLE} {in_chain} ct state established,related accept comment \"stateful-return\""
    );
    for rule in &ingress {
        write_rule(&mut out, &in_chain, rule);
    }
    let ingress_default = if ingress.iter().any(|r| r.action == Action::Allow) {
        "drop comment \"default-deny-ingress\""
    } else {
        "accept comment \"default-allow-ingress\""
    };
    let _ = writeln!(out, "add rule bridge {TABLE} {in_chain} {ingress_default}");

    // VM egress chain (traffic entering bridge from `<tap>`).
    let _ = writeln!(out, "add chain bridge {TABLE} {out_chain}");
    let _ = writeln!(out, "flush chain bridge {TABLE} {out_chain}");
    let _ = writeln!(
        out,
        "add rule bridge {TABLE} {out_chain} ether saddr != {mac} drop comment \"anti-spoof\""
    );
    let _ = writeln!(
        out,
        "add rule bridge {TABLE} {out_chain} ether type arp accept comment \"allow-arp\""
    );
    let _ = writeln!(
        out,
        "add rule bridge {TABLE} {out_chain} ct state established,related accept comment \"stateful-return\""
    );
    for rule in &egress {
        write_rule(&mut out, &out_chain, rule);
    }
    let egress_default = if egress.iter().any(|r| r.action == Action::Allow) {
        "drop comment \"default-deny-egress\""
    } else {
        "accept comment \"default-allow-egress\""
    };
    let _ = writeln!(out, "add rule bridge {TABLE} {out_chain} {egress_default}");

    // Bind tap interface into both verdict maps.
    let _ = writeln!(
        out,
        "add element bridge {TABLE} in_ports {{ \"{tap}\" : jump {in_chain} }}"
    );
    let _ = writeln!(
        out,
        "add element bridge {TABLE} out_ports {{ \"{tap}\" : jump {out_chain} }}"
    );
    Ok(out)
}

fn write_rule(out: &mut String, chain: &str, rule: &FirewallRule) {
    let _ = write!(out, "add rule bridge {TABLE} {chain}");
    if let Some(cidr) = rule.cidr {
        let dir_kw = match rule.direction {
            Direction::Ingress => "saddr",
            Direction::Egress => "daddr",
        };
        let _ = write!(out, " ip {dir_kw} {cidr}");
    }
    match (rule.protocol, rule.ports) {
        (Protocol::Any, _) => {}
        (Protocol::Icmp, _) => {
            let _ = write!(out, " ip protocol icmp");
        }
        (Protocol::Tcp, None) => {
            let _ = write!(out, " ip protocol tcp");
        }
        (Protocol::Tcp, Some(ports)) => {
            let _ = write!(out, " tcp dport {ports}");
        }
        (Protocol::Udp, None) => {
            let _ = write!(out, " ip protocol udp");
        }
        (Protocol::Udp, Some(ports)) => {
            let _ = write!(out, " udp dport {ports}");
        }
    }
    let _ = write!(out, " {}", rule.action.as_nft());
    if let Some(comment) = &rule.comment {
        let _ = write!(out, " comment \"{comment}\"");
    }
    out.push('\n');
}

/// Renders an atomic nftables cleanup batch that detaches and deletes a tap's
/// chains when the tap or VM is removed.
pub fn render_cleanup_ruleset(tap: &str) -> Result<String, FirewallError> {
    let (in_chain, out_chain) = tap_chain_names(tap)?;
    let mut out = String::with_capacity(256);
    let _ = writeln!(
        out,
        "delete element bridge {TABLE} in_ports {{ \"{tap}\" : jump {in_chain} }}"
    );
    let _ = writeln!(
        out,
        "delete element bridge {TABLE} out_ports {{ \"{tap}\" : jump {out_chain} }}"
    );
    let _ = writeln!(out, "flush chain bridge {TABLE} {in_chain}");
    let _ = writeln!(out, "delete chain bridge {TABLE} {in_chain}");
    let _ = writeln!(out, "flush chain bridge {TABLE} {out_chain}");
    let _ = writeln!(out, "delete chain bridge {TABLE} {out_chain}");
    Ok(out)
}

/// Synthetic IPv4 packet for deterministic verification against the same
/// semantics encoded in [`render_tap_ruleset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    pub direction: Direction,
    pub src_mac: [u8; 6],
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: Protocol,
    pub dst_port: Option<u16>,
    pub established: bool,
}

/// Evaluates whether `pkt` is allowed or dropped by `fw` on a tap pinned to
/// `mac`, matching the semantics emitted by [`render_tap_ruleset`].
#[must_use]
pub fn evaluate(fw: &NicFirewall, mac: Mac, pkt: &Packet) -> Action {
    if pkt.direction == Direction::Egress && pkt.src_mac != mac.bytes() {
        return Action::Drop;
    }
    if fw.is_empty() {
        return Action::Allow;
    }
    if pkt.established {
        return Action::Allow;
    }
    let rules = fw.effective_rules();
    let mut has_allow_in_dir = false;
    for rule in &rules {
        if rule.direction == pkt.direction {
            if rule.action == Action::Allow {
                has_allow_in_dir = true;
            }
            if rule.matches(pkt) {
                return rule.action;
            }
        }
    }
    if has_allow_in_dir {
        Action::Drop
    } else {
        Action::Allow
    }
}

/// Host enforcement backend for per-tap firewall rules.
pub trait FirewallEnforcer: fmt::Debug + Send {
    fn apply(&mut self, tap: &str, mac: Mac, fw: &NicFirewall) -> io::Result<()>;
    fn remove(&mut self, tap: &str) -> io::Result<()>;
}

/// No-op enforcer for standalone/unit-test environments without `nft`.
#[derive(Debug, Default)]
pub struct NoopEnforcer;

impl FirewallEnforcer for NoopEnforcer {
    fn apply(&mut self, tap: &str, mac: Mac, fw: &NicFirewall) -> io::Result<()> {
        let _ = render_tap_ruleset(tap, mac, fw).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(())
    }

    fn remove(&mut self, tap: &str) -> io::Result<()> {
        let _ = render_cleanup_ruleset(tap).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(())
    }
}

/// Atomic nftables enforcer piping batch rulesets into `nft -f -`.
#[derive(Debug, Clone)]
pub struct NftEnforcer {
    nft: PathBuf,
}

impl NftEnforcer {
    #[must_use]
    pub fn system() -> Self {
        let nft = if PathBuf::from("/usr/sbin/nft").exists() {
            PathBuf::from("/usr/sbin/nft")
        } else {
            PathBuf::from("nft")
        };
        Self { nft }
    }

    #[must_use]
    pub fn with_binary(nft: PathBuf) -> Self {
        Self { nft }
    }

    fn run_batch(&self, script: &str) -> io::Result<()> {
        let mut child = Command::new(&self.nft)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes())?;
        }
        let output = child.wait_with_output()?;
        if output.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&output.stderr);
            Err(io::Error::other(format!(
                "nft -f - failed ({}): {}",
                output.status,
                err.trim()
            )))
        }
    }
}

impl FirewallEnforcer for NftEnforcer {
    fn apply(&mut self, tap: &str, mac: Mac, fw: &NicFirewall) -> io::Result<()> {
        let script =
            render_tap_ruleset(tap, mac, fw).map_err(|e| io::Error::other(e.to_string()))?;
        self.run_batch(&script)
    }

    fn remove(&mut self, tap: &str) -> io::Result<()> {
        let script = render_cleanup_ruleset(tap).map_err(|e| io::Error::other(e.to_string()))?;
        self.run_batch(&script)
    }
}

/// Recording enforcer for deterministic tests that inspect applied and removed
/// nftables scripts.
#[derive(Debug, Default)]
pub struct RecordingEnforcer {
    pub applied: Vec<(String, String)>,
    pub removed: Vec<(String, String)>,
}

impl FirewallEnforcer for RecordingEnforcer {
    fn apply(&mut self, tap: &str, mac: Mac, fw: &NicFirewall) -> io::Result<()> {
        let script =
            render_tap_ruleset(tap, mac, fw).map_err(|e| io::Error::other(e.to_string()))?;
        self.applied.push((tap.to_owned(), script));
        Ok(())
    }

    fn remove(&mut self, tap: &str) -> io::Result<()> {
        let script = render_cleanup_ruleset(tap).map_err(|e| io::Error::other(e.to_string()))?;
        self.removed.push((tap.to_owned(), script));
        Ok(())
    }
}
