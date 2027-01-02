//! Per-NIC firewall rules and named security groups (#340).
//!
//! Checked at admission (`system/admission`), carried in `vm-placement`'s
//! desired VM entry, validated again in `VmSpec::check`, and enforced on the
//! host by `nl-net-bridge` alongside bridge anti-spoofing and the host packet
//! filter.

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;
use std::net::Ipv4Addr;

use crate::spec::VmId;

/// Most explicit firewall rules a single NIC may hold.
pub const MAX_FIREWALL_RULES: usize = 64;
/// Most named security groups a single NIC may attach.
pub const MAX_SECURITY_GROUPS: usize = 16;
/// Longest optional human comment on a firewall rule.
pub const MAX_FIREWALL_COMMENT: usize = 128;

/// Built-in named security groups that expand into deterministic rule sets.
pub const BUILTIN_SECURITY_GROUPS: &[&str] =
    &["web", "ssh", "icmp", "dns-egress", "egress-all", "isolated"];

/// Traffic direction relative to the VM NIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FirewallDirection {
    /// Traffic entering the VM from the bridge.
    Ingress,
    /// Traffic leaving the VM onto the bridge.
    Egress,
}

impl FirewallDirection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }

    pub fn parse(s: &str) -> Result<Self, FirewallError> {
        match s {
            "ingress" => Ok(Self::Ingress),
            "egress" => Ok(Self::Egress),
            _ => Err(FirewallError::Direction),
        }
    }
}

impl fmt::Display for FirewallDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Verdict applied when a rule matches a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FirewallAction {
    Allow,
    Drop,
}

impl FirewallAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Drop => "drop",
        }
    }

    pub fn parse(s: &str) -> Result<Self, FirewallError> {
        match s {
            "allow" => Ok(Self::Allow),
            "drop" => Ok(Self::Drop),
            _ => Err(FirewallError::Action),
        }
    }
}

impl fmt::Display for FirewallAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Layer-4 protocol matched by a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FirewallProtocol {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
}

impl FirewallProtocol {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        }
    }

    pub fn parse(s: &str) -> Result<Self, FirewallError> {
        match s {
            "any" => Ok(Self::Any),
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "icmp" => Ok(Self::Icmp),
            _ => Err(FirewallError::Protocol),
        }
    }

    #[must_use]
    pub const fn takes_ports(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }
}

impl fmt::Display for FirewallProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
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

    pub fn single(port: u16) -> Result<Self, FirewallError> {
        Self::new(port, port)
    }

    /// Parses `"80"` or `"8000-8080"`.
    pub fn parse(s: &str) -> Result<Self, FirewallError> {
        match s.split_once('-') {
            Some((a, b)) => {
                let start = a.parse::<u16>().map_err(|_| FirewallError::Ports)?;
                let end = b.parse::<u16>().map_err(|_| FirewallError::Ports)?;
                Self::new(start, end)
            }
            None => {
                let port = s.parse::<u16>().map_err(|_| FirewallError::Ports)?;
                Self::single(port)
            }
        }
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

/// Canonical IPv4 CIDR block (`a.b.c.d/prefix`, `0 <= prefix <= 32`, zero host bits).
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

    /// Parses `"a.b.c.d/prefix"`.
    pub fn parse(s: &str) -> Result<Self, FirewallError> {
        let (ip, pfx) = s.split_once('/').ok_or(FirewallError::Cidr)?;
        let addr = ip.parse::<Ipv4Addr>().map_err(|_| FirewallError::Cidr)?;
        let prefix = pfx.parse::<u8>().map_err(|_| FirewallError::Cidr)?;
        Self::new(addr, prefix)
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
    pub direction: FirewallDirection,
    pub action: FirewallAction,
    pub protocol: FirewallProtocol,
    /// Destination port or inclusive range (only valid for `tcp` or `udp`).
    pub ports: Option<PortRange>,
    /// Peer IPv4 CIDR: source CIDR for `ingress`, destination CIDR for `egress`.
    pub cidr: Option<CidrV4>,
    /// Optional printable ASCII comment (no quotes or backslashes).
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
}

/// Printable ASCII, 1 to [`MAX_FIREWALL_COMMENT`] bytes, without `"` or `\`.
#[must_use]
pub fn comment_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_FIREWALL_COMMENT
        && s.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// A valid security group name: same rule as a VM id (1 to 64 of `a-z`, `0-9`, `-`,
/// not starting with `-`).
#[must_use]
pub fn security_group_name_ok(s: &str) -> bool {
    VmId::new(s).is_ok()
}

/// Expands a built-in named security group into its concrete [`FirewallRule`]s.
/// Unknown (custom) valid security group names return an empty list.
#[must_use]
pub fn expand_security_group(name: &str) -> Vec<FirewallRule> {
    let any_v4 = Some(CidrV4 {
        addr: Ipv4Addr::UNSPECIFIED,
        prefix: 0,
    });
    match name {
        "web" => vec![
            FirewallRule {
                direction: FirewallDirection::Ingress,
                action: FirewallAction::Allow,
                protocol: FirewallProtocol::Tcp,
                ports: Some(PortRange { start: 80, end: 80 }),
                cidr: any_v4,
                comment: Some("sg:web http".to_owned()),
            },
            FirewallRule {
                direction: FirewallDirection::Ingress,
                action: FirewallAction::Allow,
                protocol: FirewallProtocol::Tcp,
                ports: Some(PortRange {
                    start: 443,
                    end: 443,
                }),
                cidr: any_v4,
                comment: Some("sg:web https".to_owned()),
            },
        ],
        "ssh" => vec![FirewallRule {
            direction: FirewallDirection::Ingress,
            action: FirewallAction::Allow,
            protocol: FirewallProtocol::Tcp,
            ports: Some(PortRange { start: 22, end: 22 }),
            cidr: any_v4,
            comment: Some("sg:ssh".to_owned()),
        }],
        "icmp" => vec![FirewallRule {
            direction: FirewallDirection::Ingress,
            action: FirewallAction::Allow,
            protocol: FirewallProtocol::Icmp,
            ports: None,
            cidr: any_v4,
            comment: Some("sg:icmp".to_owned()),
        }],
        "dns-egress" => vec![
            FirewallRule {
                direction: FirewallDirection::Egress,
                action: FirewallAction::Allow,
                protocol: FirewallProtocol::Udp,
                ports: Some(PortRange { start: 53, end: 53 }),
                cidr: any_v4,
                comment: Some("sg:dns-egress udp".to_owned()),
            },
            FirewallRule {
                direction: FirewallDirection::Egress,
                action: FirewallAction::Allow,
                protocol: FirewallProtocol::Tcp,
                ports: Some(PortRange { start: 53, end: 53 }),
                cidr: any_v4,
                comment: Some("sg:dns-egress tcp".to_owned()),
            },
        ],
        "egress-all" => vec![FirewallRule {
            direction: FirewallDirection::Egress,
            action: FirewallAction::Allow,
            protocol: FirewallProtocol::Any,
            ports: None,
            cidr: any_v4,
            comment: Some("sg:egress-all".to_owned()),
        }],
        "isolated" => vec![
            FirewallRule {
                direction: FirewallDirection::Ingress,
                action: FirewallAction::Drop,
                protocol: FirewallProtocol::Any,
                ports: None,
                cidr: None,
                comment: Some("sg:isolated ingress".to_owned()),
            },
            FirewallRule {
                direction: FirewallDirection::Egress,
                action: FirewallAction::Drop,
                protocol: FirewallProtocol::Any,
                ports: None,
                cidr: None,
                comment: Some("sg:isolated egress".to_owned()),
            },
        ],
        _ => Vec::new(),
    }
}

/// Validates a NIC's `security_groups` and `firewall` rules.
pub fn check_nic_firewall(
    security_groups: &[String],
    rules: &[FirewallRule],
) -> Result<(), FirewallError> {
    if security_groups.len() > MAX_SECURITY_GROUPS {
        return Err(FirewallError::TooManySecurityGroups);
    }
    let mut seen = BTreeSet::new();
    for sg in security_groups {
        if !security_group_name_ok(sg) {
            return Err(FirewallError::SecurityGroupName);
        }
        if !seen.insert(sg.as_str()) {
            return Err(FirewallError::DuplicateSecurityGroup);
        }
    }
    if rules.len() > MAX_FIREWALL_RULES {
        return Err(FirewallError::TooManyRules);
    }
    for rule in rules {
        rule.check()?;
    }
    Ok(())
}

/// Why a NIC firewall rule or security group list was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallError {
    Direction,
    Action,
    Protocol,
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
            Self::Direction => "firewall direction is not ingress or egress",
            Self::Action => "firewall action is not allow or drop",
            Self::Protocol => "firewall protocol is not any, tcp, udp or icmp",
            Self::Ports => "firewall port or range is not 1..=65535 with start <= end",
            Self::PortsWithoutTransport => {
                "firewall ports require protocol tcp or udp"
            }
            Self::Cidr => "firewall cidr is not a valid IPv4 a.b.c.d/prefix (0..=32)",
            Self::CidrHostBits => "firewall cidr has non-zero host bits for its prefix",
            Self::Comment => {
                "firewall comment is not 1 to 128 printable ASCII bytes without quotes or backslashes"
            }
            Self::TooManyRules => "more than 64 firewall rules on a NIC",
            Self::TooManySecurityGroups => "more than 16 security groups on a NIC",
            Self::SecurityGroupName => {
                "a security group name is not 1 to 64 of a-z, 0-9 and '-', starting with a letter or digit"
            }
            Self::DuplicateSecurityGroup => "a security group is named twice on one NIC",
        })
    }
}

impl std::error::Error for FirewallError {}
