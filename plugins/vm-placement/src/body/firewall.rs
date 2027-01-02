//! Per-NIC firewall rules and named security groups as VM request bodies carry
//! them (`ninelives:vm/create@1` and `ninelives:vm/reconfigure@1`, #340).

use nl_vm_qemu::{
    CidrV4, FirewallAction, FirewallDirection, FirewallError, FirewallProtocol, FirewallRule,
    PortRange, check_nic_firewall,
};
use serde::{Deserialize, Serialize};

use super::BodyError;

/// Traffic direction relative to the VM NIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallDirectionAsk {
    Ingress,
    Egress,
}

impl From<FirewallDirectionAsk> for FirewallDirection {
    fn from(value: FirewallDirectionAsk) -> Self {
        match value {
            FirewallDirectionAsk::Ingress => Self::Ingress,
            FirewallDirectionAsk::Egress => Self::Egress,
        }
    }
}

/// Verdict applied when a rule matches a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallActionAsk {
    Allow,
    Drop,
}

impl From<FirewallActionAsk> for FirewallAction {
    fn from(value: FirewallActionAsk) -> Self {
        match value {
            FirewallActionAsk::Allow => Self::Allow,
            FirewallActionAsk::Drop => Self::Drop,
        }
    }
}

/// Layer-4 protocol matched by a rule; `any` when left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallProtocolAsk {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
}

impl From<FirewallProtocolAsk> for FirewallProtocol {
    fn from(value: FirewallProtocolAsk) -> Self {
        match value {
            FirewallProtocolAsk::Any => Self::Any,
            FirewallProtocolAsk::Tcp => Self::Tcp,
            FirewallProtocolAsk::Udp => Self::Udp,
            FirewallProtocolAsk::Icmp => Self::Icmp,
        }
    }
}

/// One ordered per-NIC firewall rule in a VM request body.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleAsk {
    pub direction: FirewallDirectionAsk,
    pub action: FirewallActionAsk,
    // Always written: a snapshot has no names, only places.
    #[serde(default)]
    pub protocol: FirewallProtocolAsk,
    /// Destination port (`"443"`) or inclusive range (`"8000-8080"`), only for `tcp`/`udp`.
    // Always written: a snapshot has no names, only places.
    #[serde(default)]
    pub ports: Option<String>,
    /// Source CIDR (for `ingress`) or destination CIDR (for `egress`), e.g. `"10.20.0.0/24"`.
    // Always written: a snapshot has no names, only places.
    #[serde(default)]
    pub cidr: Option<String>,
    /// Optional human-readable comment (1 to 128 printable ASCII bytes, no `"` or `\`).
    // Always written: a snapshot has no names, only places.
    #[serde(default)]
    pub comment: Option<String>,
}

impl FirewallRuleAsk {
    /// Parses and validates this rule into `nl-vm-qemu`'s checked [`FirewallRule`].
    pub fn to_rule(&self) -> Result<FirewallRule, BodyError> {
        let ports = self
            .ports
            .as_deref()
            .map(PortRange::parse)
            .transpose()
            .map_err(limit)?;
        let cidr = self
            .cidr
            .as_deref()
            .map(CidrV4::parse)
            .transpose()
            .map_err(limit)?;
        let rule = FirewallRule {
            direction: self.direction.into(),
            action: self.action.into(),
            protocol: self.protocol.into(),
            ports,
            cidr,
            comment: self.comment.clone(),
        };
        rule.check().map_err(limit)?;
        Ok(rule)
    }
}

/// Validates a NIC's `security_groups` and `firewall` list and returns the
/// converted [`FirewallRule`]s.
pub fn check_nic_firewall_ask(
    security_groups: &[String],
    rules: &[FirewallRuleAsk],
) -> Result<Vec<FirewallRule>, BodyError> {
    let parsed: Vec<FirewallRule> = rules
        .iter()
        .map(FirewallRuleAsk::to_rule)
        .collect::<Result<_, _>>()?;
    check_nic_firewall(security_groups, &parsed).map_err(limit)?;
    Ok(parsed)
}

const fn limit(err: FirewallError) -> BodyError {
    BodyError::Limit(match err {
        FirewallError::Direction => "a firewall rule's direction is not ingress or egress",
        FirewallError::Action => "a firewall rule's action is not allow or drop",
        FirewallError::Protocol => "a firewall rule's protocol is not any, tcp, udp or icmp",
        FirewallError::Ports => "a firewall rule's ports is not 1..=65535 with start <= end",
        FirewallError::PortsWithoutTransport => {
            "a firewall rule with ports must use protocol tcp or udp"
        }
        FirewallError::Cidr => "a firewall rule's cidr is not a valid IPv4 a.b.c.d/prefix",
        FirewallError::CidrHostBits => {
            "a firewall rule's cidr has non-zero host bits for its prefix"
        }
        FirewallError::Comment => {
            "a firewall rule's comment is not 1 to 128 printable ASCII bytes without quotes or backslashes"
        }
        FirewallError::TooManyRules => "more than 64 firewall rules on a NIC",
        FirewallError::TooManySecurityGroups => "more than 16 security groups on a NIC",
        FirewallError::SecurityGroupName => {
            "a security group name is not 1 to 64 of a-z, 0-9 and '-'"
        }
        FirewallError::DuplicateSecurityGroup => "a security group is named twice on one NIC",
    })
}
