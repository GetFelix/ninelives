//! Felix's rules, read from the control plane on this machine. Its store is on
//! core machines alone, so a storage machine that was broken into can't change
//! what is here, as it could a copy on a stream.

use std::collections::BTreeSet;

use felixd_core::names::system_namespace;
use felixd_core::revocations::{Assignment, Grant};
use felixd_core::rules::Rules as All;
use nl_credentials::book::Rights;
use nl_credentials::name::Name;
use nl_credentials::sealed::PublicKey;

/// The role whose rules say which machines are core and which have left. It has
/// no members, so they allow nothing to anyone.
pub const MACHINES: &str = "role:ninelives.machines";
const CORE: &str = "machine.core";
const LEFT: &str = "machine.left";
/// The recovery key: its public half, in hex.
const RECOVERY: &str = "credential.recovery";
/// Felix's own action that a grant of ours is written as (admission.md).
const ASK: &str = "stream.publish";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    all: All,
}

/// What a rule about `grant` on `key` is written on.
fn object(tenant: &str, namespace: &str, grant: &str, key: &str) -> String {
    let system = system_namespace(namespace);
    format!("stream:{tenant}/{system}/ask.{grant}={key}")
}

impl Rules {
    /// `namespace` is the one that the system programs run in.
    pub fn new(
        tenant: &str,
        namespace: &str,
        grants: &[Grant],
        assignments: &[Assignment],
    ) -> Rules {
        Rules {
            all: All::of(tenant, namespace, grants, assignments),
        }
    }

    /// The machines that are core now. One that left stays in the rules, since
    /// taking a rule away signs everybody out.
    pub fn cores(&self) -> BTreeSet<String> {
        let left = self.machines(LEFT);
        let cores = self.machines(CORE);
        cores.difference(&left).cloned().collect()
    }

    pub fn has_left(&self, node: &str) -> bool {
        self.machines(LEFT).contains(node)
    }

    /// What every value is sealed to besides, so that an operator can open it
    /// without the cluster. More than one while it is being replaced.
    pub fn recovery(&self) -> Vec<PublicKey> {
        let keys = self.said(RECOVERY);
        keys.filter_map(|key| PublicKey::from_hex(&key)).collect()
    }

    fn machines(&self, grant: &str) -> BTreeSet<String> {
        self.said(grant).filter(|node| is_node(node)).collect()
    }

    /// The names that [`MACHINES`]' rules about `grant` are on.
    fn said(&self, grant: &str) -> impl Iterator<Item = String> {
        let before = object(&self.all.tenant, &self.all.namespace, grant, "");
        let rules = self.all.grants.iter();
        let ours = rules.filter(|rule| rule.subject == MACHINES && rule.action == ASK);
        ours.filter_map(move |rule| Some(rule.object.strip_prefix(&before)?.to_owned()))
    }

    /// What `principal` may do with a credential.
    pub fn rights(&self, principal: &str, credential: &Name) -> Rights {
        let holds = |grant: &str| {
            let on = object(
                &self.all.tenant,
                &self.all.namespace,
                grant,
                credential.last(),
            );
            self.all.holds(principal, ASK, &on)
        };
        Rights {
            set: holds("credential.set"),
            delete: holds("credential.delete"),
            operator: holds("credential.cluster"),
        }
    }

    /// Whether `principal` holds cluster-wide operator rights
    /// (`credential.cluster`), as needed to sign a replaced sole core
    /// machine's initial book.
    pub fn is_operator(&self, principal: &str) -> bool {
        let on = object(
            &self.all.tenant,
            &self.all.namespace,
            "credential.cluster",
            "initial-book",
        );
        self.all.holds(principal, ASK, &on)
    }
}

/// A node's id, and no pattern.
fn is_node(node: &str) -> bool {
    (1..=63).contains(&node.len())
        && node
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests;
