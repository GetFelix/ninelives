//! One machine's operations on its node page (decision 0014): the exact
//! request each would write, who carries it out, the grants it needs and
//! admission's answer, quorum check included. Nothing here sends; the page
//! shows this before a Send that is off in this build.
//!
//! Drains are felixd's marks in the `drains` cache, as `felixd drain` writes
//! them. Reboot and power off are `sys.nodeops` requests with the fields
//! 0014 has `nl-ops` check: the machine, its boot, a deadline and a request
//! id. Issuer actions are Admin commands, in the desktop and mobile builds
//! only.

use crate::access::Act;
use crate::data::{self, Machine, NodeFacts};
use crate::plan::{self, Op, Verdict};

/// How long a `sys.nodeops` request stays good. `nl-ops` acts on none past
/// its deadline (0014), so a request that sat unsent does not reboot a
/// machine later.
pub(crate) const DEADLINE_S: u32 = 300;

/// An operation on one machine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Action {
    Drain,
    /// A drain the scheduler undoes when the machine rejoins (felixd #82).
    DrainReturn,
    Undrain,
    Reboot,
    PowerOff,
}

impl Action {
    pub(crate) const ALL: [Action; 5] = [
        Action::Drain,
        Action::DrainReturn,
        Action::Undrain,
        Action::Reboot,
        Action::PowerOff,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Action::Drain => "Drain",
            Action::DrainReturn => "Drain and return",
            Action::Undrain => "Undrain",
            Action::Reboot => "Reboot",
            Action::PowerOff => "Power off",
        }
    }

    /// The `fx node` command that makes the same request (0014: the screen
    /// never has a power the command line lacks).
    pub(crate) fn command(self, id: &str) -> String {
        let verb = match self {
            Action::Drain => "drain",
            Action::DrainReturn => "drain --return",
            Action::Undrain => "undrain",
            Action::Reboot => "reboot",
            Action::PowerOff => "poweroff",
        };
        format!("fx node {verb} {id}")
    }

    /// Who acts on the request once it is on the log.
    pub(crate) fn carrier(self, id: &str) -> String {
        match self {
            Action::Drain | Action::DrainReturn | Action::Undrain => {
                format!("felixd's agent on {id}, which reads its own mark every second")
            }
            Action::Reboot | Action::PowerOff => {
                format!(
                    "nl-ops on {id}, through the init's request FIFO, once admission's answer is on the log"
                )
            }
        }
    }

    /// The check that decides who may.
    pub(crate) fn act(self, id: &str) -> Act {
        match self {
            Action::Drain | Action::DrainReturn | Action::Undrain => Act::Drain(id.to_string()),
            Action::Reboot => Act::Reboot(id.to_string()),
            Action::PowerOff => Act::PowerOff(id.to_string()),
        }
    }

    /// The bulk operation this counts as against the cluster's quorum and
    /// loss budget; an undrain takes nothing out.
    fn op(self) -> Option<Op> {
        match self {
            Action::Drain | Action::DrainReturn => Some(Op::Drain),
            Action::Undrain => None,
            Action::Reboot => Some(Op::Reboot),
            Action::PowerOff => Some(Op::PowerOff),
        }
    }
}

/// Who asks, and the ids a send would use, chosen once so the preview and
/// the request agree.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Ask<'a> {
    pub(crate) by: &'a str,
    pub(crate) request_id: &'a str,
    /// Seconds from 13:40:00, the sample's clock.
    pub(crate) now_s: u32,
}

/// What a page shows before sending.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Preview {
    pub(crate) action: Action,
    /// Where the request goes: a cache key or a stream.
    pub(crate) target: String,
    /// The request, field by field, as it would be written.
    pub(crate) fields: Vec<(&'static str, String)>,
    pub(crate) verdict: Verdict,
    /// Why admission would refuse it for the cluster as a whole, if it would.
    pub(crate) quorum: Option<String>,
    /// What else the person should know before sending.
    pub(crate) note: Option<&'static str>,
}

impl Preview {
    pub(crate) fn sendable(&self) -> bool {
        self.verdict == Verdict::Ok && self.quorum.is_none()
    }

    /// The fields as one block of text, as the page prints it.
    pub(crate) fn text(&self) -> String {
        let width = self.fields.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
        let mut out = vec![self.target.clone()];
        out.extend(
            self.fields
                .iter()
                .map(|(k, v)| format!("  {k:<width$}  {v}")),
        );
        out.join("\n")
    }
}

/// Plans `action` on `machine`, against the cluster `machines` describes.
pub(crate) fn preview(
    action: Action,
    machine: &Machine,
    facts: &NodeFacts,
    machines: &[Machine],
    ask: &Ask<'_>,
) -> Preview {
    let id = machine.id;
    let (verdict, quorum) = match action.op() {
        Some(op) => {
            let plan = plan::plan(op, &[id.to_string()], machines, ask.request_id);
            let verdict = plan.rows.into_iter().next().map_or(Verdict::Ok, |(_, v)| v);
            (verdict, plan.set_refusal)
        }
        None if facts.drained => (Verdict::Ok, None),
        None => (
            Verdict::Refused("has no drain mark to lift".to_string()),
            None,
        ),
    };
    let (target, fields, note) = match action {
        Action::Drain | Action::DrainReturn => (
            format!("put drains/{id}"),
            vec![
                ("nonce", "new, chosen when sent".to_string()),
                ("ttl", "none: it stays until an undrain".to_string()),
            ],
            Some(if action == Action::DrainReturn {
                "The return intent is a node fact the scheduler reads (felixd #82): when the machine rejoins, its workloads go back to it. Until the scheduler reads it, this is a plain drain."
            } else {
                "Its workloads stop as in a clean shutdown and are claimed elsewhere at once; nothing moves back after an undrain."
            }),
        ),
        Action::Undrain => (
            format!("delete drains/{id}"),
            Vec::new(),
            Some("The machine claims work again; nothing it gave up moves back."),
        ),
        Action::Reboot | Action::PowerOff => (
            "publish sys.nodeops".to_string(),
            vec![
                (
                    "kind",
                    if action == Action::Reboot {
                        "reboot"
                    } else {
                        "poweroff"
                    }
                    .to_string(),
                ),
                ("machine", id.to_string()),
                ("boot", facts.boot_id.to_string()),
                (
                    "deadline",
                    data::clock(ask.now_s.saturating_add(DEADLINE_S)),
                ),
                ("request", ask.request_id.to_string()),
                ("by", ask.by.to_string()),
            ],
            Some(if action == Action::Reboot {
                "nl-ops acts on it at most once, and only on this boot: a request read after the machine restarts is ignored."
            } else {
                "Powering on again is a separate request, carried out by the BMC or hypervisor driver (0013), not by nl-ops."
            }),
        ),
    };
    Preview {
        action,
        target,
        fields,
        verdict,
        quorum,
        note,
    }
}

/// An issuer Admin command for this machine (0014), offered only where the
/// operator certificate's key can live outside the page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Issuer {
    MakeToken,
    RevokeNode,
}

impl Issuer {
    pub(crate) const ALL: [Issuer; 2] = [Issuer::MakeToken, Issuer::RevokeNode];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Issuer::MakeToken => "Make join token",
            Issuer::RevokeNode => "Revoke node",
        }
    }

    /// The Admin command as the issuer's table names it, with its code and
    /// arguments (issuer.md, "Admin commands").
    pub(crate) fn command(self, machine: &Machine) -> String {
        match self {
            Issuer::MakeToken => format!(
                "Admin 1, make token\n  role      {}\n  node id   {}\n  lifetime  15 min (1 to 60)",
                machine.role.join_role(),
                machine.id
            ),
            Issuer::RevokeNode => format!(
                "Admin 4, revoke node\n  node id   {}\n  its current serials are refused from then on",
                machine.id
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask() -> Ask<'static> {
        Ask {
            by: "gabriel@getfelix.dev",
            request_id: "r-7",
            now_s: 1500,
        }
    }

    fn on(id: &str, action: Action) -> Preview {
        let machines = data::machines();
        let m = machines.iter().find(|m| m.id == id).unwrap();
        preview(action, m, &data::facts(id), &machines, &ask())
    }

    #[test]
    fn a_reboot_names_the_machine_its_boot_and_a_deadline() {
        let p = on("core-2", Action::Reboot);
        assert_eq!(p.target, "publish sys.nodeops");
        let field = |k: &str| {
            p.fields
                .iter()
                .find(|(f, _)| *f == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(field("kind").as_deref(), Some("reboot"));
        assert_eq!(field("machine").as_deref(), Some("core-2"));
        assert_eq!(
            field("boot"),
            Some(data::facts("core-2").boot_id.to_string())
        );
        // 13:40:00 + 1500 s + 300 s.
        assert_eq!(field("deadline").as_deref(), Some("14:10:00"));
        assert_eq!(field("request").as_deref(), Some("r-7"));
        assert!(p.sendable());
        assert!(p.text().starts_with("publish sys.nodeops\n  kind"));
    }

    #[test]
    fn one_core_down_is_fine_with_a_worker_already_lost() {
        // worker-2 is lost: one more out is within the budget of two.
        assert!(on("core-1", Action::PowerOff).sendable());
        assert!(on("worker-1", Action::Drain).sendable());
    }

    #[test]
    fn the_lost_machine_cannot_be_rebooted_but_can_be_drained() {
        let p = on("worker-2", Action::Reboot);
        assert!(matches!(p.verdict, Verdict::Refused(_)));
        assert!(!p.sendable());
        assert!(on("worker-2", Action::Drain).sendable());
    }

    #[test]
    fn drains_are_marks_in_felixds_cache() {
        let p = on("storage-1", Action::DrainReturn);
        assert_eq!(p.target, "put drains/storage-1");
        assert!(p.note.unwrap().contains("felixd #82"));
        assert_eq!(
            on("storage-1", Action::Undrain).target,
            "delete drains/storage-1"
        );
        assert_eq!(
            Action::DrainReturn.command("storage-1"),
            "fx node drain --return storage-1"
        );
        assert_eq!(Action::Drain.act("x"), Act::Drain("x".to_string()));
    }

    #[test]
    fn an_undrain_needs_a_mark() {
        assert!(!on("core-1", Action::Undrain).sendable());
        let drained = data::machines()
            .into_iter()
            .find(|m| data::facts(m.id).drained)
            .expect("the sample drains one machine");
        assert!(on(drained.id, Action::Undrain).sendable());
    }

    #[test]
    fn issuer_commands_name_the_node() {
        let machines = data::machines();
        let core = machines.iter().find(|m| m.id == "core-3").unwrap();
        assert!(Issuer::MakeToken.command(core).contains("role      core"));
        assert!(
            Issuer::RevokeNode
                .command(core)
                .contains("node id   core-3")
        );
    }
}
