//! `fx node replace --yes`: the steps this build of fx runs, at the issuer.
//!
//! It reads the machine's role from the issuer and refuses a `--role` that
//! disagrees, takes the person's word for step 1 (`--cut-off`), since no
//! driver cuts a machine off yet, revokes it at the issuer (step 2), checking
//! the issuer's own record before and after, and waits out the assertions
//! issued before it (step 3). Steps 4 to 8 are not run by fx yet: the run
//! stops there with exit 2 and lists them, and step 9 is `fx issuer
//! make-token` once the machine is wiped. A core machine is refused: it must
//! leave Raft before step 2, and fx does not do that yet.
//!
//! Every step it runs is checked at the issuer first, so a second run skips
//! what is done (R3) and never needs a record of the first.

use std::time::Duration;

use ninelives_join::felixtoken::TokenService;
use ninelives_join::wire::admin::{Outcome, Row, Table};

use super::{Ask, Role};
use crate::controlplane::{ControlPlane, Revoked, principal_id};
use crate::issuer::{self, Fail, Link};
use crate::render::escape;

/// join.md, revocation step 2: the assertion lifetime, Felix's leeway on
/// upstream tokens and 30 s of clock difference.
pub(crate) const ASSERTION_WAIT: Duration = Duration::from_secs(150);

/// How one step ended in this run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Result {
    /// Done by this run.
    Done,
    /// Already done, as its owner shows.
    Skipped,
    /// The run stopped here.
    Stopped,
    /// After the stop, or not run by fx yet.
    NotRun,
}

impl Result {
    fn name(self) -> &'static str {
        match self {
            Result::Done => "done",
            Result::Skipped => "already done",
            Result::Stopped => "stopped",
            Result::NotRun => "not run",
        }
    }
}

/// One line of the run's report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    pub(crate) label: String,
    pub(crate) result: Result,
    pub(crate) said: String,
}

/// What the run did, and its exit status: 0 when every step is done, 1 when
/// the issuer refused or did not know the machine, 2 when a person has to
/// act or fx could not go on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) lines: Vec<Line>,
    pub(crate) exit: u8,
}

struct Lines(Vec<Line>);

impl Lines {
    fn push(&mut self, label: &str, result: Result, said: String) {
        self.0.push(Line {
            label: label.to_owned(),
            result,
            said,
        });
    }

    fn end(self, exit: u8) -> Report {
        Report {
            lines: self.0,
            exit,
        }
    }
}

/// The issuer's record of the machine.
struct Node {
    role: ninelives_join::state::Role,
    incarnation: [u8; 16],
    not_after: u64,
    revoked: bool,
}

fn read_node(link: &mut dyn Link, id: &str) -> std::result::Result<Option<Node>, Fail> {
    let got = issuer::run(link, &issuer::Ask::List(Table::Nodes))?;
    let found = got.rows.into_iter().find_map(|row| match row {
        Row::Node {
            node,
            role,
            incarnation,
            not_after,
            revoked,
        } if node == id => Some(Node {
            role,
            incarnation,
            not_after,
            revoked,
        }),
        _ => None,
    });
    if found.is_none() && got.cut {
        return Err(Fail::Error(
            "the issuer's node table is longer than fx reads, and the machine was not in what it read"
                .to_owned(),
        ));
    }
    Ok(found)
}

fn wire_role(role: Role) -> ninelives_join::state::Role {
    match role {
        Role::Core => ninelives_join::state::Role::Core,
        Role::Storage => ninelives_join::state::Role::Storage,
        Role::Worker => ninelives_join::state::Role::Worker,
    }
}

fn failed(lines: &mut Lines, label: &str, fail: Fail) -> u8 {
    match fail {
        Fail::Answered(outcome) => {
            let said = match outcome {
                Outcome::NotFound => "the issuer answered not found",
                Outcome::Refused => "the issuer refused the command",
                Outcome::Done => "the issuer answered done, then could not be read",
            };
            lines.push(label, Result::Stopped, said.to_owned());
            1
        }
        Fail::Error(error) => {
            lines.push(label, Result::Stopped, error);
            2
        }
    }
}

/// Runs the steps for `ask`. `wait` sleeps; tests pass one that records.
pub(crate) fn run(
    ask: &Ask,
    cut_off: bool,
    link: &mut dyn Link,
    control_plane: Option<(&str, &mut dyn ControlPlane)>,
    wait: &mut dyn FnMut(Duration),
) -> Report {
    // A node id is a DNS label, checked by parse, so it needs no escaping.
    let n = &ask.node;
    let mut lines = Lines(Vec::new());

    // The role, from the issuer, before anything changes.
    let node = match read_node(link, &ask.node) {
        Ok(Some(node)) => node,
        Ok(None) => {
            lines.push(
                "role",
                Result::Stopped,
                format!("the issuer has no node {n}; check the id with fx issuer list nodes"),
            );
            return lines.end(1);
        }
        Err(fail) => {
            let exit = failed(&mut lines, "role", fail);
            return lines.end(exit);
        }
    };
    if node.role != wire_role(ask.role) {
        lines.push(
            "role",
            Result::Stopped,
            format!(
                "the issuer says {n} joined as a {} machine, not {}: run again with --role {}",
                node.role.name(),
                ask.role.name(),
                node.role.name()
            ),
        );
        return lines.end(2);
    }
    if ask.role == Role::Core {
        lines.push(
            "role",
            Result::Stopped,
            format!(
                "{n} is a core machine, which must leave Raft before step 2, and fx does not do that yet: \
                 preview the steps without --yes and run them by hand"
            ),
        );
        return lines.end(2);
    }
    lines.push(
        "role",
        Result::Done,
        format!(
            "the issuer's records say {n} joined as a {} machine",
            ask.role.name()
        ),
    );

    // Step 1: no driver cuts a machine off yet, so it is the person's word.
    if !cut_off {
        lines.push(
            "1",
            Result::Stopped,
            format!(
                "cut {n} off by hand: power it off or unplug its network, see that it is off from \
                 outside it (its BMC, hypervisor or switch), then run again with --cut-off"
            ),
        );
        return lines.end(2);
    }
    lines.push(
        "1",
        Result::Done,
        format!("{n} is cut off, on your word (--cut-off)"),
    );

    // Step 2, checked at the issuer before and after.
    if node.revoked {
        lines.push(
            "2",
            Result::Skipped,
            format!("the issuer already shows {n} revoked"),
        );
    } else {
        if let Err(fail) = issuer::run(link, &issuer::Ask::RevokeNode(ask.node.clone())) {
            let exit = failed(&mut lines, "2", fail);
            return lines.end(exit);
        }
        match read_node(link, &ask.node) {
            Ok(Some(after)) if after.revoked => lines.push(
                "2",
                Result::Done,
                format!(
                    "revoked {n} at the issuer; certificates it already holds work until {}",
                    issuer::millis(after.not_after.max(node.not_after))
                ),
            ),
            Ok(_) => {
                lines.push(
                    "2",
                    Result::Stopped,
                    format!("the issuer answered done but does not show {n} revoked; run again"),
                );
                return lines.end(2);
            }
            Err(fail) => {
                let exit = failed(&mut lines, "2", fail);
                return lines.end(exit);
            }
        }
    }

    // Step 3. An earlier run's revocation time is not in the issuer's
    // records, so a run that skipped step 2 waits the whole time too.
    wait(ASSERTION_WAIT);
    lines.push(
        "3",
        Result::Done,
        format!(
            "waited {} s for assertions issued before step 2 to expire",
            ASSERTION_WAIT.as_secs()
        ),
    );

    // Step 4 at the control plane, when fx can reach it.
    let mut stopped = false;
    let mut from = "4";
    if let Some((iss, cp)) = control_plane {
        let mut ended = Vec::new();
        // One that fails does not spare the others: the machine is believed
        // compromised, and each principal revoked is one less it can use.
        // One principal has a token for each audience it reaches.
        let mut services: Vec<_> = TokenService::of(ask.role.joined())
            .map(TokenService::dir)
            .collect();
        services.dedup();
        for service in services {
            let sub = format!("nl/{n}/{}/{service}", issuer::hex(&node.incarnation));
            let problem = match cp.revoke(&principal_id(iss, &sub)) {
                Ok(Revoked::Ended(count)) => {
                    ended.push(format!("{service} ({count} refresh tokens ended)"));
                    continue;
                }
                Ok(Revoked::Partly) => format!(
                    "the control plane revoked {service}'s refresh tokens but not its broker \
                     sessions, since a member predates revocations: run again once the \
                     control plane is upgraded"
                ),
                Err(error) => format!("{service} is not revoked: {error}"),
            };
            lines.push("4", Result::Stopped, problem);
            stopped = true;
        }
        // Its certificates work for some hours yet, and with one of them it
        // could still ask nl-credentials for a stored password.
        if let Err(error) = cp.left(n) {
            lines.push(
                "4",
                Result::Stopped,
                format!("{n} can still get stored credentials: {error}"),
            );
            stopped = true;
        }
        if stopped && !ended.is_empty() {
            lines.push(
                "4",
                Result::Done,
                format!("revoked at the control plane: {}", ended.join(", ")),
            );
        }
        if !stopped {
            lines.push(
                "4",
                Result::Done,
                format!(
                    "revoked {n}'s principals at the control plane, ending their refresh chains and \
                     broker streams: {}; it gets no stored credential any more",
                    ended.join(", ")
                ),
            );
            from = "5";
            if ask.role == Role::Storage {
                lines.push(
                    "4",
                    Result::Stopped,
                    format!(
                        "fx does not remove the node-{n} group's grant: Felix revokes every principal \
                         of the tenant when a group's grant is removed, so every machine would \
                         authenticate again. Only the issuer can assert that group, and it refuses {n} \
                         now. To remove it by hand: DELETE /v1/tenants/<tenant>/rbac/policies \
                         {{\"subject\": \"group:{iss}#node-{n}\", \"object\": \"node:{n}\", \
                         \"action\": \"node.manage\"}}"
                    ),
                );
                stopped = true;
            }
        }
    }

    // The steps fx does not run yet.
    for step in super::plan(ask).into_iter().skip_while(|s| s.label != from) {
        if step.label == "9" {
            lines.push(
                "9",
                Result::NotRun,
                format!(
                    "once {n} is wiped: fx issuer make-token {} <new node id> --out <path>; {n} is never reused",
                    ask.role.name()
                ),
            );
            continue;
        }
        if stopped {
            lines.push(
                &step.label,
                Result::NotRun,
                format!("{}: {}", step.what, step.request),
            );
            continue;
        }
        stopped = true;
        let how = if step.label == "4" {
            "fx does this step only with --control-plane; do it by hand, then the steps after it in order"
        } else {
            "fx does not run this step yet; do it by hand, then the steps after it in order"
        };
        lines.push(
            &step.label,
            Result::Stopped,
            format!("{how}: {}: {}", step.what, step.request),
        );
    }
    lines.end(2)
}

/// The report as text.
pub(crate) fn text(ask: &Ask, report: &Report) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Replacing {} ({}), because: {}",
        escape(ask.node.as_bytes()),
        ask.role.name(),
        escape(ask.reason.as_bytes())
    );
    for line in &report.lines {
        let _ = writeln!(
            out,
            "  {:>5}  {:<12} {}",
            line.label,
            line.result.name(),
            escape(line.said.as_bytes())
        );
    }
    out
}

/// The report as JSON.
pub(crate) fn json(ask: &Ask, report: &Report) -> String {
    let steps: Vec<serde_json::Value> = report
        .lines
        .iter()
        .map(|l| {
            serde_json::json!({
                "label": l.label,
                "result": l.result.name(),
                "said": l.said,
            })
        })
        .collect();
    let value = serde_json::json!({
        "node": ask.node,
        "role": ask.role.name(),
        "reason": ask.reason,
        "preview": false,
        "steps": steps,
        "exit": report.exit,
    });
    let mut out = crate::render::escaped(value).to_string();
    out.push('\n');
    out
}

#[cfg(test)]
mod tests;
