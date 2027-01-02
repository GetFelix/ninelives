//! `fx grant`, `fx grant list` and `fx revoke`: who may ask admission for
//! what (admission.md, "Requests"; volumes-and-networks.md, "Who may do
//! what"; sign-in.md, choice 5).
//!
//! Admission decides a typed request, such as `ninelives:vm/create@1` for the
//! VM `web-1`, only if the person who published it holds the type's grant,
//! `vm.create`, on its key, in admission's copy of the tenant's Felix rules.
//! Felix knows only its own actions, so felixd writes such a grant as one of
//! them on a name no stream has: `stream.publish` on
//! `stream:<tenant>/<namespace>.sys/ask.<grant>=<key>`, where the key part is
//! a pattern (felixd-core, `admission::typed::grant_object` and `ask_object`;
//! felixd docs/records.md). One admission, in `system`, decides for the
//! whole cluster (decision 0036), and its copy of the rules is `system`'s, so
//! every grant is on `system.sys`.
//!
//! fx writes and removes exactly those rules at the control plane, as an
//! operator, and nothing else: no role, no assignment, no other action.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::controlplane::{CpConn, Grouping, Policy, Rbac};
use crate::render::escape;

/// The namespace whose admission decides every request (decision 0036).
pub(crate) const ADMISSION_NAMESPACE: &str = "system";

/// The Felix action a grant is written as.
const ASK: &str = "stream.publish";

/// One grant admission's rules ask for, and what its key names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Action {
    pub(crate) name: &'static str,
    /// What one key names, and many.
    one: &'static str,
    many: &'static str,
    /// The key starts with a namespace, which this ends: `<namespace>_<name>`
    /// of an image, `<namespace>_<id>` of a program.
    after: Option<char>,
}

const fn action(name: &'static str, one: &'static str, many: &'static str) -> Action {
    Action {
        name,
        one,
        many,
        after: None,
    }
}

const fn in_namespace(
    name: &'static str,
    one: &'static str,
    many: &'static str,
    after: char,
) -> Action {
    Action {
        name,
        one,
        many,
        after: Some(after),
    }
}

/// Every grant admission's rules ask for: each type's own grant on its key
/// and the grants on what a body names (system/admission, `TYPES` and each
/// rule's `also`; admission.md, "Requests"), and `workload.run` on a
/// program (0036). `app.step` isn't here: the program `apps` holds it, and no
/// person does. A name not here is refused, since a rule for it would reach
/// nothing admission checks.
pub(crate) const ACTIONS: &[Action] = &[
    action("vm.create", "VM", "VMs"),
    action("vm.reconfigure", "VM", "VMs"),
    action("vm.start", "VM", "VMs"),
    action("vm.stop", "VM", "VMs"),
    action("vm.delete", "VM", "VMs"),
    action("vm.backup", "VM", "VMs"),
    action("vm.migrate", "VM", "VMs"),
    action("vm.snapshot", "VM", "VMs"),
    action("vm.import", "VM", "VMs"),
    action("volume.create", "volume", "volumes"),
    action("volume.grow", "volume", "volumes"),
    action("volume.delete", "volume", "volumes"),
    action("volume.attach", "volume", "volumes"),
    action("volume.force", "volume", "volumes"),
    action("volume.snapshot", "volume", "volumes"),
    action("volume.rollback", "volume", "volumes"),
    action("storage.add", "storage box", "storage boxes"),
    action("storage.remove", "storage box", "storage boxes"),
    action("storage.use", "storage box", "storage boxes"),
    action("credential.use", "credential", "credentials"),
    action("network.create", "network", "networks"),
    action("network.change", "network", "networks"),
    action("network.delete", "network", "networks"),
    action("network.attach", "network", "networks"),
    action("network.lan", "network", "networks"),
    action("network.vlan", "network", "networks"),
    in_namespace("image.read", "image", "images", '_'),
    in_namespace("image.upload", "image", "images", '_'),
    in_namespace("image.delete", "image", "images", '_'),
    action("node.reboot", "machine", "machines"),
    action("node.poweroff", "machine", "machines"),
    action("node.forget", "machine", "machines"),
    action("node.replace", "machine", "machines"),
    action("node.view", "machine", "machines"),
    action("credential.set", "credential", "credentials"),
    action("credential.delete", "credential", "credentials"),
    action("credential.cluster", "credential", "credentials"),
    action("machine.labels", "machine", "machines"),
    action("library.offer", "library entry", "library entries"),
    action("app.start", "app", "apps"),
    action("app.stop", "app", "apps"),
    action("app.update", "app", "apps"),
    action("app.copy", "app", "apps"),
    action("alert.set", "alert rule", "alert rules"),
    action("alert.delete", "alert rule", "alert rules"),
    action("quota.set", "quota", "quotas"),
    action("trust.set", "trust class", "trust classes"),
    action("web.open", "web address", "web addresses"),
    action("web.close", "web address", "web addresses"),
    in_namespace("workload.run", "program", "programs", '_'),
];

/// The longest pattern fx writes: a key is at most 128 bytes.
const MAX_PATTERN: usize = 128;

/// One grant: who, which, and on which names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    /// A person's principal, or `role:<name>`.
    pub(crate) who: String,
    pub(crate) action: Action,
    /// A `keyMatch2` pattern over keys, as admission matches it.
    pub(crate) pattern: String,
}

/// What was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    Grant(Line),
    Revoke(Line),
    /// Every grant, or those that reach one principal or role.
    List(Option<String>),
}

/// `fx grant`, `fx grant list` or `fx revoke`, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Grants {
    pub(crate) ask: Ask,
    /// Change the rules, not only say what would change.
    pub(crate) yes: bool,
    pub(crate) json: bool,
    pub(crate) control_plane: CpConn,
}

/// Parses the words after `fx grant` (`revoke` false) or `fx revoke`.
pub(crate) fn parse(
    args: &[String],
    revoke: bool,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Grants, String> {
    let command = if revoke { "fx revoke" } else { "fx grant" };
    let mut words: Vec<&str> = Vec::new();
    let mut yes = false;
    let mut json = false;
    let mut given: Vec<(&str, String)> = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--yes" => yes = true,
            "--json" => json = true,
            flag if flag.starts_with('-') => {
                let Some((flag, _)) = crate::controlplane::SETTINGS
                    .iter()
                    .find(|(f, _)| *f == flag)
                else {
                    return Err(format!(
                        "unknown flag {:?} for {command}",
                        escape(flag.as_bytes())
                    ));
                };
                let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
                if given.iter().any(|(f, _)| f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value.clone()));
            }
            word => words.push(word),
        }
    }
    let usage = || {
        if revoke {
            "give fx revoke <principal|role:name> <grant> <name-pattern>".to_owned()
        } else {
            "give fx grant <principal|role:name> <grant> <name-pattern>, or fx grant list \
             [<principal|role:name>]"
                .to_owned()
        }
    };
    let ask = match (revoke, words.as_slice()) {
        (false, ["list"]) => Ask::List(None),
        (false, ["list", who]) => Ask::List(Some(subject(who)?)),
        (_, [who, grant, pattern]) => {
            let line = line(who, grant, pattern)?;
            if revoke {
                Ask::Revoke(line)
            } else {
                Ask::Grant(line)
            }
        }
        _ => return Err(usage()),
    };
    if yes && matches!(ask, Ask::List(_)) {
        return Err("fx grant list changes nothing, so it takes no --yes".to_owned());
    }
    let control_plane = crate::controlplane::settings(&given, env)?.ok_or_else(|| {
        format!(
            "{command} needs the control plane settings: --control-plane (FX_CONTROL_PLANE), \
             --tenant, --token-file and --ca-file, and --cert-file and --key-file; fx cluster \
             token --audience controlplane prints an operator's"
        )
    })?;
    Ok(Grants {
        ask,
        yes,
        json,
        control_plane,
    })
}

/// One grant, checked.
pub(crate) fn line(who: &str, grant: &str, pattern: &str) -> Result<Line, String> {
    let who = subject(who)?;
    let action = action_named(grant)?;
    let pattern = name_pattern(action, pattern)?;
    if is_worker_role(&who)
        && action.name == "workload.run"
        && (pattern == ".*" || pattern.starts_with("system_"))
    {
        return Err(format!(
            "worker role {who} may not be granted {} on {pattern:?}: system programs run on core control machines only (#273)",
            action.name
        ));
    }
    Ok(Line {
        who,
        action,
        pattern,
    })
}

/// Whether `who` names a tenant worker or worker-driver role that must never
/// receive system-namespace execution grants (#273).
fn is_worker_role(who: &str) -> bool {
    who == "role:felixd.default.node"
        || who.starts_with("role:felixd.default.driver-")
        || who == "role:felixd.default.submitter"
}

/// Who a grant is for: a person's principal, as `fx login` prints it (the
/// hex SHA-256 of `iss|sub`, which Felix names a principal by), or a role.
/// An IdP group is refused: admission can't tell who is in one, and counts
/// no grant a group holds (sign-in.md, choice 5; felixd-core
/// `admission::typed`, `Grants::need`).
pub(crate) fn subject(who: &str) -> Result<String, String> {
    let principal = who.len() == 64
        && who
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if principal {
        return Ok(who.to_owned());
    }
    if let Some(name) = who.strip_prefix("role:")
        && (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
    {
        return Ok(who.to_owned());
    }
    if who.starts_with("group:") {
        return Err(format!(
            "{} is an identity provider's group, and admission counts no grant a group holds, \
             since it can't tell who is in one: grant it to each person's principal, or to a role \
             assigned to them (sign-in.md, choice 5)",
            escape(who.as_bytes())
        ));
    }
    Err(format!(
        "{:?} is not a person's principal, the 64 lowercase hex digits fx login prints, nor \
         role:<name>",
        escape(who.as_bytes())
    ))
}

/// The grant called `name`, if admission's rules ask for it.
/// System-only grants (`crate::cluster::policy::SYSTEM_ONLY_GRANTS`) are
/// refused unconditionally so tenants and workers can never be granted them.
pub(crate) fn action_named(name: &str) -> Result<Action, String> {
    if crate::cluster::policy::SYSTEM_ONLY_GRANTS.contains(&name) {
        return Err(format!(
            "{name:?} is a system-only grant reserved for control-plane principals and cannot be \
             granted to tenants or workers (#273)"
        ));
    }
    ACTIONS
        .iter()
        .find(|a| a.name == name)
        .copied()
        .ok_or_else(|| {
            let prefix = name.split('.').next().unwrap_or_default();
            let same: Vec<&str> = ACTIONS
                .iter()
                .filter(|a| a.name.split('.').next() == Some(prefix))
                .map(|a| a.name)
                .collect();
            let known = if same.is_empty() {
                ACTIONS.iter().map(|a| a.name).collect::<Vec<_>>()
            } else {
                same
            };
            format!(
                "admission asks for no grant {:?}: give one of {}",
                escape(name.as_bytes()),
                known.join(", ")
            )
        })
}

/// A name pattern admission reads as the person means it.
///
/// Admission matches a rule's object as Felix's `keyMatch2` does
/// (felixd-core `rules::object_matches`): `.` is any one character, `.*` any
/// run of them, `x*` any run of `x`, and the rest as written. So `web-.*` is
/// every name that begins `web-`, and `web-*` is `web` followed by dashes.
/// fx takes letters, digits, `-`, `_`, `.` and `*` only after a `.`, which
/// Felix's own regular expression reads the same way. A `/`, `:` or any
/// other syntax would be read differently by the two, or not reach a key.
pub(crate) fn name_pattern(action: Action, pattern: &str) -> Result<String, String> {
    let shown = escape(pattern.as_bytes());
    if pattern.is_empty() || pattern.len() > MAX_PATTERN {
        return Err(format!(
            "a name pattern is 1 to {MAX_PATTERN} characters, as a name is"
        ));
    }
    if let Some(bad) = pattern
        .bytes()
        .find(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.*".contains(b)))
    {
        return Err(format!(
            "{shown:?} holds {:?}: a name pattern is lowercase letters, digits, '-', '_', '.' \
             (any one character) and '.*' (any run of characters)",
            escape(&[bad])
        ));
    }
    let mut before = None;
    for b in pattern.bytes() {
        if b == b'*' && before != Some(b'.') {
            let meant = glob(pattern);
            return Err(format!(
                "{shown:?}: a '*' repeats the character before it, so admission would not read \
                 it as you may mean. '.*' is any run of characters: {meant:?}"
            ));
        }
        before = Some(b);
    }
    if let Some(after) = action.after
        && !pattern.contains(after)
        && !pattern.contains(".*")
    {
        return Err(format!(
            "{} is on <namespace>{after}<name>, such as default{after}web-.*, and {shown:?} has no \
             '{after}', so it would reach no {}",
            action.name, action.one
        ));
    }
    Ok(pattern.to_owned())
}

/// `pattern` with each `*` that doesn't follow a `.` made `.*`.
fn glob(pattern: &str) -> String {
    let mut meant = String::with_capacity(pattern.len().saturating_mul(2));
    let mut before = None;
    for c in pattern.chars() {
        if c == '*' && before != Some('.') && before != Some('*') {
            meant.push('.');
        }
        if !(c == '*' && before == Some('*')) {
            meant.push(c);
        }
        before = Some(c);
    }
    meant
}

/// The object a grant is written on, in `tenant`.
pub(crate) fn object(tenant: &str, action: Action, pattern: &str) -> String {
    format!(
        "stream:{tenant}/{ADMISSION_NAMESPACE}.sys/ask.{}={pattern}",
        action.name
    )
}

/// The Felix rule that holds `line` in `tenant`.
pub(crate) fn rule(tenant: &str, line: &Line) -> Policy {
    Policy {
        subject: line.who.clone(),
        object: object(tenant, line.action, &line.pattern),
        action: ASK.to_owned(),
    }
}

/// What a grant is on, in words: "every VM", "the VM web-1", "each VM
/// whose name matches web-.*".
pub(crate) fn reach(action: Action, pattern: &str) -> String {
    if pattern == ".*" {
        format!("every {}", action.one)
    } else if !pattern.contains(['.', '*']) {
        format!("the {} {pattern}", action.one)
    } else {
        format!(
            "{} whose name matches {pattern} ('.' is any one character)",
            action.many
        )
    }
}

/// A rule of the tenant read as a grant: `None` for any other rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub(crate) subject: String,
    /// The grant's name, as written, and its pattern.
    pub(crate) grant: String,
    pub(crate) pattern: String,
    /// Whether admission reads it as fx would write it: a grant it asks
    /// for, a pattern fx takes, a subject that isn't a group.
    pub(crate) counted: bool,
}

/// `rule` as a grant, if it is written on an `ask.` name of `system.sys`.
pub(crate) fn held(tenant: &str, rule: &Policy) -> Option<Held> {
    if rule.action != ASK {
        return None;
    }
    let prefix = format!("stream:{tenant}/{ADMISSION_NAMESPACE}.sys/ask.");
    let (grant, pattern) = rule.object.strip_prefix(&prefix)?.split_once('=')?;
    let counted = !rule.subject.starts_with("group:")
        && action_named(grant)
            .and_then(|a| name_pattern(a, pattern))
            .is_ok();
    Some(Held {
        subject: rule.subject.clone(),
        grant: grant.to_owned(),
        pattern: pattern.to_owned(),
        counted,
    })
}

/// The roles `subject` holds, through assignments, as admission follows
/// them (felixd-core `rules::Index::objects`): the subject's own, theirs,
/// and so on.
pub(crate) fn roles_of(groupings: &[Grouping], subject: &str) -> Vec<String> {
    let mut seen: Vec<String> = vec![subject.to_owned()];
    let mut next: Vec<String> = vec![subject.to_owned()];
    while let Some(at) = next.pop() {
        for g in groupings.iter().filter(|g| g.user == at) {
            if !seen.contains(&g.role) {
                seen.push(g.role.clone());
                next.push(g.role.clone());
            }
        }
    }
    seen.retain(|s| s != subject);
    seen
}

/// Whoever reaches `subject` through role assignments, as Felix counts
/// them when a rule of `subject` is removed: each of them is revoked
/// (felix-controlplane-service `auth::revocation::reached_by`).
pub(crate) fn reached_by(groupings: &[Grouping], subject: &str) -> BTreeSet<String> {
    let mut reached = BTreeSet::from([subject.to_owned()]);
    let mut next = vec![subject.to_owned()];
    while let Some(at) = next.pop() {
        for g in groupings.iter().filter(|g| g.role == at) {
            if reached.insert(g.user.clone()) {
                next.push(g.user.clone());
            }
        }
    }
    reached
}

/// What would be done, with nothing sent.
pub(crate) fn preview(g: &Grants) -> String {
    let cp = &g.control_plane;
    let at = format!(
        "at the control plane {} in tenant {}",
        escape(cp.address.as_bytes()),
        escape(cp.tenant.as_bytes())
    );
    if g.json {
        let (would, line) = match &g.ask {
            Ask::Grant(line) => ("add", line),
            Ask::Revoke(line) => ("remove", line),
            Ask::List(_) => return String::new(),
        };
        let r = rule(&cp.tenant, line);
        let mut j = serde_json::json!({
            "done": "preview",
            "would": would,
            "rule": {"subject": r.subject, "object": r.object, "action": r.action},
            "who": line.who,
            "grant": line.action.name,
            "pattern": line.pattern,
        })
        .to_string();
        j.push('\n');
        return j;
    }
    let mut text = String::new();
    match &g.ask {
        Ask::Grant(line) => {
            let r = rule(&cp.tenant, line);
            let _ = writeln!(
                text,
                "fx grant would add {at} the rule {}, {}, {}: {} could then {} {}.",
                r.subject,
                escape(r.object.as_bytes()),
                r.action,
                line.who,
                line.action.name,
                reach(line.action, &line.pattern)
            );
        }
        Ask::Revoke(line) => {
            let r = rule(&cp.tenant, line);
            let _ = writeln!(
                text,
                "fx revoke would remove {at} the rule {}, {}, {}: {} could then no longer {} {} \
                 by it. Felix ends the sessions of {} and of whoever holds it through a role \
                 assignment, who sign in again; fx first reads the assignments, and refuses if \
                 an identity provider's group reaches it, since Felix would then end every \
                 session in the tenant, the machines' too.",
                r.subject,
                escape(r.object.as_bytes()),
                r.action,
                line.who,
                line.action.name,
                reach(line.action, &line.pattern),
                line.who
            );
        }
        Ask::List(_) => {}
    }
    text.push_str("Nothing was sent. Run it again with --yes to do it.\n");
    text
}

/// How a run ended, for the exit status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    /// Done, or shown.
    Done,
    /// Nothing to revoke: the rule isn't there.
    NotHeld,
}

/// Runs `g`, which has `--yes` or is a list, and says what is now held.
pub(crate) fn run(rbac: &mut dyn Rbac, g: &Grants) -> Result<(Ended, String), String> {
    let tenant = g.control_plane.tenant.as_str();
    match &g.ask {
        Ask::List(who) => {
            let rules = rbac.rules()?;
            let groupings = rbac.groupings()?;
            Ok((
                Ended::Done,
                list(tenant, &rules, &groupings, who.as_deref(), g.json),
            ))
        }
        Ask::Grant(line) => {
            let r = rule(tenant, line);
            let rules = rbac.rules()?;
            let already = rules.contains(&r);
            if !already {
                rbac.add(&r)?;
            }
            let mut rules = rules;
            if !already {
                rules.push(r.clone());
            }
            let groupings = rbac.groupings()?;
            Ok((
                Ended::Done,
                changed(
                    tenant,
                    &r,
                    line,
                    &rules,
                    &groupings,
                    Change::Granted { already },
                    g.json,
                ),
            ))
        }
        Ask::Revoke(line) => {
            let r = rule(tenant, line);
            let mut rules = rbac.rules()?;
            if !rules.contains(&r) {
                let text = changed(tenant, &r, line, &rules, &[], Change::NotHeld, g.json);
                return Ok((Ended::NotHeld, text));
            }
            let groupings = rbac.groupings()?;
            let reached = reached_by(&groupings, &line.who);
            if let Some(group) = reached.iter().find(|s| s.starts_with("group:")) {
                return Err(format!(
                    "{} is reached by the identity provider's group {}, so Felix would end every \
                     session in tenant {} when this rule goes, the machines' too, and every \
                     machine would sign in again. Nothing was sent. Remove the group's \
                     assignment first, or, to do it anyway, DELETE /v1/tenants/{}/rbac/policies \
                     with {}",
                    line.who,
                    escape(group.as_bytes()),
                    escape(tenant.as_bytes()),
                    escape(tenant.as_bytes()),
                    escape(
                        serde_json::json!({
                            "subject": r.subject,
                            "object": r.object,
                            "action": r.action,
                        })
                        .to_string()
                        .as_bytes()
                    )
                ));
            }
            rbac.remove(&r)?;
            rules.retain(|x| *x != r);
            Ok((
                Ended::Done,
                changed(
                    tenant,
                    &r,
                    line,
                    &rules,
                    &groupings,
                    Change::Revoked { ended: reached },
                    g.json,
                ),
            ))
        }
    }
}

/// What a grant or a revoke did.
enum Change {
    Granted { already: bool },
    Revoked { ended: BTreeSet<String> },
    NotHeld,
}

/// The patterns on which `subject` holds `grant`, by its own rules and its
/// roles', each with the role it comes through.
fn holds(
    tenant: &str,
    rules: &[Policy],
    groupings: &[Grouping],
    subject: &str,
    grant: &str,
) -> Vec<(String, Option<String>)> {
    let mut through: Vec<Option<String>> = vec![None];
    through.extend(roles_of(groupings, subject).into_iter().map(Some));
    let mut found = Vec::new();
    for via in through {
        let who = via.as_deref().unwrap_or(subject);
        for h in rules.iter().filter_map(|r| held(tenant, r)) {
            if h.subject == who && h.grant == grant && h.counted {
                found.push((h.pattern, via.clone()));
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Those assigned `role`, directly or through other roles.
fn members(groupings: &[Grouping], role: &str) -> Vec<String> {
    let mut all: Vec<String> = reached_by(groupings, role)
        .into_iter()
        .filter(|s| s != role)
        .collect();
    all.sort();
    all
}

fn changed(
    tenant: &str,
    r: &Policy,
    line: &Line,
    rules: &[Policy],
    groupings: &[Grouping],
    change: Change,
    json: bool,
) -> String {
    let now = holds(tenant, rules, groupings, &line.who, line.action.name);
    let holders = if line.who.starts_with("role:") {
        Some(members(groupings, &line.who))
    } else {
        None
    };
    if json {
        let (done, ended) = match &change {
            Change::Granted { already: true } => ("already", None),
            Change::Granted { already: false } => ("granted", None),
            Change::Revoked { ended } => ("revoked", Some(ended)),
            Change::NotHeld => ("not_held", None),
        };
        let mut j = serde_json::json!({
            "done": done,
            "rule": {"subject": r.subject, "object": r.object, "action": r.action},
            "who": line.who,
            "grant": line.action.name,
            "pattern": line.pattern,
            "holds": now
                .iter()
                .map(|(p, via)| serde_json::json!({"pattern": p, "through": via}))
                .collect::<Vec<_>>(),
        });
        if let Some(map) = j.as_object_mut() {
            if let Some(ended) = ended {
                map.insert("sessions_ended".to_owned(), serde_json::json!(ended));
            }
            if let Some(holders) = &holders {
                map.insert("held_by".to_owned(), serde_json::json!(holders));
            }
        }
        let mut text = j.to_string();
        text.push('\n');
        return text;
    }
    let mut text = String::new();
    let rule_line = format!(
        "{}, {}, {}",
        r.subject,
        escape(r.object.as_bytes()),
        r.action
    );
    let what = format!("{} {}", line.action.name, reach(line.action, &line.pattern));
    match &change {
        Change::Granted { already: false } => {
            let _ = writeln!(
                text,
                "granted: {} may {what}. Admission reads it once felixd copies the tenant's \
                 rules to it, within seconds.\nrule: {rule_line}",
                line.who
            );
        }
        Change::Granted { already: true } => {
            let _ = writeln!(
                text,
                "already held: {} may {what}; nothing was sent.\nrule: {rule_line}",
                line.who
            );
        }
        Change::Revoked { ended } => {
            let _ = writeln!(
                text,
                "revoked: {} no longer holds {what} by this rule.\nremoved: {rule_line}\nFelix \
                 ended the sessions of {}: they sign in again.",
                line.who,
                ended
                    .iter()
                    .map(|s| escape(s.as_bytes()))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        Change::NotHeld => {
            let _ = writeln!(
                text,
                "{} holds no rule {rule_line}; nothing was sent. fx grant list {} shows what it \
                 holds.",
                line.who, line.who
            );
        }
    }
    if !matches!(change, Change::NotHeld) {
        if now.is_empty() {
            let _ = writeln!(
                text,
                "{} now holds {} on nothing.",
                line.who, line.action.name
            );
        } else {
            let shown: Vec<String> = now
                .iter()
                .map(|(p, via)| match via {
                    Some(role) => format!("{p} (through {})", escape(role.as_bytes())),
                    None => p.clone(),
                })
                .collect();
            let _ = writeln!(
                text,
                "{} now holds {} on: {}",
                line.who,
                line.action.name,
                shown.join(", ")
            );
        }
    }
    if let Some(holders) = holders {
        text.push_str(&held_by(&line.who, &holders));
    }
    text
}

/// Who holds `role`, in words, and which of them admission doesn't count.
fn held_by(role: &str, holders: &[String]) -> String {
    if holders.is_empty() {
        return format!("Nobody is assigned {role} yet.\n");
    }
    let shown: Vec<String> = holders
        .iter()
        .map(|h| {
            if h.starts_with("group:") {
                format!(
                    "{} (a group: admission doesn't count it)",
                    escape(h.as_bytes())
                )
            } else {
                escape(h.as_bytes())
            }
        })
        .collect();
    format!("{role} is assigned to: {}\n", shown.join(", "))
}

/// `fx grant list`: every grant, or those that reach `who`.
fn list(
    tenant: &str,
    rules: &[Policy],
    groupings: &[Grouping],
    who: Option<&str>,
    json: bool,
) -> String {
    let mut rows: Vec<(Held, Option<String>)> = Vec::new();
    let all: Vec<Held> = rules.iter().filter_map(|r| held(tenant, r)).collect();
    match who {
        None => rows.extend(all.into_iter().map(|h| (h, None))),
        Some(who) => {
            let mut through: Vec<Option<String>> = vec![None];
            through.extend(roles_of(groupings, who).into_iter().map(Some));
            for via in through {
                let subject = via.as_deref().unwrap_or(who);
                for h in all.iter().filter(|h| h.subject == subject) {
                    rows.push((h.clone(), via.clone()));
                }
            }
        }
    }
    rows.sort_by(|(a, va), (b, vb)| {
        (&a.subject, &a.grant, &a.pattern, va).cmp(&(&b.subject, &b.grant, &b.pattern, vb))
    });
    rows.dedup();
    let holders = who
        .filter(|w| w.starts_with("role:"))
        .map(|role| members(groupings, role));
    if json {
        let mut j = serde_json::json!({
            "tenant": tenant,
            "grants": rows
                .iter()
                .map(|(h, via)| serde_json::json!({
                    "subject": h.subject,
                    "grant": h.grant,
                    "pattern": h.pattern,
                    "through": via,
                    "counted": h.counted,
                }))
                .collect::<Vec<_>>(),
        });
        if let (Some(map), Some(holders)) = (j.as_object_mut(), &holders) {
            map.insert("held_by".to_owned(), serde_json::json!(holders));
        }
        let mut text = j.to_string();
        text.push('\n');
        return text;
    }
    let mut text = String::new();
    if rows.is_empty() {
        match who {
            Some(w) => {
                let _ = writeln!(
                    text,
                    "{} holds no grant admission reads.",
                    escape(w.as_bytes())
                );
            }
            None => text.push_str("Nobody holds a grant admission reads.\n"),
        }
    }
    for (h, via) in &rows {
        let subject = escape(h.subject.as_bytes());
        let grant = escape(h.grant.as_bytes());
        let pattern = escape(h.pattern.as_bytes());
        let mut row = match action_named(&h.grant) {
            Ok(a) if h.counted => {
                format!("{subject} may {grant} {}", reach(a, &h.pattern))
            }
            _ if h.subject.starts_with("group:") => format!(
                "{subject} holds {grant} on {pattern}, which admission doesn't count: it is a group's"
            ),
            _ => format!(
                "{subject} holds {grant} on {pattern}, which admission doesn't read as fx writes \
                 a grant"
            ),
        };
        if let Some(role) = via {
            let _ = write!(row, " (through {})", escape(role.as_bytes()));
        }
        let _ = writeln!(text, "{row}");
    }
    if let (Some(role), Some(holders)) = (who, holders) {
        text.push_str(&held_by(role, &holders));
    }
    text
}

#[cfg(test)]
mod tests;
