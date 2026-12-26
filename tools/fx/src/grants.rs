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
//! `vm.console` is the one grant admission doesn't decide: opening a VM's
//! console is Felix's own `stream.publish` on the VM's console `in` streams
//! and `stream.subscribe` on its `out` streams, one of each for every machine
//! the VM may be on, with `cache.read` on vm-placement's record of the VM,
//! which says which machine it is on. Felix's brokers check all three with
//! no admission between (vm-console.md, "Where it runs, and as whom"). fx
//! writes that grant as those three rules together and removes them
//! together.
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
    /// of an image, `<namespace>.<id>` of a program.
    after: Option<char>,
    pub(crate) written: Written,
}

/// How a grant is written in the tenant's Felix rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Written {
    /// One rule admission reads: `stream.publish` on an `ask.` name.
    Ask,
    /// Three rules Felix's brokers read: on a VM's console streams and on
    /// vm-placement's record of it.
    Console,
}

const fn action(name: &'static str, one: &'static str, many: &'static str) -> Action {
    Action {
        name,
        one,
        many,
        after: None,
        written: Written::Ask,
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
        written: Written::Ask,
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
    action("volume.create", "volume", "volumes"),
    action("volume.grow", "volume", "volumes"),
    action("volume.delete", "volume", "volumes"),
    action("volume.attach", "volume", "volumes"),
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
    action("node.view", "machine", "machines"),
    action("library.offer", "library entry", "library entries"),
    action("app.start", "app", "apps"),
    action("app.stop", "app", "apps"),
    action("app.update", "app", "apps"),
    action("alert.set", "alert rule", "alert rules"),
    action("alert.delete", "alert rule", "alert rules"),
    in_namespace("workload.run", "program", "programs", '.'),
];

/// `vm.console`: publish on a VM's console `in` streams, subscribe on its
/// `out` streams and read vm-placement's record of it, all three or none
/// (vm-console.md). Not in [`ACTIONS`]: admission asks for no
/// `ask.vm.console` rule, and one would grant nothing.
pub(crate) const CONSOLE: Action = Action {
    name: "vm.console",
    one: "VM",
    many: "VMs",
    after: None,
    written: Written::Console,
};

/// The names a `vm.console` grant is written on, and nowhere else in fx's
/// grants. They are docs/components/vm-console.md's, as the branch
/// `console/per-machine` has it ("The session streams" and "Where it runs,
/// and as whom"), which names each console stream by its machine and puts
/// them in a namespace of their own, and nl-vm-console's `session::
/// in_stream`, `out_stream` and `NAMESPACE` there:
///
/// - `plg.vm.console.<host>.<vm>.in` in `system-consoles`, which a person
///   publishes on to open and type into a console;
/// - `plg.vm.console.<host>.<vm>.out` there, which they subscribe to for
///   what it shows;
/// - the key `vm-placement/out/vm/<vm>` of the cache `views` in `system`,
///   vm-placement's record of the VM, from which `fx vm console` takes
///   `<host>` (fx's `console::machine`).
///
/// Neither a machine's name nor a VM's has a dot (a VM's is lowercase
/// letters, digits and `-`, nl-vm-console's `wire::vm_ok`). A person's grant
/// holds for the VM on whichever machine it is, so the machine part is `*`.
///
/// Felix's brokers match a stream rule's object with felix-authz's
/// `wildcard_match`, not `keyMatch2`: `*` is any run of bytes and every
/// other byte, `.` included, is itself. They match a cache rule's key part
/// as the whole key, or as a literal start before one `*` at its end
/// (felix-authz `allows_cache_keys`). So the rules name the streams with a
/// literal prefix and suffix around the machine's `*` and the VM part, and
/// the record by its whole key or a start of it, and the VM part is the
/// VM's name or the start of one followed by `*` ([`name_pattern`]).
pub(crate) mod console {
    /// The namespace the streams are in, which holds nothing else.
    pub(crate) const NAMESPACE: &str = "system-consoles";
    /// What every console stream's name begins with, and the machine part
    /// of a person's grant: any machine.
    pub(crate) const PREFIX: &str = "plg.vm.console.";
    pub(crate) const ANY_MACHINE: &str = "*.";
    /// The stream a person publishes on: `open`, `data`, `alive`, `close`.
    pub(crate) const IN: &str = ".in";
    pub(crate) const IN_ACTION: &str = "stream.publish";
    /// The stream a person reads: `opened`, `data`, `closed`.
    pub(crate) const OUT: &str = ".out";
    pub(crate) const OUT_ACTION: &str = "stream.subscribe";
    /// Where vm-placement's record of a VM is: the namespace the
    /// controller runs in (0019), felixd's views cache, and the key before
    /// the VM's name (felixd-core `views::entry_key("vm-placement", "out",
    /// "vm/<vm>")`).
    pub(crate) const PLACEMENT_NAMESPACE: &str = "system";
    pub(crate) const PLACEMENT_CACHE: &str = "views";
    pub(crate) const PLACEMENT_KEY: &str = "vm-placement/out/vm/";
    pub(crate) const PLACEMENT_ACTION: &str = "cache.read";
}

/// One of `vm.console`'s three rules, in the order fx writes and removes
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Part {
    /// Publish on the VM's `in` streams.
    In,
    /// Subscribe on its `out` streams.
    Out,
    /// Read vm-placement's record of it.
    Placement,
}

impl Part {
    pub(crate) const ALL: [Part; 3] = [Part::In, Part::Out, Part::Placement];

    /// Its name in `fx grant list` and in JSON.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Part::In => "in",
            Part::Out => "out",
            Part::Placement => "placement",
        }
    }

    fn action(self) -> &'static str {
        match self {
            Part::In => console::IN_ACTION,
            Part::Out => console::OUT_ACTION,
            Part::Placement => console::PLACEMENT_ACTION,
        }
    }

    /// What the rule's object starts with in `tenant`, before the VM part,
    /// and what it ends with after it.
    fn around(self, tenant: &str) -> (String, &'static str) {
        let stream = |end| {
            (
                format!(
                    "stream:{tenant}/{}/{}{}",
                    console::NAMESPACE,
                    console::PREFIX,
                    console::ANY_MACHINE
                ),
                end,
            )
        };
        match self {
            Part::In => stream(console::IN),
            Part::Out => stream(console::OUT),
            Part::Placement => (
                format!(
                    "cache:{tenant}/{}/{}/{}",
                    console::PLACEMENT_NAMESPACE,
                    console::PLACEMENT_CACHE,
                    console::PLACEMENT_KEY
                ),
                "",
            ),
        }
    }

    /// The rule for `who` on the VM part `glob`, in `tenant`.
    fn rule(self, tenant: &str, who: &str, glob: &str) -> Policy {
        let (start, end) = self.around(tenant);
        Policy {
            subject: who.to_owned(),
            object: format!("{start}{glob}{end}"),
            action: self.action().to_owned(),
        }
    }

    /// `rule` as this part of a `vm.console` grant: its VM part, if it is
    /// one. The proxy's own rights (subscribe on `in`, publish on `out`,
    /// each on its machine's streams by name) and every other rule are
    /// none.
    fn of(self, tenant: &str, rule: &Policy) -> Option<String> {
        if rule.action != self.action() {
            return None;
        }
        let (start, end) = self.around(tenant);
        let vm = rule.object.strip_prefix(&start)?.strip_suffix(end)?;
        (!vm.is_empty()).then(|| vm.to_owned())
    }
}

/// The longest pattern fx writes: a key is at most 128 bytes.
const MAX_PATTERN: usize = 128;

/// One grant: who, which, and on which names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    /// A person's principal, or `role:<name>`.
    pub(crate) who: String,
    pub(crate) action: Action,
    /// A pattern over keys as fx takes it: `keyMatch2`, as admission
    /// matches it. `vm.console` writes it as Felix's brokers match it
    /// ([`to_glob`]).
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
    let action = action_named(grant)?;
    if action.written == Written::Console && who.starts_with("group:") {
        // Felix's brokers would count it, but taking it back would end
        // every session in the tenant (`run`, revoke), so fx writes none.
        return Err(format!(
            "{} is an identity provider's group: fx grants vm.console to a person's principal \
             or a role, since removing a group's rule makes Felix end every session in the \
             tenant, the machines' too",
            escape(who.as_bytes())
        ));
    }
    let who = subject(who)?;
    let pattern = name_pattern(action, pattern)?;
    Ok(Line {
        who,
        action,
        pattern,
    })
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
pub(crate) fn action_named(name: &str) -> Result<Action, String> {
    let every = || ACTIONS.iter().chain(std::iter::once(&CONSOLE));
    every().find(|a| a.name == name).copied().ok_or_else(|| {
        let prefix = name.split('.').next().unwrap_or_default();
        let same: Vec<&str> = every()
            .filter(|a| a.name.split('.').next() == Some(prefix))
            .map(|a| a.name)
            .collect();
        let known = if same.is_empty() {
            every().map(|a| a.name).collect::<Vec<_>>()
        } else {
            same
        };
        format!(
            "there is no grant {:?}: give one of {}",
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
///
/// `vm.console` takes a VM's whole name, or the start of one followed by
/// `.*` (`.*` alone is every VM), and nothing else, since Felix reads its
/// third rule's key that way alone ([`console`]): a pattern with `.*`
/// elsewhere, or a `.` outside it, would reach other VMs' records than the
/// streams it reaches, or none. A `_`, which no VM's name holds, and a start
/// longer than a VM's name are refused too, since they reach no VM.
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
    if action.written == Written::Console {
        let start = pattern.strip_suffix(".*").unwrap_or(pattern);
        if start.contains('_') {
            return Err(format!(
                "{shown:?} holds '_', which no VM's name holds, so it would reach no VM's console"
            ));
        }
        if start.contains(['.', '*']) {
            return Err(format!(
                "{shown:?}: vm.console takes a VM's whole name, or the start of one followed by \
                 '.*', such as web-.*, or '.*' for every VM. Felix reads vm-placement's record of \
                 a VM, which says which machine its console is on, by its whole key or the start \
                 of one, and its brokers read any other '.' as a dot, which no VM's name holds"
            ));
        }
        if start.len() > MAX_VM {
            return Err(format!(
                "{shown:?} is longer than a VM's name, which is 1 to {MAX_VM} characters, so it \
                 would reach no VM's console"
            ));
        }
    }
    Ok(pattern.to_owned())
}

/// The longest VM name (nl-vm-console's `wire::vm_ok`).
const MAX_VM: usize = 64;

/// A `vm.console` pattern, which [`name_pattern`] took, as Felix matches
/// it: its `.*`, which can only be at its end, a `*`, and the rest as
/// written.
fn to_glob(pattern: &str) -> String {
    match pattern.strip_suffix(".*") {
        Some(start) => format!("{start}*"),
        None => pattern.to_owned(),
    }
}

/// The `vm.console` pattern fx would write as `glob`, if any: `None` for a
/// rule fx doesn't write, such as one by hand with a `.` or a `*` that isn't
/// last.
fn from_glob(glob: &str) -> Option<String> {
    let pattern = match glob.strip_suffix('*') {
        Some(start) => format!("{start}.*"),
        None => glob.to_owned(),
    };
    let pattern = name_pattern(CONSOLE, &pattern).ok()?;
    (to_glob(&pattern) == glob).then_some(pattern)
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

/// The Felix rules that hold `line` in `tenant`: one for a grant admission
/// reads, and for `vm.console` the `in` rule, the `out` rule and the
/// placement rule ([`Part`]).
pub(crate) fn rules(tenant: &str, line: &Line) -> Vec<Policy> {
    match line.action.written {
        Written::Ask => vec![Policy {
            subject: line.who.clone(),
            object: format!(
                "stream:{tenant}/{ADMISSION_NAMESPACE}.sys/ask.{}={}",
                line.action.name, line.pattern
            ),
            action: ASK.to_owned(),
        }],
        Written::Console => {
            let glob = to_glob(&line.pattern);
            Part::ALL
                .iter()
                .map(|part| part.rule(tenant, &line.who, &glob))
                .collect()
        }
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

/// A grant read from the tenant's rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub(crate) subject: String,
    /// The grant's name, as written, and its pattern: for `vm.console`, as
    /// fx takes it if fx would write those rules, or else the VM part as
    /// written.
    pub(crate) grant: String,
    pub(crate) pattern: String,
    /// Whether it is read as fx would write it: for a grant admission
    /// reads, a grant it asks for, a pattern fx takes and a subject that
    /// isn't a group; for `vm.console`, rules fx would write (Felix's
    /// brokers count a group's).
    pub(crate) counted: bool,
    /// The rules of a `vm.console` grant that aren't there, in [`Part`]'s
    /// order: none when it is whole, and always none for any other grant.
    pub(crate) missing: Vec<Part>,
}

/// `rule` as a grant admission reads, if it is written on an `ask.` name of
/// `system.sys`.
fn held_ask(tenant: &str, rule: &Policy) -> Option<Held> {
    if rule.action != ASK {
        return None;
    }
    let prefix = format!("stream:{tenant}/{ADMISSION_NAMESPACE}.sys/ask.");
    let (grant, pattern) = rule.object.strip_prefix(&prefix)?.split_once('=')?;
    let counted = !rule.subject.starts_with("group:")
        && action_named(grant)
            .ok()
            .filter(|a| a.written == Written::Ask)
            .is_some_and(|a| name_pattern(a, pattern).is_ok());
    Some(Held {
        subject: rule.subject.clone(),
        grant: grant.to_owned(),
        pattern: pattern.to_owned(),
        counted,
        missing: Vec::new(),
    })
}

/// Every grant in `rules`: one per rule admission reads, and one per
/// subject and VM part for `vm.console`, whole or in part.
pub(crate) fn held_all(tenant: &str, rules: &[Policy]) -> Vec<Held> {
    let mut all: Vec<Held> = rules.iter().filter_map(|r| held_ask(tenant, r)).collect();
    let mut parts: std::collections::BTreeMap<(String, String), BTreeSet<Part>> =
        std::collections::BTreeMap::new();
    for r in rules {
        for part in Part::ALL {
            if let Some(vm) = part.of(tenant, r) {
                parts
                    .entry((r.subject.clone(), vm))
                    .or_default()
                    .insert(part);
            }
        }
    }
    for ((subject, glob), there) in parts {
        let (pattern, counted) = match from_glob(&glob) {
            Some(pattern) => (pattern, true),
            None => (glob, false),
        };
        all.push(Held {
            subject,
            grant: CONSOLE.name.to_owned(),
            pattern,
            counted,
            missing: Part::ALL
                .into_iter()
                .filter(|p| !there.contains(p))
                .collect(),
        });
    }
    all
}

/// The parts' names, for JSON.
fn part_names(parts: &[Part]) -> Vec<&'static str> {
    parts.iter().map(|p| p.name()).collect()
}

/// What a `vm.console` grant that lacks `missing` lets its holder do, and
/// not, for a list: "" when it is whole.
fn in_part(missing: &[Part]) -> String {
    let has = |p| !missing.contains(&p);
    let what = match (has(Part::In), has(Part::Out), has(Part::Placement)) {
        (true, true, true) => return String::new(),
        (true, false, _) => "it may open and type into those consoles and can't read them",
        (false, true, _) => {
            "it reads what every session of those consoles shows and can't open one"
        }
        (false, false, _) => {
            "it reads which machine those VMs are on and who asked for them, and nothing of their \
             consoles"
        }
        (true, true, false) => "fx vm console can't find which machine those VMs are on",
    };
    format!(
        ", but without its {} rule{}: {what} (fx grant adds what is missing; fx revoke removes \
         what is there)",
        missing
            .iter()
            .map(|p| p.name())
            .collect::<Vec<_>>()
            .join(" and "),
        if missing.len() > 1 { "s" } else { "" }
    )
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

/// A rule as fx shows it: subject, object, action.
fn rule_text(r: &Policy) -> String {
    format!(
        "{}, {}, {}",
        escape(r.subject.as_bytes()),
        escape(r.object.as_bytes()),
        r.action
    )
}

fn rule_json(r: &Policy) -> serde_json::Value {
    serde_json::json!({"subject": r.subject, "object": r.object, "action": r.action})
}

/// "the rule A", or "the rules A, B and C".
fn the_rules(rules: &[Policy]) -> String {
    match rules {
        [one] => format!("the rule {}", rule_text(one)),
        [many @ .., last] => format!(
            "the rules {} and {}",
            many.iter().map(rule_text).collect::<Vec<_>>().join(", "),
            rule_text(last)
        ),
        [] => "no rule".to_owned(),
    }
}

/// What `vm.console`'s three rules are, for a preview.
const CONSOLE_RULES: &str = "vm.console is all three rules, which Felix checks with no admission \
                             between: publish on the VM's console in streams, on any machine, \
                             opens a session and types into it; subscribe on its out streams \
                             reads what every session of it shows; and reading vm-placement's \
                             record of the VM says which machine it is on (vm-console.md).";

/// What would be done, with nothing sent.
pub(crate) fn preview(g: &Grants) -> String {
    let cp = &g.control_plane;
    let at = format!(
        "at the control plane {} in tenant {}",
        escape(cp.address.as_bytes()),
        escape(cp.tenant.as_bytes())
    );
    let (would, line) = match &g.ask {
        Ask::Grant(line) => ("add", line),
        Ask::Revoke(line) => ("remove", line),
        Ask::List(_) => return String::new(),
    };
    let rs = rules(&cp.tenant, line);
    if g.json {
        let mut j = serde_json::json!({
            "done": "preview",
            "would": would,
            "rules": rs.iter().map(rule_json).collect::<Vec<_>>(),
            "who": line.who,
            "grant": line.action.name,
            "pattern": line.pattern,
        })
        .to_string();
        j.push('\n');
        return j;
    }
    let mut text = String::new();
    let what = format!("{} {}", line.action.name, reach(line.action, &line.pattern));
    if matches!(g.ask, Ask::Grant(_)) {
        let _ = writeln!(
            text,
            "fx grant would add {at} {}, those not there already: {} could then {what}.",
            the_rules(&rs),
            line.who
        );
    } else {
        let _ = writeln!(
            text,
            "fx revoke would remove {at} {}, those there: {} could then no longer {what} by \
             them. Felix ends the sessions of {} and of whoever holds it through a role \
             assignment, who sign in again; fx first reads the assignments, and refuses if an \
             identity provider's group reaches it, since Felix would then end every session in \
             the tenant, the machines' too.",
            the_rules(&rs),
            line.who,
            line.who
        );
    }
    if line.action.written == Written::Console {
        let _ = writeln!(text, "{CONSOLE_RULES}");
    }
    text.push_str("Nothing was sent. Run it again with --yes to do it.\n");
    text
}

/// How a run ended, for the exit status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    /// Done, or shown.
    Done,
    /// Nothing to revoke: none of the grant's rules is there.
    NotHeld,
}

/// A write that failed after others of the same grant went through.
fn partly(error: String, verb: &str, done: &[Policy], again: &str) -> String {
    if done.is_empty() {
        return error;
    }
    format!(
        "{error}. fx had already {verb} {}, so the grant is partly there: run {again} again to \
         finish",
        the_rules(done)
    )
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
            let want = rules(tenant, line);
            let mut have = rbac.rules()?;
            let mut added: Vec<Policy> = Vec::new();
            for r in want.iter().filter(|r| !have.contains(r)) {
                rbac.add(r)
                    .map_err(|e| partly(e, "added", &added, "the same fx grant"))?;
                added.push(r.clone());
            }
            have.extend(added.iter().cloned());
            let groupings = rbac.groupings()?;
            Ok((
                Ended::Done,
                changed(
                    tenant,
                    &want,
                    line,
                    &have,
                    &groupings,
                    Change::Granted { added },
                    g.json,
                ),
            ))
        }
        Ask::Revoke(line) => {
            let want = rules(tenant, line);
            let mut have = rbac.rules()?;
            let there: Vec<Policy> = want.iter().filter(|r| have.contains(r)).cloned().collect();
            if there.is_empty() {
                let text = changed(tenant, &want, line, &have, &[], Change::NotHeld, g.json);
                return Ok((Ended::NotHeld, text));
            }
            let groupings = rbac.groupings()?;
            let reached = reached_by(&groupings, &line.who);
            if let Some(group) = reached.iter().find(|s| s.starts_with("group:")) {
                let calls: Vec<String> = there
                    .iter()
                    .map(|r| escape(rule_json(r).to_string().as_bytes()))
                    .collect();
                return Err(format!(
                    "{} is reached by the identity provider's group {}, so Felix would end every \
                     session in tenant {} when this grant goes, the machines' too, and every \
                     machine would sign in again. Nothing was sent. Remove the group's \
                     assignment first, or, to do it anyway, DELETE /v1/tenants/{}/rbac/policies \
                     with {}",
                    line.who,
                    escape(group.as_bytes()),
                    escape(tenant.as_bytes()),
                    escape(tenant.as_bytes()),
                    calls.join(", then with ")
                ));
            }
            let mut removed: Vec<Policy> = Vec::new();
            for r in &there {
                rbac.remove(r)
                    .map_err(|e| partly(e, "removed", &removed, "the same fx revoke"))?;
                removed.push(r.clone());
            }
            have.retain(|x| !removed.contains(x));
            Ok((
                Ended::Done,
                changed(
                    tenant,
                    &want,
                    line,
                    &have,
                    &groupings,
                    Change::Revoked {
                        ended: reached,
                        removed,
                    },
                    g.json,
                ),
            ))
        }
    }
}

/// What a grant or a revoke did.
enum Change {
    /// The rules added; none if all were there.
    Granted {
        added: Vec<Policy>,
    },
    Revoked {
        ended: BTreeSet<String>,
        removed: Vec<Policy>,
    },
    NotHeld,
}

/// The patterns on which `subject` holds `grant`, by its own rules and its
/// roles', each with how much of it is there and the role it comes through.
fn holds(
    tenant: &str,
    rules: &[Policy],
    groupings: &[Grouping],
    subject: &str,
    grant: &str,
) -> Vec<(String, Vec<Part>, Option<String>)> {
    let mut through: Vec<Option<String>> = vec![None];
    through.extend(roles_of(groupings, subject).into_iter().map(Some));
    let all = held_all(tenant, rules);
    let mut found = Vec::new();
    for via in through {
        let who = via.as_deref().unwrap_or(subject);
        for h in &all {
            if h.subject == who && h.grant == grant && h.counted {
                found.push((h.pattern.clone(), h.missing.clone(), via.clone()));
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

/// When a new grant starts to count.
fn counts_from(action: Action) -> &'static str {
    match action.written {
        Written::Ask => {
            "Admission reads it once felixd copies the tenant's rules to it, within seconds."
        }
        Written::Console => {
            "Felix reads it from the holder's token, which has it from its next refresh, \
             within 15 minutes, or their next sign-in."
        }
    }
}

fn changed(
    tenant: &str,
    want: &[Policy],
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
        let (done, ended, touched) = match &change {
            Change::Granted { added } if added.is_empty() => ("already", None, None),
            Change::Granted { added } => ("granted", None, Some(("added", added))),
            Change::Revoked { ended, removed } => {
                ("revoked", Some(ended), Some(("removed", removed)))
            }
            Change::NotHeld => ("not_held", None, None),
        };
        let mut j = serde_json::json!({
            "done": done,
            "rules": want.iter().map(rule_json).collect::<Vec<_>>(),
            "who": line.who,
            "grant": line.action.name,
            "pattern": line.pattern,
            "holds": now
                .iter()
                .map(|(p, part, via)| serde_json::json!({
                    "pattern": p,
                    "through": via,
                    "missing": part_names(part),
                }))
                .collect::<Vec<_>>(),
        });
        if let Some(map) = j.as_object_mut() {
            if let Some((key, touched)) = touched {
                map.insert(
                    key.to_owned(),
                    serde_json::json!(touched.iter().map(rule_json).collect::<Vec<_>>()),
                );
            }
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
    let what = format!("{} {}", line.action.name, reach(line.action, &line.pattern));
    match &change {
        Change::Granted { added } if !added.is_empty() => {
            let _ = writeln!(
                text,
                "granted: {} may {what}. {}",
                line.who,
                counts_from(line.action)
            );
            for r in want {
                if added.contains(r) {
                    let _ = writeln!(text, "rule: {}", rule_text(r));
                } else {
                    let _ = writeln!(text, "rule: {} (there already)", rule_text(r));
                }
            }
        }
        Change::Granted { .. } => {
            let _ = writeln!(
                text,
                "already held: {} may {what}; nothing was sent.",
                line.who
            );
            for r in want {
                let _ = writeln!(text, "rule: {}", rule_text(r));
            }
        }
        Change::Revoked { ended, removed } => {
            let by = if want.len() > 1 {
                "these rules"
            } else {
                "this rule"
            };
            let _ = writeln!(
                text,
                "revoked: {} no longer holds {what} by {by}.",
                line.who
            );
            for r in want {
                if removed.contains(r) {
                    let _ = writeln!(text, "removed: {}", rule_text(r));
                } else {
                    let _ = writeln!(text, "not there: {}", rule_text(r));
                }
            }
            let _ = writeln!(
                text,
                "Felix ended the sessions of {}: they sign in again.",
                ended
                    .iter()
                    .map(|s| escape(s.as_bytes()))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        Change::NotHeld => {
            let none = match want {
                [one] => format!("no rule {}", rule_text(one)),
                many => format!("none of {}", the_rules(many)),
            };
            let _ = writeln!(
                text,
                "{} holds {none}; nothing was sent. fx grant list {} shows what it holds.",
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
                .map(|(p, part, via)| {
                    let mut s = escape(p.as_bytes());
                    if !part.is_empty() {
                        let names = part.iter().map(|p| p.name()).collect::<Vec<_>>();
                        let _ = write!(s, " (without its {} rule)", names.join(" and "));
                    }
                    if let Some(role) = via {
                        let _ = write!(s, " (through {})", escape(role.as_bytes()));
                    }
                    s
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
        let group = match line.action.written {
            Written::Ask => Some(GROUP_ADMISSION),
            Written::Console => None,
        };
        text.push_str(&held_by(&line.who, &holders, group));
    }
    text
}

/// Who holds `role`, in words, with `group` after each IdP group among
/// them: what such a holder counts for.
fn held_by(role: &str, holders: &[String], group: Option<&str>) -> String {
    if holders.is_empty() {
        return format!("Nobody is assigned {role} yet.\n");
    }
    let shown: Vec<String> = holders
        .iter()
        .map(|h| match group {
            Some(note) if h.starts_with("group:") => {
                format!("{} ({note})", escape(h.as_bytes()))
            }
            _ => escape(h.as_bytes()),
        })
        .collect();
    format!("{role} is assigned to: {}\n", shown.join(", "))
}

/// What a group assigned a role counts for: nothing in admission, which
/// can't tell who is in one; Felix's brokers count it for `vm.console`.
const GROUP_ADMISSION: &str = "a group: admission doesn't count it";
const GROUP_EITHER: &str = "a group: admission doesn't count it, Felix's brokers do for vm.console";

/// `fx grant list`: every grant, or those that reach `who`.
fn list(
    tenant: &str,
    rules: &[Policy],
    groupings: &[Grouping],
    who: Option<&str>,
    json: bool,
) -> String {
    let mut rows: Vec<(Held, Option<String>)> = Vec::new();
    let all = held_all(tenant, rules);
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
        (&a.subject, &a.grant, &a.pattern, &a.missing, va)
            .cmp(&(&b.subject, &b.grant, &b.pattern, &b.missing, vb))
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
                    "missing": part_names(&h.missing),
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
                let _ = writeln!(text, "{} holds no grant fx writes.", escape(w.as_bytes()));
            }
            None => text.push_str("Nobody holds a grant fx writes.\n"),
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
            Ok(a) if a.written == Written::Console => format!(
                "{subject} holds {grant} on the console streams {pattern}, which fx doesn't write, \
                 so fx grant and fx revoke can't name it"
            ),
            _ if h.subject.starts_with("group:") => format!(
                "{subject} holds {grant} on {pattern}, which admission doesn't count: it is a group's"
            ),
            _ => format!(
                "{subject} holds {grant} on {pattern}, which admission doesn't read as fx writes \
                 a grant"
            ),
        };
        row.push_str(&in_part(&h.missing));
        if let Some(role) = via {
            let _ = write!(row, " (through {})", escape(role.as_bytes()));
        }
        let _ = writeln!(text, "{row}");
    }
    if let (Some(role), Some(holders)) = (who, holders) {
        text.push_str(&held_by(role, &holders, Some(GROUP_EITHER)));
    }
    text
}

#[cfg(test)]
mod tests;
