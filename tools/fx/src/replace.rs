//! `fx node replace`: the ordered steps that replace a compromised machine,
//! for its role (docs/components/replace-compromised.md, #75).
//!
//! Without `--yes` it prints every step, the request each makes, who carries
//! it out and the grant it needs, and sends nothing. With `--yes` it runs the
//! issuer's steps and step 4's revocations at the control plane ([`run`]);
//! the drivers' come in a later slice.

use std::fmt::Write as _;
use std::path::PathBuf;

pub(crate) mod run;

/// The role the machine joined as, which decides the extra steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Core,
    Storage,
    Worker,
}

impl Role {
    fn parse(word: &str) -> Option<Role> {
        match word {
            "core" => Some(Role::Core),
            "storage" => Some(Role::Storage),
            "worker" => Some(Role::Worker),
            _ => None,
        }
    }

    /// The same role as the join has it.
    fn joined(self) -> ninelives_join::state::Role {
        match self {
            Role::Core => ninelives_join::state::Role::Core,
            Role::Storage => ninelives_join::state::Role::Storage,
            Role::Worker => ninelives_join::state::Role::Worker,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Role::Core => "core",
            Role::Storage => "storage",
            Role::Worker => "worker",
        }
    }
}

/// What the person asked to replace, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ask {
    pub(crate) node: String,
    pub(crate) role: Role,
    pub(crate) reason: String,
    pub(crate) keep_evidence: bool,
    pub(crate) retire: bool,
    pub(crate) force_compromised: bool,
    pub(crate) json: bool,
    /// With `--yes`: run the steps fx can run, at the issuer and control plane.
    pub(crate) run: Option<Box<RunWith>>,
}

/// What a run needs beyond the preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RunWith {
    pub(crate) conn: crate::issuer::IssuerConn,
    /// `--cut-off`: the person's word that the machine is powered off or
    /// unplugged, since no driver does step 1 yet.
    pub(crate) cut_off: bool,
    /// The control plane, for quorum/replica checks, Raft leave, step 4,
    /// lease eviction, and credential rotation, when `--control-plane` is set.
    pub(crate) control_plane: Option<crate::controlplane::CpConn>,
    /// Optional wipe/reimage executable hook invoked at step 8 (`--wipe-hook`).
    pub(crate) wipe_hook: Option<PathBuf>,
}

/// Who carries a step out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Owner {
    Driver,
    Issuer,
    ControlPlane,
    RaftMembers,
    Felixd,
    /// fx itself, waiting.
    Fx,
    /// The target's owner rotates its own credential.
    Target,
}

impl Owner {
    fn name(self) -> &'static str {
        match self {
            Owner::Driver => "the BMC or hypervisor driver, held by another machine",
            Owner::Issuer => "the issuer",
            Owner::ControlPlane => "the control plane",
            Owner::RaftMembers => "the remaining Raft members",
            Owner::Felixd => "felixd",
            Owner::Fx => "fx, waiting",
            Owner::Target => "each target's owner",
        }
    }
}

/// One step, as the preview shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Step {
    /// The design's number for the shared steps; role steps are named.
    pub(crate) label: String,
    pub(crate) what: String,
    pub(crate) request: String,
    pub(crate) owner: Owner,
    pub(crate) grant: String,
    /// Whether the run stops here for a person (exit 2 when it runs).
    pub(crate) waits_for_person: bool,
}

/// The node id rule the join and the issuer apply (`valid_node_id` in
/// join/src/wire.rs): one lowercase DNS label, which may start with a digit.
/// A stricter rule here would leave a joined machine no way to be replaced.
fn valid_node(id: &str) -> bool {
    let b = id.as_bytes();
    (1..=63).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
}

/// Parses the words after `fx node`.
pub(crate) fn parse(args: &[String], env: &dyn Fn(&str) -> Option<String>) -> Result<Ask, String> {
    let mut args = args.iter();
    match args.next().map(String::as_str) {
        Some("replace") => {}
        _ => {
            return Err(
                "give fx node replace <id> --role <core|storage|worker> --reason <text>, or \
                 fx node forget <machine> --machine-off"
                    .to_owned(),
            );
        }
    }
    let mut node = None;
    let mut role = None;
    let mut reason = None;
    let mut flags = (false, false, false, false);
    let mut yes = false;
    let mut cut_off = false;
    let mut wipe_hook: Option<PathBuf> = None;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--role" => {
                let v = args.next().ok_or("--role needs core, storage or worker")?;
                if role
                    .replace(Role::parse(v).ok_or("--role is core, storage or worker")?)
                    .is_some()
                {
                    return Err("--role given twice".to_owned());
                }
            }
            "--reason" => {
                let v = args.next().ok_or("--reason needs a value")?;
                if v.trim().is_empty() || v.len() > 500 {
                    return Err("--reason is 1 to 500 bytes".to_owned());
                }
                if reason.replace(v.clone()).is_some() {
                    return Err("--reason given twice".to_owned());
                }
            }
            "--keep-evidence" => flags.0 = true,
            "--retire" => flags.1 = true,
            "--json" => flags.2 = true,
            "--force-compromised" => flags.3 = true,
            "--yes" => yes = true,
            "--cut-off" => cut_off = true,
            "--wipe-hook" => {
                let v = args.next().ok_or("--wipe-hook needs an executable path")?;
                if v.trim().is_empty() {
                    return Err("--wipe-hook needs a non-empty path".to_owned());
                }
                if wipe_hook.replace(PathBuf::from(v)).is_some() {
                    return Err("--wipe-hook given twice".to_owned());
                }
            }
            flag if crate::config::ISSUER_SETTINGS
                .iter()
                .chain(crate::controlplane::SETTINGS.iter())
                .any(|(f, _)| *f == flag) =>
            {
                let v = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                let flag = crate::config::ISSUER_SETTINGS
                    .iter()
                    .chain(crate::controlplane::SETTINGS.iter())
                    .map(|(f, _)| *f)
                    .find(|f| *f == flag)
                    .unwrap_or_default();
                given.push((flag, v.clone()));
            }
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown flag {:?}",
                    crate::render::escape(flag.as_bytes())
                ));
            }
            word => {
                if node.replace(word.to_owned()).is_some() {
                    return Err("give one node id".to_owned());
                }
            }
        }
    }
    let node = node.ok_or("give the node id, such as fx node replace worker-2")?;
    if !valid_node(&node) {
        return Err(
            "a node id is 1 to 63 of a-z, 0-9 and -, not starting or ending with -".to_owned(),
        );
    }
    let run = if yes {
        let conn = crate::config::issuer_conn(&given, env)?;
        let control_plane = crate::controlplane::settings(&given, env)?;
        // Step 4 hashes the name into each principal's id: another spelling
        // would name principals that don't exist, which the control plane
        // revokes without complaint.
        if control_plane.is_some() {
            crate::controlplane::spelled(&conn.name)?;
        }
        Some(Box::new(RunWith {
            conn,
            cut_off,
            control_plane,
            wipe_hook,
        }))
    } else if cut_off || wipe_hook.is_some() || !given.is_empty() {
        return Err(
            "--cut-off, --wipe-hook, the issuer settings and the control plane settings are for a \
             run, with --yes"
                .to_owned(),
        );
    } else {
        None
    };
    Ok(Ask {
        node,
        role: role.ok_or("give the machine's role with --role core, storage or worker")?,
        reason: reason.ok_or("give a reason with --reason; it is recorded")?,
        keep_evidence: flags.0,
        retire: flags.1,
        force_compromised: flags.3,
        json: flags.2,
        run,
    })
}

/// The steps for `ask`, in the order they run.
pub(crate) fn plan(ask: &Ask) -> Vec<Step> {
    let n = &ask.node;
    let mut steps = Vec::new();
    let mut push = |label: &str, what: String, request: String, owner, grant: &str, waits| {
        steps.push(Step {
            label: label.to_owned(),
            what,
            request,
            owner,
            grant: grant.to_owned(),
            waits_for_person: waits,
        });
    };

    push(
        "1",
        format!("Cut {n} off: power it off hard, or take its ports down"),
        format!(
            "sys.nodeops record kind power-off-hard for node:{n}, the result read from the BMC, \
             hypervisor or switch, not from {n}; with no driver held by another machine, \
             a person cuts it off by hand and the run waits for their word"
        ),
        Owner::Driver,
        &format!("node.power on node:{n}"),
        false,
    );
    if ask.role == Role::Core {
        push(
            "core",
            "Leave Raft membership, before anything the remaining members must agree on".to_owned(),
            format!("remove member {n} from the control plane's Raft"),
            Owner::RaftMembers,
            "cluster tenant tenant.manage",
            false,
        );
    }
    push(
        "2",
        format!("Revoke {n} at the issuer; its current serials are refused"),
        format!("issuer Admin command 4, revoke node {n}"),
        Owner::Issuer,
        "the issuer operator certificate",
        false,
    );
    push(
        "3",
        "Wait out assertions issued before step 2".to_owned(),
        "none; 150 seconds (join.md, revocation step 2)".to_owned(),
        Owner::Fx,
        "none",
        false,
    );
    push(
        "4",
        format!("Revoke each of {n}'s service principals and remove the node-{n} group's grant"),
        format!(
            "refresh-tokens/revoke for each nl/{n}/<incarnation>/<service>; delete the node-{n} grant"
        ),
        Owner::ControlPlane,
        "tenant.manage and rbac.* on the control plane",
        false,
    );
    push(
        "5",
        format!("Confirm {n}'s work moved: wait until every lease it held has lapsed"),
        "none; reads felixd's leases, then lists where each workload went and which have no \
         other node to run on, which does not hold up the next steps"
            .to_owned(),
        Owner::Felixd,
        "read on the namespaces' system caches",
        false,
    );
    if ask.role == Role::Storage {
        push(
            "storage",
            format!(
                "Reassign every shard replica {n} held; report each shard whose only in-sync replicas \
                 include it, since its records are not to be trusted"
            ),
            format!("move each replica on {n} to another storage machine"),
            Owner::ControlPlane,
            "cluster tenant tenant.manage",
            false,
        );
    }
    if ask.role == Role::Core {
        push(
            "core",
            "Rotate the Raft peer token: every remaining member restarts together (felix#2813), a short control-plane outage".to_owned(),
            "new peer token on every remaining member".to_owned(),
            Owner::RaftMembers,
            "cluster tenant tenant.manage",
            false,
        );
        push(
            "core",
            "Rotate every tenant's signing key, with no verify-only window; every client re-exchanges".to_owned(),
            "a new signing key for each tenant".to_owned(),
            Owner::ControlPlane,
            "cluster tenant tenant.manage",
            false,
        );
        push(
            "core",
            "Re-issue the cluster-admin and bootstrap credentials it held, if any are still valid"
                .to_owned(),
            "new cluster-admin token".to_owned(),
            Owner::ControlPlane,
            "cluster tenant tenant.manage",
            false,
        );
    }
    push(
        "6",
        format!("Rotate every actuation credential {n} could resolve, at its target"),
        format!(
            "for each kind {n}'s role served: a new credential at the target and in the store; each marked rotated"
        ),
        Owner::Target,
        "the target's own",
        true,
    );
    if ask.keep_evidence {
        push(
            "7",
            format!("Snapshot {n}'s disk for evidence, kept out of every machine's reach"),
            format!(
                "sys.nodeops record kind snapshot for node:{n}, through the hypervisor or storage driver"
            ),
            Owner::Driver,
            "not named yet; 0014 has no snapshot grant",
            false,
        );
    }
    push(
        "8",
        format!("Wipe {n}: reimage the data partition and zero the config partition"),
        format!("sys.nodeops record kind reimage for node:{n}"),
        Owner::Driver,
        &format!("node.reimage on node:{n}"),
        false,
    );
    if !ask.retire {
        push(
            "9",
            format!(
                "Rejoin as a new machine: a token for a new node id, since {n} is never reused"
            ),
            "issuer Admin command 1, make token, for a new node id".to_owned(),
            Owner::Issuer,
            "the issuer operator certificate",
            false,
        );
    }
    steps
}

/// The preview as text.
pub(crate) fn text(ask: &Ask, steps: &[Step]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Replacing {} ({}), because: {}",
        ask.node,
        ask.role.name(),
        crate::render::escape(ask.reason.as_bytes())
    );
    let _ = writeln!(out, "Preview only: nothing is sent.\n");
    for s in steps {
        let wait = if s.waits_for_person {
            "  (waits for a person)"
        } else {
            ""
        };
        let _ = writeln!(out, "{:>7}  {}{wait}", s.label, s.what);
        let _ = writeln!(out, "         request: {}", s.request);
        let _ = writeln!(out, "         by:      {}", s.owner.name());
        let _ = writeln!(out, "         grant:   {}", s.grant);
    }
    if ask.force_compromised {
        let _ = writeln!(
            out,
            "\n--force-compromised is set: proceeds under degraded non-quorum-breaking conditions, \
             but never bypasses the core majority quorum or sole-replica-holder safety checks."
        );
    }
    if ask.role == Role::Core {
        let _ = writeln!(
            out,
            "\nIf {} was also an issuer, its intermediates are stolen: only a root \
             rotation through the trust updater ends their trust, and this command does not do it.",
            ask.node
        );
    }
    out.push_str(
        "\nA run checks each step at its owner before it skips it; step records are a guide, not proof.\n",
    );
    out
}

/// The preview as JSON.
pub(crate) fn json(ask: &Ask, steps: &[Step]) -> String {
    let rows: Vec<serde_json::Value> = steps
        .iter()
        .map(|s| {
            serde_json::json!({
                "label": s.label,
                "what": s.what,
                "request": s.request,
                "by": s.owner.name(),
                "grant": s.grant,
                "waits_for_person": s.waits_for_person,
            })
        })
        .collect();
    let value = serde_json::json!({
        "node": ask.node,
        "role": ask.role.name(),
        "reason": ask.reason,
        "force_compromised": ask.force_compromised,
        "keep_evidence": ask.keep_evidence,
        "retire": ask.retire,
        "preview": true,
        "steps": rows,
    });
    let mut out = crate::render::escaped(value).to_string();
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    fn ask(role: &str, extra: &[&str]) -> Ask {
        let mut w = vec!["replace", "worker-2", "--role", role, "--reason", "alert"];
        w.extend_from_slice(extra);
        parse(&args(&w), &|_| None).unwrap()
    }

    fn labels(steps: &[Step]) -> Vec<&str> {
        steps.iter().map(|s| s.label.as_str()).collect()
    }

    #[test]
    fn every_role_cuts_off_first_and_ends_with_the_rejoin() {
        for role in ["core", "storage", "worker"] {
            let steps = plan(&ask(role, &[]));
            assert_eq!(steps.first().unwrap().label, "1", "{role}");
            assert_eq!(steps.last().unwrap().label, "9", "{role}");
        }
        assert_eq!(
            labels(&plan(&ask("worker", &[]))),
            ["1", "2", "3", "4", "5", "6", "8", "9"]
        );
    }

    #[test]
    fn a_core_machine_leaves_raft_right_after_it_is_cut_off() {
        let steps = plan(&ask("core", &[]));
        assert_eq!(steps[1].label, "core");
        assert!(steps[1].what.starts_with("Leave Raft"));
        assert_eq!(steps[2].label, "2");
        // The key rotations come after the principals are revoked and
        // before the wipe.
        let at = |l: &str| steps.iter().position(|s| s.label == l).unwrap();
        let rotations: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| s.label == "core" && s.what.starts_with("Rotate"))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(rotations.len(), 2);
        assert!(rotations.iter().all(|i| *i > at("4") && *i < at("8")));
    }

    #[test]
    fn a_storage_machine_has_its_replicas_moved_before_the_wipe() {
        let steps = plan(&ask("storage", &[]));
        let at = |l: &str| steps.iter().position(|s| s.label == l).unwrap();
        assert!(at("storage") > at("5") && at("storage") < at("8"));
        assert!(!steps.iter().any(|s| s.label == "core"));
    }

    #[test]
    fn options_add_or_drop_steps() {
        assert!(labels(&plan(&ask("worker", &["--keep-evidence"]))).contains(&"7"));
        assert!(!labels(&plan(&ask("worker", &["--retire"]))).contains(&"9"));
        // Step 1's result is read from somewhere other than the machine
        // being replaced, and falls back to a person, never to the machine.
        let driven = plan(&ask("worker", &[]));
        assert_eq!(driven[0].owner, Owner::Driver);
        assert!(driven[0].request.contains("not from worker-2"));
        assert!(driven[0].request.contains("by hand"));
        // Only the step a target's owner must do waits for a person.
        assert_eq!(
            driven
                .iter()
                .filter(|s| s.waits_for_person)
                .map(|s| s.label.as_str())
                .collect::<Vec<_>>(),
            ["6"]
        );
    }

    #[test]
    fn every_node_id_the_join_takes_is_taken_here() {
        for id in ["a", "7", "7-rack", "r1-u20", &"a".repeat(63)] {
            assert!(valid_node(id), "{id}");
        }
        for id in ["", "-a", "a-", "A", "a_b", "a.b", &"a".repeat(64)] {
            assert!(!valid_node(id), "{id}");
        }
    }

    #[test]
    fn the_command_checks_its_words() {
        let refused = |w: &[&str]| parse(&args(w), &|_| None).unwrap_err();
        // A run needs the issuer's settings; a preview takes none.
        assert!(
            refused(&[
                "replace", "worker-2", "--role", "worker", "--reason", "x", "--yes"
            ])
            .contains("--issuer or FX_ISSUER is required")
        );
        assert!(
            refused(&[
                "replace",
                "worker-2",
                "--role",
                "worker",
                "--reason",
                "x",
                "--cut-off"
            ])
            .contains("with --yes")
        );
        assert!(
            refused(&[
                "replace", "worker-2", "--role", "worker", "--reason", "x", "--issuer", "a:1"
            ])
            .contains("with --yes")
        );
        assert!(refused(&["replace", "worker-2", "--reason", "x"]).contains("--role"));
        assert!(refused(&["replace", "worker-2", "--role", "worker"]).contains("--reason"));
        assert!(
            refused(&["replace", "Worker_2", "--role", "worker", "--reason", "x"])
                .contains("node id")
        );
        assert!(
            refused(&["replace", "w-", "--role", "worker", "--reason", "x"]).contains("node id")
        );
        assert!(
            refused(&["replace", "a", "b", "--role", "worker", "--reason", "x"])
                .contains("one node id")
        );
        assert!(refused(&["drain", "a"]).contains("fx node replace"));
    }

    #[test]
    fn a_run_takes_the_issuer_settings_from_flags_or_the_environment() {
        let env = |v: &str| match v {
            "FX_ISSUER" => Some("10.0.0.1:7443".to_owned()),
            "FX_ISSUER_NAME" => Some("issuer.cluster.example".to_owned()),
            "FX_ISSUER_ROOT" => Some("ab".repeat(32)),
            "FX_OPERATOR_CERT" => Some("/op/cert.pem".to_owned()),
            "FX_OPERATOR_KEY" => Some("/op/key.pem".to_owned()),
            _ => None,
        };
        let w = args(&[
            "replace",
            "worker-2",
            "--role",
            "worker",
            "--reason",
            "x",
            "--yes",
            "--cut-off",
            "--issuer",
            "10.0.0.2:7443",
        ]);
        let a = parse(&w, &env).unwrap();
        let with = a.run.unwrap();
        assert!(with.cut_off);
        assert_eq!(with.conn.addresses, ["10.0.0.2:7443"]);
        assert_eq!(with.conn.name, "issuer.cluster.example");
        let w = args(&[
            "replace", "worker-2", "--role", "worker", "--reason", "x", "--yes", "--issuer", "a:1",
            "--issuer", "b:1",
        ]);
        assert!(parse(&w, &env).unwrap_err().contains("given twice"));
    }

    #[test]
    fn step_4_takes_the_issuer_name_and_the_tenant_only_as_they_are_spelled() {
        let given = |name: &str, tenant: &str| {
            let root = "ab".repeat(32);
            parse(
                &args(&[
                    "replace",
                    "worker-2",
                    "--role",
                    "worker",
                    "--reason",
                    "x",
                    "--yes",
                    "--issuer",
                    "10.0.0.2:7443",
                    "--issuer-name",
                    name,
                    "--issuer-root",
                    &root,
                    "--operator-cert",
                    "/op/cert.pem",
                    "--operator-key",
                    "/op/key.pem",
                    "--control-plane",
                    "cp.example:8443",
                    "--tenant",
                    tenant,
                    "--token-file",
                    "/op/token",
                    "--ca-file",
                    "/op/ca.pem",
                ]),
                &|_| None,
            )
        };
        assert!(given("issuer.example", "cluster").is_ok());
        for name in ["Issuer.example", "issuer.example."] {
            assert!(
                given(name, "cluster")
                    .unwrap_err()
                    .contains("--issuer-name")
            );
        }
        for tenant in ["a/b", "..", "a b", "a\r\nX: y", "a%2f"] {
            assert!(
                given("issuer.example", tenant)
                    .unwrap_err()
                    .contains("--tenant")
            );
        }
    }

    #[test]
    fn the_preview_says_it_sends_nothing_and_escapes_the_reason() {
        let a = ask("worker", &[]);
        let t = text(&a, &plan(&a));
        assert!(t.contains("Preview only: nothing is sent."));
        assert!(!t.contains("also an issuer"));
        let core = ask("core", &[]);
        assert!(text(&core, &plan(&core)).contains("trust updater"));
        let mut odd = a.clone();
        odd.reason = "bad\u{1b}[2Jline".to_owned();
        assert!(!text(&odd, &plan(&odd)).contains('\u{1b}'));
        let j = json(&a, &plan(&a));
        assert!(j.contains("\"preview\":true"));
        assert!(j.contains("\"label\":\"9\""));
    }

    #[test]
    fn force_compromised_and_wipe_hook_flags_parse_cleanly() {
        let env = |v: &str| match v {
            "FX_ISSUER" => Some("10.0.0.1:7443".to_owned()),
            "FX_ISSUER_NAME" => Some("issuer.cluster.example".to_owned()),
            "FX_ISSUER_ROOT" => Some("ab".repeat(32)),
            "FX_OPERATOR_CERT" => Some("/op/cert.pem".to_owned()),
            "FX_OPERATOR_KEY" => Some("/op/key.pem".to_owned()),
            _ => None,
        };
        let preview = ask("core", &["--force-compromised"]);
        assert!(preview.force_compromised);
        assert!(text(&preview, &plan(&preview)).contains("never bypasses"));
        assert!(json(&preview, &plan(&preview)).contains("\"force_compromised\":true"));

        // --wipe-hook requires --yes.
        assert!(
            parse(
                &args(&[
                    "replace",
                    "worker-2",
                    "--role",
                    "worker",
                    "--reason",
                    "alert",
                    "--wipe-hook",
                    "/usr/local/bin/wipe.sh",
                ]),
                &env
            )
            .unwrap_err()
            .contains("with --yes")
        );

        let with_hook = parse(
            &args(&[
                "replace",
                "core-2",
                "--role",
                "core",
                "--reason",
                "alert",
                "--force-compromised",
                "--yes",
                "--cut-off",
                "--wipe-hook",
                "/usr/local/bin/wipe.sh",
            ]),
            &env,
        )
        .unwrap();
        assert!(with_hook.force_compromised);
        assert_eq!(
            with_hook.run.unwrap().wipe_hook,
            Some(PathBuf::from("/usr/local/bin/wipe.sh"))
        );
    }
}
