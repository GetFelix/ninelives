//! NineLives' own programs in `system`, which `fx cluster init --programs`
//! starts once admission is there (vm-placement.md, guest-leases.md,
//! system/controllers/README.md).
//!
//! felixd runs nothing in a namespace with admission but what admission
//! accepted, so each is a request like any other, by `felixd run`. NineLives'
//! admission knows them by their ids and lets each read the streams named
//! here (`nl_admission::PROGRAMS`), which no other program may.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::{Cluster, Init, SYSTEM, Tokens, connected};
use crate::controlplane::Rbac;
use crate::grants;

/// How long `felixd run` waits for a decision. A core machine's felixd has
/// its token from before `felixd init`, and the rights that gave its role
/// come with the token's next refresh, ten minutes later at most
/// (formation.md). The first request is there before it.
const WAIT_SECS: u32 = 900;

/// A setting of a program's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Setting {
    Is(&'static str),
    /// The issuer's name, as its assertions have it.
    Issuer,
}

/// Every program in `system`, as a grant's pattern.
pub(crate) const IN_SYSTEM: &str = "system..*";

/// Gives the operator whose broker token is in `token` the grant to run
/// programs in `system` (decision 0036), unless a rule does already. Admission
/// counts no grant that a group holds, so being an operator isn't enough.
pub(crate) fn allow(cp: &mut dyn Rbac, c: &Cluster, token: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(token).map_err(|e| format!("{}: {e}", token.display()))?;
    let who = ninelives_reader::names::principal(&text)
        .ok_or("the operator's Felix token names no principal")?;
    let line = grants::Line {
        who: grants::subject(&who)?,
        action: grants::action_named(grants::RUN)?,
        pattern: IN_SYSTEM.to_owned(),
    };
    let rule = grants::rule(&c.control_plane.tenant, &line);
    if cp.rules()?.contains(&rule) {
        return Ok(());
    }
    cp.add(&rule)
}

/// One program: `<id>.wasm` in the directory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Program {
    pub(crate) id: &'static str,
    inputs: &'static [&'static str],
    settings: &'static [(&'static str, Setting)],
    views: &'static [&'static str],
}

/// What a cluster's VMs, volumes, networks and images need.
pub(crate) const PROGRAMS: [Program; 3] = [
    Program {
        id: "ipam",
        inputs: &["wl.admission.out", "wl.vm-placement.out"],
        settings: &[("lease-seconds", Setting::Is("3600"))],
        views: &["out"],
    },
    Program {
        id: "vm-placement",
        inputs: &[
            "wl.admission.out",
            "wl.ipam.out",
            "wl.images.out",
            "obs.vm-qemu",
            "obs.storage-local",
        ],
        settings: &[("issuer", Setting::Issuer)],
        views: &["desired"],
    },
    Program {
        id: "images",
        inputs: &["wl.admission.out"],
        settings: &[],
        views: &["out"],
    },
];

impl Program {
    pub(crate) fn file(&self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.wasm", self.id))
    }
}

/// `felixd run`'s arguments for `program`, after felixd itself.
pub(crate) fn run_args(
    c: &Cluster,
    init: &Init,
    dir: &Path,
    tokens: &Tokens,
    program: &Program,
) -> Vec<OsString> {
    let mut args = connected("run", c, init, tokens);
    let mut pair = |flag: &str, value: String| args.extend([flag.into(), value.into()]);
    // A request that names no namespace is for `default`.
    pair("--admission-namespace", SYSTEM.to_owned());
    pair("--id", program.id.to_owned());
    for input in program.inputs {
        pair("--input", (*input).to_owned());
    }
    for (name, value) in program.settings {
        let value = match value {
            Setting::Is(value) => value,
            Setting::Issuer => c.issuer.name.as_str(),
        };
        pair("--set", format!("{name}={value}"));
    }
    for view in program.views {
        pair("--view", (*view).to_owned());
    }
    pair("--wait-secs", WAIT_SECS.to_string());
    args.push(program.file(dir).into());
    args
}
