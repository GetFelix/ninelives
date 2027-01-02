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

use super::{Cluster, Init, Tokens, connected};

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

/// One program: `<id>.wasm` in the directory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Program {
    pub(crate) id: &'static str,
    inputs: &'static [&'static str],
    settings: &'static [(&'static str, Setting)],
    views: &'static [&'static str],
    effects: &'static [&'static str],
}

/// What a cluster's VMs, volumes, networks, images and backups need.
pub(crate) const PROGRAMS: [Program; 7] = [
    Program {
        id: "ipam",
        inputs: &[
            "wl.admission.out",
            "wl.vm-placement.out",
            "wl.vm-ha.out",
            "inputs.guest-dhcp",
        ],
        settings: &[("lease-seconds", Setting::Is("3600"))],
        views: &["out"],
        effects: &[],
    },
    Program {
        id: "vm-placement",
        inputs: &[
            "wl.admission.out",
            "wl.ipam.out",
            "wl.images.out",
            "obs.vm-qemu",
            "obs.storage-local",
            "obs.storage-box",
            "wl.volume-copies.out",
            "wl.vm-ha.out",
        ],
        settings: &[("issuer", Setting::Issuer)],
        views: &["desired"],
        effects: &[],
    },
    // Volumes on two machines (0022), and where a VM with one starts when its
    // machine is gone.
    Program {
        id: "volume-copies",
        inputs: &[
            "wl.admission.out",
            "wl.vm-placement.out",
            "wl.vm-ha.out",
            "obs.storage-replicated",
        ],
        settings: &[("issuer", Setting::Issuer)],
        views: &["desired"],
        effects: &[],
    },
    Program {
        id: "vm-ha",
        inputs: &[
            "wl.vm-placement.out",
            "wl.volume-copies.out",
            "wl.ipam.out",
            "obs.vm-qemu",
        ],
        settings: &[("issuer", Setting::Issuer)],
        views: &["out"],
        effects: &[],
    },
    Program {
        id: "images",
        inputs: &["wl.admission.out"],
        settings: &[],
        views: &["out"],
        effects: &[],
    },
    // Backups now and on a schedule, and which of them to keep (vm-backup.md).
    Program {
        id: "vm-backup",
        inputs: &["wl.admission.out", "wl.vm-placement.out", "obs.vm-backup"],
        settings: &[("issuer", Setting::Issuer)],
        views: &["desired"],
        effects: &[],
    },
    // Which machines are in the tunnel that private networks cross machines
    // through (tunnel.md).
    Program {
        id: "tunnel",
        inputs: &["inputs.tunnel"],
        settings: &[("issuer", Setting::Issuer)],
        views: &["out"],
        effects: &[],
    },
];

impl Program {
    /// Its inputs that the machines' own services write. Nothing of felixd's
    /// makes those, and a program waits for each of its inputs.
    pub(crate) fn said_by_machines(&self) -> impl Iterator<Item = &'static str> {
        let inputs = self.inputs.iter().copied();
        inputs.filter(|input| input.starts_with("inputs."))
    }

    pub(crate) fn file(&self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.wasm", self.id))
    }
}

/// The name service workload (names.md): a felixd system workload started
/// beside admission in any namespace (`fx cluster init --names` or from
/// `--programs`), reading `sys.names.in`, writing snapshot renderings
/// (`--render`) and folding `entry` outputs into the `views` cache
/// (`--view entry`).
pub(crate) const NAMES_ID: &str = "names";

/// `felixd run`'s arguments for the name service, after felixd itself.
/// In `system`, pins placement strictly to control (`core`) machines (#273).
pub(crate) fn names_run_args(
    c: &Cluster,
    init: &Init,
    tokens: &Tokens,
    module: &Path,
) -> Vec<OsString> {
    let mut args = connected("run", c, init, tokens);
    let mut pair = |flag: &str, value: String| args.extend([flag.into(), value.into()]);
    pair("--id", NAMES_ID.to_owned());
    pair("--input", nl_names::REQUESTS.to_owned());
    pair("--view", nl_names::ENTRY.to_owned());
    if init.namespace == super::SYSTEM {
        pair("--on", super::policy::CONTROL_NODE_LABEL.to_owned());
    }
    args.push("--render".into());
    args.push(module.into());
    args
}

const fn optional(
    id: &'static str,
    inputs: &'static [&'static str],
    settings: &'static [(&'static str, Setting)],
    views: &'static [&'static str],
    effects: &'static [&'static str],
) -> Program {
    Program {
        id,
        inputs,
        settings,
        views,
        effects,
    }
}

/// Telemetry & alerting workloads (`system/figures-workloads`, #339). Started
/// automatically by `fx cluster init --programs <dir>` whenever `<id>.wasm` is
/// present in `<dir>`, and skipped gracefully on older kits that omit them.
pub(crate) const OPTIONAL_PROGRAMS: [Program; 2] = [
    optional(
        "figures",
        &["wl.vm-placement.out", "inputs.figures"],
        &[("issuer", Setting::Issuer)],
        &["out"],
        &[],
    ),
    optional(
        "alerts",
        &["wl.admission.out", "wl.vm-placement.out", "inputs.figures"],
        &[("issuer", Setting::Issuer)],
        &["firing"],
        &["felixd:time/alarm@0.1.0"],
    ),
];

/// Every program `fx cluster init --programs <dir>` will start: all required
/// [`PROGRAMS`] plus whichever [`OPTIONAL_PROGRAMS`] exist on disk in `dir`.
pub(crate) fn selected(dir: &Path) -> Vec<&'static Program> {
    let mut out: Vec<&'static Program> = PROGRAMS.iter().collect();
    for program in &OPTIONAL_PROGRAMS {
        if program.file(dir).is_file() {
            out.push(program);
        }
    }
    out
}

/// `felixd run`'s arguments for `program`, after felixd itself.
/// Every system program pins placement strictly to control (`core`) machines
/// (`--on role=core`, #273).
pub(crate) fn run_args(
    c: &Cluster,
    init: &Init,
    dir: &Path,
    tokens: &Tokens,
    program: &Program,
) -> Vec<OsString> {
    let mut args = connected("run", c, init, tokens);
    let mut pair = |flag: &str, value: String| args.extend([flag.into(), value.into()]);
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
    for effect in program.effects {
        pair("--effect", (*effect).to_owned());
    }
    pair("--on", super::policy::CONTROL_NODE_LABEL.to_owned());
    pair("--wait-secs", WAIT_SECS.to_string());
    args.push(program.file(dir).into());
    args
}
