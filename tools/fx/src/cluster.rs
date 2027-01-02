//! `fx cluster`: an operator's Felix tokens and `felixd init` (formation.md,
//! "Operators' Felix access" and "`felixd init`", slice 6; fx.md,
//! "`fx cluster`").
//!
//! `fx cluster token` keeps the operator's token for the control plane or
//! the brokers good ([`crate::tokens`]) and prints its file, for
//! `--token-file`. `fx cluster init` gets both and runs `felixd init` with
//! them, once, after formation: the namespace, its caches and system
//! streams, its roles' policies and admission's spec are felixd's to write,
//! with the operator's own credentials. It never passes `--grant-trim`
//! (threat model T28), nor any other grant flag.
//!
//! In `system`, where NineLives' own programs run, it also names the machines
//! that copy the tenant's rules for admission, and starts the programs
//! ([`programs`]).
//!
//! This is the one module that starts a process (I13).

pub(crate) mod logs;
pub(crate) mod policy;
pub(crate) mod programs;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use ninelives_join::renewal::Service;
use ninelives_join::state::Role;
use ninelives_join::wire::admin::{Row, Table};

use crate::controlplane::{ControlPlane, CpConn, Revoked, Setup};
use crate::issuer::{Fail, IssuerConn, Link};
use crate::render::escape;
use crate::tokens::Audience;

/// The namespace NineLives runs felixd in, which the cluster tenant's seed
/// groups felixd's machines into (formation.md, "The cluster tenant").
pub(crate) const NAMESPACE: &str = "default";

/// The namespace of NineLives' own programs and of the one intake (decisions
/// 0019 and 0031), whose felixd runs on core machines.
pub(crate) const SYSTEM: &str = "system";

/// Felix's fleet feature that stores who published each record. Admission
/// decides by it, and refuses every request without it.
const PUBLISHERS: &str = "publisher_principal";

/// fx's own settings for `fx cluster`, beside the issuer's and the control
/// plane's.
pub(crate) const SETTINGS: [(&str, &str); 8] = [
    ("--token-dir", "FX_TOKEN_DIR"),
    ("--felixd", "FX_FELIXD"),
    ("--admission", "FX_ADMISSION"),
    ("--names", "FX_NAMES"),
    ("--programs", "FX_PROGRAMS"),
    ("--brokers", "FX_BROKERS"),
    ("--server-name", "FX_SERVER_NAME"),
    ("--namespace", "FX_NAMESPACE"),
];

/// What `fx cluster` was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    /// A good token for one audience, and its file.
    Token(Audience),
    /// `felixd init`, previewed unless `yes`.
    Init(Box<Init>),
}

/// `felixd init`'s own settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Init {
    /// The felixd program, at the release the image pins.
    pub(crate) felixd: PathBuf,
    /// The admission workload: NineLives' own in `system`.
    pub(crate) admission: PathBuf,
    /// The name service workload (`names.wasm`), started beside admission in
    /// the namespace. Defaults to `<programs>/names.wasm` with `--programs`.
    pub(crate) names: Option<PathBuf>,
    /// The directory of NineLives' programs, to start them in `system`.
    pub(crate) programs: Option<PathBuf>,
    /// The brokers, `host:port`, comma separated, as felixd takes them.
    pub(crate) brokers: String,
    /// The name on the brokers' certificate.
    pub(crate) server_name: String,
    pub(crate) namespace: String,
    /// Replicas of felixd's caches and system streams; felixd's default
    /// when not given.
    pub(crate) replication: Option<u32>,
    pub(crate) yes: bool,
}

/// `fx cluster`, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cluster {
    pub(crate) ask: Ask,
    pub(crate) issuer: IssuerConn,
    /// The control plane, with no token file, and no client certificate
    /// until [`with_certificate`] gives it the one from `nl-people`.
    pub(crate) control_plane: CpConn,
    /// Where tokens are kept, before the tenant's directory.
    pub(crate) token_dir: PathBuf,
    pub(crate) json: bool,
}

/// Parses the words after `fx cluster`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Cluster, String> {
    let mut args = args.iter();
    let what = args.next().map(String::as_str);
    let mut audience = None;
    let mut replication = None;
    let mut yes = false;
    let mut json = false;
    let mut given: Vec<(&str, String)> = Vec::new();
    let flags = || {
        crate::config::ISSUER_SETTINGS
            .iter()
            .chain(crate::controlplane::SETTINGS.iter())
            .chain(SETTINGS.iter())
            .map(|(f, _)| *f)
            .filter(|f| *f != "--token-file")
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--yes" => yes = true,
            "--json" => json = true,
            "--audience" => {
                let v = args
                    .next()
                    .ok_or("--audience needs controlplane or broker")?;
                let a = Audience::parse(v).ok_or("--audience is controlplane or broker")?;
                if audience.replace(a).is_some() {
                    return Err("--audience given twice".to_owned());
                }
            }
            "--replication-factor" => {
                let v = args.next().ok_or("--replication-factor needs a value")?;
                let n = v
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (1..=7).contains(n))
                    .ok_or("--replication-factor is 1 to 7")?;
                if replication.replace(n).is_some() {
                    return Err("--replication-factor given twice".to_owned());
                }
            }
            flag if flags().any(|f| f == flag) => {
                let v = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
                let flag = flags().find(|f| *f == flag).unwrap_or_default();
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, v.clone()));
            }
            "--token-file" => {
                return Err(
                    "fx cluster keeps its own token files: give --token-dir, not --token-file"
                        .to_owned(),
                );
            }
            other => {
                return Err(format!(
                    "unknown word {:?} for fx cluster",
                    escape(other.as_bytes())
                ));
            }
        }
    }
    let get = |flag: &str| -> Option<String> {
        let var = SETTINGS
            .iter()
            .find(|(f, _)| *f == flag)
            .map_or("", |(_, v)| *v);
        given
            .iter()
            .find(|(f, _)| *f == flag)
            .map(|(_, v)| v.clone())
            .or_else(|| env(var))
            .filter(|v| !v.is_empty())
    };
    let need = |flag: &str| get(flag).ok_or_else(|| format!("{flag} is required"));
    let mine = |flags: &[&str]| -> Result<(), String> {
        match given.iter().find(|(f, _)| flags.contains(f)) {
            Some((f, _)) => Err(format!("{f} is for fx cluster init")),
            None => Ok(()),
        }
    };
    let init_flags = [
        "--felixd",
        "--admission",
        "--names",
        "--programs",
        "--brokers",
        "--server-name",
        "--namespace",
    ];
    let ask = match what {
        Some("token") => {
            mine(&init_flags)?;
            if yes || replication.is_some() {
                return Err("--yes and --replication-factor are for fx cluster init".to_owned());
            }
            Ask::Token(audience.ok_or("give --audience controlplane or --audience broker")?)
        }
        Some("init") => {
            if audience.is_some() {
                return Err("--audience is for fx cluster token: init gets both".to_owned());
            }
            let namespace = get("--namespace").unwrap_or_else(|| NAMESPACE.to_owned());
            if namespace.is_empty()
                || namespace.len() > 64
                || !namespace
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err("--namespace is 1 to 64 of a-z, 0-9 and -".to_owned());
            }
            let programs = get("--programs")
                .map(|dir| absolute("--programs", &dir))
                .transpose()?;
            if programs.is_some() && namespace != SYSTEM {
                return Err(format!(
                    "--programs is for --namespace {SYSTEM}, where NineLives' programs run"
                ));
            }
            let admission = match (get("--admission"), &programs) {
                (Some(file), _) => absolute("--admission", &file)?,
                (None, Some(dir)) => dir.join("admission.wasm"),
                (None, None) => return Err("--admission is required".to_owned()),
            };
            let names = match (get("--names"), &programs) {
                (Some(file), _) => Some(absolute("--names", &file)?),
                (None, Some(dir)) => Some(dir.join("names.wasm")),
                (None, None) => None,
            };
            Ask::Init(Box::new(Init {
                felixd: absolute("--felixd", &need("--felixd")?)?,
                admission,
                names,
                programs,
                brokers: brokers(&need("--brokers")?)?,
                server_name: server_name(&need("--server-name")?)?,
                namespace,
                replication,
                yes,
            }))
        }
        _ => {
            return Err(
                "give fx cluster token --audience controlplane|broker, or fx cluster init"
                    .to_owned(),
            );
        }
    };
    let issuer = crate::config::issuer_conn(&given, env)?;
    // The principal is a hash of the issuer's name, spelled as Felix has it.
    crate::controlplane::spelled(&issuer.name)?;
    let control_plane = crate::controlplane::for_operator(&given, env)?;
    let token_dir = match get("--token-dir") {
        Some(dir) => PathBuf::from(dir),
        None => crate::tokens::default_dir(env)
            .ok_or("--token-dir is required: neither XDG_STATE_HOME nor HOME is set")?,
    };
    if !token_dir.is_absolute() {
        return Err("--token-dir is an absolute path".to_owned());
    }
    Ok(Cluster {
        ask,
        issuer,
        control_plane,
        token_dir,
        json,
    })
}

/// A file's whole path. A program named without a `/` would be looked for on
/// `PATH`, so the one that runs could be another than the one the preview
/// read; and a path that starts with `/` is never read as a flag.
fn absolute(flag: &str, path: &str) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|e| format!("{flag}: {e}"))
}

/// The control plane settings with the operator's certificate from
/// `nl-people` and their own key, which the exchange, every refresh and
/// `felixd init` present.
pub(crate) fn with_certificate(c: &Cluster, certificate: PathBuf) -> CpConn {
    CpConn {
        identity: Some((certificate, c.issuer.key_file.clone())),
        ..c.control_plane.clone()
    }
}

/// Brokers as felixd takes them: `host:port`, comma separated.
fn brokers(text: &str) -> Result<String, String> {
    let list: Vec<&str> = text.split(',').map(str::trim).collect();
    for b in &list {
        let ok = b.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty()
                && port.parse::<u16>().is_ok_and(|p| p > 0)
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-.[]:".contains(&c))
        });
        if !ok {
            return Err(format!(
                "broker {:?} is not host:port",
                escape(b.as_bytes())
            ));
        }
    }
    Ok(list.join(","))
}

/// The brokers' certificate name. Required: felixd's own default,
/// `localhost`, would take Felix's development certificate (fx.md, T2).
fn server_name(text: &str) -> Result<String, String> {
    let ok = !text.is_empty()
        && text != "localhost"
        && text
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-.".contains(&c));
    if ok {
        Ok(text.to_owned())
    } else {
        Err("--server-name is the name on the brokers' certificate, in lower case".to_owned())
    }
}

/// The token files `felixd init` is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tokens {
    pub(crate) controlplane: PathBuf,
    pub(crate) broker: PathBuf,
}

/// The arguments of any `felixd` command, the command first: every connection
/// setting as a flag, so nothing in the person's environment changes them, and
/// token files only, never a token.
fn connected(command: &str, c: &Cluster, init: &Init, tokens: &Tokens) -> Vec<OsString> {
    let cp = &c.control_plane;
    let mut args: Vec<OsString> = vec![command.into()];
    let mut pair = |flag: &str, value: OsString| {
        args.push(flag.into());
        args.push(value);
    };
    pair("--brokers", init.brokers.clone().into());
    pair("--server-name", init.server_name.clone().into());
    pair("--tenant", cp.tenant.clone().into());
    pair("--namespace", init.namespace.clone().into());
    pair("--token-file", tokens.broker.clone().into());
    pair("--ca-file", cp.ca_file.clone().into());
    if let Some((cert, key)) = &cp.identity {
        pair("--client-cert-file", cert.clone().into());
        pair("--client-key-file", key.clone().into());
    }
    pair(
        "--controlplane-url",
        format!("https://{}", cp.address).into(),
    );
    pair("--controlplane-ca-file", cp.ca_file.clone().into());
    if let Some((cert, key)) = &cp.identity {
        pair("--controlplane-client-cert-file", cert.clone().into());
        pair("--controlplane-client-key-file", key.clone().into());
    }
    pair(
        "--controlplane-token-file",
        tokens.controlplane.clone().into(),
    );
    if let Some(n) = init.replication {
        pair("--replication-factor", n.to_string().into());
    }
    args
}

/// `felixd init`'s arguments, after the program. `copiers` are the principals
/// whose copies of the tenant's rules admission takes.
pub(crate) fn init_args(
    c: &Cluster,
    init: &Init,
    tokens: &Tokens,
    copiers: &[String],
) -> Vec<OsString> {
    let mut args = connected("init", c, init, tokens);
    for plugin in crate::controlplane::driver_plugins() {
        args.extend(["--grant-driver".into(), plugin.into()]);
    }
    for copier in copiers {
        args.extend(["--copier".into(), copier.into()]);
    }
    args.push(init.admission.clone().into());
    args
}

/// The principals that `felixd-system` has on the core machines that joined,
/// as Felix names them: the one that holds admission copies the tenant's rules
/// to it. A machine that joins again is another principal.
pub(crate) fn copiers(link: &mut dyn Link, issuer_name: &str) -> Result<Vec<String>, String> {
    let ask = crate::issuer::Ask::List(Table::Nodes);
    let got = crate::issuer::run(link, &ask).map_err(|fail| match fail {
        Fail::Answered(outcome) => crate::issuer::answered(&ask, outcome),
        Fail::Error(e) => e,
    })?;
    if got.cut {
        return Err("the issuer's node table is longer than fx reads".to_owned());
    }
    let service = Service::FelixdSystem.name();
    let principals: Vec<String> = got
        .rows
        .iter()
        .filter_map(|row| match row {
            Row::Node {
                node,
                role: Role::Core,
                incarnation,
                revoked: false,
                ..
            } => {
                let sub = format!("nl/{node}/{}/{service}", crate::issuer::hex(incarnation));
                let id = crate::controlplane::principal_id(issuer_name, &sub);
                Some(id)
            }
            _ => None,
        })
        .collect();
    if principals.is_empty() {
        return Err("no core machine has joined: admission would have nowhere to run".to_owned());
    }
    Ok(principals)
}

/// The SHA-256 of a file, for the operator to compare with the release's.
pub(crate) fn file_sha256(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(crate::issuer::sha256_hex(&bytes))
}

/// What `fx cluster init` prints without `--yes`.
pub(crate) fn preview(c: &Cluster, init: &Init) -> Result<String, String> {
    let shown = |p: &Path| escape(p.to_string_lossy().as_bytes());
    let mut text = String::new();
    let _ = writeln!(
        text,
        "would get your client certificate from nl-people ({}) for your operator key, unless \
         the one in {} is good for 10 more minutes, then your Felix tokens for the control plane \
         {} and the brokers in tenant {}, as the operator in {} (an assertion from the issuer {} \
         for each that has no working refresh token in {}),",
        escape(c.issuer.people.join(",").as_bytes()),
        shown(&c.token_dir),
        escape(c.control_plane.address.as_bytes()),
        escape(c.control_plane.tenant.as_bytes()),
        shown(&c.issuer.cert_file),
        escape(c.issuer.name.as_bytes()),
        shown(&c.token_dir),
    );
    let _ = writeln!(
        text,
        "then turn on Felix's fleet feature {PUBLISHERS}, which stores who published each \
         record and which nobody can turn off, and run {} init for namespace {}, with admission \
         {}, which creates the namespace and \
         its system namespace, felixd's caches and system streams, its roles' policies, \
         those of the drivers {} included, and admission's spec. No other grant flag is passed: \
         never --grant-trim.",
        shown(&init.felixd),
        escape(init.namespace.as_bytes()),
        shown(&init.admission),
        crate::controlplane::driver_plugins()
            .collect::<Vec<_>>()
            .join(", "),
    );
    if init.namespace == SYSTEM {
        let _ = writeln!(
            text,
            "Admission takes the tenant's rules from felixd-system on each core machine that has \
             joined, which fx asks the issuer for."
        );
    }
    if init.namespace == SYSTEM {
        let names: Vec<&str> = logs::OF_SERVICES.iter().map(|(name, _)| *name).collect();
        let _ = writeln!(
            text,
            "Then it makes what the machines' services keep there, if it isn't there: {}.",
            names.join(", ")
        );
    }
    if let Some(names_module) = &init.names {
        let _ = writeln!(
            text,
            "Then it starts the name service ({}) from {}, by {} run.",
            programs::NAMES_ID,
            shown(names_module),
            shown(&init.felixd)
        );
    }
    if let Some(dir) = &init.programs {
        let chosen = programs::selected(dir);
        let ids: Vec<&str> = chosen.iter().map(|p| p.id).collect();
        let _ = writeln!(
            text,
            "Then it asks admission for {}, by {} run, in your name. The first answer can \
             take ten minutes on a new cluster.",
            ids.join(", "),
            shown(&init.felixd)
        );
        let mut streams: Vec<&str> = Vec::new();
        for stream in chosen.iter().flat_map(|p| p.said_by_machines()) {
            if !streams.contains(&stream) {
                streams.push(stream);
            }
        }
        let _ = writeln!(
            text,
            "It makes the streams that the machines' services write to for them: {}.",
            streams.join(", ")
        );
    }
    let _ = writeln!(
        text,
        "felixd sha256 {}\nadmission sha256 {}",
        file_sha256(&init.felixd)?,
        file_sha256(&init.admission)?,
    );
    if let Some(names_module) = &init.names {
        let _ = writeln!(
            text,
            "{} sha256 {}",
            programs::NAMES_ID,
            file_sha256(names_module)?
        );
    }
    if let Some(dir) = &init.programs {
        for program in programs::selected(dir) {
            let _ = writeln!(
                text,
                "{} sha256 {}",
                program.id,
                file_sha256(&program.file(dir))?
            );
        }
    }
    text.push_str("Compare them with their release before you run it again with --yes.\n");
    Ok(text)
}

/// How a program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exit {
    Code(i32),
    /// Killed by a signal.
    Signal,
}

/// Starts a program and waits for it. Tests use a fake.
pub(crate) trait Runner {
    fn run(&mut self, program: &Path, args: &[OsString]) -> Result<Exit, String>;
}

/// The real one: an empty environment, so no `FELIX_*` variable of the
/// person's reaches felixd beside the flags, and fx's own output streams.
pub(crate) struct Process;

impl Runner for Process {
    fn run(&mut self, program: &Path, args: &[OsString]) -> Result<Exit, String> {
        let status = std::process::Command::new(program)
            .args(args)
            .env_clear()
            .stdin(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("{}: {e}", program.display()))?;
        Ok(status.code().map_or(Exit::Signal, Exit::Code))
    }
}

/// How `fx cluster init` ended: the command of felixd's that ran last, and how
/// that ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ended {
    pub(crate) last: String,
    pub(crate) exit: Exit,
}

/// Where the operator's tokens are kept, and the time they are good by.
pub(crate) struct Kept<'a> {
    pub(crate) store: &'a crate::tokens::Store,
    pub(crate) now: &'a dyn Fn() -> u64,
}

/// Opens the control plane as the operator, with the token in a file.
pub(crate) type Open<'a> = &'a mut dyn FnMut(&Path) -> Result<Box<dyn Setup>, String>;

/// `fx cluster init --yes`: both tokens, the publishers' feature, `felixd
/// init` once and then a `felixd run` for `names` (when given) and each
/// program, until one fails. Each step can be repeated, so the whole can. The
/// tokens are made good for [`crate::tokens::MARGIN`] before each of felixd's
/// runs, which read them as they go.
pub(crate) fn init<L: Link + crate::tokens::Issuer>(
    c: &Cluster,
    init: &Init,
    kept: &Kept,
    link: &mut L,
    felix: &mut dyn crate::tokens::Felix,
    open: Open,
    runner: &mut dyn Runner,
) -> Result<Ended, String> {
    let mut tokens = |link: &mut L| -> Result<Tokens, String> {
        let now = (kept.now)();
        let mut good = |audience| crate::tokens::ensure(kept.store, audience, link, felix, now);
        Ok(Tokens {
            controlplane: good(Audience::ControlPlane)?.0,
            broker: good(Audience::Broker)?.0,
        })
    };
    // Asked for before anything is changed, so a cluster with no core machine
    // is left as it is.
    let copiers = if init.namespace == SYSTEM {
        let separation = policy::cluster_role_policies(&c.control_plane.tenant);
        if let Err(violations) =
            policy::verify_policy_separation(&c.control_plane.tenant, &separation)
        {
            return Err(format!(
                "system/worker RBAC policy separation check failed: {}",
                violations.join("; ")
            ));
        }
        copiers(link, &c.issuer.name)?
    } else {
        Vec::new()
    };
    let held = tokens(link)?;
    open(&held.controlplane)?.finalize(PUBLISHERS)?;
    let exit = runner.run(&init.felixd, &init_args(c, init, &held, &copiers))?;
    let mut ended = Ended {
        last: "felixd init".to_owned(),
        exit,
    };
    if init.namespace == SYSTEM && ended.exit == Exit::Code(0) {
        let held = tokens(link)?;
        let mut felix = open(&held.controlplane)?;
        felix.ensure_namespace(crate::controlplane::CONSOLES)?;
        for (name, what) in logs::OF_SERVICES {
            felix.make(&init.namespace, name, what)?;
        }
    }
    if let Some(names_module) = &init.names
        && ended.exit == Exit::Code(0)
    {
        let held = tokens(link)?;
        let args = programs::names_run_args(c, init, &held, names_module);
        if init.namespace == SYSTEM {
            policy::verify_system_program_args(&args)?;
        }
        ended = Ended {
            last: format!("felixd run for {}", programs::NAMES_ID),
            exit: runner.run(&init.felixd, &args)?,
        };
    }
    let Some(dir) = &init.programs else {
        return Ok(ended);
    };
    let mut made_streams: Vec<&'static str> = Vec::new();
    for program in programs::selected(dir) {
        if ended.exit != Exit::Code(0) {
            break;
        }
        let held = tokens(link)?;
        for stream in program.said_by_machines() {
            if !made_streams.contains(&stream) {
                open(&held.controlplane)?.make(
                    &init.namespace,
                    stream,
                    logs::What::Stream(logs::Kept::ForGood),
                )?;
                made_streams.push(stream);
            }
        }
        let args = programs::run_args(c, init, dir, &held, program);
        policy::verify_system_program_args(&args)?;
        ended = Ended {
            last: format!("felixd run for {}", program.id),
            exit: runner.run(&init.felixd, &args)?,
        };
    }
    Ok(ended)
}

/// The Felix principal an operator's assertions name: `op/<name>` under
/// the issuer (formation.md).
pub(crate) fn operator_principal(issuer_name: &str, operator: &str) -> String {
    crate::controlplane::principal_id(issuer_name, &format!("op/{operator}"))
}

/// What a remove-operator preview adds for the Felix revocation.
pub(crate) fn preview_revoke(issuer_name: &str, operator: &str, cp: Option<&CpConn>) -> String {
    let what = format!(
        "revoke the Felix principal of op/{} ({}), which ends the refresh chains and broker \
         sessions they hold",
        escape(operator.as_bytes()),
        operator_principal(issuer_name, operator)
    );
    match cp {
        Some(c) => format!(
            "Then, at the control plane {} in tenant {}: {what}.\n",
            escape(c.address.as_bytes()),
            escape(c.tenant.as_bytes())
        ),
        None => format!(
            "Then, at the control plane: {what}. A run with --yes needs --control-plane and its \
             settings, and sends nothing without them.\n"
        ),
    }
}

/// How a removal went.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Removed {
    /// The issuer's part: done, or the list had no such operator, which a
    /// second run after a lost revocation meets.
    pub(crate) issuer: Result<bool, Fail>,
    /// `nl-people`'s part, when the issuer's let it run: done, or its copy
    /// of the list had no such operator.
    pub(crate) people: Option<Result<bool, Fail>>,
    /// The control plane's part, when the issuer's let it run.
    pub(crate) revoked: Option<Result<Revoked, String>>,
}

/// `fx issuer remove-operator --yes`: the issuer first, so no new
/// assertion is signed, then `nl-people`'s copy of the list, so no new
/// client certificate is (sign-in.md, "Operators' certificates"), then the
/// principal in Felix, whose cutoff also refuses an assertion signed before
/// it (replace-compromised.md orders a machine's the same way). An operator
/// a list no longer holds is still removed from the other and revoked, so
/// a run that failed part way can be repeated. A failure at `nl-people`
/// does not hold back the revocation.
pub(crate) fn remove_operator(
    link: &mut dyn Link,
    people: &mut dyn crate::people::People,
    cp: &mut dyn ControlPlane,
    issuer_name: &str,
    operator: &str,
) -> Removed {
    use ninelives_join::wire::admin::{Command, Outcome};
    let ask = crate::issuer::Ask::RemoveOperator(operator.to_owned());
    let issuer = match crate::issuer::run(link, &ask) {
        Ok(_) => Ok(true),
        Err(Fail::Answered(Outcome::NotFound)) => Ok(false),
        Err(other) => Err(other),
    };
    if issuer.is_err() {
        return Removed {
            issuer,
            people: None,
            revoked: None,
        };
    }
    let command = Command::RemoveOperator {
        name: operator.to_owned(),
    };
    let people = Some(match people.ask(&command) {
        Ok(answer) if answer.outcome == Outcome::Done => Ok(true),
        Ok(answer) if answer.outcome == Outcome::NotFound => Ok(false),
        Ok(answer) => Err(Fail::Answered(answer.outcome)),
        Err(e) => Err(Fail::Error(e)),
    });
    let revoked = Some(cp.revoke(&operator_principal(issuer_name, operator)));
    Removed {
        issuer,
        people,
        revoked,
    }
}

/// The words for a removal, and its exit status: 0 when both parts were
/// done, 1 when the issuer refused, 2 when a part failed.
pub(crate) fn removed_text(operator: &str, removed: &Removed) -> (String, u8) {
    let who = escape(operator.as_bytes());
    let mut text = String::new();
    let mut code = 0;
    match &removed.issuer {
        Ok(true) => {
            let _ = writeln!(text, "removed operator {who} from the issuer's list");
        }
        Ok(false) => {
            let _ = writeln!(
                text,
                "the issuer's list has no operator {who}, or they were removed already"
            );
        }
        Err(Fail::Answered(outcome)) => {
            let ask = crate::issuer::Ask::RemoveOperator(operator.to_owned());
            let _ = writeln!(
                text,
                "{}; nothing was revoked",
                crate::issuer::answered(&ask, *outcome)
            );
            code = 1;
        }
        Err(Fail::Error(e)) => {
            let _ = writeln!(
                text,
                "{}; the issuer may have removed them: run it again, which also revokes them in \
                 Felix",
                escape(e.as_bytes())
            );
            code = 2;
        }
    }
    match &removed.people {
        Some(Ok(true)) => {
            let _ = writeln!(text, "removed operator {who} from nl-people's list");
        }
        Some(Ok(false)) => {
            let _ = writeln!(
                text,
                "nl-people's list has no operator {who}, or they were removed already"
            );
        }
        Some(Err(Fail::Answered(outcome))) => {
            let _ = writeln!(
                text,
                "nl-people answered {outcome:?}: they may still get a client certificate for an \
                 hour at a time; run it again"
            );
            code = 2;
        }
        Some(Err(Fail::Error(e))) => {
            let _ = writeln!(
                text,
                "{}; nl-people may still give them a client certificate: run it again",
                escape(e.as_bytes())
            );
            code = 2;
        }
        None => {}
    }
    match &removed.revoked {
        Some(Ok(Revoked::Ended(n))) => {
            let _ = writeln!(
                text,
                "revoked op/{who} in Felix: {n} refresh chain{} ended",
                if *n == 1 { "" } else { "s" }
            );
        }
        Some(Ok(Revoked::Partly)) => {
            let _ = writeln!(
                text,
                "revoked op/{who}'s refresh chains in Felix; a control-plane member predates \
                 revocations, so run it again once the upgrade finishes"
            );
            code = 2;
        }
        Some(Err(e)) => {
            let _ = writeln!(
                text,
                "the Felix revocation failed: {}. Their refresh chains still work: run it again",
                escape(e.as_bytes())
            );
            code = 2;
        }
        None => {}
    }
    (text, code)
}

#[cfg(test)]
mod tests;
