//! `fx credential`: stored passwords and keys (docs/components/credentials.md).
//!
//! The value is read from the terminal, which shows none of it, or from
//! standard input, and never from an argument, which every program on the
//! device can see. `ninelives-start` seals it here to the core machines' keys
//! before it is sent (C1), and no command here shows one again (C2).
//!
//! The request is signed with the key the person signs in with, since the core
//! machines take nobody else's word for it (C7).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ninelives_join::felixtoken::{MACHINES_ACTION, MACHINES_ROLE};
use ninelives_reader::credentials::{Credentials, State, Version};
use ninelives_reader::settings::Setting as Connection;
use ninelives_start::credential::{self, Came, Person, Sent};
use ninelives_start::typed::CONTROL;
use nl_credentials::cert::{Root, Signer};
use nl_credentials::sealed::{MAX_VALUE, SealingKey, Secret};
use nl_credentials::target::{Target, Targets};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::config::{Command, conn};
use crate::conn::{self as reach, Conn};
use crate::controlplane::{CpConn, Grants};
use crate::render::{escape, escaped};

/// How long admission has, and then the core machines, unless `--wait-secs`
/// says otherwise.
const WAIT_SECS: u64 = 60;

/// How long a value is that a core machine draws, unless `--bytes` says
/// otherwise.
const BYTES: u8 = 32;

/// Where the credentials root is, `trust/credentials.pem` of any machine.
const ROOT: (&str, &str) = ("--credentials-root", "FX_CREDENTIALS_ROOT");

/// What `fx credential` was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    Set {
        name: String,
        targets: Targets,
        note: String,
        root: PathBuf,
    },
    Make {
        name: String,
        targets: Targets,
        bytes: u8,
    },
    End {
        name: String,
        version: u32,
    },
    Remove {
        name: String,
    },
    List,
}

/// A command to run, as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Given {
    pub(crate) ask: Ask,
    pub(crate) wait: Duration,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// `fx credential recovery-key`, as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryKey {
    pub(crate) yes: bool,
    pub(crate) control_plane: CpConn,
}

impl Ask {
    /// The command, for messages.
    pub(crate) fn command(&self) -> &'static str {
        match self {
            Ask::Set { .. } => "credential set",
            Ask::Make { .. } => "credential make",
            Ask::End { .. } => "credential end",
            Ask::Remove { .. } => "credential rm",
            Ask::List => "credential ls",
        }
    }
}

const USAGE: &str = "give fx credential set <name> --for <target>, make <name> --for cluster=<key>, \
                     ls, end <name> --version <n>, rm <name> or recovery-key";

/// `fx credential`'s words and flags, after the word `credential`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut yes = false;
    let mut targets: Vec<Target> = Vec::new();
    let mut once: BTreeMap<&str, String> = BTreeMap::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = |what: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs {what}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--yes" => yes = true,
            "--for" => targets.push(target(&value("where the value may go")?)?),
            "--value" => {
                return Err(
                    "a value is not given as an argument, where every program on this \
                            device can see it: fx asks for it, or reads it from standard input"
                        .to_owned(),
                );
            }
            flag @ ("--note" | "--bytes" | "--version" | "--wait-secs" | "--credentials-root") => {
                let value = value("a value")?;
                if once.insert(flag, value).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            flag if flag.starts_with('-') => {
                let Some(flag) = Connection::ALL
                    .iter()
                    .map(|s| s.flag())
                    .find(|f| *f == flag)
                else {
                    return Err(format!(
                        "unknown flag {:?} for fx credential",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value("a value")?));
            }
            word => words.push(word),
        }
    }
    let takes: &[&str] = match words.first() {
        Some(&"set") => &["--for", "--note", "--credentials-root", "--wait-secs"],
        Some(&"make") => &["--for", "--bytes", "--wait-secs"],
        Some(&"end") => &["--version", "--wait-secs"],
        Some(&"rm") => &["--wait-secs"],
        Some(&"recovery-key") => &["--yes"],
        _ => &[],
    };
    let is_given = once.keys().copied();
    let is_given = is_given.chain((!targets.is_empty()).then_some("--for"));
    for flag in is_given.chain(yes.then_some("--yes")) {
        if !takes.contains(&flag) {
            return match words.first() {
                Some(word) => Err(format!(
                    "{flag} is not for fx credential {}",
                    escape(word.as_bytes())
                )),
                None => Err(USAGE.to_owned()),
            };
        }
    }
    let targets = || {
        Targets::new(targets.clone()).ok_or_else(|| {
            "give --for, up to 8 times, each target once: iscsi=<ip>:<port>, \
             ceph=<ip>:<port>,…, web=https://…/, bucket=https://…, ssh=<scope> or, for make alone, \
             cluster=<key>"
                .to_owned()
        })
    };
    let ask = match words.as_slice() {
        ["set", name] => {
            let targets = targets()?;
            if targets.is_cluster() {
                return Err(
                    "a key of the cluster's own is made there and never set, with \
                            fx credential make"
                        .to_owned(),
                );
            }
            let root = once.remove(ROOT.0).or_else(|| env(ROOT.1));
            Ask::Set {
                name: credential(name)?,
                targets,
                note: once.remove("--note").unwrap_or_default(),
                root: root.filter(|r| !r.is_empty()).map(PathBuf::from).ok_or(
                    "--credentials-root or FX_CREDENTIALS_ROOT is required: \
                     trust/credentials.pem as it is on any machine of the cluster, which says \
                     whose keys the value may be sealed to",
                )?,
            }
        }
        ["make", name] => Ask::Make {
            name: credential(name)?,
            targets: targets()?,
            bytes: match once.get("--bytes") {
                None => BYTES,
                Some(n) => n
                    .parse()
                    .ok()
                    .filter(|n| (16..=64).contains(n))
                    .ok_or("--bytes is 16 to 64")?,
            },
        },
        ["end", name] => Ask::End {
            name: credential(name)?,
            version: once
                .get("--version")
                .ok_or("give the version to end with --version; fx credential ls shows them")?
                .parse()
                .ok()
                .filter(|v| *v > 0)
                .ok_or("--version is a number from 1")?,
        },
        ["rm", name] => Ask::Remove {
            name: credential(name)?,
        },
        ["ls"] => Ask::List,
        ["recovery-key"] => {
            if json {
                return Err("--json is not for fx credential recovery-key".to_owned());
            }
            let control_plane = crate::controlplane::settings(&given, env)?
                .ok_or("--control-plane or FX_CONTROL_PLANE is required")?;
            return Ok(Command::RecoveryKey(Box::new(RecoveryKey {
                yes,
                control_plane,
            })));
        }
        _ => return Err(USAGE.to_owned()),
    };
    let wait = match once.get("--wait-secs") {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    Ok(Command::Credential(Box::new(Given {
        ask,
        wait: Duration::from_secs(wait),
        json,
        conn: conn(&given, env)?,
    })))
}

/// A credential's name as it is given: the last part of the full one.
fn credential(text: &str) -> Result<String, String> {
    let fits = (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    fits.then(|| text.to_owned()).ok_or_else(|| {
        format!(
            "{:?} is no credential's name, which is 1 to 64 of a-z, 0-9 and -",
            escape(text.as_bytes())
        )
    })
}

/// Reads one `--for`.
fn target(text: &str) -> Result<Target, String> {
    let (kind, at) = text.split_once('=').unwrap_or((text, ""));
    let (read, like) = match kind {
        "iscsi" => (
            at.parse().ok().map(Target::Iscsi),
            "iscsi=<ip>:<port>, such as iscsi=10.0.0.5:3260",
        ),
        "ceph" => (
            at.split(',')
                .map(|m| m.parse().ok())
                .collect::<Option<_>>()
                .and_then(Target::ceph),
            "ceph=<ip>:<port>,…, one for each of its monitors",
        ),
        "web" => (
            Target::web(at),
            "web=https://…/, the part of a site whose requests may carry it, up to a /",
        ),
        "bucket" => (
            Target::bucket(at),
            "bucket=https://<host>/<bucket>, with no / at its end",
        ),
        "cluster" => (
            Target::cluster(at),
            "cluster=<key>, such as cluster=images-key",
        ),
        "ssh" => (Target::ssh(at), "ssh=<scope>, such as ssh=web-1"),
        _ => (None, "iscsi=…, ceph=…, web=…, bucket=…, ssh=… or cluster=…"),
    };
    read.ok_or_else(|| {
        format!(
            "--for {:?} is no target; write it like {like}",
            escape(text.as_bytes())
        )
    })
}

/// Reads the value: from the terminal without showing it, twice, since a
/// mistake wouldn't be seen; or from standard input to its end.
pub(crate) fn value(name: &str) -> Result<Secret, String> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        // At its full length from the start: a buffer that grows leaves what
        // it held behind in memory.
        let most = MAX_VALUE.saturating_add(3);
        let mut read = Zeroizing::new(Vec::with_capacity(most));
        let limit = u64::try_from(most).unwrap_or(u64::MAX);
        let mut stdin = stdin.lock().take(limit);
        stdin
            .read_to_end(&mut read)
            .map_err(|e| format!("read the value from standard input: {e}"))?;
        return piped(&read);
    }
    let first = hidden(&format!("Value of {name} (not shown): "))?;
    let again = hidden("The same again: ")?;
    if first != again {
        return Err("the two are not the same; nothing was sent".to_owned());
    }
    secret(&first)
}

/// What came over standard input, without the one end of line that `echo` and
/// editors put after a text. A key in bytes that are no text is taken whole.
fn piped(read: &[u8]) -> Result<Secret, String> {
    let line = read.strip_suffix(b"\n");
    let line = line.map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let is_text = std::str::from_utf8(read).is_ok();
    secret(line.filter(|_| is_text).unwrap_or(read))
}

fn secret(value: &[u8]) -> Result<Secret, String> {
    Secret::new(value.to_vec()).ok_or_else(|| "a value is 1 byte to 8 KiB long".to_owned())
}

/// Asks for one line on the terminal, which shows none of it.
fn hidden(prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    use rustix::termios::{LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr};
    let stdin = std::io::stdin();
    let failed = |e: rustix::io::Errno| format!("the terminal can't be kept from showing it: {e}");
    let before = tcgetattr(&stdin).map_err(failed)?;
    let mut quiet = before.clone();
    // Ctrl+C comes as a character too: a program that is stopped here would
    // leave the terminal showing nothing.
    quiet
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
    // One byte at a time, however long that takes.
    quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
    quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{prompt}");
    let _ = stderr.flush();
    tcsetattr(&stdin, OptionalActions::Flush, &quiet).map_err(failed)?;
    let line = line(&mut || {
        let mut byte = [0];
        loop {
            match rustix::io::read(&stdin, &mut byte) {
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(format!("read the terminal: {e}")),
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(byte.first().copied()),
            }
        }
    });
    let shown = tcsetattr(&stdin, OptionalActions::Now, &before).map_err(failed);
    let _ = writeln!(stderr);
    let line = line?;
    shown?;
    Ok(line)
}

/// One line as it is typed, byte by byte, since a buffer of the standard
/// library's would keep a copy. Backspace and Ctrl+U work as they do in a line
/// that is shown.
fn line(
    next: &mut dyn FnMut() -> Result<Option<u8>, String>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_VALUE.saturating_add(1)));
    loop {
        match next()? {
            Some(b'\n' | b'\r') => return Ok(line),
            Some(3) => return Err("stopped; nothing was sent".to_owned()),
            None | Some(4) => return Err("nothing was given; nothing was sent".to_owned()),
            // A letter may be several bytes, of which all but the first are 0b10xxxxxx.
            Some(8 | 127) => while line.pop().is_some_and(|b| b & 0xc0 == 0x80) {},
            Some(21) => line.clear(),
            Some(_) if line.len() >= MAX_VALUE => {
                return Err("a value is at most 8 KiB long".to_owned());
            }
            Some(byte) => line.push(byte),
        }
    }
}

/// The credentials root in `file`: one certificate, or two while the old one
/// is being replaced.
pub(crate) fn root(file: &Path) -> Result<Root, String> {
    let shown = file.display();
    let ders = CertificateDer::pem_file_iter(file)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("{shown}: {e}"))?;
    if ders.is_empty() {
        return Err(format!("{shown} holds no certificate"));
    }
    Root::new(ders.iter().map(AsRef::as_ref))
        .ok_or_else(|| format!("{shown} holds a certificate that is no root"))
}

/// The key that `conn` connects with, and the principal its certificate names.
pub(crate) fn signer(conn: &Conn) -> Result<(Signer, String), String> {
    let (cert, key) = conn.identity.as_ref().ok_or(
        "a request for a credential is signed with your own certificate: give it and its key \
         with --cert-file and --key-file",
    )?;
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    let chain: Vec<Vec<u8>> = chain.iter().map(|der| der.to_vec()).collect();
    reach::check_private(key)?;
    let key =
        PrivatePkcs8KeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let key = Zeroizing::new(key.secret_pkcs8_der().to_vec());
    let principal = chain.first().and_then(|leaf| principal(leaf)).ok_or(
        "your certificate names no person, so the core machines would not take a request signed \
         with it",
    )?;
    let signer = Signer::new(&key, chain);
    Ok((
        signer.ok_or("your key signs nothing that the core machines read: it is not P-256")?,
        principal,
    ))
}

/// The principal that a People certificate names, by Felix's id.
fn principal(leaf: &[u8]) -> Option<String> {
    let cert = ninelives_join::der::parse(leaf).ok()?;
    let mut names = ninelives_join::der::sans(&cert).ok()?.into_iter();
    names.find_map(|name| match name {
        ninelives_join::der::San::Uri(uri) => {
            let uri = std::str::from_utf8(uri).ok()?;
            uri.strip_prefix("felix:principal:").map(str::to_owned)
        }
        _ => None,
    })
}

/// What to send for `ask`, with the value read; `None` for a list.
pub(crate) fn sends(ask: &Ask, value: Option<Secret>) -> Option<(&str, credential::Ask)> {
    match ask {
        Ask::Set {
            name,
            targets,
            note,
            ..
        } => value.map(|value| {
            let set = credential::Ask::Set {
                targets: targets.clone(),
                value,
                note: note.clone(),
            };
            (name.as_str(), set)
        }),
        Ask::Make {
            name,
            targets,
            bytes,
        } => {
            let make = credential::Ask::Make {
                targets: targets.clone(),
                bytes: *bytes,
            };
            Some((name, make))
        }
        Ask::End { name, version } => Some((name, credential::Ask::End { version: *version })),
        Ask::Remove { name } => Some((name, credential::Ask::Delete)),
        Ask::List => None,
    }
}

/// Who asks, for `ninelives-start`.
pub(crate) fn person<'a>(
    conn: &'a Conn,
    (signer, principal): &'a (Signer, String),
    root: Option<&'a Root>,
    now_s: u64,
) -> Person<'a> {
    Person {
        tenant: &conn.tenant,
        principal,
        signer,
        root,
        now_s,
    }
}

/// What a request came to, for people.
pub(crate) fn text(ask: &Ask, name: &str, sent: &Sent, wait: Duration) -> String {
    let mut out = String::new();
    let which = format!("{} version {}", e(name), sent.version);
    let _ = writeln!(out, "request sys.intake:{} in {CONTROL}", sent.request);
    let ends = matches!(ask, Ask::End { .. } | Ask::Remove { .. });
    let all = matches!(ask, Ask::Remove { .. });
    match &sent.came {
        Came::Refused {
            reason,
            word,
            detail,
        } => {
            let why = word.as_deref().unwrap_or(reason);
            let _ = writeln!(out, "refused by admission: {}: {}", e(why), e(detail));
        }
        Came::Done(version) if ends => {
            let what = if all {
                format!("every version of {}, up to {}, has", e(name), sent.version)
            } else {
                format!("{which} has")
            };
            let _ = writeln!(out, "{what} ended");
            still(&mut out, version);
        }
        Came::Done(version) => {
            let held = version.told().map(|t| t.held_by.len()).unwrap_or_default();
            let _ = writeln!(out, "{which} is in use, on {held} core machines");
        }
        Came::Lost(version) => {
            let _ = writeln!(
                out,
                "{which} is {}, and not with the value of this request: somebody else set it at \
                 the same time; ask again for the next version",
                version.state().as_str()
            );
        }
        Came::NotTaken(refused) => {
            let _ = writeln!(out, "the core machines did not take it:");
            refusals(&mut out, refused);
        }
        Came::NotYet { version, refused } => {
            let state = match version.0.is_empty() {
                true => "no core machine has told of it",
                false if ends => "it has not ended",
                false => version.state().as_str(),
            };
            let _ = writeln!(
                out,
                "{which}: {state} after {} seconds. It needs more than half of the core \
                 machines, and goes on by itself when they are there; fx credential ls shows it",
                wait.as_secs()
            );
            refusals(&mut out, refused);
        }
    }
    out
}

/// The machines that may still give out what has ended.
fn still(out: &mut String, version: &Version) {
    let missing = version.missing();
    if !missing.is_empty() {
        let _ = writeln!(
            out,
            "still given out by {}, until it hears of the end",
            e(&missing.into_iter().collect::<Vec<_>>().join(", "))
        );
    }
}

fn refusals(out: &mut String, refused: &[ninelives_reader::credentials::Refused]) {
    for r in refused {
        let _ = writeln!(out, "  {}: {}: {}", e(&r.machine), e(&r.word), e(&r.reason));
    }
}

/// 0 when it is as it was asked, 1 when it was refused or is somebody else's,
/// and 2 when it isn't known yet, or some machines still give it out.
pub(crate) fn code(sent: &Sent) -> u8 {
    match &sent.came {
        Came::Done(version) => match version.missing().is_empty() {
            true => 0,
            false => 2,
        },
        Came::Refused { .. } | Came::Lost(_) | Came::NotTaken(_) => 1,
        Came::NotYet { .. } => 2,
    }
}

/// What a request came to, for programs.
pub(crate) fn json(ask: &Ask, name: &str, sent: &Sent) -> String {
    let refused = |all: &[ninelives_reader::credentials::Refused]| -> Vec<Value> {
        all.iter()
            .map(|r| json!({"machine": r.machine, "word": r.word, "reason": r.reason}))
            .collect()
    };
    let (outcome, state, more) = match &sent.came {
        Came::Refused {
            reason,
            word,
            detail,
        } => (
            "refused",
            None,
            json!([{"by": "admission", "reason": reason, "word": word, "detail": detail}]),
        ),
        Came::Done(version) => ("done", Some(version), json!([])),
        Came::Lost(version) => ("lost", Some(version), json!([])),
        Came::NotTaken(r) => ("refused", None, refused(r).into()),
        Came::NotYet {
            version,
            refused: r,
        } => ("waits", Some(version), refused(r).into()),
    };
    let value = json!({
        "command": ask.command(),
        "credential": name,
        "version": sent.version,
        "intake": sent.request,
        "namespace": CONTROL,
        "outcome": outcome,
        "state": state.map(|v| v.state().as_str()),
        "missing": state.map(Version::missing),
        "refusals": more,
        "complete": true,
    });
    escaped(value).to_string()
}

/// Every credential and its versions, for people.
pub(crate) fn list_text(all: &Credentials) -> String {
    if all.0.is_empty() {
        return "no credentials\n".to_owned();
    }
    let mut out = String::new();
    for (name, versions) in &all.0 {
        let _ = writeln!(out, "{}", e(name));
        for (number, version) in versions {
            let state = version.state();
            let _ = write!(out, "  version {number}: {}", state.as_str());
            if let Some((targets, by)) = version.set() {
                let _ = write!(out, ", for {}, set by {}", e(&for_text(targets)), e(by));
            }
            if state != State::Ended
                && let Some(told) = version.told().filter(|t| !t.held_by.is_empty())
            {
                let held: Vec<_> = told.held_by.iter().map(|m| e(m)).collect();
                let _ = write!(out, ", on {}", held.join(", "));
            }
            out.push('\n');
            if state == State::Ended && !version.missing().is_empty() {
                out.push_str("    ");
                still(&mut out, version);
            }
        }
    }
    out
}

/// Targets as `--for` takes them.
fn for_text(targets: &Value) -> String {
    let Some(targets) = Targets::from_json(targets) else {
        return targets.to_string();
    };
    let one = |target: &Target| match target {
        Target::Iscsi(at) => format!("iscsi={at}"),
        Target::Ceph(monitors) => {
            let all: Vec<_> = monitors.iter().map(ToString::to_string).collect();
            format!("ceph={}", all.join(","))
        }
        Target::Web(url) => format!("web={url}"),
        Target::Bucket(url) => format!("bucket={url}"),
        Target::Cluster(key) => format!("cluster={key}"),
        Target::Ssh(scope) => format!("ssh={scope}"),
    };
    let all: Vec<_> = targets.as_slice().iter().map(one).collect();
    all.join(" and ")
}

/// The same for programs.
pub(crate) fn list_json(all: &Credentials) -> String {
    let version = |(number, version): (&u32, &Version)| {
        let set = version.set();
        json!({
            "version": number,
            "state": version.state().as_str(),
            "for": set.map(|(targets, _)| targets),
            "set_by": set.map(|(_, by)| by),
            "in": version.told().map(|t| &t.held_by),
            "missing": version.missing(),
        })
    };
    let one = |(name, versions): (&String, &BTreeMap<u32, Version>)| {
        json!({
            "credential": name,
            "versions": versions.iter().map(version).collect::<Vec<_>>(),
        })
    };
    let all: Vec<_> = all.0.iter().map(one).collect();
    escaped(json!({"credentials": all, "complete": true})).to_string()
}

/// The object of the rule that names the recovery key
/// (credentials.md, "Which machines are core").
fn recovery_rule(tenant: &str, key: &SealingKey) -> crate::controlplane::Policy {
    let public = key.public();
    let hex: String = public
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    crate::controlplane::Policy {
        subject: MACHINES_ROLE.to_owned(),
        object: format!("stream:{tenant}/system.sys/ask.credential.recovery={hex}"),
        action: MACHINES_ACTION.to_owned(),
    }
}

/// What `fx credential recovery-key` prints without `--yes`.
pub(crate) fn recovery_preview(conn: &CpConn) -> String {
    format!(
        "would make a key on this device, show its private half once, and write its public half \
         as a rule of tenant {} at the control plane {}. Every credential is sealed to it from \
         then on, the ones there are now too, so whoever has the private half and a copy of the \
         sealed values can read them all.\n\
         Have a place for it that is off the cluster, on paper or in a password manager, and run \
         it again with --yes.\n",
        e(&conn.tenant),
        e(&conn.address)
    )
}

/// Makes the recovery key, shows it with `show` and then writes the rule: a
/// key that nobody could write down is named nowhere.
pub(crate) fn recovery_key(
    tenant: &str,
    grants: &mut dyn Grants,
    show: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<(), String> {
    let key = SealingKey::generate().ok_or("this device has no randomness")?;
    let paper = key.to_paper();
    let shown = Zeroizing::new(format!(
        "The recovery key, shown this once. Keep it off the cluster:\n\n  {}\n\n",
        paper.as_str()
    ));
    show(&shown).map_err(|e| format!("the key could not be shown, so it is not used: {e}"))?;
    grants
        .add_rule(&recovery_rule(tenant, &key))
        .map_err(|why| format!("{why}. The key shown is not used: throw it away and ask again"))
}

/// `text` made safe to print.
fn e(text: &str) -> String {
    escape(text.as_bytes())
}

#[cfg(test)]
mod tests;
