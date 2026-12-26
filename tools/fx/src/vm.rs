//! `fx vm create|start|stop|delete|reconfigure|describe`: VMs by typed
//! request (vm-placement.md, volumes-and-networks.md). `fx vm import` is
//! [`crate::import`]'s.
//!
//! Each request is sent and waited for as `fx volume`'s are
//! ([`crate::typed`]): `vm-placement` answers it. A VM's description is the
//! body of `ninelives:vm/create@1`, given by flags or whole in a JSON file,
//! and checked here against what `vm-placement` takes before anything is
//! sent, so a mistake is said before it reaches the cluster.
//!
//! `reconfigure` sends the description whole as `ninelives:vm/reconfigure@1`
//! with `if` on the latest granted request about the VM: another size, read
//! from the description admission last granted, or a description given whole
//! in a file. `describe` prints that description with every disk named by
//! its volume, which is how a reconfigure names them, so it can be edited and
//! sent back.

use std::io::Read as _;
use std::time::Duration;

use serde_json::{Value, json};

use ninelives_reader::settings::Setting as Connection;
use ninelives_start::describe;
use ninelives_start::given::vm_name;

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::escape;
use crate::typed::{AfterDelete, Ask, Change, Given};

/// Largest file `-f` or `--ssh-key` reads: a description is a request's body,
/// and a request is a record.
const MAX_FILE: u64 = 64 << 10;

/// `fx vm describe`: a VM's description, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Describe {
    pub(crate) name: String,
    pub(crate) json: bool,
    pub(crate) conn: Box<ninelives_reader::conn::Conn>,
}

/// The flags `fx vm` was given, before they are a request.
#[derive(Default)]
struct Flags {
    file: Option<String>,
    vcpus: Option<String>,
    memory: Option<String>,
    image: Option<String>,
    user: Option<String>,
    host_name: Option<String>,
    volumes: Option<String>,
    seen: Option<String>,
    wait: Option<String>,
    disks: Vec<String>,
    networks: Vec<String>,
    labels: Vec<String>,
    ssh_keys: Vec<String>,
}

impl Flags {
    /// The flags given, by name, for saying which a word does not take.
    fn given(&self) -> Vec<&'static str> {
        let one = [
            ("-f", self.file.is_some()),
            ("--vcpus", self.vcpus.is_some()),
            ("--memory", self.memory.is_some()),
            ("--image", self.image.is_some()),
            ("--user", self.user.is_some()),
            ("--host-name", self.host_name.is_some()),
            ("--volumes", self.volumes.is_some()),
            ("--if", self.seen.is_some()),
            ("--disk", !self.disks.is_empty()),
            ("--network", !self.networks.is_empty()),
            ("--label", !self.labels.is_empty()),
            ("--ssh-key", !self.ssh_keys.is_empty()),
        ];
        one.into_iter()
            .filter(|(_, g)| *g)
            .map(|(f, _)| f)
            .collect()
    }

    /// Those that describe a VM.
    fn vm(&self) -> describe::Flags {
        describe::Flags {
            vcpus: self.vcpus.clone(),
            memory: self.memory.clone(),
            image: self.image.clone(),
            user: self.user.clone(),
            host_name: self.host_name.clone(),
            disks: self.disks.clone(),
            networks: self.networks.clone(),
            labels: self.labels.clone(),
            ssh_keys: self.ssh_keys.clone(),
        }
    }
}

/// `fx vm`'s words and flags, after the word `vm`, for every word but
/// `import`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut flags = Flags::default();
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        let once = |slot: &mut Option<String>, value: String| match slot.replace(value) {
            Some(_) => Err(format!("{arg} given twice")),
            None => Ok(()),
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "-f" | "--file" => once(&mut flags.file, value()?)?,
            "--vcpus" => once(&mut flags.vcpus, value()?)?,
            "--memory" => once(&mut flags.memory, value()?)?,
            "--image" => once(&mut flags.image, value()?)?,
            "--user" => once(&mut flags.user, value()?)?,
            "--host-name" => once(&mut flags.host_name, value()?)?,
            "--volumes" => once(&mut flags.volumes, value()?)?,
            "--if" => once(&mut flags.seen, value()?)?,
            "--wait-secs" => once(&mut flags.wait, value()?)?,
            "--disk" => flags.disks.push(value()?),
            "--network" => flags.networks.push(value()?),
            "--label" => flags.labels.push(value()?),
            "--ssh-key" => flags.ssh_keys.push(value()?),
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx vm",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }
    let usage = "give fx vm create|start|stop|delete|reconfigure|describe <name>, or fx vm import \
                 <file> --dry-run";
    let (word, name) = match words.as_slice() {
        [word, name] => (*word, vm_name(name)?),
        _ => return Err(usage.to_owned()),
    };
    // What each word takes beside --json and the settings.
    let takes: &[&str] = match word {
        "create" => &[
            "-f",
            "--vcpus",
            "--memory",
            "--image",
            "--user",
            "--host-name",
            "--disk",
            "--network",
            "--label",
            "--ssh-key",
        ],
        "reconfigure" => &["-f", "--vcpus", "--memory", "--if"],
        "delete" => &["--volumes"],
        "start" | "stop" | "describe" => &[],
        _ => return Err(usage.to_owned()),
    };
    if let Some(flag) = flags.given().into_iter().find(|f| !takes.contains(f)) {
        return Err(format!("{flag} is not for fx vm {word}"));
    }
    if word == "describe" {
        if flags.wait.is_some() {
            return Err("--wait-secs is not for fx vm describe, which sends nothing".to_owned());
        }
        return Ok(Command::VmDescribe(Box::new(Describe {
            name,
            json,
            conn: conn(&given, env)?,
        })));
    }
    let wait = match flags.wait.as_deref() {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    let ask = match word {
        "create" => Ask::VmCreate {
            body: create(&name, &flags)?,
            name,
        },
        "reconfigure" => reconfigure(name, &flags)?,
        "start" => Ask::VmStart { name },
        "stop" => Ask::VmStop { name },
        _ => Ask::VmDelete {
            volumes: match flags.volumes.as_deref() {
                Some("keep") => AfterDelete::Keep,
                Some("delete") => AfterDelete::Delete,
                Some(_) => return Err("--volumes is keep or delete".to_owned()),
                None => {
                    return Err(format!(
                        "say what happens to {name}'s volumes: --volumes keep, or --volumes \
                         delete, which deletes every volume it has"
                    ));
                }
            },
            name,
        },
    };
    Ok(Command::Typed(Box::new(Given {
        ask,
        wait: Duration::from_secs(wait),
        json,
        conn: conn(&given, env)?,
    })))
}

/// The body of a create, from the file or the flags.
fn create(name: &str, flags: &Flags) -> Result<Value, String> {
    let body = match &flags.file {
        Some(path) => {
            let others = flags.given();
            if let Some(flag) = others.iter().find(|f| **f != "-f") {
                return Err(format!(
                    "give the VM in the file or by flags, not both: {flag} is beside -f"
                ));
            }
            from_file(path)?
        }
        None => describe::described(name, &flags.vm(), ssh_keys)?,
    };
    describe::check(&body)?;
    Ok(body)
}

fn reconfigure(name: String, flags: &Flags) -> Result<Ask, String> {
    let seen = flags
        .seen
        .as_deref()
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| "--if is a request's offset on sys.intake, as fx vm describe says")
        })
        .transpose()?;
    if let Some(path) = &flags.file {
        if flags.vcpus.is_some() || flags.memory.is_some() {
            return Err(
                "give the description whole with -f, or another size with --vcpus and \
                 --memory, not both"
                    .to_owned(),
            );
        }
        let body = from_file(path)?;
        describe::check(&body)?;
        return Ok(Ask::VmWhole {
            vm: name,
            body,
            seen,
        });
    }
    if seen.is_some() {
        return Err("--if goes with -f".to_owned());
    }
    // Both are within their limits, so they fit.
    let vcpus = flags
        .vcpus
        .as_deref()
        .map(|v| describe::vcpus("--vcpus", v))
        .transpose()?
        .and_then(|v| u16::try_from(v).ok());
    let memory_mib = flags
        .memory
        .as_deref()
        .map(|m| describe::memory("--memory", m))
        .transpose()?
        .and_then(|m| u32::try_from(m).ok());
    if vcpus.is_none() && memory_mib.is_none() {
        return Err(
            "say what changes: --vcpus, --memory, or the description whole with -f, as fx vm \
             describe prints it"
                .to_owned(),
        );
    }
    Ok(Ask::Vm {
        vm: name,
        change: Change::Size { vcpus, memory_mib },
    })
}

/// A file's bytes, at most [`MAX_FILE`].
fn read_file(path: &str, flag: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(MAX_FILE.saturating_add(1))
                .read_to_end(&mut bytes)
        })
        .map_err(|e| format!("{flag} {}: {e}", escape(path.as_bytes())))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE {
        return Err(format!(
            "{flag} {}: over {} KiB",
            escape(path.as_bytes()),
            MAX_FILE >> 10
        ));
    }
    Ok(bytes)
}

/// A description, whole, from a JSON file.
fn from_file(path: &str) -> Result<Value, String> {
    let bytes = read_file(path, "-f")?;
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("-f {}: not JSON: {e}", escape(path.as_bytes())))
}

/// The public keys in a file such as `~/.ssh/id_ed25519.pub`: each line that
/// is not empty or a comment.
fn ssh_keys(path: &str) -> Result<Vec<String>, String> {
    let bytes = read_file(path, "--ssh-key")?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("--ssh-key {}: not UTF-8", escape(path.as_bytes())))?;
    let keys: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    if keys.is_empty() {
        return Err(format!(
            "--ssh-key {}: no key in it",
            escape(path.as_bytes())
        ));
    }
    Ok(keys)
}

/// What `fx vm describe` prints: the description, for people as JSON to edit
/// and give back with `-f`, and with `--json` beside where it was read.
pub(crate) fn described(name: &str, body: &Value, decision: u64, seen: u64, json: bool) -> String {
    // What came from the log is made safe to print, as everywhere in fx.
    let body = crate::render::escaped(body.clone());
    if json {
        let value = json!({"vm": name, "decision": decision, "if": seen, "body": body});
        return value.to_string() + "\n";
    }
    serde_json::to_string_pretty(&body).unwrap_or_default() + "\n"
}

#[cfg(test)]
mod tests;
