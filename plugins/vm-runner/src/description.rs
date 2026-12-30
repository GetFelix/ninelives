//! The description (app-runner.md, "The description"): canonical JSON that
//! the client writes from the entry, admission checks, the VM's entry holds
//! and the VM driver hands the guest on the disk with serial `app`. It holds
//! no secret. [`Description::read`] takes the disk's bytes up to the first
//! NUL and checks every field; anything it does not know is refused, so a
//! description a newer client wrote is never half followed.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

/// The description format this runner reads.
pub const FORMAT: u32 = 1;
/// The largest description: the disk the driver writes it to.
pub const MAX_BYTES: usize = 64 * 1024;
/// Containers in one VM: disks `c0` to `c3`.
pub const MAX_CONTAINERS: usize = 4;
/// A VM's disks: the runner, the description, the containers' images and
/// the volumes.
pub const MAX_DISKS: usize = 8;
/// Questions a description may answer: the channel names one by a byte.
pub const MAX_ANSWERS: usize = 32;
/// Longest volume name: its disk's serial, `v-<name>`, is at most 20.
pub const MAX_VOLUME_NAME: usize = 18;
const MAX_ARGS: usize = 256;
const MAX_ENV: usize = 256;
const MAX_TEXT: usize = 4096;
const MAX_VALUE: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Description {
    pub format: u32,
    pub containers: Vec<Container>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub generate: Vec<Generate>,
    #[serde(default)]
    pub answers: Vec<Answer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Container {
    pub name: String,
    /// The disk serial of its flattened image, `c0` to `c3`.
    pub disk: String,
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// `uid`, `uid:gid`, or a name the image's `/etc/passwd` holds, with an
    /// optional `:group`. Root when empty.
    #[serde(default)]
    pub user: String,
    #[serde(default = "root")]
    pub dir: String,
    /// The program's volumes this container mounts, and where.
    #[serde(default)]
    pub volumes: BTreeMap<String, String>,
    #[serde(default)]
    pub check: Option<Check>,
}

fn root() -> String {
    "/".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    /// The port asked with HTTP GET.
    pub http: u16,
    pub path: String,
    pub every_s: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generate {
    pub name: String,
    pub bytes: u32,
    pub file: String,
    #[serde(rename = "for")]
    pub for_: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub what: String,
    pub container: String,
    pub method: String,
    pub port: u16,
    pub path: String,
    pub within_ms: u32,
}

/// Why a description was refused, naming the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the description does not hold: {}", self.0)
    }
}

impl std::error::Error for Refused {}

fn no(why: impl Into<String>) -> Refused {
    Refused(why.into())
}

impl Description {
    /// The description from the disk's bytes: up to the first NUL (the
    /// driver pads the disk with zeros), then checked.
    pub fn read(disk: &[u8]) -> Result<Self, Refused> {
        let end = disk.iter().position(|b| *b == 0).unwrap_or(disk.len());
        let text = disk.get(..end).unwrap_or(&[]);
        if text.is_empty() || text.len() > MAX_BYTES {
            return Err(no("it is empty or over 64 KiB"));
        }
        let d: Description = serde_json::from_slice(text).map_err(|e| no(format!("JSON: {e}")))?;
        d.check()?;
        Ok(d)
    }

    pub fn check(&self) -> Result<(), Refused> {
        if self.format != FORMAT {
            return Err(no(format!(
                "format {}, this runner reads {FORMAT}",
                self.format
            )));
        }
        if self.containers.is_empty() || self.containers.len() > MAX_CONTAINERS {
            return Err(no("containers: 1 to 4"));
        }
        let mut volumes = BTreeSet::new();
        for v in &self.volumes {
            // Its disk's serial is `v-<name>`, and vm-qemu takes 20.
            if !name_ok(v) || v.len() > MAX_VOLUME_NAME || !volumes.insert(v.as_str()) {
                return Err(no(format!(
                    "volume {v:?}: a name twice, or not 1 to 18 of a-z, 0-9, -"
                )));
            }
        }
        let disks = 2usize
            .saturating_add(self.containers.len())
            .saturating_add(self.volumes.len());
        if disks > MAX_DISKS {
            return Err(no(
                "more disks than a VM has: runner, description, images and volumes make at most 8",
            ));
        }
        let mut names = BTreeSet::new();
        let mut images = BTreeSet::new();
        for c in &self.containers {
            let at = |what: &str| no(format!("container {:?}: {what}", c.name));
            if !name_ok(&c.name) || !names.insert(c.name.as_str()) {
                return Err(at("a name twice, or not a-z, 0-9, -"));
            }
            if !matches!(c.disk.as_str(), "c0" | "c1" | "c2" | "c3")
                || !images.insert(c.disk.as_str())
            {
                return Err(at("disk is c0 to c3, one a container"));
            }
            if c.args.is_empty()
                || c.args.len() > MAX_ARGS
                || !c.args.iter().all(|a| text_ok(a, MAX_TEXT))
            {
                return Err(at("args: 1 to 256, no NUL"));
            }
            if c.env.len() > MAX_ENV
                || !c
                    .env
                    .iter()
                    .all(|(k, v)| env_key_ok(k) && text_ok(v, MAX_VALUE))
            {
                return Err(at("env: at most 256, names of letters, digits and _"));
            }
            if !user_ok(&c.user) {
                return Err(at("user"));
            }
            if !path_ok(&c.dir) {
                return Err(at("dir is an absolute path"));
            }
            for (v, path) in &c.volumes {
                if !volumes.contains(v.as_str()) || !path_ok(path) || path == "/" {
                    return Err(at(&format!(
                        "volume {v:?}: not one of the program's, or not mounted below /"
                    )));
                }
            }
            if let Some(ch) = &c.check
                && (ch.http == 0 || !request_path_ok(&ch.path) || !(1..=3600).contains(&ch.every_s))
            {
                return Err(at("check: a port, a path from /, every 1 to 3600 s"));
            }
        }
        let mut generated = BTreeSet::new();
        if !self.generate.is_empty() && self.volumes.is_empty() {
            return Err(no(
                "generate: a program that generates a value has a volume",
            ));
        }
        for g in &self.generate {
            let ok = name_ok(&g.name)
                && generated.insert(g.name.as_str())
                && (16..=4096).contains(&g.bytes)
                && path_ok(&g.file)
                && g.file != "/"
                && !g.for_.is_empty()
                && g.for_.iter().all(|c| names.contains(c.as_str()));
            if !ok {
                return Err(no(format!("generate {:?}", g.name)));
            }
        }
        if self.answers.len() > MAX_ANSWERS {
            return Err(no("answers: at most 32"));
        }
        let mut whats = BTreeSet::new();
        for a in &self.answers {
            let ok = what_ok(&a.what)
                && whats.insert(a.what.as_str())
                && names.contains(a.container.as_str())
                && matches!(
                    a.method.as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
                )
                && a.port != 0
                && answer_path_ok(&a.path)
                && (1..=600_000).contains(&a.within_ms);
            if !ok {
                return Err(no(format!("answer {:?}", a.what)));
            }
        }
        Ok(())
    }

    /// The containers' own disks and the volumes' disks, by serial, as the
    /// runner looks for them: `c0`.., then `v-<name>`.
    pub fn serials(&self) -> Vec<String> {
        self.containers
            .iter()
            .map(|c| c.disk.clone())
            .chain(self.volumes.iter().map(|v| format!("v-{v}")))
            .collect()
    }
}

/// a-z, 0-9 and -, 1 to 32, not starting or ending with -.
fn name_ok(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

fn text_ok(s: &str, max: usize) -> bool {
    s.len() <= max && !s.contains('\0')
}

fn env_key_ok(k: &str) -> bool {
    let mut b = k.bytes();
    (1..=256).contains(&k.len())
        && b.next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Empty (root), numbers, or names, each side of one optional `:`.
fn user_ok(u: &str) -> bool {
    if u.is_empty() {
        return true;
    }
    let part = |p: &str| {
        (1..=32).contains(&p.len())
            && (p.bytes().all(|b| b.is_ascii_digit())
                || (p
                    .bytes()
                    .next()
                    .is_some_and(|c| c.is_ascii_lowercase() || c == b'_')
                    && p.bytes().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-'
                    })))
    };
    match u.split_once(':') {
        Some((a, b)) => part(a) && part(b),
        None => part(u),
    }
}

/// Absolute, no `.` or `..` names, no NUL.
fn path_ok(p: &str) -> bool {
    p.starts_with('/') && text_ok(p, MAX_TEXT) && p.split('/').all(|n| n != "." && n != "..")
}

/// A request path: from `/`, printable ASCII with no space, `?` or `#`.
fn request_path_ok(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 1024
        && p.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'?' && b != b'#')
}

/// As a request path, with at most one `{key}`, standing for a whole name.
fn answer_path_ok(p: &str) -> bool {
    if !request_path_ok(p) {
        return false;
    }
    let keys = p.matches("{key}").count();
    let braces = p.bytes().filter(|b| *b == b'{' || *b == b'}').count();
    keys <= 1
        && braces == keys.saturating_mul(2)
        && p.split('/').all(|n| !n.contains("{key}") || n == "{key}")
}

/// `<interface>@<major>`, as `reader/text@1`.
fn what_ok(w: &str) -> bool {
    let Some((name, major)) = w.rsplit_once('@') else {
        return false;
    };
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'/')
        && !major.is_empty()
        && major.len() <= 4
        && major.bytes().all(|b| b.is_ascii_digit())
}
