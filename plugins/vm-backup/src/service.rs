//! What `nl-backup` does for one step (vm-backup.md, "Services and
//! steps"): its config, its command line, and running a step against a
//! [`Store`]. The binary adds only the descriptors it inherits
//! ([`crate::sys`]) and the S3 connection.
//!
//! The VM driver's host side runs `nl-backup` once per step, as its own
//! user, and passes it the snapshots or new volumes as inherited
//! descriptors (B6): `nl-backup` opens no volume by path. The step's
//! outcome is its exit status and the `name=value` lines it prints.

use std::fmt;
use std::time::{Duration, Instant};

use crate::format::{MAX_DISKS, MAX_SPEC, RepoKey};
use crate::repo::{Repo, RepoError, Source, Store};
use crate::s3::{Credentials, Endpoint};

/// Longest config file read.
pub const MAX_CONFIG_FILE: usize = 16 * 1024;
/// Longest secret file read: a key with a newline or two.
pub const MAX_SECRET_FILE: usize = 1024;
/// A step's time limit when the command line gives none.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3600);
/// The longest limit a step takes: a day.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 3600);

/// Where the repository is and where its secrets are, from the config
/// file: one `name value` per line, `#` comments, every name at most once.
///
/// ```text
/// endpoint s3.example.net
/// port 9000
/// region us-east-1
/// bucket ninelives-backups
/// prefix cluster-a
/// ca /var/lib/ninelives/trust/backup-ca.pem
/// access-key-file /var/lib/ninelives/credentials/nl-backup/access-key
/// secret-key-file /var/lib/ninelives/credentials/nl-backup/secret-key
/// repository-key-file /var/lib/ninelives/credentials/nl-backup/repository-key
/// ```
///
/// `port` is optional (443). The secrets are files, not values, so the
/// config itself holds nothing secret and the files can come from
/// whichever secret source the cluster settles on.
///
/// With `nfs-address` and `nfs-path`, and maybe `nfs-user` and `nfs-group`
/// (numbers, 0 when left out), the repository is on that NFS share in place
/// of the bucket, under the same `prefix` (`crate::share`, with the feature
/// `share`). The bucket's
/// lines then serve only an image's fetch, and the two key files may be
/// left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub endpoint: Endpoint,
    pub prefix: String,
    pub ca: String,
    /// Without a share, both are there.
    pub access_key_file: Option<String>,
    pub secret_key_file: Option<String>,
    pub repository_key_file: String,
    /// The share that holds the repository, if not the bucket.
    pub share: Option<ShareTarget>,
}

/// Why the config, a secret or the command line was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsageError {
    /// A config line: its number and what is wrong.
    Config(usize, &'static str),
    /// A name the config needs and does not have.
    Missing(&'static str),
    /// A secret file's content.
    Secret(&'static str),
    /// The command line.
    Args(String),
}

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(line, why) => write!(f, "config line {line}: {why}"),
            Self::Missing(name) => write!(f, "config: no {name}"),
            Self::Secret(which) => write!(f, "{which}: not a usable secret"),
            Self::Args(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for UsageError {}

fn path_ok(p: &str) -> bool {
    p.starts_with('/') && !p.split('/').any(|c| c == "..") && !p.contains('\0')
}

fn prefix_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 256
        && p.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

/// The values of a config's lines, a name and a value each, in the order of
/// `names`. `#` starts a comment.
pub fn lines<const N: usize>(
    text: &str,
    names: [&str; N],
) -> Result<[Option<String>; N], UsageError> {
    let mut fields = [const { None }; N];
    for (n, line) in text.lines().enumerate() {
        let number = n.saturating_add(1);
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once(char::is_whitespace)
            .map(|(n, v)| (n, v.trim()))
            .ok_or(UsageError::Config(number, "no value"))?;
        if value.is_empty() || value.contains(char::is_whitespace) {
            return Err(UsageError::Config(number, "one value, no spaces"));
        }
        let slot = names
            .iter()
            .position(|known| *known == name)
            .and_then(|i| fields.get_mut(i))
            .ok_or(UsageError::Config(number, "unknown name"))?;
        if slot.is_some() {
            return Err(UsageError::Config(number, "name given twice"));
        }
        *slot = Some(value.to_owned());
    }
    Ok(fields)
}

/// Where the bucket is and the prefix in it, from the lines `endpoint`,
/// `port`, `region`, `bucket` and `prefix`.
pub fn bucket(fields: [Option<String>; 5]) -> Result<(Endpoint, String), UsageError> {
    let [endpoint, port, region, bucket, prefix] = fields;
    let port = port
        .map(|p| p.parse::<u16>())
        .transpose()
        .map_err(|_| UsageError::Missing("valid port"))?;
    let endpoint = Endpoint {
        host: endpoint.ok_or(UsageError::Missing("endpoint"))?,
        port,
        region: region.ok_or(UsageError::Missing("region"))?,
        bucket: bucket.ok_or(UsageError::Missing("bucket"))?,
    };
    endpoint
        .check()
        .map_err(|_| UsageError::Missing("valid endpoint, port, region and bucket"))?;
    let prefix = prefix.ok_or(UsageError::Missing("prefix"))?;
    if !prefix_ok(&prefix) {
        return Err(UsageError::Missing("valid prefix"));
    }
    Ok((endpoint, prefix))
}

/// Where an NFS share is that holds the repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareTarget {
    pub address: std::net::IpAddr,
    pub path: String,
    pub user: u32,
    pub group: u32,
}

/// The share from the lines `nfs-address`, `nfs-path`, `nfs-user` and
/// `nfs-group`, if the config names one.
fn share_target(
    address: Option<String>,
    path: Option<String>,
    user: Option<String>,
    group: Option<String>,
) -> Result<Option<ShareTarget>, UsageError> {
    let (address, path) = match (address, path) {
        (None, None) if user.is_none() && group.is_none() => return Ok(None),
        (Some(a), Some(p)) => (a, p),
        _ => return Err(UsageError::Missing("both nfs-address and nfs-path")),
    };
    let address = address
        .parse()
        .map_err(|_| UsageError::Missing("valid nfs-address, an IP address"))?;
    if !path_ok(&path) || path.len() > 1024 {
        return Err(UsageError::Missing("absolute nfs-path"));
    }
    let number = |n: Option<String>, what| {
        n.map_or(Ok(0), |n| n.parse::<u32>())
            .map_err(|_| UsageError::Missing(what))
    };
    Ok(Some(ShareTarget {
        address,
        path,
        user: number(user, "valid nfs-user, a number")?,
        group: number(group, "valid nfs-group, a number")?,
    }))
}

/// The absolute path that a config's line `name` gives.
pub fn file(value: Option<String>, name: &'static str) -> Result<String, UsageError> {
    value
        .filter(|p| path_ok(p))
        .ok_or(UsageError::Missing(name))
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, UsageError> {
        let [
            endpoint,
            port,
            region,
            at,
            prefix,
            ca,
            access,
            secret,
            repo,
            address,
            path,
            user,
            group,
        ] = lines(
            text,
            [
                "endpoint",
                "port",
                "region",
                "bucket",
                "prefix",
                "ca",
                "access-key-file",
                "secret-key-file",
                "repository-key-file",
                "nfs-address",
                "nfs-path",
                "nfs-user",
                "nfs-group",
            ],
        )?;
        let (endpoint, prefix) = bucket([endpoint, port, region, at, prefix])?;
        let share = share_target(address, path, user, group)?;
        let key_file = |value: Option<String>, name| match (&share, value) {
            (Some(_), None) => Ok(None),
            (_, value) => file(value, name).map(Some),
        };
        Ok(Self {
            endpoint,
            prefix,
            ca: file(ca, "absolute ca path")?,
            access_key_file: key_file(access, "absolute access-key-file path")?,
            secret_key_file: key_file(secret, "absolute secret-key-file path")?,
            repository_key_file: file(repo, "absolute repository-key-file path")?,
            share,
        })
    }

    /// The S3 credentials from the two key files' contents.
    pub fn credentials(access: &[u8], secret: &[u8]) -> Result<Credentials, UsageError> {
        let access = secret_text(access).ok_or(UsageError::Secret("access-key-file"))?;
        let secret = secret_text(secret).ok_or(UsageError::Secret("secret-key-file"))?;
        Ok(Credentials::new(access, secret))
    }
}

/// A secret file's one line: printable ASCII, no spaces, one trailing
/// newline at most.
fn secret_text(bytes: &[u8]) -> Option<&str> {
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    (!bytes.is_empty() && bytes.iter().all(u8::is_ascii_graphic))
        .then(|| std::str::from_utf8(bytes).ok())
        .flatten()
}

/// The repository key from its file.
pub fn repository_key(bytes: &[u8]) -> Result<RepoKey, UsageError> {
    let bad = UsageError::Secret("repository-key-file");
    let key = key_of(bytes).ok_or_else(|| bad.clone())?;
    RepoKey::new(&key).map_err(|_| bad)
}

/// A key from its file: 64 hex digits, one trailing newline at most.
pub fn key_of(bytes: &[u8]) -> Option<[u8; 32]> {
    let text = secret_text(bytes)?;
    // from_str_radix takes a sign too.
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        let at = i.saturating_mul(2);
        *byte = u8::from_str_radix(text.get(at..at.saturating_add(2))?, 16).ok()?;
    }
    Some(key)
}

/// One step, as the command line names it. Descriptors are numbers here;
/// the binary takes them before the step runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Opens the repository (writing its `config` if the bucket has none)
    /// and prints the key's fingerprint.
    Check,
    BackUp {
        vm: String,
        backup: String,
        time: i64,
        spec_fd: i32,
        disks: Vec<(String, i32)>,
    },
    Restore {
        vm: String,
        backup: String,
        disks: Vec<(String, i32)>,
    },
    /// One disk, by its place in the manifest, into a new volume at least
    /// as long (`restore --into N=FD`): a volume made from a backup.
    RestoreOne {
        vm: String,
        backup: String,
        disk: usize,
        fd: i32,
    },
    /// Whether a backup's manifest is in the bucket: the probe for a backup
    /// whose outcome is unknown (B2: the manifest goes last).
    Has {
        vm: String,
        backup: String,
    },
    List,
    Delete {
        vm: String,
        backup: String,
    },
    Collect,
    /// A VM image into a descriptor by a signed link (vm-images.md): the
    /// record and the link come on descriptors of their own, never on the
    /// command line. Reads no key.
    ImageFetch {
        record_fd: i32,
        link_fd: i32,
        out_fd: i32,
    },
}

/// Where a step finds the bucket, the repository and what it trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Told {
    /// The config at this path.
    Config(String),
    /// Nothing is configured: an image comes from where its link says, and the
    /// repository is where a step's links say ([`crate::linked`]), over TLS to
    /// the public certificate authorities and those in this file.
    Link(Option<String>),
}

/// A command line: where from, the step and its time limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub told: Told,
    pub timeout: Duration,
    /// Where the step asks for its links ([`crate::asks`]). A config with a
    /// repository in it goes before.
    pub links_fd: Option<i32>,
    pub step: Step,
}

pub const USAGE: &str = "usage: nl-backup --config PATH [--timeout SECS] STEP
       nl-backup serve [--config PATH | --ca PATH] --socket PATH --peer UID
steps:
  check
  back-up --vm VM --backup ID --time SECS --spec-fd FD --disk SERIAL=FD...
  restore --vm VM --backup ID --disk SERIAL=FD...
  restore --vm VM --backup ID --into N=FD
  has --vm VM --backup ID
  list
  delete --vm VM --backup ID
  collect
  image-fetch --record-fd FD --link-fd FD --out-fd FD
the time limit holds for back-up, restore, collect and image-fetch
descriptors are inherited, 3 or more, each named once
serve with no --config has the bucket by signed links alone: image-fetch by the
one it is given, and the other steps by those they ask for over --links-fd FD.
It trusts the public certificate authorities and those in the file --ca";

fn args_err(why: impl Into<String>) -> UsageError {
    UsageError::Args(why.into())
}

fn fd_number(s: &str) -> Result<i32, UsageError> {
    s.parse::<i32>()
        .ok()
        .filter(|n| (3..=1023).contains(n))
        .ok_or_else(|| args_err(format!("descriptor {s:?}: 3 to 1023")))
}

/// A VM or backup id: the characters an object key segment can hold
/// unescaped, as the manifest checks them.
fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && s != "."
        && s != ".."
}

impl Command {
    pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Self, UsageError> {
        Self::parse_from(args, None)
    }

    /// [`Command::parse`], where a line with no `--config` is `without`'s.
    pub(crate) fn parse_from<I: IntoIterator<Item = String>>(
        args: I,
        without: Option<Told>,
    ) -> Result<Self, UsageError> {
        let mut config = None;
        let mut timeout = None;
        let mut step = None;
        let mut vm = None;
        let mut backup = None;
        let mut time = None;
        let mut spec_fd = None;
        let mut disks: Vec<(String, i32)> = Vec::new();
        let mut record_fd = None;
        let mut link_fd = None;
        let mut links_fd = None;
        let mut out_fd = None;
        let mut into = None;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = |name: &str| {
                args.next()
                    .ok_or_else(|| args_err(format!("{name} needs a value")))
            };
            let once = |slot: &Option<String>, name: &str| {
                if slot.is_some() {
                    Err(args_err(format!("{name} given twice")))
                } else {
                    Ok(())
                }
            };
            match arg.as_str() {
                "--config" => {
                    once(&config, "--config")?;
                    config = Some(value("--config")?);
                }
                "--timeout" => {
                    once(&timeout, "--timeout")?;
                    timeout = Some(value("--timeout")?);
                }
                "--vm" => {
                    once(&vm, "--vm")?;
                    vm = Some(value("--vm")?);
                }
                "--backup" => {
                    once(&backup, "--backup")?;
                    backup = Some(value("--backup")?);
                }
                "--time" => {
                    once(&time, "--time")?;
                    time = Some(value("--time")?);
                }
                "--spec-fd" => {
                    once(&spec_fd, "--spec-fd")?;
                    spec_fd = Some(value("--spec-fd")?);
                }
                "--record-fd" => {
                    once(&record_fd, "--record-fd")?;
                    record_fd = Some(value("--record-fd")?);
                }
                "--link-fd" => {
                    once(&link_fd, "--link-fd")?;
                    link_fd = Some(value("--link-fd")?);
                }
                "--links-fd" => {
                    once(&links_fd, "--links-fd")?;
                    links_fd = Some(value("--links-fd")?);
                }
                "--out-fd" => {
                    once(&out_fd, "--out-fd")?;
                    out_fd = Some(value("--out-fd")?);
                }
                "--into" => {
                    once(&into, "--into")?;
                    into = Some(value("--into")?);
                }
                "--disk" => {
                    let v = value("--disk")?;
                    let (serial, fd) = v
                        .split_once('=')
                        .ok_or_else(|| args_err("--disk is SERIAL=FD"))?;
                    if !id_ok(serial) {
                        return Err(args_err(format!("disk serial {serial:?}")));
                    }
                    disks.push((serial.to_owned(), fd_number(fd)?));
                }
                s if s.starts_with('-') => return Err(args_err(format!("unknown option {s}"))),
                s => {
                    if step.is_some() {
                        return Err(args_err(format!("a second step {s:?}")));
                    }
                    step = Some(s.to_owned());
                }
            }
        }
        let told = match (config, without) {
            (Some(config), _) if path_ok(&config) => Told::Config(config),
            (Some(_), _) => return Err(args_err("--config is an absolute path")),
            (None, Some(told)) => told,
            (None, None) => return Err(args_err("no --config")),
        };
        let timeout = match timeout {
            None => DEFAULT_TIMEOUT,
            Some(t) => t
                .parse::<u64>()
                .ok()
                .map(Duration::from_secs)
                .filter(|d| !d.is_zero() && *d <= MAX_TIMEOUT)
                .ok_or_else(|| args_err("--timeout is 1 to 86400 seconds"))?,
        };
        let step_name = step.ok_or_else(|| args_err("no step"))?;
        let id = |v: Option<String>, name: &str| {
            v.filter(|s| id_ok(s))
                .ok_or_else(|| args_err(format!("{step_name} needs a valid {name}")))
        };
        let uses_disks = matches!(step_name.as_str(), "back-up" | "restore");
        let unused = |present: bool, name: &str| {
            if present {
                Err(args_err(format!("{step_name} takes no {name}")))
            } else {
                Ok(())
            }
        };
        if !uses_disks {
            unused(!disks.is_empty(), "--disk")?;
        }
        if step_name != "back-up" {
            unused(time.is_some(), "--time")?;
            unused(spec_fd.is_some(), "--spec-fd")?;
        }
        let names_backup = matches!(step_name.as_str(), "back-up" | "restore" | "has" | "delete");
        if !names_backup {
            unused(vm.is_some(), "--vm")?;
            unused(backup.is_some(), "--backup")?;
        }
        if step_name != "restore" {
            unused(into.is_some(), "--into")?;
        }
        if step_name != "image-fetch" {
            unused(record_fd.is_some(), "--record-fd")?;
            unused(link_fd.is_some(), "--link-fd")?;
            unused(out_fd.is_some(), "--out-fd")?;
        } else {
            unused(links_fd.is_some(), "--links-fd")?;
        }
        let links_fd = links_fd.map(|fd| fd_number(&fd)).transpose()?;
        let step = match step_name.as_str() {
            "check" => Step::Check,
            "list" => Step::List,
            "collect" => Step::Collect,
            "has" => Step::Has {
                vm: id(vm, "--vm")?,
                backup: id(backup, "--backup")?,
            },
            "delete" => Step::Delete {
                vm: id(vm, "--vm")?,
                backup: id(backup, "--backup")?,
            },
            "restore" => match into {
                None => Step::Restore {
                    vm: id(vm, "--vm")?,
                    backup: id(backup, "--backup")?,
                    disks: checked_disks(disks, None)?,
                },
                Some(into) => {
                    if !disks.is_empty() {
                        return Err(args_err("restore takes --disk or --into, not both"));
                    }
                    let (n, fd) = into
                        .split_once('=')
                        .ok_or_else(|| args_err("--into is N=FD"))?;
                    let disk = n
                        .parse::<usize>()
                        .ok()
                        .filter(|n| *n < MAX_DISKS)
                        .ok_or_else(|| {
                            args_err(format!("--into's disk is 0 to {}", MAX_DISKS - 1))
                        })?;
                    Step::RestoreOne {
                        vm: id(vm, "--vm")?,
                        backup: id(backup, "--backup")?,
                        disk,
                        fd: fd_number(fd)?,
                    }
                }
            },
            "back-up" => {
                let spec_fd = fd_number(&spec_fd.ok_or_else(|| args_err("no --spec-fd"))?)?;
                Step::BackUp {
                    vm: id(vm, "--vm")?,
                    backup: id(backup, "--backup")?,
                    time: time
                        .and_then(|t| t.parse::<i64>().ok())
                        .filter(|t| *t >= 0)
                        .ok_or_else(|| args_err("--time is seconds since 1970"))?,
                    disks: checked_disks(disks, Some(spec_fd))?,
                    spec_fd,
                }
            }
            "image-fetch" => {
                let fd = |v: Option<String>, name: &str| {
                    fd_number(&v.ok_or_else(|| args_err(format!("no {name}")))?)
                };
                let record_fd = fd(record_fd, "--record-fd")?;
                let link_fd = fd(link_fd, "--link-fd")?;
                let out_fd = fd(out_fd, "--out-fd")?;
                if record_fd == link_fd || record_fd == out_fd || link_fd == out_fd {
                    return Err(args_err("a descriptor given twice"));
                }
                Step::ImageFetch {
                    record_fd,
                    link_fd,
                    out_fd,
                }
            }
            other => return Err(args_err(format!("unknown step {other:?}"))),
        };
        if matches!(told, Told::Link(_))
            && links_fd.is_none()
            && !matches!(step, Step::ImageFetch { .. })
        {
            return Err(args_err(format!(
                "{step_name}: this machine has no config of a repository, and no --links-fd came"
            )));
        }
        let command = Self {
            told,
            timeout,
            links_fd,
            step,
        };
        if let Some(fd) = links_fd
            && command.step.descriptors().contains(&fd)
        {
            return Err(args_err(format!("descriptor {fd} given twice")));
        }
        Ok(command)
    }

    /// Every descriptor the command names, for the binary to take.
    pub fn descriptors(&self) -> Vec<i32> {
        let mut all = self.step.descriptors();
        all.extend(self.links_fd);
        all
    }
}

impl Step {
    fn descriptors(&self) -> Vec<i32> {
        match self {
            Step::BackUp { spec_fd, disks, .. } => std::iter::once(*spec_fd)
                .chain(disks.iter().map(|(_, fd)| *fd))
                .collect(),
            Step::Restore { disks, .. } => disks.iter().map(|(_, fd)| *fd).collect(),
            Step::RestoreOne { fd, .. } => vec![*fd],
            Step::ImageFetch {
                record_fd,
                link_fd,
                out_fd,
            } => vec![*record_fd, *link_fd, *out_fd],
            _ => Vec::new(),
        }
    }
}

/// One to [`MAX_DISKS`] disks, no serial or descriptor twice, and none the
/// spec's.
fn checked_disks(
    disks: Vec<(String, i32)>,
    spec_fd: Option<i32>,
) -> Result<Vec<(String, i32)>, UsageError> {
    if disks.is_empty() || disks.len() > MAX_DISKS {
        return Err(args_err(format!("1 to {MAX_DISKS} --disk")));
    }
    for (i, (serial, fd)) in disks.iter().enumerate() {
        let later = disks.get(i.saturating_add(1)..).unwrap_or_default();
        if later.iter().any(|(s, _)| s == serial) {
            return Err(args_err(format!("disk {serial} given twice")));
        }
        if later.iter().any(|(_, f)| f == fd) || spec_fd == Some(*fd) {
            return Err(args_err(format!("descriptor {fd} given twice")));
        }
    }
    Ok(disks)
}

/// A step's descriptors, taken: the spec's text for a backup, and each
/// disk's descriptor by serial.
pub struct Taken<F> {
    pub spec: Option<String>,
    pub disks: Vec<(String, F)>,
}

/// Why a step failed, as the binary reports it.
#[derive(Debug)]
pub enum StepError {
    Usage(UsageError),
    Repo(RepoError),
    Image(crate::image::ImageError),
}

impl fmt::Display for StepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(e) => write!(f, "{e}"),
            Self::Repo(e) => write!(f, "{e}"),
            Self::Image(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for StepError {}

impl From<RepoError> for StepError {
    fn from(e: RepoError) -> Self {
        Self::Repo(e)
    }
}

impl From<UsageError> for StepError {
    fn from(e: UsageError) -> Self {
        Self::Usage(e)
    }
}

/// Checks a spec read from its descriptor: at most [`MAX_SPEC`] bytes of
/// one line of text, a trailing newline allowed.
pub fn spec_text(bytes: Vec<u8>) -> Result<String, UsageError> {
    let bad = || args_err("the spec descriptor holds no valid spec");
    let mut text = String::from_utf8(bytes).map_err(|_| bad())?;
    if text.ends_with('\n') {
        text.pop();
    }
    if text.is_empty() || text.len() > MAX_SPEC || text.contains(char::is_control) {
        return Err(bad());
    }
    Ok(text)
}

/// Runs `command`'s step on `store` with `key` and the descriptors taken,
/// and returns the `name=value` lines to print.
pub fn run<S: Store, F: std::os::fd::AsFd>(
    store: &S,
    prefix: &str,
    key: &RepoKey,
    command: &Command,
    taken: Taken<F>,
) -> Result<Vec<String>, StepError> {
    let deadline = Instant::now()
        .checked_add(command.timeout)
        .ok_or_else(|| args_err("--timeout"))?;
    let repo = match &command.step {
        Step::ImageFetch { .. } => {
            return Err(args_err("image-fetch runs without the repository").into());
        }
        Step::Check | Step::BackUp { .. } => Repo::open(store, prefix, key)?,
        step => match (Repo::existing(store, prefix, key)?, step) {
            (Some(repo), _) => repo,
            // Nothing was ever backed up here.
            (None, Step::Has { .. }) => return Ok(vec!["present=no".to_owned()]),
            (None, Step::List) => return Ok(Vec::new()),
            (None, Step::Collect) => {
                return Ok(["named=0", "young=0", "deleted=0"]
                    .map(str::to_owned)
                    .into());
            }
            (None, _) => return Err(RepoError::NoBackup.into()),
        },
    };
    let lines = match &command.step {
        Step::Check => vec![format!("fingerprint={}", key.fingerprint_hex())],
        Step::BackUp {
            vm, backup, time, ..
        } => {
            let spec = taken.spec.ok_or_else(|| args_err("no spec"))?;
            let mut sources = Vec::with_capacity(taken.disks.len());
            for (serial, fd) in taken.disks {
                // Snapshots are plain files (0021), whose length is their
                // size; a device's would read as 0.
                let stat = rustix::fs::fstat(&fd).map_err(RepoError::Disk)?;
                let length = u64::try_from(stat.st_size)
                    .ok()
                    .filter(|_| {
                        rustix::fs::FileType::from_raw_mode(stat.st_mode)
                            == rustix::fs::FileType::RegularFile
                    })
                    .ok_or_else(|| {
                        RepoError::Targets(format!("{serial} is not a snapshot file"))
                    })?;
                sources.push(Source { serial, fd, length });
            }
            let report = repo.back_up(vm, backup, *time, &spec, &sources, deadline)?;
            vec![
                format!("manifest={}", report.manifest),
                format!("chunks={}", report.chunks),
                format!("uploaded={}", report.uploaded),
                format!("bytes={}", report.bytes),
            ]
        }
        Step::Restore { vm, backup, .. } => {
            let manifest = repo.restore(vm, backup, &taken.disks, deadline)?;
            let mut lines = vec![format!("time={}", manifest.time)];
            lines.extend(
                manifest
                    .disks
                    .iter()
                    .map(|d| format!("disk={} {} {}", d.serial, d.length, d.chunks.len())),
            );
            lines
        }
        Step::RestoreOne {
            vm, backup, disk, ..
        } => {
            let (_, target) = taken
                .disks
                .first()
                .ok_or_else(|| RepoError::Targets("no target".to_owned()))?;
            let manifest = repo.restore_one(vm, backup, *disk, target, deadline)?;
            let d = manifest.disks.get(*disk).ok_or(RepoError::NoBackup)?;
            vec![
                format!("time={}", manifest.time),
                format!("disk={} {} {}", d.serial, d.length, d.chunks.len()),
            ]
        }
        Step::Has { vm, backup } => match repo.manifest(vm, backup) {
            Ok(m) => vec!["present=yes".to_owned(), format!("time={}", m.time)],
            Err(RepoError::NoBackup) => vec!["present=no".to_owned()],
            Err(e) => return Err(e.into()),
        },
        Step::List => repo
            .backups()?
            .into_iter()
            // The bucket names these. Anything but two ids is no backup of
            // ours, and could hold a line of its own.
            .filter(|(vm, backup)| id_ok(vm) && id_ok(backup))
            .map(|(vm, backup)| format!("backup={vm} {backup}"))
            .collect(),
        Step::Delete { vm, backup } => {
            repo.delete_backup(vm, backup)?;
            vec!["deleted=yes".to_owned()]
        }
        Step::ImageFetch { .. } => Vec::new(),
        Step::Collect => {
            let r = repo.collect(deadline)?;
            vec![
                format!("named={}", r.named),
                format!("young={}", r.young),
                format!("deleted={}", r.deleted),
            ]
        }
    };
    Ok(lines)
}

#[cfg(test)]
mod tests;
