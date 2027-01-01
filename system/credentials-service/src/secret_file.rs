//! Memory-file secret helper for services (such as `felixd-http`) that read a
//! credential from a file (`credentials.md`, "On the machine"; `#613` item 6).
//!
//! Asks `nl-credentials` on the core machines for a named credential, writes
//! it atomically with `0600` permissions inside an in-memory directory
//! (`tmpfs` or `ramfs`, e.g. `/run/credentials/<service>/`), rotates it
//! atomically when a newer version enters use, and removes it when the
//! credential is ended or the helper stops.
//!
//! No plaintext ever reaches logs, error messages, `Debug` output, command
//! lines, environment variables, or disk-backed filesystems.

use std::fmt;
use std::fs::File;
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result};
use nl_credentials::ask::Work;
use nl_credentials::name::Name;
use nl_credentials::sealed::Secret;
use nl_credentials::target::{Service, Target};
use nl_machine_felix::credentials::{Asks, Follow, Told};
use nl_machine_felix::log::{Log, Trouble};
use nl_machine_felix::{ENVIRONMENT, Felix, INCARNATION, incarnation};
use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, fchmod, fstat, fstatfs, mkdirat, openat, renameat, unlinkat,
};
use zeroize::Zeroizing;

/// Linux `TMPFS_MAGIC` (`<linux/magic.h>`).
pub const TMPFS_MAGIC: i64 = 0x0102_1994;
/// Linux `RAMFS_MAGIC` (`<linux/magic.h>`).
pub const RAMFS_MAGIC: i64 = 0x8584_58f6;

/// Log prefix for the helper binary.
pub const HELPER_LOG: Log = Log("nl-credential-file");

/// Default base directory for materialized credentials (`credentials.md`).
pub const RUN_CREDENTIALS: &str = "/run/credentials";

/// Whether a Linux `statfs::f_type` value is an in-memory filesystem.
pub fn is_memory_fs_magic(f_type: i64) -> bool {
    f_type == TMPFS_MAGIC || f_type == RAMFS_MAGIC
}

/// Validates a credential filename: identical to a credential's last name
/// component (1..=64 bytes of `[a-z0-9-]`, no slashes, dots, or uppercase).
pub fn valid_filename(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Why a memory-file operation was refused. Error text never quotes secret
/// bytes.
#[derive(Debug)]
pub enum StoreError {
    /// Credential name is not a safe single filename component.
    BadName,
    /// Target directory is a symlink, not a directory, or not on tmpfs/ramfs.
    NotMemoryFs { path: PathBuf, f_type: i64 },
    /// Directory is accessible to group or other users (`mode & 0o077 != 0`).
    InsecureDirMode { path: PathBuf, mode: u32 },
    /// Underlying filesystem error (never includes secret bytes).
    Io {
        op: &'static str,
        source: std::io::Error,
    },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::BadName => f.write_str("credential name is not a valid filename"),
            StoreError::NotMemoryFs { path, f_type } => write!(
                f,
                "{} is not on an in-memory filesystem (tmpfs/ramfs, got magic 0x{f_type:x})",
                path.display()
            ),
            StoreError::InsecureDirMode { path, mode } => write!(
                f,
                "{} has overly broad permissions (0o{mode:03o}; expected 0700 or narrower)",
                path.display()
            ),
            StoreError::Io { op, source } => write!(f, "{op}: {source}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StoreError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn io_err(op: &'static str, err: rustix::io::Errno) -> StoreError {
    StoreError::Io {
        op,
        source: std::io::Error::from(err),
    }
}

/// An opened, verified in-memory directory (`tmpfs`/`ramfs`) with mode `0700`
/// or narrower. All file writes, renames, and unlinks operate on this directory
/// file descriptor via `*at` syscalls with `O_NOFOLLOW`, avoiding symlink and
/// mount-swap TOCTOU races.
pub struct MemoryDir {
    path: PathBuf,
    fd: OwnedFd,
}

impl fmt::Debug for MemoryDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryDir")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl MemoryDir {
    /// Opens (creating if missing, with mode `0700`) `path` and verifies via
    /// `fstatfs` and `fstat` that it is a real directory on `tmpfs` or `ramfs`
    /// with no group/world permission bits.
    pub fn open(path: &Path) -> Result<MemoryDir, StoreError> {
        let dir_mode = Mode::RUSR | Mode::WUSR | Mode::XUSR;
        match mkdirat(CWD, path, dir_mode) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(err) => return Err(io_err("create credential directory", err)),
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(CWD, path, flags, Mode::empty())
            .map_err(|err| io_err("open credential directory", err))?;
        let fs = fstatfs(&fd).map_err(|err| io_err("statfs credential directory", err))?;
        let f_type = fs.f_type;
        if !is_memory_fs_magic(f_type) {
            return Err(StoreError::NotMemoryFs {
                path: path.to_path_buf(),
                f_type,
            });
        }
        let st = fstat(&fd).map_err(|err| io_err("stat credential directory", err))?;
        let perms = st.st_mode & 0o777;
        if perms & 0o077 != 0 {
            return Err(StoreError::InsecureDirMode {
                path: path.to_path_buf(),
                mode: perms,
            });
        }
        Ok(MemoryDir {
            path: path.to_path_buf(),
            fd,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes `secret` atomically into `<dir>/<name>` with mode `0600` via a
    /// freshly created temporary file and `renameat`. Temporary buffers are
    /// zeroized on drop.
    pub fn write_secret(&self, name: &str, secret: &Secret) -> Result<PathBuf, StoreError> {
        if !valid_filename(name) {
            return Err(StoreError::BadName);
        }
        let mut nonce = [0_u8; 8];
        rustix::rand::getrandom(&mut nonce, rustix::rand::GetRandomFlags::empty())
            .map_err(|err| io_err("draw temporary filename", err))?;
        let tmp_name = format!(".{name}.{}.tmp", hex(&nonce));
        let mode = Mode::RUSR | Mode::WUSR;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let tmp_fd = openat(&self.fd, &tmp_name, flags, mode)
            .map_err(|err| io_err("create temporary secret file", err))?;
        // Ensure 0600 regardless of process umask.
        if let Err(err) = fchmod(&tmp_fd, mode) {
            drop(tmp_fd);
            let _ = unlinkat(&self.fd, &tmp_name, AtFlags::empty());
            return Err(io_err("chmod temporary secret file", err));
        }
        let buf = Zeroizing::new(secret.as_bytes().to_vec());
        let mut file = File::from(tmp_fd);
        let written = file.write_all(&buf).and_then(|()| file.flush());
        drop(buf);
        drop(file);
        if let Err(source) = written {
            let _ = unlinkat(&self.fd, &tmp_name, AtFlags::empty());
            return Err(StoreError::Io {
                op: "write temporary secret file",
                source,
            });
        }
        if let Err(err) = renameat(&self.fd, &tmp_name, &self.fd, name) {
            let _ = unlinkat(&self.fd, &tmp_name, AtFlags::empty());
            return Err(io_err("replace secret file", err));
        }
        Ok(self.path.join(name))
    }

    /// Removes `<dir>/<name>` if present. Succeeds if already absent.
    pub fn remove(&self, name: &str) -> Result<(), StoreError> {
        if !valid_filename(name) {
            return Err(StoreError::BadName);
        }
        match unlinkat(&self.fd, name, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(err) => Err(io_err("remove secret file", err)),
        }
    }
}

/// Manages one materialized secret file inside a [`MemoryDir`], rotating on
/// version changes and removing the file when the credential ends or when this
/// handle is dropped.
pub struct SecretFile {
    dir: MemoryDir,
    name: String,
    version: Option<u32>,
    failed_version: Option<u32>,
}

impl fmt::Debug for SecretFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretFile")
            .field("path", &self.path())
            .field("version", &self.version)
            .finish()
    }
}

/// What one sync pass did, for logging and tests (never contains secret bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncAction {
    /// Already holding the newest version; nothing changed.
    Unchanged(Option<u32>),
    /// Wrote or atomically rotated to this version.
    Materialized(u32),
    /// Credential ended or no matching version is in use; removed the file.
    Removed,
}

impl SecretFile {
    /// Opens a [`SecretFile`] handle for `name` inside `dir`.
    pub fn new(dir: MemoryDir, name: &str) -> Result<SecretFile, StoreError> {
        if !valid_filename(name) {
            return Err(StoreError::BadName);
        }
        Ok(SecretFile {
            dir,
            name: name.to_owned(),
            version: None,
            failed_version: None,
        })
    }

    pub fn path(&self) -> PathBuf {
        self.dir.path().join(&self.name)
    }

    pub fn version(&self) -> Option<u32> {
        self.version
    }

    /// Writes `secret` for `version` atomically into memory.
    pub fn write(&mut self, version: u32, secret: &Secret) -> Result<PathBuf, StoreError> {
        let path = self.dir.write_secret(&self.name, secret)?;
        self.version = Some(version);
        self.failed_version = None;
        Ok(path)
    }

    /// Removes the secret file from memory.
    pub fn clear(&mut self) -> Result<(), StoreError> {
        self.dir.remove(&self.name)?;
        self.version = None;
        self.failed_version = None;
        Ok(())
    }

    /// Synchronizes the materialized file with `told` for `target`:
    /// - If a newer matching version is in use, calls `fetch(version)` and
    ///   atomically writes/rotates the memory file.
    /// - If no matching version is in use (ended/deleted), removes the file.
    pub async fn sync<F, Fut>(
        &mut self,
        told: &Told,
        target: &Target,
        fetch: F,
    ) -> Result<SyncAction>
    where
        F: FnOnce(u32) -> Fut,
        Fut: std::future::Future<Output = Result<Secret>>,
    {
        match wanted(told, &self.name, target) {
            None => {
                if self.version.is_some() {
                    self.clear()?;
                    Ok(SyncAction::Removed)
                } else {
                    self.failed_version = None;
                    Ok(SyncAction::Unchanged(None))
                }
            }
            Some(version) if self.version == Some(version) => {
                Ok(SyncAction::Unchanged(Some(version)))
            }
            Some(version) if self.failed_version == Some(version) => {
                Ok(SyncAction::Unchanged(self.version))
            }
            Some(version) => match fetch(version).await {
                Ok(secret) => {
                    self.write(version, &secret)?;
                    drop(secret);
                    Ok(SyncAction::Materialized(version))
                }
                Err(why) => {
                    self.failed_version = Some(version);
                    Err(why)
                }
            },
        }
    }
}

impl Drop for SecretFile {
    fn drop(&mut self) {
        let _ = self.dir.remove(&self.name);
    }
}

/// Picks the newest in-use (and not ended) version of `name` whose targets
/// include `target`.
pub fn wanted(told: &Told, name: &str, target: &Target) -> Option<u32> {
    told.in_use(name)
        .rev()
        .find(|(_, targets)| targets.contains(target))
        .map(|(version, _)| version)
}

/// Usage string for `nl-credential-file`.
pub fn usage() -> String {
    format!(
        "\
usage: nl-credential-file --name NAME --target KIND=VALUE --service SERVICE --trust DIR [--dir DIR] [--work KIND:NAME]

  --name NAME          credential name (1..=64 bytes of a-z, 0-9, -)
  --target KIND=VALUE  target bound into the credential: web=https://.../,
                       bucket=https://..., cluster=KEY, iscsi=IP:PORT,
                       ceph=IP:PORT[,...], ssh=SCOPE
  --service SERVICE    service principal kind: felixd-http, links, storage-box, vm-ssh
  --trust DIR          directory holding credentials.pem
  --dir DIR            in-memory (tmpfs/ramfs) directory (default: {RUN_CREDENTIALS}/<service>)
  --work KIND:NAME     optional work binding: workload:<name>, volume:<name>, vm:<name>

From the environment: FELIXD_NODE_ID, {INCARNATION}, and {ENVIRONMENT}."
    )
}

/// Configuration for `nl-credential-file`.
#[derive(Debug, Clone)]
pub struct HelperConfig {
    pub name: String,
    pub target: Target,
    pub asks: Asks,
    pub dir: PathBuf,
    pub work: Option<Work>,
    pub felix: Felix,
}

impl HelperConfig {
    pub fn from(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<HelperConfig, String> {
        let (mut name, mut target, mut service, mut trust, mut dir, mut work) =
            (None, None, None, None, None, None);
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or(format!("{arg} needs a value"));
            match arg.as_str() {
                "--name" => name = Some(value()?),
                "--target" => target = Some(parse_target(&value()?)?),
                "--service" => {
                    let raw = value()?;
                    let parsed =
                        Service::named(&raw).ok_or_else(|| format!("unknown service `{raw}`"))?;
                    service = Some(parsed);
                }
                "--trust" => trust = Some(PathBuf::from(value()?)),
                "--dir" => dir = Some(PathBuf::from(value()?)),
                "--work" => work = Some(value()?),
                _ => return Err(format!("no argument is called {arg}")),
            }
        }
        let name = name.ok_or("--name is not given")?;
        if !valid_filename(&name) {
            return Err(format!("`{name}` is not a valid credential name"));
        }
        let target = target.ok_or("--target is not given")?;
        let service = service.ok_or("--service is not given")?;
        if target.service() != service {
            return Err(format!(
                "service `{}` cannot ask for this target (expected `{}`)",
                service.name(),
                target.service().name()
            ));
        }
        let trust = trust.ok_or("--trust is not given")?;
        let felix = Felix::from(&env)?;
        let work = work
            .map(|raw| parse_work(&raw, &felix.tenant, &felix.namespace))
            .transpose()?;
        let must = |key: &str| {
            env(key)
                .filter(|v| !v.is_empty())
                .ok_or(format!("{key} is not set"))
        };
        let node = must("FELIXD_NODE_ID")?;
        let inc = incarnation(&env)?;
        let dir = dir.unwrap_or_else(|| PathBuf::from(RUN_CREDENTIALS).join(service.name()));
        Ok(HelperConfig {
            name,
            target,
            asks: Asks {
                node,
                incarnation: inc,
                service,
                root: trust.join("credentials.pem"),
            },
            dir,
            work,
            felix,
        })
    }
}

/// Parses `--target KIND=VALUE`.
pub fn parse_target(spec: &str) -> Result<Target, String> {
    let (kind, value) = spec
        .split_once('=')
        .ok_or_else(|| format!("target `{spec}` must be KIND=VALUE"))?;
    match kind {
        "web" => Target::web(value)
            .ok_or_else(|| format!("web target `{value}` must be https://... ending with '/'")),
        "bucket" => Target::bucket(value).ok_or_else(|| {
            format!("bucket target `{value}` must be https://... without trailing '/'")
        }),
        "cluster" => Target::cluster(value)
            .ok_or_else(|| format!("cluster target `{value}` is not a valid key name")),
        "ssh" => Target::ssh(value)
            .ok_or_else(|| format!("ssh target `{value}` is not a valid scope name")),
        "iscsi" => value
            .parse::<SocketAddr>()
            .map(Target::Iscsi)
            .map_err(|_| format!("iscsi target `{value}` is not IP:PORT")),
        "ceph" => {
            let addrs = value
                .split(',')
                .map(|part| part.parse::<SocketAddr>())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| format!("ceph target `{value}` is not a list of IP:PORT"))?;
            Target::ceph(addrs).ok_or_else(|| format!("ceph target `{value}` is empty or too long"))
        }
        _ => Err(format!("unknown target kind `{kind}`")),
    }
}

/// Parses `--work KIND:NAME` in the helper's tenant and namespace.
pub fn parse_work(spec: &str, tenant: &str, namespace: &str) -> Result<Work, String> {
    let (kind, last) = spec
        .split_once(':')
        .ok_or_else(|| format!("work `{spec}` must be KIND:NAME"))?;
    let name = Name::new(tenant, namespace, last)
        .ok_or_else(|| format!("`{last}` is not a valid work name"))?;
    match kind {
        "workload" => Ok(Work::Workload(name)),
        "volume" => Ok(Work::Volume(name)),
        "vm" => Ok(Work::Vm(name)),
        _ => Err(format!("unknown work kind `{kind}`")),
    }
}

/// Follows the cluster's credential state and keeps `file` materialized in
/// memory until the Felix watch fails or `shutdown` resolves.
pub async fn follow(
    config: &HelperConfig,
    file: &mut SecretFile,
    trouble: &mut Trouble,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let client = Arc::new(config.felix.connect().await?);
    let mut watch = Follow::begin(&client, &config.felix).await?;
    loop {
        let client_ref = &client;
        let result = file
            .sync(watch.told(), &config.target, |version| async move {
                config
                    .asks
                    .ask(
                        client_ref,
                        &config.felix,
                        &config.name,
                        version,
                        &config.target,
                        config.work.clone(),
                    )
                    .await
            })
            .await;
        match result {
            Ok(SyncAction::Materialized(version)) => {
                trouble.over();
                HELPER_LOG.say(&format!(
                    "materialized {} version {} at {}",
                    config.name,
                    version,
                    file.path().display()
                ));
            }
            Ok(SyncAction::Removed) => {
                HELPER_LOG.say(&format!(
                    "removed {} at {} (no usable version)",
                    config.name,
                    file.path().display()
                ));
            }
            Ok(SyncAction::Unchanged(_)) => {}
            Err(why) => {
                trouble.wait(&why);
            }
        }
        if *shutdown.borrow() {
            file.clear()?;
            return Ok(());
        }
        tokio::select! {
            more = watch.more() => more.context("follow stored credentials")?,
            _ = shutdown.changed() => {
                file.clear()?;
                return Ok(());
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
