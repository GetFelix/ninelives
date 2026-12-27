//! The repository's steps over a [`Store`]: opening it, a backup, a
//! restore, listing and deleting backups (vm-backup.md, "The repository in
//! the bucket", "Restore"). [`S3Store`] is the store `nl-backup` uses; the
//! tests use one in memory.
//!
//! [`Repo::collect`] deletes chunks no manifest names. It never runs
//! beside a backup: keeping the two apart is the controller's
//! (vm-backup.md, "Retention and collection").

use std::collections::BTreeSet;
use std::fmt;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use rustix::fs::fstat;
use rustix::io::Errno;

use crate::chunks::{stored_chunks, write_chunk};
use crate::format::{CHUNK, ChunkId, FormatError, Manifest, ManifestDisk, RepoKey, config_text};
use crate::http::Response;
use crate::https::{self, Tls, TransportError};
use crate::s3::{self, Credentials, Endpoint, Listed, Request, S3Error};

/// The AEAD tag a sealed chunk adds.
const TAG: usize = 16;
/// Largest manifest object read. A backup that would write a larger one is
/// refused: nothing could restore it, and it would stop every collection.
const MAX_MANIFEST: usize = 64 << 20;
/// Most chunks one backup names, so its manifest fits [`MAX_MANIFEST`]: a
/// `chunk` line is at most 92 bytes, and everything else, the spec mostly,
/// under 128 KiB. About 2.7 TiB of data that is not zeros.
pub const MAX_CHUNKS: u64 = ((MAX_MANIFEST - (128 << 10)) / 92) as u64;
/// How long one request may take (vm-backup.md, "Retention and
/// collection"): the controller waits 10 minutes past a step's deadline.
pub const REQUEST_LIMIT: Duration = Duration::from_secs(5 * 60);
/// The `config` object is a few lines.
const MAX_CONFIG: usize = 4096;
/// How old, by the bucket's clock, a chunk no manifest names must be before
/// a collection deletes it: a backup tried again after a failure finds the
/// chunks it already sent.
pub const GRACE: i64 = 48 * 3600;

/// What a list found, and the bucket's clock when it answered, from its
/// `Date` header, if it sent one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    pub objects: Vec<Listed>,
    pub now: Option<i64>,
}

/// Why a store request failed.
#[derive(Debug)]
pub enum StoreError {
    Transport(TransportError),
    S3(S3Error),
    /// The NFS share, in its client's words.
    Share(String),
    /// There is no signed link for it, and why.
    Links(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "{e}"),
            Self::S3(e) => write!(f, "{e}"),
            Self::Share(e) => write!(f, "{e}"),
            Self::Links(e) => write!(f, "no link: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// The bucket, as the repository needs it.
pub trait Store {
    /// Writes `body` at `key`, replacing what is there.
    fn put(&self, key: &str, body: &[u8]) -> Result<(), StoreError>;
    /// Writes `body` at `key` only if nothing is there: `false` if
    /// something was.
    fn put_new(&self, key: &str, body: &[u8]) -> Result<bool, StoreError>;
    /// The object at `key`, at most `max` bytes, or `None`.
    fn get(&self, key: &str, max: usize) -> Result<Option<Vec<u8>>, StoreError>;
    fn exists(&self, key: &str) -> Result<bool, StoreError>;
    /// Deletes `key`; deleting what is not there is not an error.
    fn delete(&self, key: &str) -> Result<(), StoreError>;
    /// Every object whose key starts with `prefix`.
    fn list(&self, prefix: &str) -> Result<Listing, StoreError>;
    /// Says which objects are next, for a store that has to ask for each.
    fn ahead(&self, _next: Next, _keys: &[String]) -> Result<(), StoreError> {
        Ok(())
    }
}

/// What comes next with some objects ([`Store::ahead`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    Get,
    /// [`Store::exists`], then maybe [`Store::put`].
    Send,
    Delete,
}

/// How many reads or deletes are said ahead at a time.
const AHEAD: usize = 64;
/// How many sealed chunks of a backup are held until they are sent.
const SEALED: usize = 4;

/// An S3-compatible bucket over HTTPS.
#[derive(Debug, Clone)]
pub struct S3Store {
    pub endpoint: Endpoint,
    pub credentials: Credentials,
    pub tls: Tls,
    /// Seconds since 1970, for signing.
    pub now: fn() -> i64,
}

/// The system clock, for [`S3Store::now`].
pub fn system_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

impl S3Store {
    fn call(&self, mut request: Request, body: &[u8], max: usize) -> Result<Response, StoreError> {
        request
            .sign(&self.endpoint, &self.credentials, (self.now)())
            .map_err(StoreError::S3)?;
        // An error's body is read up to the list limit, for its code.
        https::send(
            &self.tls,
            &self.endpoint,
            &request,
            body,
            max.max(s3::MAX_LIST_BODY),
            Instant::now()
                .checked_add(REQUEST_LIMIT)
                .unwrap_or_else(Instant::now),
        )
        .map_err(StoreError::Transport)
    }
}

fn expect_ok(r: &Response) -> Result<(), StoreError> {
    s3::check_status(r.status, &r.body).map_err(StoreError::S3)
}

impl Store for S3Store {
    fn put(&self, key: &str, body: &[u8]) -> Result<(), StoreError> {
        let r = self.call(Request::put(&self.endpoint, key, body), body, 0)?;
        expect_ok(&r)
    }

    fn put_new(&self, key: &str, body: &[u8]) -> Result<bool, StoreError> {
        let r = self.call(Request::put_new(&self.endpoint, key, body), body, 0)?;
        if r.status == 412 {
            return Ok(false);
        }
        expect_ok(&r).map(|()| true)
    }

    fn get(&self, key: &str, max: usize) -> Result<Option<Vec<u8>>, StoreError> {
        let r = self.call(Request::get(&self.endpoint, key), &[], max)?;
        if r.status == 404 {
            return Ok(None);
        }
        expect_ok(&r)?;
        if r.body.len() > max {
            return Err(StoreError::S3(S3Error::Body("object too long")));
        }
        Ok(Some(r.body))
    }

    fn exists(&self, key: &str) -> Result<bool, StoreError> {
        let r = self.call(Request::head(&self.endpoint, key), &[], 0)?;
        if r.status == 404 {
            return Ok(false);
        }
        expect_ok(&r).map(|()| true)
    }

    fn delete(&self, key: &str) -> Result<(), StoreError> {
        let r = self.call(Request::delete(&self.endpoint, key), &[], 0)?;
        if r.status == 404 {
            return Ok(());
        }
        expect_ok(&r)
    }

    fn list(&self, prefix: &str) -> Result<Listing, StoreError> {
        let mut listing = Listing::default();
        let mut after: Option<String> = None;
        loop {
            let request = Request::list(&self.endpoint, prefix, after.as_deref());
            let r = self.call(request, &[], s3::MAX_LIST_BODY)?;
            expect_ok(&r)?;
            let page = s3::parse_list(&r.body).map_err(StoreError::S3)?;
            listing.objects.extend(page.objects);
            listing.now = r.header("date").and_then(s3::parse_http_date);
            match page.next {
                // A store that hands back the token it was given would loop.
                Some(next) if after.as_deref() != Some(next.as_str()) => after = Some(next),
                Some(_) => return Err(StoreError::S3(S3Error::Body("list token repeated"))),
                None => return Ok(listing),
            }
        }
    }
}

/// Why a repository step failed.
#[derive(Debug)]
pub enum RepoError {
    Store(StoreError),
    Format(FormatError),
    /// The bucket's `config` is not this repository's: another key, format
    /// or chunk size. Nothing was written.
    Config,
    /// More data than one manifest can name, [`MAX_CHUNKS`]. No manifest was
    /// written.
    TooLarge,
    /// Reading a disk or writing a new volume failed.
    Disk(Errno),
    /// The step's deadline passed before it finished. A backup that stops
    /// here has uploaded no manifest.
    Deadline,
    /// The manifest is not in the bucket.
    NoBackup,
    /// A chunk the manifest names is missing, or does not open with this
    /// key or give its id.
    Chunk(ChunkId),
    /// The restore's targets do not match the manifest's disks: by serial,
    /// or a target whose length is not the disk's.
    Targets(String),
    /// A collection's list came with no `Date` to judge chunks' ages by.
    NoClock,
}

impl fmt::Display for RepoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => write!(f, "bucket: {e}"),
            Self::Format(e) => write!(f, "{e}"),
            Self::Config => f.write_str("the bucket's config is another repository's"),
            Self::TooLarge => f.write_str("more data than one backup can hold"),
            Self::Disk(e) => write!(f, "disk: {e}"),
            Self::Deadline => f.write_str("deadline passed"),
            Self::NoBackup => f.write_str("no such backup"),
            Self::Chunk(id) => write!(f, "chunk {} missing or altered", id.hex()),
            Self::Targets(why) => write!(f, "restore targets: {why}"),
            Self::NoClock => f.write_str("the bucket sent no usable Date"),
        }
    }
}

impl std::error::Error for RepoError {}

impl From<StoreError> for RepoError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<FormatError> for RepoError {
    fn from(e: FormatError) -> Self {
        Self::Format(e)
    }
}

/// One disk to back up: its serial, a descriptor of its snapshot, and its
/// length.
pub struct Source<F> {
    pub serial: String,
    pub fd: F,
    pub length: u64,
}

/// Refuses to start a request once `deadline` has passed.
fn before(deadline: Instant) -> Result<(), RepoError> {
    if Instant::now() >= deadline {
        return Err(RepoError::Deadline);
    }
    Ok(())
}

/// What a backup sent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BackupReport {
    /// The manifest's object key.
    pub manifest: String,
    /// Chunks the manifests name, and how many of them were uploaded now.
    pub chunks: u64,
    pub uploaded: u64,
    /// Bytes uploaded, sealed chunks and the manifest.
    pub bytes: u64,
}

/// A repository in a store, under a prefix.
pub struct Repo<'a, S> {
    store: &'a S,
    prefix: String,
    key: &'a RepoKey,
}

impl<'a, S: Store> Repo<'a, S> {
    /// Opens the repository under `prefix`, writing its `config` if there
    /// is none. A `config` that is another repository's is refused before
    /// anything else is read or written.
    pub fn open(store: &'a S, prefix: &str, key: &'a RepoKey) -> Result<Self, RepoError> {
        let prefix = prefix.trim_end_matches('/').to_owned();
        let config_key = format!("{prefix}/config");
        let ours = config_text(key);
        let held = match store.get(&config_key, MAX_CONFIG)? {
            Some(held) => held,
            // Read back whoever wrote it: another machine may have been
            // first, and some stores ignore the condition and let the last
            // one win.
            None => {
                store.put_new(&config_key, ours.as_bytes())?;
                store.get(&config_key, MAX_CONFIG)?.unwrap_or_default()
            }
        };
        if held != ours.as_bytes() {
            return Err(RepoError::Config);
        }
        Ok(Self { store, prefix, key })
    }

    /// Opens the repository under `prefix` if there is one, and writes
    /// nothing: for the steps that only read or delete, so a prefix spelled
    /// wrong is not made into a repository.
    pub fn existing(
        store: &'a S,
        prefix: &str,
        key: &'a RepoKey,
    ) -> Result<Option<Self>, RepoError> {
        let prefix = prefix.trim_end_matches('/').to_owned();
        match store.get(&format!("{prefix}/config"), MAX_CONFIG)? {
            None => Ok(None),
            Some(held) if held == config_text(key).as_bytes() => {
                Ok(Some(Self { store, prefix, key }))
            }
            Some(_) => Err(RepoError::Config),
        }
    }

    /// Backs `disks` up as backup `backup` of `vm`, taken at `time` with
    /// `spec`. Chunks the bucket already holds are not sent again. The
    /// manifest goes last, and only if every chunk went and `deadline` has
    /// not passed.
    pub fn back_up<F: AsFd>(
        &self,
        vm: &str,
        backup: &str,
        time: i64,
        spec: &str,
        disks: &[Source<F>],
        deadline: Instant,
    ) -> Result<BackupReport, RepoError> {
        let mut manifest = Manifest {
            vm: vm.to_owned(),
            backup: backup.to_owned(),
            time,
            spec: spec.to_owned(),
            disks: Vec::new(),
        };
        // Checked before any upload, with the disks as they will be.
        let mut probe = manifest.clone();
        probe.disks = disks
            .iter()
            .map(|d| ManifestDisk {
                serial: d.serial.clone(),
                length: d.length,
                chunks: Vec::new(),
            })
            .collect();
        probe.check()?;

        let mut report = BackupReport::default();
        for disk in disks {
            let mut chunks = Vec::new();
            let mut sealed = Vec::with_capacity(SEALED);
            let mut failed: Option<RepoError> = None;
            let walked = stored_chunks(&disk.fd, disk.length, |offset, bytes| {
                let step = (|| {
                    before(deadline)?;
                    if report.chunks >= MAX_CHUNKS {
                        return Err(RepoError::TooLarge);
                    }
                    let (id, object) = self.key.seal_chunk(bytes)?;
                    report.chunks = report.chunks.saturating_add(1);
                    chunks.push((offset, id));
                    sealed.push((id.object(&self.prefix), object));
                    match sealed.len() < SEALED {
                        true => Ok(()),
                        false => self.send(&mut sealed, deadline, &mut report),
                    }
                })();
                step.map_err(|e| {
                    failed = Some(e);
                    Errno::CANCELED
                })
            });
            if let Some(e) = failed {
                return Err(e);
            }
            walked.map_err(RepoError::Disk)?;
            self.send(&mut sealed, deadline, &mut report)?;
            manifest.disks.push(ManifestDisk {
                serial: disk.serial.clone(),
                length: disk.length,
                chunks,
            });
        }
        manifest.check()?;
        let name = manifest.object(&self.prefix);
        let sealed = self.key.seal_manifest(&name, &manifest.encode())?;
        if sealed.len() > MAX_MANIFEST {
            return Err(RepoError::TooLarge);
        }
        before(deadline)?;
        self.store.put(&name, &sealed)?;
        report.bytes = report.bytes.saturating_add(sealed.len() as u64);
        report.manifest = name;
        Ok(report)
    }

    /// Sends the chunks of `sealed` that the bucket doesn't hold, and empties it.
    fn send(
        &self,
        sealed: &mut Vec<(String, Vec<u8>)>,
        deadline: Instant,
        report: &mut BackupReport,
    ) -> Result<(), RepoError> {
        if sealed.is_empty() {
            return Ok(());
        }
        before(deadline)?;
        let names: Vec<String> = sealed.iter().map(|(name, _)| name.clone()).collect();
        self.store.ahead(Next::Send, &names)?;
        for (name, object) in sealed.drain(..) {
            before(deadline)?;
            if !self.store.exists(&name)? {
                before(deadline)?;
                self.store.put(&name, &object)?;
                report.uploaded = report.uploaded.saturating_add(1);
                report.bytes = report.bytes.saturating_add(object.len() as u64);
            }
        }
        Ok(())
    }

    /// The object key of backup `backup` of `vm`, once both are checked as
    /// a manifest's names.
    fn manifest_key(&self, vm: &str, backup: &str) -> Result<String, RepoError> {
        let probe = Manifest {
            vm: vm.to_owned(),
            backup: backup.to_owned(),
            time: 0,
            spec: "-".to_owned(),
            disks: vec![ManifestDisk {
                serial: "d".to_owned(),
                length: 0,
                chunks: Vec::new(),
            }],
        };
        probe.check()?;
        Ok(probe.object(&self.prefix))
    }

    /// The manifest of backup `backup` of `vm`.
    pub fn manifest(&self, vm: &str, backup: &str) -> Result<Manifest, RepoError> {
        let name = self.manifest_key(vm, backup)?;
        let object = self
            .store
            .get(&name, MAX_MANIFEST)?
            .ok_or(RepoError::NoBackup)?;
        let text = self.key.open_manifest(&name, &object)?;
        let manifest = Manifest::decode(&text)?;
        // The object key is sealed in as associated data, so these hold;
        // checked anyway, as a restore writes by them.
        if manifest.vm != vm || manifest.backup != backup {
            return Err(RepoError::NoBackup);
        }
        Ok(manifest)
    }

    /// Restores backup `backup` of `vm` into `targets`, one new volume per
    /// disk by serial, each already as long as the disk. Every chunk is
    /// checked against its id before it is written; offsets the manifest
    /// leaves out are not written, so they stay holes. On an error the
    /// targets hold part of the backup and are the caller's to delete.
    pub fn restore<F: AsFd>(
        &self,
        vm: &str,
        backup: &str,
        targets: &[(String, F)],
        deadline: Instant,
    ) -> Result<Manifest, RepoError> {
        let manifest = self.manifest(vm, backup)?;
        if targets.len() != manifest.disks.len() {
            return Err(RepoError::Targets(format!(
                "{} targets for {} disks",
                targets.len(),
                manifest.disks.len()
            )));
        }
        // Every target first: a wrong one is no reason to fetch the others.
        let mut fds = Vec::new();
        for disk in &manifest.disks {
            let (_, fd) = targets
                .iter()
                .find(|(serial, _)| *serial == disk.serial)
                .ok_or_else(|| RepoError::Targets(format!("no target for {}", disk.serial)))?;
            let size = fstat(fd).map_err(RepoError::Disk)?.st_size;
            if u64::try_from(size).ok() != Some(disk.length) {
                return Err(RepoError::Targets(format!(
                    "{} is {size} bytes, not {}",
                    disk.serial, disk.length
                )));
            }
            fds.push(fd);
        }
        for (disk, fd) in manifest.disks.iter().zip(fds) {
            self.write_disk(disk, fd, deadline)?;
        }
        Ok(manifest)
    }

    /// Restores one disk of backup `backup` of `vm`, by its place in the
    /// manifest, into `target`: a new volume at least as long as the disk.
    /// Past the disk's end the target is left as it is (a new file reads as
    /// zeros there). Checked as [`Self::restore`] checks; on an error the
    /// target holds part of the disk and is the caller's to delete.
    pub fn restore_one<F: AsFd>(
        &self,
        vm: &str,
        backup: &str,
        index: usize,
        target: F,
        deadline: Instant,
    ) -> Result<Manifest, RepoError> {
        let manifest = self.manifest(vm, backup)?;
        let disk = manifest.disks.get(index).ok_or_else(|| {
            RepoError::Targets(format!(
                "disk {index}, of a backup with {}",
                manifest.disks.len()
            ))
        })?;
        let size = fstat(&target).map_err(RepoError::Disk)?.st_size;
        if u64::try_from(size).unwrap_or(0) < disk.length {
            return Err(RepoError::Targets(format!(
                "the disk is {} bytes, larger than the volume's {size}",
                disk.length
            )));
        }
        self.write_disk(disk, target, deadline)?;
        Ok(manifest)
    }

    /// Writes every chunk of `disk` into `fd`, each checked against its id.
    fn write_disk<F: AsFd>(
        &self,
        disk: &ManifestDisk,
        fd: F,
        deadline: Instant,
    ) -> Result<(), RepoError> {
        let max = usize::try_from(CHUNK)
            .unwrap_or(usize::MAX)
            .saturating_add(TAG);
        for chunks in disk.chunks.chunks(AHEAD) {
            before(deadline)?;
            let names: Vec<String> = chunks
                .iter()
                .map(|(_, id)| id.object(&self.prefix))
                .collect();
            self.store.ahead(Next::Get, &names)?;
            for ((offset, id), name) in chunks.iter().zip(&names) {
                before(deadline)?;
                let object = self.store.get(name, max)?.ok_or(RepoError::Chunk(*id))?;
                let bytes = self
                    .key
                    .open_chunk(id, object)
                    .map_err(|_| RepoError::Chunk(*id))?;
                // A shorter one would leave a hole where the disk had data.
                if bytes.len() as u64 != disk.length.saturating_sub(*offset).min(CHUNK) {
                    return Err(RepoError::Chunk(*id));
                }
                write_chunk(&fd, *offset, &bytes).map_err(RepoError::Disk)?;
            }
        }
        Ok(())
    }

    /// Every backup in the bucket, as (vm, backup), in key order.
    pub fn backups(&self) -> Result<Vec<(String, String)>, RepoError> {
        let under = format!("{}/backups/", self.prefix);
        let listing = self.store.list(&under)?;
        Ok(listing
            .objects
            .iter()
            .filter_map(|o| o.key.strip_prefix(&under))
            .filter_map(|rest| rest.split_once('/'))
            .filter(|(vm, backup)| !vm.is_empty() && !backup.is_empty() && !backup.contains('/'))
            .map(|(vm, backup)| (vm.to_owned(), backup.to_owned()))
            .collect())
    }

    /// Deletes a backup's manifest. Its chunks stay until a collection.
    pub fn delete_backup(&self, vm: &str, backup: &str) -> Result<(), RepoError> {
        self.store.delete(&self.manifest_key(vm, backup)?)?;
        Ok(())
    }

    /// Deletes chunks no manifest names that are at least [`GRACE`] old by
    /// the bucket's clock. Every manifest is read first; one that cannot be
    /// read stops the collection before anything is deleted, since its
    /// chunks would look unnamed. Keys under `chunks/` that are not a chunk
    /// id are left alone. Past `deadline` it deletes nothing more, and the
    /// next collection goes on from there.
    pub fn collect(&self, deadline: Instant) -> Result<CollectReport, RepoError> {
        let mut named = BTreeSet::new();
        for (vm, backup) in self.backups()? {
            if Instant::now() >= deadline {
                return Err(RepoError::Deadline);
            }
            for disk in self.manifest(&vm, &backup)?.disks {
                named.extend(disk.chunks.into_iter().map(|(_, id)| id));
            }
        }
        let under = format!("{}/chunks/", self.prefix);
        let listing = self.store.list(&under)?;
        let now = listing.now.ok_or(RepoError::NoClock)?;
        let mut report = CollectReport::default();
        let mut old = Vec::new();
        for object in &listing.objects {
            let Some(id) = object
                .key
                .rsplit('/')
                .next()
                .and_then(ChunkId::from_hex)
                .filter(|id| id.object(&self.prefix) == object.key)
            else {
                continue;
            };
            if named.contains(&id) {
                report.named = report.named.saturating_add(1);
            } else if now.saturating_sub(object.modified) < GRACE {
                report.young = report.young.saturating_add(1);
            } else {
                old.push(object.key.clone());
            }
        }
        for keys in old.chunks(AHEAD) {
            before(deadline)?;
            self.store.ahead(Next::Delete, keys)?;
            for key in keys {
                before(deadline)?;
                self.store.delete(key)?;
                report.deleted = report.deleted.saturating_add(1);
            }
        }
        Ok(report)
    }
}

/// What a collection did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CollectReport {
    /// Chunks a manifest names, kept.
    pub named: u64,
    /// Chunks no manifest names, kept for being younger than [`GRACE`].
    pub young: u64,
    pub deleted: u64,
}
