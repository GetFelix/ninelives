//! [`Volumes`] over storage-local's attach socket (storage-local.md, "The
//! attach socket"): each call is a connection of its own, one request and
//! its reply, on a blocking thread, so a slow storage-local holds up one
//! step and never the runtime.

#[cfg(test)]
mod tests;

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use felixd_driver::actions::{ActionKey, Verdict};
use nl_storage_local::attach::wire::{MAX_MESSAGE, Open, Reason, Reply, Request};
use nl_storage_local::{Part as Clones, VolumeId};
use nl_vm_images::ImageId;
use nl_vm_qemu::{Disk, Source, VmId, VmSpec};
use rustix::fs::{fdatasync, fstat};
use rustix::io::{Errno, pread, pwrite};
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect, recvmsg,
    sendmsg, socket_with,
};

use crate::qemu::{Fenced, Volumes};

/// Where the image puts the attach socket.
pub const SOCKET: &str = "/run/ninelives/storage-local/attach";
/// OVMF's empty variable store, from the same package as its code
/// (`nl_vm_qemu::FIRMWARE_CODE`), copied into a VM's vars volume before its
/// first start.
pub const VARS_TEMPLATE: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";
/// The part of the vars store written last, whose being zero says the copy
/// never finished.
const VARS_HEAD: usize = 4096;
/// Larger than any OVMF variable store.
const MAX_TEMPLATE: u64 = 4 << 20;

/// How long a reply may take. storage-local answers from its own disk;
/// one that takes longer is stuck, and the step fails and is tried again.
const REPLY_WITHIN: Duration = Duration::from_secs(30);

/// The VM's volumes in storage-local on this machine.
#[derive(Debug, Clone)]
pub struct StorageLocal {
    socket: PathBuf,
    template: PathBuf,
}

impl StorageLocal {
    /// On `socket`, filling new vars stores from [`VARS_TEMPLATE`].
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self::with_template(socket, VARS_TEMPLATE)
    }

    pub fn with_template(socket: impl Into<PathBuf>, template: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            template: template.into(),
        }
    }

    async fn ask(&self, request: Request) -> Result<(Reply, Option<OwnedFd>)> {
        let socket = self.socket.clone();
        tokio::task::spawn_blocking(move || ask(&socket, &request))
            .await
            .map_err(|e| anyhow!("attach request: {e}"))?
    }

    /// Opens each of `spec`'s volumes in turn: the vars store, then the
    /// disks in order. The fence goes up on each as it is asked, so one
    /// refused part way leaves the earlier ones fenced, which is what a
    /// retry or a newer holder wants anyway.
    async fn open_all(&self, spec: &VmSpec, version: u64, epoch: u64) -> Result<Vec<OwnedFd>> {
        let mut fds = Vec::with_capacity(spec.disks.len().saturating_add(1));
        for part in plan(spec) {
            let (volume, read_only, direct) = match part {
                Part::Volume(v, read_only, direct) => (v, read_only, direct),
                Part::Image(id, namespace) => {
                    fds.push(self.open_image(&spec.id, id, namespace).await?);
                    continue;
                }
            };
            fds.push(
                self.open_volume(&spec.id, volume, read_only, direct, version, epoch)
                    .await?,
            );
        }
        Ok(fds)
    }

    /// One volume's file for the VM's QEMU, checked against the length that
    /// storage-local gives with it.
    async fn open_volume(
        &self,
        vm: &VmId,
        volume: &str,
        read_only: bool,
        direct: bool,
        version: u64,
        epoch: u64,
    ) -> Result<OwnedFd> {
        let request = Request::Open(Open {
            vm: as_volume(vm.as_str())?,
            volume: as_volume(volume)?,
            epoch,
            version,
            read_only,
            direct,
        });
        match self.ask(request).await? {
            (Reply::Opened { length }, Some(fd)) => {
                let size = u64::try_from(fstat(&fd)?.st_size).unwrap_or(0);
                if size != length {
                    bail!(
                        "volume {volume}: storage-local said {length} bytes, the file has {size}"
                    );
                }
                Ok(fd)
            }
            (Reply::Refused(reason), _) => Err(refused(volume, reason)),
            (other, _) => bail!("volume {volume}: open answered {other:?}"),
        }
    }

    /// A cached image, read-only, from storage-local's `open-image`
    /// (vm-images.md, "Fetching onto a machine"). It carries no epoch: an
    /// image is never written, so a stale holder can only read it.
    async fn open_image(&self, vm: &VmId, id: &str, namespace: &str) -> Result<OwnedFd> {
        let image = ImageId::parse(id).ok_or_else(|| anyhow!("{id:?} is not an image id"))?;
        let request = Request::OpenImage {
            vm: as_volume(vm.as_str())?,
            image,
            namespace: as_volume(namespace)?,
        };
        match self.ask(request).await? {
            (Reply::Opened { length }, Some(fd)) => {
                let size = u64::try_from(fstat(&fd)?.st_size).unwrap_or(0);
                if size != length {
                    bail!("image {id}: storage-local said {length} bytes, the file has {size}");
                }
                Ok(fd)
            }
            // Fetching onto the machine comes with nl-backup's image-fetch;
            // until then a start waits for an image already in the cache.
            (Reply::Refused(Reason::NoImage), _) => {
                bail!("image {id}: not in this machine's cache")
            }
            (Reply::Refused(reason), _) => bail!("image {id} for {namespace}: {reason}"),
            (other, _) => bail!("image {id}: open-image answered {other:?}"),
        }
    }

    async fn copy(&self, request: Request) -> Result<Option<Reason>> {
        match self.ask(request).await? {
            (Reply::Done, None) => Ok(None),
            (Reply::Refused(reason), _) => Ok(Some(reason)),
            (other, _) => bail!("a copy's part answered {other:?}"),
        }
    }

    /// Every volume attached here, all pages.
    async fn attached(&self) -> Result<Vec<nl_storage_local::attach::wire::Entry>> {
        let mut all = Vec::new();
        let mut after = None;
        loop {
            match self.ask(Request::List { after }).await? {
                (Reply::Attached { entries, more }, _) => {
                    let last = entries.last().map(|e| e.volume.clone());
                    all.extend(entries);
                    match (more, last) {
                        (true, Some(last)) => after = Some(last),
                        _ => return Ok(all),
                    }
                }
                (Reply::Refused(reason), _) => bail!("list refused: {reason}"),
                (other, _) => bail!("list answered {other:?}"),
            }
        }
    }
}

/// One file a start opens, in the order the command line takes them.
enum Part<'a> {
    /// A volume, whether it is read-only, and whether `O_DIRECT`.
    Volume(&'a str, bool, bool),
    /// An image and its namespace, read-only and shared.
    Image(&'a str, &'a str),
}

/// The vars store, but for a VM with BIOS (read-write, through the page cache, as QEMU opens it),
/// then each disk as the command line opens it: a volume `O_DIRECT`,
/// read-only where the disk is; an image read-only.
fn plan(spec: &VmSpec) -> Vec<Part<'_>> {
    let vars = spec.firmware.vars().into_iter();
    vars.map(|v| Part::Volume(v, false, false))
        .chain(spec.disks.iter().map(|d| match &d.source {
            Source::Volume(v) => Part::Volume(v.as_str(), d.read_only, true),
            Source::Image { id, namespace } => Part::Image(id.as_str(), namespace.as_str()),
        }))
        .collect()
}

fn as_volume(s: &str) -> Result<VolumeId> {
    VolumeId::new(s).map_err(|e| anyhow!("{s:?} is not a volume id: {e:?}"))
}

/// A refusal as the host sees it: `Fenced` is what tells it a newer holder
/// has the VM.
fn refused(volume: &str, reason: Reason) -> anyhow::Error {
    match reason {
        Reason::Fenced => anyhow::Error::new(Fenced).context(format!("volume {volume}")),
        other => anyhow!("volume {volume}: {other}"),
    }
}

impl Volumes for StorageLocal {
    async fn disk(&self, vm: &VmId, disk: &Disk, version: u64, epoch: u64) -> Result<OwnedFd> {
        match &disk.source {
            Source::Volume(v) => {
                self.open_volume(vm, v, disk.read_only, true, version, epoch)
                    .await
            }
            Source::Image { .. } => bail!("an image's disk isn't added while a VM runs"),
        }
    }

    async fn open(
        &self,
        spec: &VmSpec,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> Result<Verdict> {
        // A volume the entry names no longer (a disk taken off the VM) would
        // stay attached at its old version, so the VM would never count as
        // open for this one. The socket closes a VM's volumes together, so
        // all go, and those still named are opened again below.
        let named: Vec<&str> = plan(spec)
            .into_iter()
            .filter_map(|p| match p {
                Part::Volume(v, _, _) => Some(v),
                Part::Image(..) => None,
            })
            .collect();
        let id = spec.id.as_str();
        if self
            .attached()
            .await?
            .iter()
            .any(|e| e.vm.as_str() == id && !named.contains(&e.volume.as_str()))
        {
            self.close(&spec.id, epoch, key).await?;
        }
        // Opened and let go: storage-local has recorded the epoch and the
        // version, and the start opens them again for QEMU.
        drop(self.open_all(spec, version, epoch).await?);
        Ok(Verdict::Done)
    }

    async fn opened(&self, vm: &VmId) -> Result<Option<u64>> {
        // Volumes open for two versions, after an open that failed part way,
        // count as open for the older: not for the entry's, so they are
        // opened again, and still open here, so a VM let go closes them.
        Ok(self
            .attached()
            .await?
            .iter()
            .filter(|e| e.vm.as_str() == vm.as_str())
            .map(|e| e.version)
            .min())
    }

    async fn fds(
        &self,
        spec: &VmSpec,
        version: u64,
        epoch: u64,
    ) -> Result<(Option<OwnedFd>, Vec<OwnedFd>)> {
        let mut fds = self.open_all(spec, version, epoch).await?.into_iter();
        if spec.firmware.vars().is_none() {
            return Ok((None, fds.collect()));
        }
        let vars = fds.next().context("no vars store opened")?;
        let template = self.template.clone();
        let vars = tokio::task::spawn_blocking(move || {
            fill_vars(&vars, &template)
                .with_context(|| format!("filling the vars store from {}", template.display()))
                .map(|_| vars)
        })
        .await
        .map_err(|e| anyhow!("vars store: {e}"))??;
        Ok((Some(vars), fds.collect()))
    }

    async fn close(&self, vm: &VmId, epoch: u64, _key: &ActionKey) -> Result<Verdict> {
        let request = Request::Close {
            vm: as_volume(vm.as_str())?,
            epoch,
        };
        match self.ask(request).await? {
            (Reply::Closed, _) => Ok(Verdict::Done),
            (Reply::Refused(reason), _) => Err(refused(vm.as_str(), reason)),
            (other, _) => bail!("VM {}: close answered {other:?}", vm.as_str()),
        }
    }

    async fn epoch(&self, vm: &VmId) -> Result<u64> {
        let all = self.attached().await?;
        let its = all.iter().filter(|e| e.vm.as_str() == vm.as_str());
        Ok(its.map(|e| e.epoch).max().unwrap_or(0))
    }

    async fn ready(&self, part: &Clones) -> Result<Option<Reason>> {
        self.copy(Request::Ready(part.clone())).await
    }

    async fn clone_ready(&self, part: &Clones) -> Result<Option<Reason>> {
        self.copy(Request::Clone(part.clone())).await
    }

    async fn standing(&self) -> Result<Vec<VmId>> {
        match self.ask(Request::Low).await? {
            (Reply::Stand(vms), None) => vms
                .iter()
                .map(|v| VmId::new(v.as_str()).map_err(|e| anyhow!("VM id {v:?}: {e:?}")))
                .collect(),
            (Reply::Refused(reason), _) => bail!("low refused: {reason}"),
            (other, _) => bail!("low answered {other:?}"),
        }
    }

    async fn open_vms(&self) -> Result<Vec<VmId>> {
        let mut vms: Vec<String> = self
            .attached()
            .await?
            .into_iter()
            .map(|e| e.vm.as_str().to_owned())
            .collect();
        vms.sort();
        vms.dedup();
        vms.iter()
            .map(|v| VmId::new(v).map_err(|e| anyhow!("VM id {v:?}: {e:?}")))
            .collect()
    }
}

/// Copies the firmware's empty variable store into a vars volume whose
/// first [`VARS_HEAD`] bytes are zero (storage-local.md, "A VM's disks name
/// their volumes"): everything after them first, synced, then them, synced.
/// A driver stopped in between leaves them zero, so the next start copies
/// again, and a half-written store is never booted. A store whose head is
/// not zero is the VM's own and is left as it is. True if it copied.
fn fill_vars(vars: &OwnedFd, template: &Path) -> Result<bool> {
    let mut head = [0u8; VARS_HEAD];
    let mut read = 0usize;
    while let Some(rest) = head.get_mut(read..).filter(|r| !r.is_empty()) {
        let n = pread(vars, rest, u64::try_from(read).unwrap_or(u64::MAX))?;
        if n == 0 {
            break;
        }
        read = read.saturating_add(n);
    }
    if head.iter().any(|&b| b != 0) {
        return Ok(false);
    }
    let file = std::fs::File::open(template)?;
    let length = file.metadata()?.len();
    if length > MAX_TEMPLATE {
        bail!("{length} bytes is larger than any variable store");
    }
    let bytes = std::fs::read(template)?;
    let size = u64::try_from(fstat(vars)?.st_size).unwrap_or(0);
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > size {
        bail!("{} bytes do not fit the vars volume's {size}", bytes.len());
    }
    let split = bytes.len().min(VARS_HEAD);
    let (first, rest) = bytes.split_at(split);
    if first.iter().all(|&b| b == 0) {
        bail!("the template's first bytes are zero, so a copy could never be told apart from none");
    }
    write_all_at(vars, rest, u64::try_from(split).unwrap_or(u64::MAX))?;
    fdatasync(vars)?;
    write_all_at(vars, first, 0)?;
    fdatasync(vars)?;
    Ok(true)
}

fn write_all_at(fd: &OwnedFd, mut bytes: &[u8], mut at: u64) -> Result<()> {
    while !bytes.is_empty() {
        let n = pwrite(fd, bytes, at)?;
        if n == 0 {
            bail!("wrote nothing at {at}");
        }
        bytes = bytes.get(n..).unwrap_or_default();
        at = at.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok(())
}

/// One request on a connection of its own, and its reply with the file an
/// `opened` carries.
fn ask(socket: &Path, request: &Request) -> Result<(Reply, Option<OwnedFd>)> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    set_socket_timeout(&fd, Timeout::Recv, Some(REPLY_WITHIN))?;
    set_socket_timeout(&fd, Timeout::Send, Some(REPLY_WITHIN))?;
    connect(&fd, &SocketAddrUnix::new(socket)?)
        .with_context(|| format!("connecting to {}", socket.display()))?;
    let bytes = request.encode();
    let mut none: [MaybeUninit<u8>; 0] = [];
    // storage-local closes a connection that is not the VM driver's uid
    // before it reads: a reset, or no reply.
    let dropped = || {
        anyhow!("storage-local closed the connection without a reply (not the VM driver's uid?)")
    };
    let sent = match sendmsg(
        &fd,
        &[io::IoSlice::new(&bytes)],
        &mut SendAncillaryBuffer::new(&mut none),
        SendFlags::NOSIGNAL,
    ) {
        Ok(sent) => sent,
        Err(Errno::PIPE | Errno::CONNRESET) => return Err(dropped()),
        Err(e) => return Err(e.into()),
    };
    if sent != bytes.len() {
        bail!("short send to storage-local");
    }
    let mut buf = [0u8; MAX_MESSAGE];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = match recvmsg(
        &fd,
        &mut [io::IoSliceMut::new(&mut buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    ) {
        Ok(msg) => msg,
        Err(Errno::CONNRESET) => return Err(dropped()),
        Err(Errno::AGAIN) => bail!("storage-local did not answer within {REPLY_WITHIN:?}"),
        Err(e) => return Err(e.into()),
    };
    let mut files = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = message {
            files.extend(fds);
        }
    }
    if msg.bytes == 0 {
        return Err(dropped());
    }
    if msg.flags.contains(ReturnFlags::TRUNC) || msg.flags.contains(ReturnFlags::CTRUNC) {
        bail!("storage-local's reply did not fit");
    }
    let reply = Reply::decode(buf.get(..msg.bytes).unwrap_or_default())?;
    let file = files.pop();
    match (&reply, &file) {
        (Reply::Opened { .. }, Some(_)) if files.is_empty() => Ok((reply, file)),
        (Reply::Opened { .. }, _) => bail!("storage-local's opened reply did not carry one file"),
        (_, None) => Ok((reply, None)),
        (_, Some(_)) => bail!("storage-local sent a file with {reply:?}"),
    }
}
