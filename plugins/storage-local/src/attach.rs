//! The attach socket (storage-local.md, "The attach socket"): how the VM
//! driver gets a volume's open file for its QEMU. One `SOCK_SEQPACKET`
//! listener, its connections checked with `SO_PEERCRED` against the VM
//! driver's uid, each request answered from the [`Store`] in the same
//! process, one at a time, so an attach and a step never run side by side.
//!
//! The service holds no descriptor it hands out: each file goes out with
//! its `opened` reply and is closed here as soon as it is sent.

pub mod wire;

#[cfg(test)]
mod tests;

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{AtFlags, CWD, Mode, chmodat, unlinkat};
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind,
    listen as listen_on, recvmsg, sendmsg, socket_with, sockopt::socket_peercred,
};

use crate::images::ImageError;
use crate::tries::No;
use crate::{StepError, Store, VolumeId};
use wire::{Entry, MAX_LIST, MAX_MESSAGE, Reason, Reply, Request};

/// The most driver connections held at once; one more is accepted and
/// closed. The VM driver keeps one.
pub const MAX_CONNECTIONS: usize = 8;

/// The socket's mode. Its directory says who may reach it.
pub const SOCKET_MODE: u32 = 0o666;

/// Binds the attach socket at `path`, replacing a socket a previous run
/// left there. The directory's mode and group are the image's to set
/// (storage-local.md): only the VM driver's user may reach the socket at
/// all, and the uid check is the second fence. The socket itself is
/// [`SOCKET_MODE`] whatever the umask: a connection needs write on it, and
/// the driver runs as another user.
pub fn listen(path: &Path) -> io::Result<OwnedFd> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    match unlinkat(CWD, path, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    chmodat(
        CWD,
        path,
        Mode::from_raw_mode(SOCKET_MODE),
        AtFlags::empty(),
    )?;
    listen_on(&fd, i32::try_from(MAX_CONNECTIONS).unwrap_or(8))?;
    Ok(fd)
}

/// The listener and the connections it accepted from the VM driver.
#[derive(Debug)]
pub struct Service {
    listener: OwnedFd,
    uid: u32,
    conns: Vec<OwnedFd>,
}

impl Service {
    /// Serves on `listener` (as [`listen`] makes it, non-blocking) for the
    /// VM driver's `uid`.
    pub fn new(listener: OwnedFd, uid: u32) -> Self {
        Self {
            listener,
            uid,
            conns: Vec::new(),
        }
    }

    /// How many connections are open.
    pub fn connections(&self) -> usize {
        self.conns.len()
    }

    /// Serves until the listener fails.
    pub fn run(&mut self, store: &mut Store) -> io::Result<()> {
        loop {
            self.turn(store, None)?;
        }
    }

    /// Waits up to `timeout` (forever with none) for a connection or a
    /// request, without the store: whether one is waiting. A service that
    /// shares its store with the driver waits here, then takes the store
    /// only for a [`Service::turn`] with no wait.
    pub fn wait(&self, timeout: Option<Duration>) -> io::Result<bool> {
        let ts = timeout.map(|d| Timespec {
            tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(d.subsec_nanos()),
        });
        let mut fds: Vec<PollFd<'_>> = std::iter::once(&self.listener)
            .chain(self.conns.iter())
            .map(|fd| PollFd::new(fd, PollFlags::IN))
            .collect();
        match poll(&mut fds, ts.as_ref()) {
            Ok(n) => Ok(n > 0),
            Err(Errno::INTR) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Waits up to `timeout` (forever with none) for a connection or a
    /// request, then accepts what is waiting and answers every connection
    /// that has a request. Only the listener's failure is an error; a
    /// connection that fails is closed.
    pub fn turn(&mut self, store: &mut Store, timeout: Option<Duration>) -> io::Result<()> {
        self.turn_with(store, timeout, &mut |_, _| {})
    }

    /// Like [`Self::turn`], notifying `on_missing_image` whenever an
    /// `OpenImage` request misses the local cache (`Reason::NoVolume`) so the
    /// storage driver can fetch the shared image on demand.
    pub fn turn_with(
        &mut self,
        store: &mut Store,
        timeout: Option<Duration>,
        on_missing_image: &mut impl FnMut(&nl_vm_images::ImageId, &VolumeId),
    ) -> io::Result<()> {
        let ts = timeout.map(|d| Timespec {
            tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(d.subsec_nanos()),
        });
        let ready: Vec<bool> = {
            let mut fds: Vec<PollFd<'_>> = std::iter::once(&self.listener)
                .chain(self.conns.iter())
                .map(|fd| PollFd::new(fd, PollFlags::IN))
                .collect();
            match poll(&mut fds, ts.as_ref()) {
                Ok(_) => {}
                Err(Errno::INTR) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
            fds.iter().map(|p| !p.revents().is_empty()).collect()
        };
        let mut ready = ready.into_iter();
        let listener = ready.next().unwrap_or(false);
        let mut keep: Vec<bool> = Vec::with_capacity(self.conns.len());
        for (conn, ready) in self.conns.iter().zip(ready) {
            keep.push(!ready || serve(store, conn.as_fd(), on_missing_image));
        }
        let mut keep = keep.into_iter();
        self.conns.retain(|_| keep.next().unwrap_or(true));
        if listener {
            self.accept()?;
        }
        Ok(())
    }

    fn accept(&mut self) -> io::Result<()> {
        loop {
            let conn =
                match accept_with(&self.listener, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK) {
                    Ok(conn) => conn,
                    Err(Errno::AGAIN) => return Ok(()),
                    // The peer gave up before it was accepted.
                    Err(Errno::CONNABORTED | Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                };
            // L1: no descriptor goes to anyone but the VM driver's uid.
            let peer = match socket_peercred(&conn) {
                Ok(cred) => cred.uid.as_raw(),
                Err(_) => continue,
            };
            if peer == self.uid && self.conns.len() < MAX_CONNECTIONS {
                self.conns.push(conn);
            }
        }
    }
}

/// Reads one request from `conn` and answers it. False when the
/// connection is done: closed by the driver, failed, or not reading.
fn serve(
    store: &mut Store,
    conn: BorrowedFd<'_>,
    on_missing_image: &mut impl FnMut(&nl_vm_images::ImageId, &VolumeId),
) -> bool {
    let mut buf = [0u8; MAX_MESSAGE];
    // No room for ancillary data: a request never carries a descriptor, and
    // one sent anyway is closed by the kernel and marked CTRUNC.
    let mut control = RecvAncillaryBuffer::new(&mut []);
    let msg = match recvmsg(
        conn,
        &mut [io::IoSliceMut::new(&mut buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC | RecvFlags::TRUNC,
    ) {
        Ok(msg) => msg,
        Err(Errno::AGAIN | Errno::INTR) => return true,
        Err(_) => return false,
    };
    if msg.bytes == 0 {
        return false;
    }
    let malformed = msg.flags.contains(ReturnFlags::TRUNC)
        || msg.flags.contains(ReturnFlags::CTRUNC)
        || msg.bytes > MAX_MESSAGE;
    let (reply, file) = if malformed {
        (Reply::Refused(Reason::Layout), None)
    } else {
        match buf.get(..msg.bytes).map(Request::decode) {
            Some(Ok(request)) => {
                let res = answer(store, &request);
                if let (
                    Request::OpenImage {
                        image, namespace, ..
                    },
                    (Reply::Refused(Reason::NoVolume), None),
                ) = (&request, &res)
                {
                    on_missing_image(image, namespace);
                }
                res
            }
            _ => (Reply::Refused(Reason::Layout), None),
        }
    };
    send(conn, &reply, file.as_ref().map(AsFd::as_fd)).is_ok()
}

fn send(conn: BorrowedFd<'_>, reply: &Reply, file: Option<BorrowedFd<'_>>) -> io::Result<()> {
    let bytes = reply.encode();
    let fds: Vec<BorrowedFd<'_>> = file.into_iter().collect();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("no room for the file"));
    }
    let sent = sendmsg(
        conn,
        &[io::IoSlice::new(&bytes)],
        &mut control,
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    )?;
    if sent == bytes.len() {
        Ok(())
    } else {
        Err(io::Error::other("short send"))
    }
}

/// The reply to one request, and the file an `opened` carries.
pub fn answer(store: &mut Store, request: &Request) -> (Reply, Option<OwnedFd>) {
    match request {
        Request::Open(o) => {
            match store.attach(&o.volume, &o.vm, o.epoch, o.version, o.read_only, o.direct) {
                Ok((fd, length)) => (Reply::Opened { length }, Some(fd)),
                Err(e) => (Reply::Refused(reason(&e)), None),
            }
        }
        Request::Close { vm, epoch } => match store.detach(vm, *epoch) {
            Ok(_) => (Reply::Closed, None),
            Err(e) => (Reply::Refused(reason(&e)), None),
        },
        Request::List { after } => (list(store, after.as_ref()), None),
        Request::Ready(part) => (done(store.ready(part)), None),
        Request::Clone(part) => (done(store.clone_ready(part)), None),
        Request::Snapshot(snaps) => (done(store.snapshot_running(snaps)), None),
        Request::Low => (
            store
                .standing()
                .map_or_else(|e| Reply::Refused(reason(&e)), Reply::Stand),
            None,
        ),
        Request::OpenImage {
            image, namespace, ..
        } => match store.images().open(namespace, image) {
            Ok((fd, length)) => (Reply::Opened { length }, Some(fd)),
            Err(e) => (Reply::Refused(image_reason(&e)), None),
        },
    }
}

fn done(result: Result<(), StepError>) -> Reply {
    match result {
        Ok(()) => Reply::Done,
        Err(e) => Reply::Refused(reason(&e)),
    }
}

fn list(store: &Store, after: Option<&VolumeId>) -> Reply {
    let observed = match store.probe() {
        Ok(observed) => observed,
        Err(_) => return Reply::Refused(Reason::Failed),
    };
    // The probe is in volume id order, which is the order `after` counts in.
    let mut entries = observed.into_iter().filter_map(|o| {
        if after.is_some_and(|after| o.volume.as_str() <= after.as_str()) {
            return None;
        }
        let r = o.record?;
        if !r.attached || r.deleted {
            return None;
        }
        Some(Entry {
            vm: r.owner?,
            volume: o.volume,
            epoch: r.attach,
            version: r.version,
        })
    });
    let page: Vec<Entry> = entries.by_ref().take(MAX_LIST).collect();
    let more = entries.next().is_some();
    Reply::Attached {
        entries: page,
        more,
    }
}

/// The refusal a store error is sent as.
pub fn reason(e: &StepError) -> Reason {
    match e {
        StepError::Missing | StepError::Unrecorded | StepError::Deleted | StepError::Ended => {
            Reason::NoVolume
        }
        StepError::Owner => Reason::Owner,
        StepError::Fenced { .. } => Reason::Fenced,
        StepError::InUse => Reason::InUse,
        StepError::RollingBack(_) | StepError::Mismatch(_) => Reason::NotReady,
        StepError::BadLength
        | StepError::NoRoom { .. }
        | StepError::Shrink { .. }
        | StepError::NoSnapshot
        | StepError::TooManySnapshots
        | StepError::NotOfTry
        | StepError::Record(_)
        | StepError::Io(_) => Reason::Failed,
        StepError::Exists { .. } => Reason::Exists,
        StepError::OfTry => Reason::OfTry,
        StepError::Try(No::Pieces { .. }) | StepError::Pieces { .. } => Reason::Pieces,
        StepError::Try(No::Room { .. }) => Reason::Room,
        StepError::NoClones => Reason::NoClones,
        StepError::Unwatched => Reason::Unwatched,
        StepError::Image(e) => image_reason(e),
    }
}

fn image_reason(e: &ImageError) -> Reason {
    match e {
        ImageError::Missing => Reason::NoImage,
        ImageError::Namespace => Reason::ImageNamespace,
        ImageError::InUse => Reason::InUse,
        ImageError::NoRoom { .. }
        | ImageError::Fetching
        | ImageError::Checksum
        | ImageError::Record
        | ImageError::Io(_) => Reason::Failed,
    }
}
