//! A pause of a VM that ends by itself (copies-and-undo.md, "One moment"):
//! the guest stands still while every volume of an app is cloned, and goes
//! on after [`LONGEST_PAUSE`] at the latest, whatever became of whoever asked.
//!
//! A thread of its own holds one QMP session from the stop to the go-on, so
//! neither the driver's loops nor another VM's QEMU can delay it, and no
//! other question to this QEMU comes between: a status asked meanwhile waits.
//! The answer to [`Pause::resume`] says whether the guest stood still all the
//! time. Only then are clones made in between of one moment.
//!
//! QEMU answers `stop` once it has flushed the guest's disks, with the guest
//! standing still already, and hears nothing else before that. So a disk that
//! takes longer than the limit to flush makes the pause longer too; the guest
//! goes on as soon as QEMU answers, and the pause counts for nothing. What
//! there is to flush is made small by a sync of the volumes just before.
//!
//! A driver that dies in the middle leaves the guest standing. The next one
//! lets it go on at its first look ([`look`]).

use std::collections::BTreeSet;
use std::fmt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use nl_vm_qemu::VmId;
use nl_vm_qemu::qmp::{self, Command, QmpError, RunState, Session};
use tokio::sync::oneshot;

use super::{ExitState, Launcher, QemuHost, Taps, Volumes, connect_within};

/// The longest a guest is made to stand still. More is asked for in vain.
pub const LONGEST_PAUSE: Duration = Duration::from_secs(5);
/// How often a go-on that failed is tried again, and how long apart. After
/// that the driver's own look at the VM does it.
const TRIES: u32 = 100;
const APART: Duration = Duration::from_millis(100);

/// How often [`QemuHost::tend`] is asked.
pub const TEND: Duration = Duration::from_secs(1);

/// Why a VM isn't paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// It doesn't run here, is being stopped, or its claim is fenced.
    NotRunning,
    /// Another pause holds it.
    Paused,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotRunning => "the VM doesn't run here",
            Self::Paused => "the VM is paused already",
        })
    }
}

impl std::error::Error for Refused {}

/// How a pause ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paused {
    /// The guest stood still from before [`QemuHost::pause`] answered until
    /// [`Pause::resume`] was called, and this long in all.
    Held(Duration),
    /// It went on before that, or it isn't known that it didn't: what was
    /// done meanwhile isn't of one moment.
    Broken,
}

/// A VM that stands still. It goes on at [`Self::resume`], when this is
/// dropped, or at its limit.
#[derive(Debug)]
pub struct Pause {
    resume: Sender<()>,
    ended: oneshot::Receiver<Paused>,
}

impl Pause {
    /// Lets the guest go on, and says whether it stood still until now.
    pub async fn resume(self) -> Paused {
        // An error is a pause that has ended: `ended` says how.
        let _ = self.resume.send(());
        self.ended.await.unwrap_or(Paused::Broken)
    }
}

/// Takes the VM off the list of pauses, however its thread ends.
struct Mark {
    pauses: Arc<Mutex<BTreeSet<String>>>,
    vm: String,
}

impl Drop for Mark {
    fn drop(&mut self) {
        self.pauses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.vm);
    }
}

impl<L: Launcher, V: Volumes, T: Taps> QemuHost<L, V, T> {
    /// Makes the VM's guest stand still for `limit` at most, and for no more
    /// than [`LONGEST_PAUSE`]. Answers once it does, with its disks flushed.
    ///
    /// # Errors
    ///
    /// [`Refused`], or QEMU didn't do it within the limit; then the guest
    /// goes on, if it stood still at all.
    pub async fn pause(&self, id: &VmId, limit: Duration) -> Result<Pause> {
        // From here, so that waiting for QEMU is part of the limit.
        let until = Instant::now()
            .checked_add(limit.min(LONGEST_PAUSE))
            .ok_or_else(|| anyhow!("the clock is at its end"))?;
        let runs = Self::lock(&self.vms)
            .get(id.as_str())
            .is_some_and(|vm| vm.stopping.is_none() && matches!(vm.exit, ExitState::Waiting(_)));
        if !runs || self.is_fenced(id) {
            bail!(Refused::NotRunning);
        }
        let vm = id.as_str().to_owned();
        if !self
            .pauses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm.clone())
        {
            bail!(Refused::Paused);
        }
        let mark = Mark {
            pauses: self.pauses.clone(),
            vm,
        };
        let path = self.dir(id).join("qmp.sock");
        let (stands, stood) = oneshot::channel();
        let (resume, asked) = channel();
        let (end, ended) = oneshot::channel();
        std::thread::Builder::new()
            .name("vm-pause".to_owned())
            .spawn(move || {
                let how = hold(&path, until, stands, &asked, mark);
                let _ = end.send(how);
            })?;
        stood.await??;
        Ok(Pause { resume, ended })
    }
}

impl<L: Launcher, V: Volumes, T: Taps> QemuHost<L, V, T> {
    /// One look at the VMs of copies that have to stand still for want of room
    /// (0035): stops those that run, and lets those go on that no longer have
    /// to. Asked every [`TEND`]; storage-local ends a copy whether or not it
    /// stands still, so a VM that can't be stopped does no harm to others.
    ///
    /// # Errors
    ///
    /// storage-local didn't answer, and all is left as it is.
    pub async fn tend(&self) -> Result<()> {
        let want: BTreeSet<String> = {
            if Self::lock(&self.vms).is_empty() {
                return Ok(());
            }
            let vms = self.volumes.standing().await?;
            vms.iter().map(|vm| vm.as_str().to_owned()).collect()
        };
        // Before one is stopped, so that no look lets it go on, and after one
        // goes on.
        let was = {
            let mut stands = self.stands.lock().unwrap_or_else(PoisonError::into_inner);
            let was = stands.clone();
            stands.extend(want.iter().cloned());
            was
        };
        for name in was.union(&want) {
            let Ok(id) = VmId::new(name) else { continue };
            let stand = want.contains(name);
            if self.settle(&id).await
                && let Err(error) = self.stand(&id, stand).await
            {
                tracing::warn!(vm = %name, stand, error = %format!("{error:#}"), "a copy's VM doesn't do as the room asks");
                continue;
            }
            if !stand {
                let mut stands = self.stands.lock().unwrap_or_else(PoisonError::into_inner);
                stands.remove(name);
            }
        }
        Ok(())
    }

    /// Makes a guest stand still or go on, if it doesn't.
    async fn stand(&self, id: &VmId, stand: bool) -> Result<()> {
        super::qmp_session(self.dir(id).join("qmp.sock"), move |s| {
            match (s.status()?, stand) {
                (RunState::Running, true) => s.execute(Command::Stop).map(|_| ()),
                (RunState::Paused, false) => s.execute(Command::Cont).map(|_| ()),
                _ => Ok(()),
            }
        })
        .await
    }
}

/// The pause's thread: stops the guest, waits, and lets it go on. `mark` is
/// taken off before anybody hears how it ended, so whoever does can pause the
/// VM again at once.
fn hold(
    path: &Path,
    until: Instant,
    stands: oneshot::Sender<Result<()>>,
    asked: &Receiver<()>,
    mark: Mark,
) -> Paused {
    let mut session = match open(path, until) {
        Ok(s) => s,
        Err(e) => {
            drop(mark);
            let _ = stands.send(Err(e));
            return Paused::Broken;
        }
    };
    let since = Instant::now();
    let stopped = session.execute(Command::Stop);
    if stopped.is_err() || Instant::now() >= until {
        go_on(path, session);
        drop(mark);
        let _ = stands.send(Err(match stopped {
            Err(e) => anyhow!("QMP: {e}"),
            Ok(_) => anyhow!("its disks took too long to flush"),
        }));
        return Paused::Broken;
    }
    if stands.send(Ok(())).is_err() {
        // Nobody waits for it any more.
        go_on(path, session);
        return Paused::Broken;
    }
    let left = until.saturating_duration_since(Instant::now());
    let in_time = match asked.recv_timeout(left) {
        Ok(()) => true,
        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => false,
    };
    let stood = in_time && matches!(session.status(), Ok(RunState::Paused));
    go_on(path, session);
    if stood {
        Paused::Held(since.elapsed())
    } else {
        Paused::Broken
    }
}

/// A session with a guest that runs. One that stands still for another
/// reason, such as a disk's error, isn't this driver's to let go on.
fn open(path: &Path, until: Instant) -> Result<Session<UnixStream>> {
    let left = until
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1));
    let stream = connect_within(path, left)?;
    stream.set_read_timeout(Some(left))?;
    stream.set_write_timeout(Some(left))?;
    let mut session = Session::handshake(stream.try_clone()?).map_err(|e| anyhow!("QMP: {e}"))?;
    match session.status().map_err(|e| anyhow!("QMP: {e}"))? {
        RunState::Running => {}
        other => bail!("the guest doesn't run: {other:?}"),
    }
    // The stop's answer may take as long as the flush does.
    stream.set_read_timeout(Some(qmp::REPLY_LIMIT))?;
    stream.set_write_timeout(Some(qmp::REPLY_LIMIT))?;
    Ok(session)
}

/// Lets the guest go on: in this session, or in new ones if it broke.
fn go_on(path: &Path, mut session: Session<UnixStream>) {
    if session.execute(Command::Cont).is_ok() {
        return;
    }
    // QEMU takes no other session while this one is open.
    drop(session);
    for _ in 0..TRIES {
        std::thread::sleep(APART);
        match again(path) {
            Ok(()) => return,
            // Its socket is gone, and QEMU with it.
            Err(e) if gone(&e) => return,
            Err(e) => tracing::warn!(error = %e, "a paused VM didn't go on"),
        }
    }
}

fn again(path: &Path) -> Result<()> {
    let stream = connect_within(path, qmp::REPLY_LIMIT)?;
    stream.set_read_timeout(Some(qmp::REPLY_LIMIT))?;
    stream.set_write_timeout(Some(qmp::REPLY_LIMIT))?;
    let mut session = Session::handshake(stream).map_err(|e| anyhow!("QMP: {e}"))?;
    session
        .execute(Command::Cont)
        .map_err(|e| anyhow!("QMP: {e}"))?;
    Ok(())
}

fn gone(e: &anyhow::Error) -> bool {
    use rustix::io::Errno;
    matches!(
        e.root_cause().downcast_ref::<Errno>(),
        Some(&(Errno::NOENT | Errno::CONNREFUSED))
    )
}

/// The driver's look at a VM's run state. A guest that stands still and is in
/// none of `ours` was left so by a driver that died: it goes on. One that
/// QEMU holds still since a write found no room goes on when `full_again`:
/// QEMU tries the write again, and holds it again if there is still none. Not
/// while it is in `ours`: a stop leaves its state as it is, so it reads the
/// same when the driver holds it too.
/// Says too whether it was let go on so.
pub(super) fn look(
    session: &mut Session<UnixStream>,
    ours: &[&Mutex<BTreeSet<String>>],
    vm: &str,
    full_again: bool,
) -> std::result::Result<(RunState, bool), QmpError> {
    let state = session.status()?;
    let ours = ours.iter().any(|set| {
        let set = set.lock().unwrap_or_else(PoisonError::into_inner);
        set.contains(vm)
    });
    if state == RunState::IoError && full_again && !ours {
        session.execute(Command::Cont)?;
        return Ok((session.status()?, true));
    }
    if state == RunState::Paused && !ours {
        session.execute(Command::Cont)?;
        return Ok((session.status()?, false));
    }
    Ok((state, false))
}

#[cfg(test)]
mod tests;
