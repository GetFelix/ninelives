//! The real `Os`: signalfd, the power button, waitid, the sync worker and
//! reboot(2).

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

use rustix::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use rustix::io::{Errno, read, write};
use rustix::process::{WaitId, WaitIdOptions, waitid};
use rustix::system::{RebootCommand, reboot};

use crate::clock;
use crate::console::Console;
use crate::event_loop::Os;
use crate::machine::{Event, StopKind};
use crate::privilege::{self, linux::Raised};
use crate::record::{MachineState, Record};
use crate::request;
use crate::service;
use crate::signals::{self, SIGINFO_SIZE};
use crate::{power, sys};

/// How many signalfd reads one wakeup may do, so a flood of signals cannot
/// keep the loop from its deadlines.
const MAX_SIGNAL_READS: usize = 16;
/// The same bound for each power button. One press is a handful of records.
const MAX_BUTTON_READS: usize = 4;
/// `struct input_event` records per button read.
const BUTTON_RECORDS: usize = 16;

pub(crate) struct LinuxOs {
    console: Console,
    signals: Option<OwnedFd>,
    buttons: Vec<OwnedFd>,
    /// The request FIFO, open for reading and writing, so it never hangs up.
    request: Option<OwnedFd>,
    /// PID 1's end of each launcher's socket, held so the launchers wait.
    /// Nothing is sent until they can start services (#48).
    _launchers: Vec<OwnedFd>,
    worker: Option<Worker>,
}

/// The thread that runs the calls that can block in the kernel (init.md,
/// "Implementation constraints"). In this slice that is only the shutdown
/// sync.
struct Worker {
    jobs: Sender<()>,
    done: Arc<OwnedFd>,
}

impl LinuxOs {
    /// Must be called after every signal is blocked: the worker inherits the
    /// mask, and a thread without it would take signals meant for the
    /// signalfd.
    pub(crate) fn new(
        mut console: Console,
        signals: Option<OwnedFd>,
        buttons: Vec<OwnedFd>,
        request: Option<OwnedFd>,
        launchers: Vec<OwnedFd>,
    ) -> LinuxOs {
        let worker = match Worker::start() {
            Ok(w) => Some(w),
            Err(e) => {
                console.write(&Record {
                    step: Some("sync worker"),
                    error: Some(e.raw_os_error()),
                    ..Record::new(MachineState::Booting)
                });
                None
            }
        };
        LinuxOs {
            console,
            signals,
            buttons,
            request,
            _launchers: launchers,
            worker,
        }
    }

    /// Reads one ready power button until it is empty or the bound. A
    /// failed read after some presses still returns them, with the error.
    fn read_button(fd: &OwnedFd) -> power::Read {
        let mut buf = [0u8; sys::INPUT_EVENT_SIZE * BUTTON_RECORDS];
        let mut presses = 0usize;
        for _ in 0..MAX_BUTTON_READS {
            match read(fd, &mut buf) {
                Ok(0) => {
                    return power::Read::Lost {
                        presses,
                        errno: Errno::NODEV.raw_os_error(),
                    };
                }
                Ok(n) => {
                    let got = buf.get(..n).unwrap_or(&[]);
                    presses = presses.saturating_add(power::presses(got, sys::INPUT_EVENT_SIZE));
                    if n < buf.len() {
                        break;
                    }
                }
                Err(Errno::AGAIN | Errno::INTR) => break,
                Err(e) => {
                    return power::Read::Lost {
                        presses,
                        errno: e.raw_os_error(),
                    };
                }
            }
        }
        power::Read::Presses(presses)
    }

    /// Reads the ready request FIFO until it is empty or the bound, so a
    /// flooding writer costs one bounded read per wakeup. Every `r` or `p`
    /// byte is a request; those of one wakeup count once, power off
    /// winning, so a flood makes one record, not one per byte. A failed
    /// read drops the FIFO, recorded, and the loop goes on without it.
    fn read_request(&mut self, revents: PollFlags, events: &mut Vec<Event>) {
        let Some(fd) = &self.request else { return };
        if !revents.contains(PollFlags::IN) {
            // ERR or NVAL with nothing to read: polled again it would only
            // wake the loop again, so the FIFO is dropped.
            self.request = None;
            events.push(Event::RequestLost(Errno::IO.raw_os_error()));
            return;
        }
        let mut buf = [0u8; request::READ_BYTES];
        // The kinds of request seen, at most `p` and `r`.
        let mut seen = Vec::with_capacity(2);
        for _ in 0..request::MAX_READS {
            match read(fd, &mut buf) {
                Ok(n) => {
                    let got = buf.get(..n).unwrap_or(&[]);
                    for kind in *b"pr" {
                        if got.contains(&kind) && !seen.contains(&kind) {
                            seen.push(kind);
                        }
                    }
                    if n < buf.len() {
                        break;
                    }
                }
                Err(Errno::AGAIN | Errno::INTR) => break,
                Err(e) => {
                    self.request = None;
                    events.push(Event::RequestLost(e.raw_os_error()));
                    break;
                }
            }
        }
        if let Some(kind) = request::meaning(&seen) {
            events.push(Event::Request(kind));
        }
    }

    fn read_signals(&self, fd: &OwnedFd, events: &mut Vec<Event>) {
        let mut buf = [0u8; SIGINFO_SIZE * 8];
        for _ in 0..MAX_SIGNAL_READS {
            let Ok(n) = read(fd, &mut buf) else { return };
            // signalfd returns whole records only.
            let (records, _) = buf.get(..n).unwrap_or(&[]).as_chunks::<SIGINFO_SIZE>();
            for siginfo in records {
                events.push(Event::Signal(signals::signo_from_siginfo(siginfo)));
            }
            if n < buf.len() {
                return;
            }
        }
    }
}

impl LinuxOs {
    /// `ready` holds the buttons' poll results, in `self.buttons` order.
    fn read_buttons(&mut self, ready: impl Iterator<Item = PollFlags>, events: &mut Vec<Event>) {
        let mut reads = [power::Read::Idle; power::MAX_DEVICES];
        for ((fd, revents), slot) in self.buttons.iter().zip(ready).zip(reads.iter_mut()) {
            *slot = if revents.is_empty() {
                power::Read::Idle
            } else if revents.contains(PollFlags::IN) {
                Self::read_button(fd)
            } else {
                // ERR, HUP or NVAL with nothing to read.
                power::Read::Lost {
                    presses: 0,
                    errno: Errno::NODEV.raw_os_error(),
                }
            };
        }
        let wakeup = power::wakeup(reads.get(..self.buttons.len()).unwrap_or(&reads));
        // Drop the devices that failed, each reported once.
        let mut index = 0usize;
        self.buttons.retain(|_| {
            let lost = wakeup.lost.iter().find(|(i, _)| *i == index);
            index = index.saturating_add(1);
            match lost {
                Some(&(_, errno)) => {
                    events.push(Event::PowerButtonLost(errno));
                    false
                }
                None => true,
            }
        });
        // Several presses in one wakeup ask for the same thing once.
        if wakeup.pressed {
            events.push(Event::PowerButton);
        }
    }
}

impl Worker {
    fn start() -> Result<Worker, Errno> {
        let done = Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?);
        let (jobs, rx) = mpsc::channel::<()>();
        let theirs = Arc::clone(&done);
        thread::Builder::new()
            .name("sync".into())
            .spawn(move || {
                for () in rx {
                    rustix::fs::sync();
                    let _ = write(&*theirs, &1u64.to_ne_bytes());
                }
            })
            .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::AGAIN))?;
        Ok(Worker { jobs, done })
    }
}

impl Os for LinuxOs {
    fn now(&self) -> Duration {
        clock::monotonic()
    }

    fn wait(&mut self, deadline: Option<Duration>, events: &mut Vec<Event>) {
        let timeout = deadline.map(|d| clock::to_timespec(d.saturating_sub(self.now())));
        let done = self.worker.as_ref().map(|w| Arc::clone(&w.done));
        let mut fds = Vec::with_capacity(self.buttons.len().saturating_add(3));
        if let Some(fd) = &self.signals {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        if let Some(fd) = &done {
            fds.push(PollFd::new(&**fd, PollFlags::IN));
        }
        for fd in &self.buttons {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        if let Some(fd) = &self.request {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        if poll(&mut fds, timeout.as_ref()).is_err() {
            // Only ENOMEM is possible with signals blocked. Back off so the
            // loop does not spin; the deadline check still runs.
            let _ = rustix::thread::nanosleep(&clock::to_timespec(Duration::from_millis(100)));
            return;
        }
        let ready: Vec<PollFlags> = fds.iter().map(PollFd::revents).collect();
        drop(fds);
        let mut ready = ready.into_iter();
        if let Some(fd) = &self.signals
            && ready.next().is_some_and(|r| !r.is_empty())
        {
            self.read_signals(fd, events);
        }
        if let Some(fd) = &done
            && ready.next().is_some_and(|r| !r.is_empty())
        {
            let mut count = [0u8; 8];
            if read(&**fd, &mut count).is_ok() {
                events.push(Event::SyncDone);
            }
        }
        let buttons: Vec<PollFlags> = ready.by_ref().take(self.buttons.len()).collect();
        let request = ready.next().unwrap_or(PollFlags::empty());
        self.read_buttons(buttons.into_iter(), events);
        if !request.is_empty() {
            self.read_request(request, events);
        }
    }

    fn reap(&mut self) -> u64 {
        let mut reaped = 0u64;
        loop {
            match waitid(WaitId::All, WaitIdOptions::EXITED | WaitIdOptions::NOHANG) {
                Ok(Some(_)) => reaped = reaped.saturating_add(1),
                Err(Errno::INTR) => {}
                // None: children left, none exited. ECHILD: no children.
                Ok(None) | Err(_) => return reaped,
            }
        }
    }

    fn record(&mut self, record: &Record) {
        self.console.write(record);
    }

    fn start_sync(&mut self) -> Result<(), i32> {
        if let Some(w) = &self.worker
            && w.jobs.send(()).is_ok()
        {
            return Ok(());
        }
        // The worker never started or has gone: try once more now, since the
        // sync must not run on the loop's thread, where nothing bounds it.
        let worker = Worker::start().map_err(|e| e.raw_os_error())?;
        worker
            .jobs
            .send(())
            .map_err(|_| Errno::AGAIN.raw_os_error())?;
        self.worker = Some(worker);
        Ok(())
    }

    fn reboot(&mut self, kind: StopKind) -> i32 {
        let cmd = match kind {
            StopKind::Reboot => RebootCommand::Restart,
            StopKind::PowerOff => RebootCommand::PowerOff,
        };
        // PID 1 holds CAP_SYS_BOOT permitted only, so raise it for this call.
        match privilege::linux::raised(privilege::CAP_SYS_BOOT, || reboot(cmd)) {
            Err(Raised::Raise(errno)) => errno,
            // The capability stayed effective. Fail closed: power off now,
            // while it is still held, instead of running on with it.
            Err(Raised::Lower) => match reboot(RebootCommand::PowerOff) {
                Err(e) => e.raw_os_error(),
                Ok(()) => 0,
            },
            Ok(Err(e)) => e.raw_os_error(),
            // Restart and power-off do not return on success.
            Ok(Ok(())) => 0,
        }
    }

    fn service(&mut self, _index: usize, _action: service::Action) {
        // The machine has no services until the boot reads them from
        // init.toml and forks their launchers, the next part of #48. Until
        // then no action can name one.
    }

    fn read_role(&mut self) -> Result<(), &'static str> {
        // Only the join's exit asks for this, and no join runs until the
        // boot reads init.toml (#48). The role lives on the data partition,
        // which nothing mounts yet, so there is none to read: no role-gated
        // service starts (I24).
        Err("no data partition")
    }
}
