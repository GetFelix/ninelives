//! The real `Os`: signalfd, the power button, the launchers and their
//! services, waitpid, the worker thread and reboot(2).

use std::collections::HashSet;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

use rustix::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use rustix::fs::{Mode, OFlags, open};
use rustix::io::{Errno, read, write};
use rustix::process::{WaitOptions, wait};
use rustix::system::{RebootCommand, reboot};

use crate::approval::Fingerprint;
use crate::boot_plan;
use crate::cgroups;
use crate::clock;
use crate::config::{Config, Role};
use crate::console::Console;
use crate::data;
use crate::event_loop::Os;
use crate::machine::{Event, StopKind};
use crate::output::{self, Chunk, Held, files::Files};
use crate::privilege::{self, linux::Raised};
use crate::provisioning;
use crate::record::journal::{self, Batch};
use crate::record::ledger::{Ledger, stamp};
use crate::record::{Header, MachineState, Record, encode_json, previous};
use crate::request;
use crate::runtime;
use crate::select::{JoinEnv, RoleFile};
use crate::service;
use crate::signals::{self, SIGINFO_SIZE};
use crate::state::{self, Snapshot};
use crate::watchdog::linux::Watchdog;
use crate::{power, sys};

mod services;

pub(crate) use services::Unit;

/// How many signalfd reads one wakeup may do, so a flood of signals cannot
/// keep the loop from its deadlines.
const MAX_SIGNAL_READS: usize = 16;
/// The same bound for each power button. One press is a handful of records.
const MAX_BUTTON_READS: usize = 4;
/// `struct input_event` records per button read.
const BUTTON_RECORDS: usize = 16;
/// The longest `reboot(2)` waits for records held for the console: about
/// 11 KiB at 115200 baud, more than a shutdown's last records.
const CONSOLE_DRAIN: Duration = Duration::from_secs(1);
/// How long a fault's fire waits for the console backlog: all of it,
/// [`crate::backlog::BACKLOG_MAX`] at 115200 baud (ten bits a byte), so
/// its own record and the ready line before it are out before the panic.
#[cfg(feature = "test-image")]
const FIRE_DRAIN: Duration =
    Duration::from_millis((crate::backlog::BACKLOG_MAX as u64 * 10 * 1000).div_ceil(115_200));
/// How long the shutdown waits for the worker's read of the previous boot
/// before its sync. The read is the worker's first job, handed over before
/// the loop starts, so this only bounds a worker that never answers.
const COUNT_WAIT: Duration = Duration::from_secs(5);

pub(crate) struct LinuxOs {
    console: Console,
    /// The clock watch's timer (T69), and what the loop has read of the
    /// clock: its first reading went out, and the kernel's first sync.
    clock_timer: Option<OwnedFd>,
    clock_read: bool,
    clock_synced: bool,
    signals: Option<OwnedFd>,
    buttons: Vec<OwnedFd>,
    /// The request FIFO, open for reading and writing, so it never hangs up.
    request: Option<OwnedFd>,
    /// The restart FIFOs, each with its family, opened as the request FIFO
    /// is; one that fails leaves the list.
    restarts: Vec<(&'static str, OwnedFd)>,
    /// `/dev/watchdog`, petted by every wait, up to `reboot(2)`.
    watchdog: Option<Watchdog>,
    /// `/dev/kmsg`, while it can be read, and what is held of it for
    /// `$DATA/init/output/kernel`, as a service's output is.
    kernel_log: Option<OwnedFd>,
    kernel_held: Held,
    /// The boot's services, in the machine's order.
    services: Vec<Unit>,
    /// `$DATA`, for the worker's read of the role and the env.
    data: Option<Arc<OwnedFd>>,
    /// The config, which the env is checked against.
    config: Option<&'static Config>,
    worker: Option<Worker>,
    /// The machine's state in its latest record, for the host's own.
    machine: MachineState,
    /// `/run/ninelives/init/state.json`: what it says, and where it goes.
    snapshot: Snapshot,
    state_dir: StateDir,
    /// The test image's records flood still to make (`fault`).
    #[cfg(feature = "test-image")]
    flood_left: u64,
    /// The test image's panic or hang (`fault`), until it fires.
    #[cfg(feature = "test-image")]
    fire: Option<crate::fault::Fire>,
    /// The records sync the fire waits for was handed to the worker.
    #[cfg(feature = "test-image")]
    fire_syncing: bool,
    /// This boot's `previous shutdown` record is written, so a sync now
    /// carries its count.
    counted: bool,
    /// This boot's count, once that record is written, for the records
    /// [`stamp`] puts it on too.
    count: Option<u64>,
    /// Results taken from the worker outside the poll, by the shutdown's
    /// wait for the count, for the next poll to handle.
    early: Vec<Done>,
    /// The test image's skipped sync (`fault`): the shutdown leaves out
    /// final step 4.
    #[cfg(feature = "test-image")]
    skip_sync: bool,
}

/// The init's directory on `/run`, opened at the first iteration, which
/// comes after step 5 made it.
enum StateDir {
    Unopened,
    Open {
        fd: OwnedFd,
        /// A write failed, and was recorded; later failures are not, so a
        /// full `/run` does not fill the console too.
        failed: bool,
    },
    /// This boot has none, or it could not be opened: no snapshot.
    Off,
}

/// The thread that runs the calls that can block in the kernel (init.md,
/// "Implementation constraints"): the shutdown sync, the read of the role
/// after the join, and the writes of the records and the services' output.
/// One thread for all of them keeps them in order, so what is handed over
/// before the sync is on the disk when the sync returns.
struct Worker {
    jobs: Sender<Job>,
    results: Receiver<Done>,
    /// Counts the results waiting, so the loop's poll wakes for them.
    done: Arc<OwnedFd>,
    /// Record and output bytes handed over and not yet written, at most
    /// `output::PENDING_MAX` but for the records handed over before the
    /// sync.
    pending: Arc<AtomicUsize>,
}

enum Job {
    /// The shutdown sync, then the `sync` `done` line, appended to the
    /// records file and synced, with this boot id. `skip` leaves out the
    /// sync and the line; only the test image's fault switch sets it.
    Sync {
        boot: Option<String>,
        skip: bool,
    },
    Role,
    /// Read the join's fingerprint for the console, for this service.
    Fingerprint {
        service: &'static str,
    },
    /// Read the provisioning block in `block.dir` for the console, for
    /// this service, under its header.
    Block {
        service: &'static str,
        block: provisioning::Provisions,
    },
    /// Read how the previous boot ended, and the earlier boots'
    /// launcher-loss reboots, before this boot's records are appended.
    Previous,
    /// `fsync` the records file and its directory, after the records
    /// handed over before it.
    SyncRecords,
    Records(Batch),
    Output {
        service: &'static str,
        chunk: Chunk,
    },
}

impl Job {
    /// The bytes it will write.
    fn len(&self) -> usize {
        match self {
            Job::Records(batch) => batch.bytes.len(),
            Job::Output { chunk, .. } => chunk.bytes.len(),
            Job::Sync { .. }
            | Job::Role
            | Job::Fingerprint { .. }
            | Job::Block { .. }
            | Job::Previous
            | Job::SyncRecords => 0,
        }
    }
}

enum Done {
    /// The sync ran; the errno if `syncfs` on `$DATA` failed.
    Sync { syncfs: Option<i32> },
    /// How the previous boot ended, and the errno if its records could
    /// not be read.
    Previous {
        shutdown: &'static str,
        errno: Option<i32>,
        ledger: Option<Ledger>,
    },
    /// The records file and its directory were synced, or this errno says
    /// why not.
    RecordsSynced(Result<(), i32>),
    /// A batch of records could not be written. `first` the first time
    /// since the last write that worked, so the failure is recorded once.
    RecordsLost { count: u64, errno: i32, first: bool },
    /// A service's output could not be written, the first time since its
    /// last write that worked. The worker reports nothing for a write that
    /// works.
    OutputFailed { service: &'static str, errno: i32 },
    /// The role and the env the join wrote, each or why it cannot be used.
    Join {
        role: Result<Role, &'static str>,
        env: Result<JoinEnv, &'static str>,
    },
    /// The join's fingerprint, none, or why it cannot be shown.
    Fingerprint {
        service: &'static str,
        read: Result<Option<Fingerprint>, &'static str>,
    },
    /// The provisioning block, none, or why it cannot be shown.
    Block {
        service: &'static str,
        read: Result<Option<provisioning::Block>, &'static str>,
    },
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
        services: Vec<Unit>,
        data: Option<Arc<OwnedFd>>,
        config: Option<&'static Config>,
    ) -> LinuxOs {
        let worker = match Worker::start(data.clone(), config) {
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
        let mut os = LinuxOs {
            console,
            signals,
            buttons,
            clock_timer: None,
            clock_read: false,
            clock_synced: false,
            request,
            restarts: Vec::new(),
            watchdog: None,
            kernel_log: None,
            kernel_held: Held::default(),
            services,
            data,
            config,
            worker,
            machine: MachineState::Booting,
            snapshot: Snapshot::new(MachineState::Booting),
            state_dir: StateDir::Unopened,
            #[cfg(feature = "test-image")]
            flood_left: 0,
            #[cfg(feature = "test-image")]
            fire: None,
            #[cfg(feature = "test-image")]
            fire_syncing: false,
            counted: false,
            count: None,
            early: Vec::new(),
            #[cfg(feature = "test-image")]
            skip_sync: false,
        };
        match clock::watch_timer() {
            Ok(fd) => os.clock_timer = Some(fd),
            Err(e) => os.console.write(&Record {
                step: Some("clock watch"),
                result: Some("not armed"),
                error: e.raw_os_error(),
                ..Record::new(MachineState::Booting)
            }),
        }
        // First of the worker's jobs, so the previous boot's records are
        // read before this boot's are appended.
        if os.data.is_some() && os.hand(Job::Previous).is_err() {
            os.console.write(&Record {
                step: Some("previous shutdown"),
                result: Some("not read"),
                ..Record::new(MachineState::Booting)
            });
        }
        os
    }

    /// The test image's records flood (`fault`): how many records the loop
    /// makes for the records file alone, a batch a round.
    #[cfg(feature = "test-image")]
    pub(crate) fn with_flood(mut self, records: u64) -> LinuxOs {
        self.flood_left = records;
        self
    }

    /// The test image's panic or hang (`fault`): once the machine is up,
    /// the records so far are synced and then PID 1 fires.
    #[cfg(feature = "test-image")]
    pub(crate) fn with_fire(mut self, fire: Option<crate::fault::Fire>) -> LinuxOs {
        self.fire = fire;
        self
    }

    /// The test image's skipped sync (`fault`): the shutdown's final step 4
    /// leaves out `syncfs` and `sync`, and so the `synced` line.
    #[cfg(feature = "test-image")]
    pub(crate) fn with_skip_sync(mut self, skip: bool) -> LinuxOs {
        self.skip_sync = skip;
        self
    }

    /// This boot's `previous shutdown` record, with its count.
    fn write_count(&mut self, shutdown: &'static str, errno: Option<i32>, ledger: Option<Ledger>) {
        self.console.write(&Record {
            step: Some("previous shutdown"),
            result: Some(shutdown),
            error: errno,
            boot_count: ledger.map(|l| l.count),
            ..Record::new(self.machine)
        });
        self.counted = true;
        self.count = ledger.map(|l| l.count);
    }

    /// Waits up to [`COUNT_WAIT`] for the worker's read of the previous
    /// boot, if it has not been taken yet, and writes this boot's count.
    /// Every result taken on the way, that one included, is kept for the
    /// next poll, which handles them as it would have.
    fn await_count(&mut self) {
        if self.data.is_none() || self.counted {
            return;
        }
        let Some(w) = &self.worker else {
            return;
        };
        let start = std::time::Instant::now();
        let mut found = None;
        while found.is_none() {
            let left = COUNT_WAIT.saturating_sub(start.elapsed());
            let Ok(done) = w.results.recv_timeout(left) else {
                break;
            };
            if let Done::Previous {
                shutdown,
                errno,
                ledger,
            } = &done
            {
                found = Some((*shutdown, *errno, *ledger));
            }
            self.early.push(done);
        }
        if let Some((shutdown, errno, ledger)) = found {
            self.write_count(shutdown, errno, ledger);
        }
    }

    /// Once the machine is up, hands the worker the sync the fire waits
    /// for. A ring too full to hand over waits for the next round; any
    /// other error fires at once, with the errno on its record.
    #[cfg(feature = "test-image")]
    fn arm_fire(&mut self) {
        // Not before this boot's count is out: the sync must carry the
        // `previous shutdown` record, or the next boot reads no count.
        if self.fire.is_none()
            || self.fire_syncing
            || self.machine != MachineState::Up
            || (self.data.is_some() && !self.counted)
        {
            return;
        }
        match self.sync_records() {
            Ok(()) => self.fire_syncing = true,
            Err(errno) if errno == Errno::AGAIN.raw_os_error() => {}
            Err(errno) => self.fire_now(Err(errno)),
        }
    }

    /// Records the fire, puts it on the console, and panics or hangs for
    /// good. Neither returns. The panic is the fault itself, in the test
    /// build only.
    #[cfg(feature = "test-image")]
    #[allow(clippy::panic)]
    fn fire_now(&mut self, synced: Result<(), i32>) -> ! {
        let fire = self.fire.unwrap_or(crate::fault::Fire::Hang);
        self.console
            .write(&crate::fault::fire_record(self.machine, fire, synced));
        // The machine comes up while the console is still seconds behind
        // the boot's burst of records, and the fire follows at once: with
        // only the shutdown's 1 s here, the panic could take the ready line
        // and the fire record down with the backlog. Nothing else runs now,
        // so wait for all of it; the hang's watchdog has 60 s.
        self.console.drain(FIRE_DRAIN);
        match fire {
            crate::fault::Fire::Panic => {
                // The serial port may still be sending the records from
                // the tty's own buffer, while the kernel writes its panic
                // line straight to the port from this CPU: the two splice
                // a character at a time, and the panic line no longer
                // reads. `tcdrain` is an ioctl, which PID 1's own filter
                // refuses, so wait out the most that buffer holds instead:
                // a page at 115200 baud is under half a second.
                let _ = rustix::thread::nanosleep(&clock::to_timespec(CONSOLE_DRAIN));
                panic!("{}", crate::fault::PANIC_MESSAGE)
            }
            // Nothing returns to the loop, so nothing pets the watchdog,
            // reaps or reads again. The worker thread is idle.
            // `nanosleep` itself: std's sleep goes through glibc's
            // `clock_nanosleep`, which PID 1's own filter refuses.
            crate::fault::Fire::Hang => loop {
                let _ = rustix::thread::nanosleep(&clock::to_timespec(Duration::from_secs(3600)));
            },
        }
    }

    /// One round of the flood, before the round's hand-over: how long the
    /// poll may sleep for it, `None` once it is done. A round that made
    /// records polls without sleeping; one that found the ring half full
    /// waits 10 ms for the worker.
    #[cfg(feature = "test-image")]
    fn flood_round(&mut self) -> Option<Duration> {
        if self.flood_left == 0 {
            return None;
        }
        let n = crate::fault::flood_batch(self.flood_left, self.console.journal_len());
        for _ in 0..n {
            self.console
                .journal_only(&crate::fault::flood_record(self.machine, false));
        }
        self.flood_left = self.flood_left.saturating_sub(n);
        if self.flood_left == 0 {
            self.console
                .write(&crate::fault::flood_record(self.machine, true));
        }
        Some(if n == 0 {
            Duration::from_millis(10)
        } else {
            Duration::ZERO
        })
    }

    /// Hands it the kernel log step 8 opened, if any.
    pub(crate) fn with_kernel_log(mut self, kernel_log: Option<OwnedFd>) -> LinuxOs {
        self.kernel_log = kernel_log;
        self
    }

    /// Hands it the restart FIFOs step 8 opened.
    pub(crate) fn with_restarts(mut self, restarts: Vec<(&'static str, OwnedFd)>) -> LinuxOs {
        self.restarts = restarts;
        self
    }

    /// Hands it the watchdog step 8 opened, if any.
    pub(crate) fn with_watchdog(mut self, watchdog: Option<Watchdog>) -> LinuxOs {
        self.watchdog = watchdog;
        self
    }

    /// Hands a job to the worker, starting it again if it never started or
    /// has gone: what it runs must not run on the loop's thread, where
    /// nothing bounds it.
    fn hand(&mut self, job: Job) -> Result<(), i32> {
        let job = match &self.worker {
            Some(w) => {
                let len = job.len();
                w.pending.fetch_add(len, Ordering::Relaxed);
                match w.jobs.send(job) {
                    Ok(()) => return Ok(()),
                    Err(mpsc::SendError(job)) => {
                        w.pending.fetch_sub(len, Ordering::Relaxed);
                        job
                    }
                }
            }
            None => job,
        };
        let worker = Worker::start(self.data.clone(), self.config).map_err(|e| e.raw_os_error())?;
        worker.pending.fetch_add(job.len(), Ordering::Relaxed);
        worker
            .jobs
            .send(job)
            .map_err(|_| Errno::AGAIN.raw_os_error())?;
        self.worker = Some(worker);
        Ok(())
    }

    /// The room left for writes, out of `output::PENDING_MAX`.
    fn room(&self) -> usize {
        let pending = self
            .worker
            .as_ref()
            .map_or(0, |w| w.pending.load(Ordering::Relaxed));
        output::PENDING_MAX.saturating_sub(pending)
    }

    /// Hands the records waiting in the console's journal to the worker,
    /// as many as fit in `room`. Without the data partition they wait in
    /// the ring. A batch the worker cannot take is counted as lost, and
    /// false says so.
    fn hand_records(&mut self, room: usize) -> bool {
        if self.data.is_none() {
            return false;
        }
        if let Some(batch) = self.console.take_records(room) {
            let count = batch.count;
            if self.hand(Job::Records(batch)).is_err() {
                self.console.records_lost(count);
                return false;
            }
        }
        true
    }

    /// Hands each service's held output to the worker while it has room.
    /// Without the data partition the output stays held, and what does not
    /// fit is dropped and counted.
    fn hand_output(&mut self) {
        if self.data.is_none() {
            return;
        }
        if let Some(chunk) = self.kernel_held.take(self.room()) {
            let _ = self.hand(Job::Output {
                service: output::KERNEL,
                chunk,
            });
        }
        for index in 0..self.services.len() {
            let room = self.room();
            let Some(unit) = self.services.get_mut(index) else {
                break;
            };
            let service = unit.name();
            if let Some(chunk) = unit.take_output(room) {
                // A worker that cannot be started loses this chunk; the
                // next hand-over tries to start it again.
                let _ = self.hand(Job::Output { service, chunk });
            }
        }
    }

    /// Reads the ready kernel log into its hold. The first loss is recorded
    /// once, as a service's is; a kernel log that cannot be read is
    /// recorded and no longer polled.
    /// The clock watch's part of a wakeup (T69): a set clock if the timer
    /// was cancelled, else a reading on the first wakeup and on the one
    /// where the kernel first reports a sync.
    fn read_clock(&mut self, set: bool, events: &mut Vec<Event>) {
        if set && let Some(fd) = &self.clock_timer {
            // ECANCELED is the set clock; the timer is armed again for the
            // next. A timer that cannot be armed again is dropped and
            // recorded: the watch is blind from then on.
            let mut buf = [0u8; 8];
            let _ = read(fd, &mut buf);
            if let Err(e) = clock::arm(fd) {
                self.clock_timer = None;
                self.console.write(&Record {
                    step: Some("clock watch"),
                    result: Some("not armed"),
                    error: e.raw_os_error(),
                    ..Record::new(self.machine)
                });
            }
            if let Some(sample) = clock::sample() {
                self.clock_read = true;
                self.clock_synced |= sample.synced;
                events.push(Event::ClockSet(sample));
            }
            return;
        }
        if self.clock_read && self.clock_synced {
            return;
        }
        if let Some(sample) = clock::sample()
            && (!self.clock_read || sample.synced)
        {
            self.clock_read = true;
            self.clock_synced = sample.synced;
            events.push(Event::ClockRead {
                sample,
                hourly: false,
            });
        }
    }

    fn read_kernel_log(&mut self) {
        let Some(fd) = &self.kernel_log else { return };
        let drained = output::linux::drain_kernel(fd, &mut self.kernel_held);
        if drained.first_loss {
            self.console.write(&Record {
                step: Some(boot_plan::KERNEL_LOG_STEP),
                result: Some("held output full"),
                ..Record::new(self.machine)
            });
        }
        if drained.closed {
            self.kernel_log = None;
            self.console.write(&Record {
                step: Some(boot_plan::KERNEL_LOG_STEP),
                result: Some("stopped"),
                ..Record::new(self.machine)
            });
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

    /// Reads each ready restart FIFO as the request FIFO is read: until it
    /// is empty or the bound, so a flooding writer costs one bounded read
    /// per wakeup, and any bytes of one wakeup are one request. A FIFO that
    /// fails is dropped, recorded, and the loop goes on without it.
    fn read_restarts(&mut self, ready: &[PollFlags], events: &mut Vec<Event>) {
        let mut lost = Vec::new();
        for (index, ((family, fd), revents)) in self.restarts.iter().zip(ready).enumerate() {
            if revents.is_empty() {
                continue;
            }
            if !revents.contains(PollFlags::IN) {
                lost.push(index);
                events.push(Event::RestartLost {
                    family,
                    errno: Errno::IO.raw_os_error(),
                });
                continue;
            }
            let mut buf = [0u8; request::READ_BYTES];
            let mut any = false;
            for _ in 0..request::MAX_READS {
                match read(fd, &mut buf) {
                    Ok(n) => {
                        any |= n > 0;
                        if n < buf.len() {
                            break;
                        }
                    }
                    Err(Errno::AGAIN | Errno::INTR) => break,
                    Err(e) => {
                        lost.push(index);
                        events.push(Event::RestartLost {
                            family,
                            errno: e.raw_os_error(),
                        });
                        break;
                    }
                }
            }
            if any {
                events.push(Event::Restart(family));
            }
        }
        for index in lost.into_iter().rev() {
            self.restarts.remove(index);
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
    fn start(data: Option<Arc<OwnedFd>>, config: Option<&'static Config>) -> Result<Worker, Errno> {
        let done = Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?);
        let (jobs, rx) = mpsc::channel::<Job>();
        let (tx, results) = mpsc::channel::<Done>();
        let theirs = Arc::clone(&done);
        let pending = Arc::new(AtomicUsize::new(0));
        let written = Arc::clone(&pending);
        thread::Builder::new()
            .name("worker".into())
            .spawn(move || {
                let mut files: Option<Files> = None;
                let mut records: Option<Files> = None;
                // Whether the last records write failed.
                let mut records_failing = false;
                // The previous boot's file ends in a torn line, so this
                // boot's first line starts on a new one.
                let mut newline = false;
                // Services whose last write failed, so a failure is
                // reported once, not per chunk.
                let mut failing: HashSet<&'static str> = HashSet::new();
                for job in rx {
                    let result = match job {
                        Job::Sync { boot, skip } => {
                            // `skip`, the test image's fault, leaves out
                            // steps 4 and 5 below, as if neither ran. The
                            // records file alone is still made durable,
                            // as before a fire, so the next boot reads how
                            // this shutdown went and its count goes on:
                            // only what the services wrote is left to
                            // write-back, which the shutdown never waits for.
                            if skip && let Some(f) = records.as_ref() {
                                let _ = f.sync_durable(journal::FILE);
                            }
                            // Final step 3: close every fd on `$DATA` but
                            // the one from boot step 4; the records file
                            // is opened again for the line below.
                            files = None;
                            records = None;
                            // Step 4: `syncfs` reports a write-back error
                            // on `$DATA`, which `sync()` does not.
                            let syncfs = if skip {
                                None
                            } else {
                                let syncfs = data
                                    .as_deref()
                                    .and_then(|d| rustix::fs::syncfs(d).err())
                                    .map(Errno::raw_os_error);
                                rustix::fs::sync();
                                syncfs
                            };
                            // Step 5: only a `syncfs` that returned 0 earns
                            // the `sync` `done` line. Its own errors are
                            // left: the machine records the sync on the
                            // console either way.
                            if !skip && data.is_some() && syncfs.is_none() {
                                let _ = records_dir(&mut records, data.as_deref()).and_then(|f| {
                                    append_records(f, &mut newline, &synced_line(boot.as_deref()))?;
                                    f.sync(journal::FILE)
                                });
                            }
                            Done::Sync { syncfs }
                        }
                        Job::Previous => {
                            // Both files whole: the count of reboots walks
                            // back through every boot they hold (I23).
                            let read = records_dir(&mut records, data.as_deref()).and_then(|f| {
                                Ok((
                                    f.tail(journal::OLDER, journal::READ_MAX)?,
                                    f.tail(journal::FILE, journal::READ_MAX)?,
                                ))
                            });
                            match read {
                                Ok((older, newer)) => {
                                    let ledger =
                                        Ledger::read(read_whole(&older), read_whole(&newer));
                                    let shutdown = match &newer {
                                        Some((bytes, whole)) => {
                                            newline = bytes.last().is_some_and(|&b| b != b'\n');
                                            let tail = usize::try_from(previous::TAIL)
                                                .unwrap_or(usize::MAX);
                                            let start = bytes.len().saturating_sub(tail);
                                            previous::previous_shutdown(
                                                bytes.get(start..).unwrap_or_default(),
                                                *whole && start == 0,
                                            )
                                        }
                                        None => "none",
                                    };
                                    Done::Previous {
                                        shutdown,
                                        errno: None,
                                        ledger: Some(ledger),
                                    }
                                }
                                Err(e) => Done::Previous {
                                    shutdown: "unknown",
                                    errno: Some(e.raw_os_error()),
                                    ledger: None,
                                },
                            }
                        }
                        Job::SyncRecords => {
                            // A batch that failed since the last write that
                            // worked may hold the record this sync is for.
                            let synced = if records_failing {
                                Err(Errno::IO)
                            } else {
                                records_dir(&mut records, data.as_deref())
                                    .and_then(|f| f.sync_durable(journal::FILE))
                            };
                            Done::RecordsSynced(synced.map_err(Errno::raw_os_error))
                        }
                        Job::Records(batch) => {
                            let result = records_dir(&mut records, data.as_deref())
                                .and_then(|f| append_records(f, &mut newline, &batch.bytes));
                            written.fetch_sub(batch.bytes.len(), Ordering::Relaxed);
                            match result {
                                Ok(()) => {
                                    records_failing = false;
                                    continue;
                                }
                                Err(e) => {
                                    let first = !records_failing;
                                    records_failing = true;
                                    Done::RecordsLost {
                                        count: batch.count,
                                        errno: e.raw_os_error(),
                                        first,
                                    }
                                }
                            }
                        }
                        Job::Output { service, chunk } => {
                            let result = match (&mut files, data.as_deref()) {
                                (Some(files), _) => files.write(service, &chunk),
                                (None, Some(data)) => Files::output(data).and_then(|mut f| {
                                    let result = f.write(service, &chunk);
                                    files = Some(f);
                                    result
                                }),
                                (None, None) => Err(Errno::NODEV),
                            };
                            written.fetch_sub(chunk.bytes.len(), Ordering::Relaxed);
                            match result {
                                Ok(()) => {
                                    failing.remove(service);
                                    continue;
                                }
                                Err(_) if !failing.insert(service) => continue,
                                Err(e) => Done::OutputFailed {
                                    service,
                                    errno: e.raw_os_error(),
                                },
                            }
                        }
                        Job::Role => {
                            let role = match data.as_deref().map(data::linux::read_role) {
                                Some(RoleFile::Read(role)) => role,
                                // The file reader never answers a fixed
                                // role, and a fixed-role machine has no
                                // join to ask for one.
                                Some(RoleFile::Fixed(role)) => Ok(role),
                                Some(RoleFile::Absent) => Err("join wrote no role"),
                                None => Err("no data partition"),
                            };
                            let env = match (data.as_deref(), config) {
                                (Some(data), Some(config)) => {
                                    data::linux::read_env(data, config, role.ok())
                                }
                                (None, _) => Err("no data partition"),
                                (_, None) => Err("no config"),
                            };
                            Done::Join { role, env }
                        }
                        Job::Fingerprint { service } => {
                            let read = match data.as_deref() {
                                Some(data) => data::linux::read_fingerprint(data),
                                None => Err("no data partition"),
                            };
                            Done::Fingerprint { service, read }
                        }
                        Job::Block { service, block } => {
                            let read = match data.as_deref() {
                                Some(data) => data::beneath::read_block(data, block),
                                None => Err("no data partition"),
                            };
                            Done::Block { service, read }
                        }
                    };
                    if tx.send(result).is_err() {
                        return;
                    }
                    let _ = write(&*theirs, &1u64.to_ne_bytes());
                }
            })
            .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::AGAIN))?;
        Ok(Worker {
            jobs,
            results,
            done,
            pending,
        })
    }
}

/// `$DATA/init`, where the records file is, opened on first use.
fn records_dir<'a>(
    slot: &'a mut Option<Files>,
    data: Option<&OwnedFd>,
) -> Result<&'a mut Files, Errno> {
    if slot.is_none() {
        let data = data.ok_or(Errno::NODEV)?;
        *slot = Some(Files::open(data, "init", journal::FILE_MAX)?);
    }
    slot.as_mut().ok_or(Errno::NODEV)
}

/// A records file as read, or nothing for one that does not exist.
fn read_whole(file: &Option<(Vec<u8>, bool)>) -> (&[u8], bool) {
    file.as_ref()
        .map_or((&[][..], true), |(bytes, whole)| (bytes.as_slice(), *whole))
}

/// Appends lines to the records file, after a newline if the previous
/// boot left its last line torn.
fn append_records(files: &mut Files, newline: &mut bool, bytes: &[u8]) -> Result<(), Errno> {
    if *newline {
        files.append(journal::FILE, b"\n")?;
        *newline = false;
    }
    files.append(journal::FILE, bytes)
}

/// The line that says the shutdown sync returned, made when it did.
fn synced_line(boot: Option<&str>) -> Vec<u8> {
    let mut line = Vec::with_capacity(256);
    let header = Header {
        boot,
        mono: clock::monotonic(),
        wall: clock::realtime(),
        dropped: 0,
    };
    encode_json(
        &mut line,
        &header,
        &Record {
            step: Some("sync"),
            result: Some("done"),
            ..Record::new(MachineState::Stopping)
        },
    );
    line
}

impl Os for LinuxOs {
    fn now(&self) -> Duration {
        clock::monotonic()
    }

    fn wait(&mut self, deadline: Option<Duration>, events: &mut Vec<Event>) {
        #[cfg(feature = "test-image")]
        self.arm_fire();
        #[cfg(feature = "test-image")]
        let flood = self.flood_round();
        #[cfg(not(feature = "test-image"))]
        let flood: Option<Duration> = None;
        // The records the last round made, before the poll can sleep.
        self.hand_records(self.room());
        self.console.flush();
        // Every round of the loop passes here, so a loop that runs pets
        // the watchdog and one that hangs does not. The poll wakes for the
        // next pet, and while the worker blocks in the shutdown sync the
        // loop keeps waiting, and so keeps petting, until `reboot(2)`.
        let machine = self.machine;
        if let Some(w) = &mut self.watchdog {
            w.pet(&mut self.console, machine);
        }
        let limit = deadline.map(|d| d.saturating_sub(self.now()));
        let timeout = match &self.watchdog {
            Some(w) => Some(w.bound(limit)),
            None => limit,
        };
        let timeout = match (timeout, flood) {
            (Some(t), Some(f)) => Some(t.min(f)),
            (t, f) => t.or(f),
        }
        .map(clock::to_timespec);
        let done = self.worker.as_ref().map(|w| Arc::clone(&w.done));
        let mut fds = Vec::with_capacity(
            self.buttons
                .len()
                .saturating_add(self.services.len().saturating_mul(3))
                .saturating_add(self.restarts.len())
                .saturating_add(3),
        );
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
        for (_, fd) in &self.restarts {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        if let Some(fd) = &self.kernel_log {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        if let Some(fd) = &self.clock_timer {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        // Three slots per service, each polled only if its fd is open, so
        // the order below can find them.
        let mut polled = Vec::with_capacity(self.services.len());
        for unit in &self.services {
            let socket = unit.socket().map(|fd| PollFd::new(fd, PollFlags::IN));
            let events = unit.events().map(|fd| PollFd::new(fd, PollFlags::PRI));
            let output = unit.output().map(|fd| PollFd::new(fd, PollFlags::IN));
            polled.push((socket.is_some(), events.is_some(), output.is_some()));
            fds.extend(socket);
            fds.extend(events);
            fds.extend(output);
        }
        // Last, so the slots above keep their order: while records wait
        // for the console, the poll wakes when it has room. Nothing reads
        // this slot's result; the flush after the poll runs either way.
        fds.extend(
            self.console
                .waiting()
                .map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::OUT)),
        );
        if poll(&mut fds, timeout.as_ref()).is_err() {
            // Only ENOMEM is possible with signals blocked. Back off so the
            // loop does not spin; the deadline check still runs.
            let _ = rustix::thread::nanosleep(&clock::to_timespec(Duration::from_millis(100)));
            return;
        }
        let ready: Vec<PollFlags> = fds.iter().map(PollFd::revents).collect();
        drop(fds);
        // This round's console writes start now and end within
        // `backlog::ROUND_WRITES`, the next poll's flush included, so a slow
        // console cannot keep this round from reaping (I2).
        self.console.begin_round();
        let mut ready = ready.into_iter();
        if let Some(fd) = &self.signals
            && ready.next().is_some_and(|r| !r.is_empty())
        {
            self.read_signals(fd, events);
        }
        // The fire's sync, once it is done; it fires after the results
        // are taken, outside the worker's borrow.
        #[cfg(feature = "test-image")]
        let mut fired: Option<Result<(), i32>> = None;
        if let Some(fd) = &done
            && ready.next().is_some_and(|r| !r.is_empty())
        {
            let mut count = [0u8; 8];
            if read(&**fd, &mut count).is_ok() {
                let mut got = std::mem::take(&mut self.early);
                if let Some(w) = &self.worker {
                    got.extend(w.results.try_iter());
                }
                for done in got {
                    match done {
                        Done::Sync { syncfs } => {
                            events.extend(syncfs.map(Event::SyncfsFailed));
                            events.push(Event::SyncDone);
                        }
                        Done::Previous {
                            shutdown,
                            errno,
                            ledger,
                        } => {
                            // This boot's count goes out ahead of anything
                            // the machine does with the ledger, so a reboot
                            // it allows is never in a boot without one. The
                            // shutdown's wait may have written it already.
                            if !self.counted {
                                self.write_count(shutdown, errno, ledger);
                            }
                            events.extend(ledger.map(Event::Ledger));
                        }
                        Done::RecordsSynced(synced) => {
                            #[cfg(feature = "test-image")]
                            if self.fire_syncing {
                                fired = Some(synced);
                            }
                            events.push(Event::RecordsSynced(synced));
                        }
                        Done::RecordsLost {
                            count,
                            errno,
                            first,
                        } => {
                            self.console.records_lost(count);
                            if first {
                                self.console.write(&Record {
                                    step: Some("records write"),
                                    error: Some(errno),
                                    ..Record::new(self.machine)
                                });
                            }
                        }
                        Done::OutputFailed { service, errno } => {
                            self.console.write(&Record {
                                service: Some(service),
                                step: Some("output write"),
                                error: Some(errno),
                                ..Record::new(self.machine)
                            });
                        }
                        Done::Join { role, env } => {
                            // The values go to the units before the machine
                            // hears the role and starts the next phase.
                            if let Ok(env) = &env {
                                for unit in &mut self.services {
                                    unit.give(env);
                                }
                            }
                            events.push(Event::Env(env.map(|_| ())));
                            events.push(Event::Role(role));
                        }
                        Done::Fingerprint { service, read } => {
                            events.push(Event::Fingerprint { service, read });
                        }
                        // One event a line, in order; none for no file.
                        Done::Block { service, read } => match read {
                            Ok(None) => {}
                            Ok(Some(block)) => {
                                events.extend(block.lines().iter().map(|line| Event::Block {
                                    service,
                                    read: Ok(*line),
                                }));
                            }
                            Err(why) => events.push(Event::Block {
                                service,
                                read: Err(why),
                            }),
                        },
                    }
                }
            }
        }
        #[cfg(feature = "test-image")]
        if let Some(synced) = fired {
            self.fire_now(synced);
        }
        let buttons: Vec<PollFlags> = ready.by_ref().take(self.buttons.len()).collect();
        let request = if self.request.is_some() {
            ready.next().unwrap_or(PollFlags::empty())
        } else {
            PollFlags::empty()
        };
        let restarts: Vec<PollFlags> = ready.by_ref().take(self.restarts.len()).collect();
        let kernel_log = if self.kernel_log.is_some() {
            ready.next().unwrap_or(PollFlags::empty())
        } else {
            PollFlags::empty()
        };
        let clock_set = if self.clock_timer.is_some() {
            ready.next().unwrap_or(PollFlags::empty())
        } else {
            PollFlags::empty()
        };
        let mut services = Vec::with_capacity(polled.len());
        for (socket, cgroup, output) in polled {
            let mut take = |open: bool| {
                if open {
                    ready.next().unwrap_or(PollFlags::empty())
                } else {
                    PollFlags::empty()
                }
            };
            services.push((take(socket), take(cgroup), take(output)));
        }
        self.read_buttons(buttons.into_iter(), events);
        if !request.is_empty() {
            self.read_request(request, events);
        }
        self.read_restarts(&restarts, events);
        if !kernel_log.is_empty() {
            self.read_kernel_log();
        }
        self.read_clock(!clock_set.is_empty(), events);
        for (index, (unit, (socket, cgroup, output))) in
            self.services.iter_mut().zip(services).enumerate()
        {
            // Output first: a service's last lines come before its exit.
            if !output.is_empty()
                && let Some(record) = unit.drain(self.machine)
            {
                self.console.write(&record);
            }
            if !socket.is_empty() {
                events.extend(unit.heard().into_iter().map(|e| Event::Service(index, e)));
            }
            if !cgroup.is_empty() {
                events.extend(unit.changed().into_iter().map(|e| Event::Service(index, e)));
            }
        }
        self.hand_output();
        self.console.flush();
    }

    fn reap(&mut self, services: &mut Vec<Event>) -> u64 {
        let mut orphans = 0u64;
        loop {
            match wait(WaitOptions::NOHANG) {
                Ok(Some((pid, status))) => {
                    // A launcher or a main process updates its service;
                    // anything else is an orphan.
                    let ours = self
                        .services
                        .iter_mut()
                        .enumerate()
                        .find_map(|(index, unit)| Some((index, unit.reaped(pid, status)?)));
                    match ours {
                        Some((index, heard)) => {
                            services.extend(heard.into_iter().map(|e| Event::Service(index, e)))
                        }
                        None => orphans = orphans.saturating_add(1),
                    }
                }
                Err(Errno::INTR) => {}
                // None: children left, none exited. ECHILD: no children.
                Ok(None) | Err(_) => return orphans,
            }
        }
    }

    fn record(&mut self, record: &Record) {
        self.machine = record.machine;
        self.snapshot.record(record);
        self.console.write(&stamp(*record, self.count));
    }

    fn kill_groups(&mut self) -> Vec<(&'static str, i32)> {
        // Every group the config names, whatever this boot's role: another
        // role's group is empty, and a launcher no spec took is in its own.
        // PID 1 owns each group's `cgroup.kill` after the drop (step 6).
        let Some(config) = self.config else {
            return Vec::new();
        };
        config
            .services
            .iter()
            .filter_map(|s| {
                let path = format!(
                    "{}/{}",
                    cgroups::MOUNT,
                    cgroups::path(&cgroups::group(&s.name), "cgroup.kill")
                );
                let written = open(
                    path.as_str(),
                    OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .and_then(|fd| write(&fd, b"1"));
                match written {
                    // A group that was never made, as in an emergency
                    // before step 6, holds nothing to kill.
                    Ok(_) | Err(Errno::NOENT) => None,
                    Err(e) => Some((s.name.as_str(), e.raw_os_error())),
                }
            })
            .collect()
    }

    fn start_sync(&mut self) -> Result<(), i32> {
        // This boot's count first, so the sync carries it: a boot that
        // stops as soon as it starts, as one whose drop failed, could
        // otherwise power off with its `previous shutdown` record still a
        // result the loop had not taken, and the next boot would read no
        // count for it.
        self.await_count();
        // Every record so far, whatever is waiting, so the sync covers
        // them.
        self.hand_records(usize::MAX);
        let boot = self.console.boot_id().map(str::to_owned);
        #[cfg(feature = "test-image")]
        let skip = self.skip_sync;
        #[cfg(not(feature = "test-image"))]
        let skip = false;
        #[cfg(feature = "test-image")]
        if skip {
            self.console
                .write(&crate::fault::skip_sync_record(self.machine));
        }
        self.hand(Job::Sync { boot, skip })
    }

    fn reboot(&mut self, kind: StopKind) -> i32 {
        let cmd = match kind {
            StopKind::Reboot => RebootCommand::Restart,
            StopKind::PowerOff => RebootCommand::PowerOff,
        };
        // The last records, held while the console was busy, go out first:
        // nothing runs after this, so the wait costs nothing (I14).
        self.console.drain(CONSOLE_DRAIN);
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

    fn service(&mut self, index: usize, action: service::Action) -> Vec<service::Event> {
        match self.services.get_mut(index) {
            Some(unit) => unit.act(action),
            // The machine's services and these are built from the same
            // specs, so no action names one that is not here.
            None => Vec::new(),
        }
    }

    fn read_role(&mut self) -> Result<(), &'static str> {
        self.hand(Job::Role)
            .map_err(|_| "no thread to read the role")
    }

    fn read_fingerprint(&mut self, service: &'static str) -> Result<(), &'static str> {
        self.hand(Job::Fingerprint { service })
            .map_err(|_| "no thread to read the fingerprint")
    }

    fn read_block(
        &mut self,
        service: &'static str,
        block: provisioning::Provisions,
    ) -> Result<(), &'static str> {
        self.hand(Job::Block { service, block })
            .map_err(|_| "no thread to read the block")
    }

    fn clock(&mut self) -> Option<crate::clock_watch::Sample> {
        clock::sample()
    }

    fn sync_records(&mut self) -> Result<(), i32> {
        if self.data.is_none() {
            return Err(Errno::NODEV.raw_os_error());
        }
        // Every record so far, the launcher-loss one included.
        if !self.hand_records(usize::MAX) {
            return Err(Errno::AGAIN.raw_os_error());
        }
        self.hand(Job::SyncRecords)
    }

    fn iteration_done(&mut self, took: Duration) {
        self.snapshot.iteration(took);
        if matches!(self.state_dir, StateDir::Unopened) {
            self.state_dir = match runtime::linux::open_init_dir() {
                Ok(fd) => StateDir::Open { fd, failed: false },
                // No directory this boot: nothing to report, and nothing
                // wrong with that.
                Err(Errno::NOENT) => StateDir::Off,
                Err(e) => {
                    self.state_failed(e);
                    StateDir::Off
                }
            };
        }
        let StateDir::Open { fd, failed } = &mut self.state_dir else {
            return;
        };
        let Some(bytes) = self.snapshot.take(
            self.console.boot_id(),
            clock::monotonic(),
            clock::realtime(),
        ) else {
            return;
        };
        if let Err(e) = runtime::linux::write_state(fd, &bytes) {
            // Tried again at the next iteration, which a later change or
            // the next pet of the watchdog brings.
            self.snapshot.unwritten();
            if !*failed {
                *failed = true;
                self.state_failed(e);
            }
        }
    }
}

impl LinuxOs {
    /// Records a snapshot that could not be written, on the console only:
    /// the record would change the snapshot it is about.
    fn state_failed(&mut self, e: Errno) {
        self.console.write(&Record {
            step: Some(state::STEP),
            error: Some(e.raw_os_error()),
            ..Record::new(self.machine)
        });
    }
}
