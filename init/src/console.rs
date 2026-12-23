//! The console sink and the panic hook (init.md, "State reports" and
//! "Watchdog and panics").

use std::fmt::Write as _;
use std::io::{stderr, stdin, stdout};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, OwnedFd};
use std::sync::OnceLock;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{Mode, OFlags, open};
use rustix::io::{Errno, FdFlags, fcntl_dupfd_cloexec, fcntl_getfd, fcntl_setfd, write};

use crate::backlog::{Backlog, Pace, ROUND_WRITES};
use crate::clock;
use crate::record::journal::{Batch, Journal};
use crate::record::{self, FixedBuf, Record, Sink};

/// A second handle on the console for the panic hook, which cannot borrow
/// the loop's.
static PANIC_CONSOLE: OnceLock<OwnedFd> = OnceLock::new();

pub(crate) struct Console {
    fd: Option<OwnedFd>,
    sink: Sink,
    /// Records the terminal had no room for yet, in order.
    backlog: Backlog,
    /// Every record also waits here for `$DATA/init/records.jsonl`.
    journal: Journal,
    /// How long this round of the loop may still write, and in what size.
    pace: Pace,
}

/// One non-blocking write within the round's pace: `Some(0)` when the
/// console is full or the round's time for it is spent.
fn write_some(fd: &OwnedFd, pace: &Pace, bytes: &[u8]) -> Option<usize> {
    pace.write(clock::monotonic(), bytes, |b| match write(fd, b) {
        Ok(n) => Some(n),
        Err(Errno::AGAIN) => Some(0),
        Err(_) => None,
    })
}

impl Console {
    /// Before `/dev` is mounted there is nothing to write to. Records are
    /// counted as dropped (I16).
    pub(crate) fn absent() -> Console {
        Console {
            fd: None,
            sink: Sink::new(),
            backlog: Backlog::default(),
            journal: Journal::new(),
            pace: Pace::unbounded(false),
        }
    }

    /// Opens the console after the `/dev` attempt. Fd 1 is the console by
    /// then, as the kernel opened it or [`fill_stdio`] did, or whatever
    /// started the init in a test, so the sink is a duplicate of it.
    /// `/dev/kmsg` is the fallback when there is no console.
    ///
    /// The duplicate is set non-blocking, which also sets fds 0 to 2: the
    /// kernel opens the console once for all three. That is intended. Only
    /// std writes to them, on its abort path, and losing that message to a
    /// full console is better than PID 1 blocking on it (I14).
    /// The records that wait for `$DATA` stay with it.
    pub(crate) fn open(self, stdout_is_console: bool) -> Console {
        let fd = stdout_is_console
            .then(|| fcntl_dupfd_cloexec(stdout().as_fd(), 3).ok())
            .flatten()
            .filter(|fd| set_nonblocking(fd).is_ok())
            .or_else(|| {
                open(
                    "/dev/kmsg",
                    OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .ok()
            });
        if let Some(fd) = &fd
            && let Ok(dup) = fcntl_dupfd_cloexec(fd, 3)
        {
            let _ = PANIC_CONSOLE.set(dup);
        }
        // A terminal is written in chunks; `/dev/kmsg` takes each write as
        // one message, so a record goes to it whole.
        let chunked = fd.as_ref().is_some_and(rustix::termios::isatty);
        Console {
            fd,
            sink: Sink::new(),
            backlog: Backlog::default(),
            journal: self.journal,
            pace: Pace::unbounded(chunked),
        }
    }

    pub(crate) fn set_boot_id(&mut self, boot: Option<String>) {
        self.sink.set_boot_id(boot);
    }

    /// The main loop's round starts: from now it may write for
    /// [`ROUND_WRITES`], and what is left waits for the next round (I2).
    pub(crate) fn begin_round(&mut self) {
        self.pace = Pace::until(
            clock::monotonic().saturating_add(ROUND_WRITES),
            self.pace.chunked(),
        );
    }

    /// Whether the console is a terminal. `/dev/kmsg` is not.
    pub(crate) fn is_tty(&self) -> bool {
        self.fd.as_ref().is_some_and(rustix::termios::isatty)
    }

    /// Writes text that is not a record (the banner) without blocking,
    /// after what waits. What the console has no room for waits too, if it
    /// fits; what does not fit is lost, and a record after a partial line
    /// starts on a new one.
    pub(crate) fn write_raw(&mut self, bytes: &[u8], colour: bool) {
        let Some(fd) = self.fd.as_ref() else {
            return;
        };
        let pace = self.pace;
        let (took, lost) = self.backlog.send(bytes, |b| write_some(fd, &pace, b));
        self.sink.lost(lost);
        if took.is_some_and(|n| n > 0 && n < bytes.len()) {
            self.sink.mark_torn(colour);
        }
    }

    /// Writes one record without blocking; see [`Sink::emit`]. A record
    /// the console has no room for waits in the backlog, and only one that
    /// does not fit there is dropped. The record also waits for the
    /// records file.
    pub(crate) fn write(&mut self, record: &Record) {
        let fd = self.fd.as_ref();
        let (mono, wall) = (clock::monotonic(), clock::realtime());
        let backlog = &mut self.backlog;
        let pace = self.pace;
        let mut lost = 0;
        self.sink.emit(mono, wall, record, |bytes| {
            let fd = fd?;
            let (took, l) = backlog.send(bytes, |b| write_some(fd, &pace, b));
            lost = l;
            took
        });
        self.sink.lost(lost);
        self.journal.push(mono, wall, record);
    }

    /// The test image's records flood (`fault`): a record for the records
    /// file alone, so the flood fills `$DATA/init` and leaves the console
    /// to the boot's own records.
    #[cfg(feature = "test-image")]
    pub(crate) fn journal_only(&mut self, record: &Record) {
        self.journal
            .push(clock::monotonic(), clock::realtime(), record);
    }

    /// How many records wait in the ring for the records file.
    #[cfg(feature = "test-image")]
    pub(crate) fn journal_len(&self) -> usize {
        self.journal.len()
    }

    /// Writes what waits, without blocking. The main loop calls it every
    /// round.
    pub(crate) fn flush(&mut self) {
        let Some(fd) = self.fd.as_ref() else {
            return;
        };
        let pace = self.pace;
        if let Err(lost) = self.backlog.flush(&mut |b| write_some(fd, &pace, b)) {
            self.sink.lost(lost);
        }
    }

    /// The console, while records wait for room on it, so the loop's poll
    /// wakes when the terminal drains.
    pub(crate) fn waiting(&self) -> Option<BorrowedFd<'_>> {
        if self.backlog.is_empty() {
            return None;
        }
        self.fd.as_ref().map(AsFd::as_fd)
    }

    /// Before `reboot(2)`: waits up to `limit` for what is held to go out,
    /// so the last records reach the console. The only wait on the
    /// console, and only when nothing else will run: the test image also
    /// waits here once in the boot, before any service starts.
    pub(crate) fn drain(&mut self, limit: Duration) {
        // The whole wait may write; what comes after keeps the pace it had.
        let before = self.pace;
        let end = clock::monotonic().saturating_add(limit);
        self.pace = Pace::until(end, before.chunked());
        self.drain_until(end);
        self.pace = before;
    }

    fn drain_until(&mut self, end: Duration) {
        loop {
            self.flush();
            let now = clock::monotonic();
            let Some(fd) = self.waiting() else {
                return;
            };
            if now >= end {
                return;
            }
            let wait = clock::to_timespec(end.saturating_sub(now));
            let mut fds = [PollFd::new(&fd, PollFlags::OUT)];
            if poll(&mut fds, Some(&wait)).is_err() {
                return;
            }
        }
    }

    /// The records waiting for the records file, in at most `room` bytes;
    /// see [`Journal::take`].
    pub(crate) fn take_records(&mut self, room: usize) -> Option<Batch> {
        self.journal.take(self.sink.boot_id(), room)
    }

    /// The boot id the records carry, once it is known.
    pub(crate) fn boot_id(&self) -> Option<&str> {
        self.sink.boot_id()
    }

    /// Counts records that left for the file and were not written.
    pub(crate) fn records_lost(&mut self, count: u64) {
        self.journal.lost(count);
    }
}

fn set_nonblocking(fd: &OwnedFd) -> rustix::io::Result<()> {
    let flags = rustix::fs::fcntl_getfl(fd)?;
    rustix::fs::fcntl_setfl(fd, flags | OFlags::NONBLOCK)
}

/// Makes sure fds 0 to 2 are open, and marks all three close-on-exec.
///
/// The kernel opens the console on them before it mounts the root, from its
/// built-in rootfs, so they are closed only on a machine with no console
/// device. Then the next descriptors the init opened (the signalfd, the
/// worker's eventfd) would land on them, where any write to stdout or
/// stderr, std's own on an allocation failure, would go. So a closed one gets
/// the console, else `/dev/null`, else an `O_PATH` handle on `/`, which no
/// write can go through.
///
/// Close-on-exec on all three, the kernel's included, because init.md makes
/// every init fd close-on-exec: nothing PID 1 holds reaches a launcher or a
/// service by accident (#48 gives services their own 0 to 2).
///
/// Returns false when fd 1 is not the console.
pub(crate) fn fill_stdio() -> bool {
    let (stdin, stdout, stderr) = (stdin(), stdout(), stderr());
    let fds: [BorrowedFd<'_>; 3] = [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()];
    let closed = fds.map(|fd| fcntl_getfd(fd).is_err());
    let mut stdout_is_console = true;
    for (expected, closed) in closed.into_iter().enumerate() {
        if !closed {
            continue;
        }
        let console = open(
            "/dev/console",
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        );
        let is_console = console.is_ok();
        let opened = console
            .or_else(|_| open("/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty()))
            .or_else(|_| open("/", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()));
        // open returns the lowest free descriptor, which is `expected` when
        // everything below it is open. Kept open for the life of PID 1.
        match opened {
            Ok(fd) if usize::try_from(fd.as_raw_fd()).ok() == Some(expected) => {
                let _ = fd.into_raw_fd();
                if expected == 1 {
                    stdout_is_console = is_console;
                }
            }
            _ if expected == 1 => stdout_is_console = false,
            _ => {}
        }
    }
    for fd in fds {
        let _ = fcntl_setfd(fd, FdFlags::CLOEXEC);
    }
    stdout_is_console
}

/// Puts a panic's message on the console. The build sets `panic = "abort"`:
/// PID 1 has no caller to unwind to and must not exit (I1), and a panic is a
/// bug, not an error the init can handle. So the hook reports, the process
/// ends, the kernel panics on the death of init, and `panic=10` on the
/// command line reboots the machine.
///
/// PID 1 ends itself with `_exit(134)`, the status an abort would give.
/// An abort cannot end it: the kernel drops a signal with no handler sent
/// to init, `SIGABRT` from itself included, so glibc's `abort` falls
/// through to its last resort, `hlt`, and init dies of a general
/// protection fault in libc, which reads on the console as a second bug.
/// Any other process, a probe or a launcher, aborts as before.
pub(crate) fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // Fixed buffers: the hook must not depend on the heap.
        let mut message = FixedBuf::<512>::new();
        let _ = write!(message, "{info}");
        let line = record::panic_line(clock::monotonic(), message.as_bytes());
        if let Some(fd) = PANIC_CONSOLE.get() {
            let _ = write(fd, line.as_bytes());
        }
        if rustix::process::getpid().is_init() {
            // The kernel prints its panic on the death of init straight to
            // the serial port, while the tty may still be sending this
            // line from its own buffer: the two splice a character at a
            // time and neither reads. `tcdrain` is an ioctl, which PID 1's
            // own filter refuses, so wait out the most that buffer holds.
            // Raw `nanosleep`: glibc's `clock_nanosleep` is refused too.
            let _ = rustix::thread::nanosleep(&clock::to_timespec(PANIC_DRAIN));
            crate::sys::exit_now(PANIC_EXIT);
        }
    }));
}

/// How long PID 1's panic hook waits for its line to leave the tty: a page
/// at 115200 baud is under half a second.
const PANIC_DRAIN: Duration = Duration::from_secs(1);

/// PID 1's exit status after a panic: 128 + `SIGABRT`, what an abort would
/// report. The kernel's panic on the death of init shows it as
/// `exitcode=0x00008600`.
pub(crate) const PANIC_EXIT: i32 = 128 + 6;
