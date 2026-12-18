//! `init probe writer`: a service that, on `SIGTERM`, writes one known
//! block into its state directory and exits without `fsync` (init.md,
//! "Test plan", the durability check is sensitive; I10; #50). Only the
//! init's own `syncfs` and `sync` at final step 4 can put the block on the
//! disk before the power goes: the writer exits within its stop's first
//! moments, and the kernel writes dirty data back only once it is 30 s
//! old. The next boot's test init reads the block back before any service
//! starts ([`crate::fault::writer_record`]), so the fault test sees an
//! ordered shutdown keep it, and sees a shutdown whose sync a fault hook
//! skipped lose it.
//!
//! Run with its state directory as its working directory. At its start it
//! removes the block an earlier boot left and syncs the directory, so a
//! block found later was written by this boot's stop and nothing older.
//! Every signal is blocked and read from a signalfd; any signal but
//! `SIGTERM` is passed over.

/// `init probe writer`: it could not remove the old block, sync its
/// directory, block signals or make its signalfd.
pub(crate) const WRITER_SETUP: i32 = 1;
/// `init probe writer`: the block could not be written whole.
pub(crate) const WRITER_WRITE: i32 = 2;
/// `init probe writer`: reading its signals failed.
pub(crate) const WRITER_SIGNAL: i32 = 4;

/// The block's file name in the state directory.
pub(crate) const BLOCK_NAME: &str = "block";
/// The block's length: one page, one filesystem block.
pub(crate) const BLOCK: usize = 4096;
/// Each line's length, newline included.
const LINE: usize = 64;

/// The block: [`BLOCK`] / 64 numbered lines of 64 bytes, so a short or
/// reordered read back is told from the real one.
pub(crate) fn block() -> Vec<u8> {
    let mut out = Vec::with_capacity(BLOCK);
    for n in 0..BLOCK / LINE {
        let mut line = [b'.'; LINE];
        let head = format!("probe-writer block line {n:02} ");
        for (slot, b) in line.iter_mut().zip(head.bytes()) {
            *slot = b;
        }
        if let Some(last) = line.last_mut() {
            *last = b'\n';
        }
        out.extend_from_slice(&line);
    }
    out
}

#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
pub(crate) fn run() -> i32 {
    use std::io::Write;

    use rustix::event::{PollFd, PollFlags, poll};
    use rustix::io::{Errno, read};

    use crate::signals::{SIGINFO_SIZE, SIGTERM, signo_from_siginfo};

    match std::fs::remove_file(BLOCK_NAME) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            println!("init probe writer: removing the old block: {e}");
            return WRITER_SETUP;
        }
    }
    if let Err(e) = std::fs::File::open(".").and_then(|d| d.sync_all()) {
        println!("init probe writer: syncing its directory: {e}");
        return WRITER_SETUP;
    }
    let fd = match crate::sys::block_all_signals().and_then(|set| crate::sys::signalfd(&set)) {
        Ok(fd) => fd,
        Err(e) => {
            println!("init probe writer: blocking signals: {e}");
            return WRITER_SETUP;
        }
    };
    println!("init probe writer: waiting for SIGTERM");
    let mut buf = [0u8; SIGINFO_SIZE];
    loop {
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        match poll(&mut fds, None) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(e) => {
                println!("init probe writer: poll: {e}");
                return WRITER_SIGNAL;
            }
        }
        match read(&fd, &mut buf) {
            Ok(n) if n == SIGINFO_SIZE => {
                if signo_from_siginfo(&buf) == SIGTERM {
                    break;
                }
            }
            Ok(_) | Err(Errno::AGAIN | Errno::INTR) => {}
            Err(e) => {
                println!("init probe writer: reading its signals: {e}");
                return WRITER_SIGNAL;
            }
        }
    }
    // A new file, never fsynced and never closed with anything pending
    // that ext4 would flush on close: only the init's sync can keep it.
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(BLOCK_NAME)
        .and_then(|mut f| f.write_all(&block()));
    match written {
        Ok(()) => {
            println!("init probe writer: SIGTERM, {BLOCK} bytes written, no fsync");
            0
        }
        Err(e) => {
            println!("init probe writer: SIGTERM, writing the block: {e}");
            WRITER_WRITE
        }
    }
}

#[cfg(test)]
mod tests;
