//! `init probe flood <MiB>`: a service that writes this many MiB to its
//! stdout, the first [`FAST_MIB`] of them as fast as the pipe takes them,
//! then exits (init.md, I14 and the I15 size bound; #50). PID 1 drops what
//! the worker cannot take, which at full speed can be nearly all of it, and
//! then the file would never reach its bound; so the rest is written with a
//! [`PAUSE`] after each write, slowly enough for a disk to keep up. Its output goes through PID 1 to
//! `$DATA/init/output/probe-flood`, which must stay within two files of
//! 16 MiB however much the service writes; the fault test reads what the
//! next boot finds there. The lines are numbered, so a gap in the file
//! shows where output was dropped.

use std::time::Duration;

/// `init probe flood`: a write to stdout failed or took nothing, so less
/// than asked was written.
pub(crate) const FLOOD_WRITE: i32 = 1;

/// Each line's length, newline included.
pub(crate) const LINE: usize = 128;
/// Lines per write: 64 KiB, the pipe's usual size.
pub(crate) const LINES_PER_WRITE: usize = 512;
/// How much is written with no pause between writes, in MiB.
pub(crate) const FAST_MIB: u64 = 16;
/// The pause after each later write: 64 KiB every 4 ms, 16 MiB a second.
pub(crate) const PAUSE: Duration = Duration::from_millis(4);
/// The most the probe writes, in MiB.
pub(crate) const MAX_MIB: u64 = 1024;

/// Line `n`: `probe-flood ` and the number, padded to [`LINE`] with `.`
/// and ended by a newline.
pub(crate) fn line(n: u64) -> [u8; LINE] {
    let mut out = [b'.'; LINE];
    let head = format!("probe-flood {n:020} ");
    for (slot, b) in out.iter_mut().zip(head.bytes()) {
        *slot = b;
    }
    if let Some(last) = out.last_mut() {
        *last = b'\n';
    }
    out
}

/// How long to wait before the next write once `written` bytes are out.
pub(crate) fn pause(written: u64) -> Option<Duration> {
    (written > FAST_MIB << 20).then_some(PAUSE)
}

/// The bits for a run that wrote `written` of `wanted` bytes.
pub(crate) fn flood_problems(written: u64, wanted: u64) -> i32 {
    if written < wanted { FLOOD_WRITE } else { 0 }
}

#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stderr)]
pub(crate) fn run(mib: u64) -> i32 {
    use std::io::Write;
    let wanted = mib << 20;
    let mut out = std::io::stdout().lock();
    let mut written: u64 = 0;
    let mut n: u64 = 0;
    let mut chunk = Vec::with_capacity(LINE * LINES_PER_WRITE);
    while written < wanted {
        chunk.clear();
        for _ in 0..LINES_PER_WRITE {
            chunk.extend_from_slice(&line(n));
            n = n.saturating_add(1);
        }
        let left = usize::try_from(wanted.saturating_sub(written)).unwrap_or(usize::MAX);
        chunk.truncate(left);
        if let Err(e) = out.write_all(&chunk) {
            eprintln!("init probe flood: write: {e}");
            break;
        }
        written = written.saturating_add(chunk.len() as u64);
        if let Some(wait) = pause(written) {
            std::thread::sleep(wait);
        }
    }
    let _ = out.flush();
    drop(out);
    eprintln!("init probe flood: {written} of {wanted} bytes written");
    flood_problems(written, wanted)
}

#[cfg(test)]
mod tests;
