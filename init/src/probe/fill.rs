//! `init probe fill <MiB>`: a service that fills its state directory's
//! project quota and keeps writing (init.md, "Failure modes", a service
//! fills the disk; #50). Run with its state directory as its working
//! directory, it writes [`CHUNK`]s into `fill` there until a write is
//! refused, which must be `EDQUOT` at most [`SLACK`] short of the quota it
//! is told, never `ENOSPC`: the quota, not the partition, is what stops a
//! service. It then keeps writing, to the same file and to a new one, for
//! [`LATER_WRITES`] more tries, each of which must be refused with
//! `EDQUOT` too. The file stays full when it exits, so whatever the init
//! writes afterwards is written beside a full quota; the fault test checks
//! that the init's records still reach the disk.
//!
//! `fill` is truncated first, so a second boot on the same disk starts
//! from an empty quota.

/// `init probe fill`: a write failed with something other than `EDQUOT`;
/// `ENOSPC` is the partition filling before the quota.
pub(crate) const FILL_OTHER_ERROR: i32 = 1;
/// `init probe fill`: it wrote [`SLACK`] past its quota and nothing refused.
pub(crate) const FILL_OVER: i32 = 2;
/// `init probe fill`: `EDQUOT` came more than [`SLACK`] short of its quota.
pub(crate) const FILL_SHORT: i32 = 4;
/// `init probe fill`: a write after the quota was full went through, or
/// failed with something other than `EDQUOT`.
pub(crate) const FILL_LATER: i32 = 8;
/// `init probe fill`: it could not open or truncate its file.
pub(crate) const FILL_SETUP: i32 = 16;

/// Each write.
pub(crate) const CHUNK: usize = 64 << 10;
/// How far from the quota the refusal may come: the directory's own block
/// and the extent tree count against the quota as well as the data.
pub(crate) const SLACK: u64 = 1 << 20;
/// Writes after the refusal, each one [`LATER_GAP_MS`] apart.
pub(crate) const LATER_WRITES: u32 = 50;
pub(crate) const LATER_GAP_MS: u64 = 20;
/// The largest quota the probe takes, in MiB.
pub(crate) const MAX_MIB: u64 = 1024;

/// `EDQUOT` on Linux.
pub(crate) const EDQUOT: i32 = 122;

/// The bits for the first run of writes: `written` bytes went through
/// before `refused`, the errno of the write that failed, or None if the
/// probe stopped at [`SLACK`] past the quota with nothing refused.
pub(crate) fn fill_problems(written: u64, quota: u64, refused: Option<i32>) -> i32 {
    match refused {
        None => FILL_OVER,
        Some(EDQUOT) if written.saturating_add(SLACK) < quota => FILL_SHORT,
        Some(EDQUOT) if written > quota => FILL_OVER,
        Some(EDQUOT) => 0,
        Some(_) => FILL_OTHER_ERROR,
    }
}

/// The bit for the writes after the refusal: each is `Err(errno)` or the
/// bytes it wrote.
pub(crate) fn later_problems(later: &[Result<usize, i32>]) -> i32 {
    if later.iter().all(|r| *r == Err(EDQUOT)) {
        0
    } else {
        FILL_LATER
    }
}

#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
pub(crate) fn run(mib: u64) -> i32 {
    use std::io::Write;
    let quota = mib << 20;
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open("fill")
    {
        Ok(f) => f,
        Err(e) => {
            println!("init probe fill: opening fill: {e}");
            return FILL_SETUP;
        }
    };
    // Not zeros alone, so nothing along the way can skip them.
    let chunk: Vec<u8> = (0..CHUNK).map(|i| (i % 251) as u8).collect();
    let mut written: u64 = 0;
    let mut refused = None;
    while written <= quota.saturating_add(SLACK) {
        match file.write(&chunk) {
            Ok(0) => {
                refused = Some(0);
                break;
            }
            Ok(n) => written = written.saturating_add(n as u64),
            Err(e) => {
                refused = Some(e.raw_os_error().unwrap_or(0));
                break;
            }
        }
    }
    println!("init probe fill: {written} bytes written, then {refused:?}, quota {quota}");
    let mut code = fill_problems(written, quota, refused);
    if refused == Some(EDQUOT) {
        let mut later = Vec::new();
        for i in 0..LATER_WRITES {
            std::thread::sleep(std::time::Duration::from_millis(LATER_GAP_MS));
            // Every other try goes to a new file: the quota counts blocks, so
            // a new inode is no way round it.
            let r = if i % 2 == 0 {
                file.write(&chunk)
            } else {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open("more")
                    .and_then(|mut f| f.write(&chunk))
            };
            later.push(r.map_err(|e| e.raw_os_error().unwrap_or(0)));
        }
        if later_problems(&later) != 0 {
            println!("init probe fill: writes after the refusal: {later:?}");
        }
        code |= later_problems(&later);
    }
    code
}

#[cfg(test)]
mod tests;
