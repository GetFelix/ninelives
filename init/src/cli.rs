//! What the binary does when it is not PID 1: `init check <file>`, which CI
//! and the image build run on every image's config (init.md, "The
//! config"). Anything else is refused, so the binary never mounts or
//! reboots anything outside PID 1.

use std::ffi::OsString;
use std::fs::File;
use std::io::Read;

use crate::config;

const USAGE: &str = "init: runs only as PID 1; `init check <init.toml>` checks a config";

/// Exit status: 0 the config is valid, 1 it is not, 2 usage or I/O error.
#[allow(clippy::print_stdout, clippy::print_stderr)]
pub(crate) fn run(args: impl IntoIterator<Item = OsString>) -> i32 {
    let args: Vec<OsString> = args.into_iter().collect();
    let [cmd, path] = args.as_slice() else {
        eprintln!("{USAGE}");
        return 2;
    };
    if cmd != "check" {
        eprintln!("{USAGE}");
        return 2;
    }
    let bytes = match read_capped(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("init check: {}: {e}", path.to_string_lossy());
            return 2;
        }
    };
    match config::load(&bytes) {
        Ok(c) => {
            println!(
                "init check: {}: ok, {} services, {} mounts",
                path.to_string_lossy(),
                c.services.len(),
                c.mounts.len()
            );
            0
        }
        Err(problems) => {
            for line in &problems.0 {
                eprintln!("init check: {line}");
            }
            1
        }
    }
}

/// Reads a regular file, at most one byte past the cap, so an oversized
/// file is reported rather than read whole. A FIFO or device is refused
/// before it is opened, so the open cannot block; this runs in CI, not on a
/// machine, so the check and the open need not be atomic.
fn read_capped(path: &OsString) -> std::io::Result<Vec<u8>> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    let limit = u64::try_from(config::MAX_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}
