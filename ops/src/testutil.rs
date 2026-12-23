//! Shared test helpers: a temporary directory and a sample request.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::request::{BootId, Kind, Request, RequestId};

pub(crate) const BOOT: &str = "2c91a4d8-0e71-4f0a-9b55-3a1d6c0e8f21";
pub(crate) const OTHER_BOOT: &str = "90d2e6f1-77aa-4c3b-8d21-5f0e9a1b2c3d";
pub(crate) const NOW: u64 = 1_798_062_000;

pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-ops-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn boot(s: &str) -> BootId {
    BootId::parse(s).unwrap()
}

/// Request id `n`, as 32 hex digits.
pub(crate) fn rid(n: u8) -> RequestId {
    RequestId::parse(&format!("{n:02x}").repeat(16)).unwrap()
}

/// A reboot of `core-2` on [`BOOT`], due 300 s after [`NOW`].
pub(crate) fn request(n: u8) -> Request {
    Request {
        kind: Kind::Reboot,
        machine: "core-2".into(),
        boot: boot(BOOT),
        deadline: NOW + 300,
        request: rid(n),
        by: "gabriel@getfelix.dev".into(),
    }
}
