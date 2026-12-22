//! Loads PID 1's filter on every thread at once.

use crate::sandbox;
use crate::sys;

/// Reads the filter the image build compiled (`filters::OWN`), checks it,
/// and loads it with `SECCOMP_FILTER_FLAG_TSYNC`, so the worker thread,
/// already running, is held to it as well. Needs `no_new_privs`, which the
/// drop set. Returns the errno of a failed read, a failed check (`EINVAL`)
/// or a failed load.
pub(crate) fn load() -> Result<(), i32> {
    let program = sandbox::linux::read_own().map_err(|e| e.raw_os_error())?;
    sys::seccomp_filter_all_threads(&program)
}
