//! Loads PID 1's filter on every thread at once.

use crate::sys;

/// Loads the filter with `SECCOMP_FILTER_FLAG_TSYNC`, so the worker thread,
/// already running, is held to it as well. Needs `no_new_privs`, which
/// the drop set. Returns the errno of a failed load.
pub(crate) fn load() -> Result<(), i32> {
    let program = super::program().ok_or(libc::E2BIG)?;
    sys::seccomp_filter_all_threads(&program)
}
