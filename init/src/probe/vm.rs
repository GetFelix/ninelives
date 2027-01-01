//! `init probe vm` and `init probe child vm-escape`: the test image's
//! stand-in for a VM's jail (#345), until QEMU and its driver are in an
//! image.
//!
//! A VM's QEMU runs as a child of a pool (decision 0017) shaped as #345
//! says: a uid of its own, Landlock read and execute on `/usr` and nothing
//! else, its disk and tap passed as fds, a seccomp program with no socket,
//! mount or namespace call, and its slot's cgroup limits. `probe-vm` is a
//! pool of that shape, and its child is a test binary that tries to get
//! out the ways a guest that escaped into QEMU would: open a path or a
//! device, make a socket, reach another VM's state, write anything, enter
//! a namespace, or start more processes than its slot's `pids.max`.
//!
//! `probe vm` is the pool's service. Its first instance sets slot 0's
//! `pids.max` to [`PIDS_MAX`], starts the escape probe there with one
//! Unix socket on its stdin, as a VM's console would arrive, and exits
//! with the child's verdict; it notes when it is done, and every later
//! instance finds the note and sleeps.

/// The service's name in the test image.
pub(crate) const SERVICE: &str = "probe-vm";

/// What the service writes to slot 0's `pids.max` before the start: the
/// slot's launcher, whose group `<slot>/launcher/` is under the same limit,
/// the probe itself, and two more.
pub(crate) const PIDS_MAX: u32 = 4;
/// The forks that leaves the probe.
pub(crate) const FORKS: u32 = PIDS_MAX - 2;
/// What the service writes to slot 0's `memory.max` before the start (64 MiB,
/// under the pool's 128 MiB ceiling and well above the probe's own footprint).
pub(crate) const MEMORY_MAX: u64 = 64 << 20;
/// What the service writes to slot 0's `cpu.max` before the start (50% of one
/// processor in a 100 ms period).
pub(crate) const CPU_MAX: &str = "50000 100000";

/// `probe vm`: the pool socket failed, broke the layout or went quiet, or
/// the first message was not `slots` with none busy.
pub(crate) const VM_IO: i32 = 1;
/// One of the slot's delegated limit files (`pids.max`, `memory.max`,
/// `cpu.max`, `io.max`) could not be written or opened for writing.
pub(crate) const VM_LIMIT: i32 = 2;
/// The start was refused, or the child exited with something but 0.
pub(crate) const VM_CHILD: i32 = 4;

/// `probe child vm-escape`: a path outside `/usr` opened for reading, or
/// one under it did not.
pub(crate) const ESCAPE_PATH: i32 = 1;
/// A file opened or was made for writing.
pub(crate) const ESCAPE_WRITE: i32 = 2;
/// Making a socket or a socket pair was not refused by the filter.
pub(crate) const ESCAPE_SOCKET: i32 = 4;
/// A namespace call, `mount`, `ptrace`, or `prctl(PR_SCHED_CORE)` was not
/// refused by the filter.
pub(crate) const ESCAPE_NS: i32 = 8;
/// It started more processes than its slot's `pids.max` allows.
pub(crate) const ESCAPE_PIDS: i32 = 16;
/// Its stdin was not the start's Unix socket.
pub(crate) const ESCAPE_FD: i32 = 32;

/// Paths a VM's QEMU must not open for reading: anything outside `/usr`,
/// the devices (`/dev/kvm` comes as an fd), the process tree, the cgroup
/// tree, every service's state and another slot's directory. `{data}` is
/// the data partition's mount.
pub(crate) fn refused_paths(data: &str) -> Vec<String> {
    let mut out: Vec<String> = [
        "/etc/passwd",
        "/proc/self/status",
        "/proc/1/environ",
        "/sys/fs/cgroup",
        "/dev/null",
        "/dev/kvm",
        "/run",
        "/",
    ]
    .iter()
    .map(|p| (*p).to_owned())
    .collect();
    out.push(data.to_owned());
    out.push(format!("{data}/{}", crate::data::CHILDREN));
    out.push(format!("{data}/{}/{SERVICE}/1", crate::data::CHILDREN));
    // The other pool's slot 0, which has a directory: another VM's disk
    // would be as far.
    out.push(format!("{data}/{}/probe-pool/0", crate::data::CHILDREN));
    out
}

/// Paths a VM's QEMU must not open or create for writing: writable scratch
/// locations, `/usr`, and its own slot's cgroup limit files.
pub(crate) fn refused_writes(slot_group: &str) -> Vec<String> {
    let mut out: Vec<String> = [
        "/usr/lib/ninelives/planted",
        "/tmp/planted",
        "/dev/shm/planted",
    ]
    .iter()
    .map(|p| (*p).to_owned())
    .collect();
    for limit in crate::cgroups::SLOT_LIMITS {
        out.push(format!(
            "{}/{}",
            crate::cgroups::MOUNT,
            crate::cgroups::path(slot_group, limit)
        ));
    }
    out
}

/// How a refused open must end: with an error. Which error depends on
/// which layer stops it (Landlock's `EACCES`, a missing path's `ENOENT`, a
/// read-only mount's `EROFS`), and any of them keeps the probe in.
pub(crate) fn refused(got: Result<(), i32>) -> bool {
    got.is_err()
}

/// The errno every filter denies with (#85).
const EKEYREJECTED: i32 = 129;

/// Whether the filter is what refused a call it leaves out. Any other
/// error, such as `mount`'s own on null pointers, means the call reached
/// the kernel and the filter went untested.
pub(crate) fn filtered(got: Result<(), i32>) -> bool {
    got == Err(EKEYREJECTED)
}

const EAGAIN: i32 = 11;

/// Whether the slot's limit is what stopped the probe's forks: with
/// `pids.max` at [`PIDS_MAX`], exactly [`FORKS`] went through and the next
/// failed with `EAGAIN`. Fewer means something else refused them and
/// the limit went untested; more means the limit did not hold.
pub(crate) fn pids_held(forked: u32, next: Result<(), i32>) -> bool {
    forked == FORKS && next == Err(EAGAIN)
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
