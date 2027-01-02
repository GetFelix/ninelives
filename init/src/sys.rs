//! Every `unsafe` in the init lives here ([0005]): the C entry point, the
//! signal calls, the watchdog's timeout, the partition table's and the device
//! mapper's requests, the id calls rustix does not wrap (`getresuid`,
//! `getresgid`, `setfsuid`, `setfsgid`), the Landlock and seccomp calls, the interface
//! flags rustix does not wrap either, the launchers' `fork`, `close_range`
//! and `_exit`, a start's `clone3`, signal reset, `dup3` and `execve`, and
//! the test image's `kill`, `ptrace`, `ioprio_set`, scheduling and
//! `file_setattr` calls, which rustix does not wrap. Each item is a safe wrapper, and nothing
//! outside this module calls libc.
//!
//! [0005]: ../../docs/decisions/0005-rust-and-unsafe.md

use std::ffi::{CStr, CString, c_char};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use crate::sandbox::Insn;
use crate::{power, signals};

// The signal table uses Linux's generic numbers and signalfd's fixed record
// size. Fail the build on a target where libc disagrees.
const _: () = {
    assert!(libc::SIGINT == signals::SIGINT as libc::c_int);
    assert!(libc::SIGUSR2 == signals::SIGUSR2 as libc::c_int);
    assert!(libc::SIGTERM == signals::SIGTERM as libc::c_int);
    assert!(libc::SIGCHLD == signals::SIGCHLD as libc::c_int);
    assert!(size_of::<libc::signalfd_siginfo>() == signals::SIGINFO_SIZE);
};

/// `size_of::<struct input_event>()` on the target: 24 bytes with a 64-bit
/// `time_t`. The power button's parser reads records of this size.
pub(crate) const INPUT_EVENT_SIZE: usize = size_of::<libc::input_event>();

// The evdev and watchdog requests below use the generic ioctl encoding, which x86_64
// and aarch64 share and some other architectures do not.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!(
    "the evdev and watchdog ioctl numbers assume the generic encoding of x86_64 and aarch64"
);

/// `_IOC(_IOC_READ, 'E', nr, size)`: direction 2 in bits 30 and 31, the
/// size in bits 16 to 29, the type 'E' in bits 8 to 15, the number below.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
const fn evdev_read(nr: u8, size: usize) -> libc::Ioctl {
    (2 << 30) | ((size as libc::Ioctl) << 16) | ((b'E' as libc::Ioctl) << 8) | nr as libc::Ioctl
}

/// `EVIOCGBIT(EV_KEY, 96)`: the number is `0x20 + EV_KEY`.
const EVIOCGBIT_KEY: libc::Ioctl = evdev_read(0x21, power::KEY_BITS_LEN);
/// `EVIOCGID`: the number is 0x02 and the size `struct input_id`'s.
const EVIOCGID: libc::Ioctl = evdev_read(0x02, size_of::<libc::input_id>());

// Checked against <linux/input.h> on x86_64: EVIOCGBIT(EV_KEY, 96) and EVIOCGID.
const _: () = {
    assert!(EVIOCGBIT_KEY == 0x8060_4521);
    assert!(EVIOCGID == 0x8008_4502);
    assert!(size_of::<libc::input_id>() == power::INPUT_ID_LEN);
    assert!(power::EV_KEY == 1);
};

/// `WDIOC_SETTIMEOUT`, `_IOWR('W', 6, int)`: direction 3 (read and write)
/// in bits 30 and 31, the size of an `int`, the type 'W' and number 6.
const WDIOC_SETTIMEOUT: libc::Ioctl = (3 << 30) | (4 << 16) | ((b'W' as libc::Ioctl) << 8) | 6;

// Checked against <linux/watchdog.h> on x86_64.
const _: () = {
    assert!(WDIOC_SETTIMEOUT == 0xC004_5706);
    assert!(size_of::<libc::c_int>() == 4);
};

/// Sets a watchdog's timeout to `seconds` and returns the one the driver
/// took, which it may round.
pub(crate) fn watchdog_set_timeout(fd: impl AsFd, seconds: u32) -> io::Result<u32> {
    let mut timeout =
        libc::c_int::try_from(seconds).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: the request reads and writes one `int`, which `timeout` is,
    // and the pointer is valid for the call.
    let rc = unsafe { libc::ioctl(fd.as_fd().as_raw_fd(), WDIOC_SETTIMEOUT, &raw mut timeout) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    u32::try_from(timeout).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

/// `BLKGETSIZE64`, `_IOR(0x12, 114, size_t)`: direction 2 (read) in bits
/// 30 and 31, the size of a `size_t`, the type 0x12 and number 114.
const BLKGETSIZE64: libc::Ioctl = (2 << 30) | (8 << 16) | (0x12 << 8) | 114;

// Checked against <linux/fs.h> on x86_64.
const _: () = {
    assert!(BLKGETSIZE64 == 0x8008_1272);
    assert!(size_of::<u64>() == 8);
};

/// A block device's size in bytes.
pub(crate) fn block_size(fd: impl AsFd) -> io::Result<u64> {
    let mut bytes: u64 = 0;
    // SAFETY: BLKGETSIZE64 writes one 64-bit value, which `bytes` is, to
    // the pointer, which is valid for the call. The descriptor is borrowed
    // for the call.
    let rc = unsafe { libc::ioctl(fd.as_fd().as_raw_fd(), BLKGETSIZE64, &raw mut bytes) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(bytes)
}

/// `struct blkpg_ioctl_arg`: what to do with a partition, and which.
#[repr(C)]
struct BlkpgArg {
    op: libc::c_int,
    flags: libc::c_int,
    datalen: libc::c_int,
    data: *mut BlkpgPartition,
}

/// `struct blkpg_partition`: bytes, the partition's number, and two names
/// that the kernel ignores.
#[repr(C)]
struct BlkpgPartition {
    start: i64,
    length: i64,
    number: libc::c_int,
    names: [u8; 128],
}

/// `BLKPG`, `_IO(0x12, 105)`, and its operations.
const BLKPG: libc::Ioctl = 0x1269;
const BLKPG_ADD_PARTITION: libc::c_int = 1;
const BLKPG_DEL_PARTITION: libc::c_int = 2;
const BLKPG_RESIZE_PARTITION: libc::c_int = 3;

// Checked against <linux/blkpg.h> on x86_64 and aarch64.
const _: () = {
    assert!(size_of::<BlkpgArg>() == 24);
    assert!(size_of::<BlkpgPartition>() == 152);
};

fn blkpg(disk: impl AsFd, op: libc::c_int, number: u32, start: u64, length: u64) -> io::Result<()> {
    let too_large = |_| io::Error::from(io::ErrorKind::InvalidInput);
    let mut partition = BlkpgPartition {
        start: i64::try_from(start).map_err(too_large)?,
        length: i64::try_from(length).map_err(too_large)?,
        number: libc::c_int::try_from(number).map_err(too_large)?,
        names: [0; 128],
    };
    let mut arg = BlkpgArg {
        op,
        flags: 0,
        datalen: 152,
        data: &raw mut partition,
    };
    // SAFETY: the request reads one `struct blkpg_ioctl_arg` and the
    // `struct blkpg_partition` it points to, whose layouts these types have
    // (their sizes are checked above), and both live until the call returns.
    // The descriptor is borrowed for the call.
    let rc = unsafe { libc::ioctl(disk.as_fd().as_raw_fd(), BLKPG, &raw mut arg) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Has the kernel forget partition `number` of `disk`. The disk isn't
/// written, and a partition that is open or mounted is refused.
pub(crate) fn partition_gone(disk: impl AsFd, number: u32) -> io::Result<()> {
    blkpg(disk, BLKPG_DEL_PARTITION, number, 0, 0)
}

/// Tells the kernel of partition `number` of `disk`, at byte `start` and
/// `length` bytes long. The disk isn't written.
pub(crate) fn partition_added(
    disk: impl AsFd,
    number: u32,
    start: u64,
    length: u64,
) -> io::Result<()> {
    blkpg(disk, BLKPG_ADD_PARTITION, number, start, length)
}

/// One call to the device-mapper control device: `request` (built by
/// `sealed::dm::request`) with `message`, a `struct dm_ioctl` and what
/// follows it, which the kernel overwrites with its answer.
pub(crate) fn dm_call(control: impl AsFd, request: u32, message: &mut [u8]) -> io::Result<()> {
    let header = u32::from_ne_bytes(
        message
            .get(12..16)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .ok_or(io::ErrorKind::InvalidInput)?,
    );
    // The kernel reads and writes `data_size` bytes from the pointer.
    if usize::try_from(header).map_or(true, |size| size > message.len() || size < 312) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[allow(clippy::cast_possible_wrap, clippy::useless_conversion)]
    let request = request as libc::Ioctl;
    // SAFETY: the request reads a `struct dm_ioctl` and the bytes after it
    // up to its `data_size`, and writes its answer within them; that size
    // was checked above to lie within `message`, which lives and is
    // borrowed mutably until the call returns. The descriptor is borrowed
    // for the call.
    let rc = unsafe { libc::ioctl(control.as_fd().as_raw_fd(), request, message.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Overwrites `bytes` with zeros using volatile writes and a compiler fence
/// so the optimizer cannot elide clearing key material in memory (S16).
pub(crate) fn zeroize(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed mutable reference
        // inside `bytes`, so a volatile write of `0u8` is sound.
        unsafe { ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Tells the kernel that partition `number` of `disk`, which starts at byte
/// `start`, is `length` bytes long. The disk isn't written.
pub(crate) fn partition_resized(
    disk: impl AsFd,
    number: u32,
    start: u64,
    length: u64,
) -> io::Result<()> {
    blkpg(disk, BLKPG_RESIZE_PARTITION, number, start, length)
}

/// The `struct input_id` of an input device; the bus type is first.
pub(crate) fn input_id(fd: impl AsFd) -> io::Result<[u8; power::INPUT_ID_LEN]> {
    let mut id = [0u8; power::INPUT_ID_LEN];
    // SAFETY: EVIOCGID copies one `struct input_id`, 8 bytes (checked above),
    // to the pointer, which points to a writable array of that size. The
    // descriptor is borrowed for the call.
    let rc = unsafe { libc::ioctl(fd.as_fd().as_raw_fd(), EVIOCGID, id.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(id)
}

/// The `EV_KEY` bitmap of an input device: which keys it can report.
pub(crate) fn key_bits(fd: impl AsFd) -> io::Result<[u8; power::KEY_BITS_LEN]> {
    let mut bits = [0u8; power::KEY_BITS_LEN];
    // SAFETY: EVIOCGBIT writes at most the size encoded in the request, 96
    // bytes, to the pointer, which points to a writable array of that size.
    // The descriptor is borrowed for the call.
    let rc = unsafe { libc::ioctl(fd.as_fd().as_raw_fd(), EVIOCGBIT_KEY, bits.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(bits)
}

/// The program's entry point, called by the C runtime.
///
/// Rust's usual `main` wrapper opens `/dev/null` on any of fds 0 to 2 that
/// is closed, and aborts if it cannot. The kernel opens the console on them
/// from its built-in rootfs before mounting ours, so they are closed only on
/// a machine with no console device. On that machine our root, which has no
/// device nodes, has no `/dev/null` either until PID 1 mounts `/dev`, so the
/// wrapper would abort and the kernel panic before the init ran a line. The
/// binary is `no_main` and starts here, so that machine still boots, with
/// records going to `/dev/kmsg`. The qemu boot (#2) shows the usual case.
// SAFETY: nothing else in the program defines the symbol `main`: the crate is
// `no_main`, and no dependency defines one.
#[cfg(not(test))]
#[unsafe(no_mangle)]
extern "C" fn main(_argc: libc::c_int, _argv: *const *const libc::c_char) -> libc::c_int {
    crate::entry()
}

/// The full signal set, as glibc defines it.
pub(crate) struct SignalSet(libc::sigset_t);

/// Blocks every signal for the calling thread, and so for every thread it
/// starts later. glibc's `sigfillset` leaves out the two real-time signals
/// glibc uses internally (thread cancellation and `setxid` across threads),
/// so blocking this set does not break its thread machinery.
pub(crate) fn block_all_signals() -> io::Result<SignalSet> {
    // Zeroed first: the all-zero bytes are a valid, empty sigset_t on every
    // libc, whatever part of it sigfillset writes.
    let mut set = MaybeUninit::<libc::sigset_t>::zeroed();
    // SAFETY: `set` points to writable storage for one sigset_t.
    if unsafe { libc::sigfillset(set.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: sigset_t is plain integers, so the zeroed storage was already a
    // valid value, and sigfillset only wrote more of them.
    let set = unsafe { set.assume_init() };
    // SAFETY: `set` is an initialised sigset_t that outlives the call, and a
    // null pointer for the old mask is allowed.
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, ptr::null_mut()) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    Ok(SignalSet(set))
}

/// A non-blocking, close-on-exec signalfd for `set`.
pub(crate) fn signalfd(set: &SignalSet) -> io::Result<OwnedFd> {
    // SAFETY: -1 asks for a new descriptor, and `set.0` is an initialised
    // sigset_t that outlives the call.
    let fd = unsafe { libc::signalfd(-1, &set.0, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: signalfd returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The calling thread's real, effective and saved user ids. rustix has no
/// `getresuid`, and the drop has to read the saved id back.
pub(crate) fn getresuid() -> io::Result<[u32; 3]> {
    let mut ids = [0 as libc::uid_t; 3];
    let [r, e, s] = &mut ids;
    // SAFETY: the three pointers are to distinct, writable uid_t values.
    if unsafe { libc::getresuid(r, e, s) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ids)
}

/// The calling thread's real, effective and saved group ids.
pub(crate) fn getresgid() -> io::Result<[u32; 3]> {
    let mut ids = [0 as libc::gid_t; 3];
    let [r, e, s] = &mut ids;
    // SAFETY: the three pointers are to distinct, writable gid_t values.
    if unsafe { libc::getresgid(r, e, s) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ids)
}

/// The calling thread's filesystem uid. `setfsuid` returns the previous
/// value, and an id that is not valid (-1) changes nothing, so this reads it.
pub(crate) fn fsuid() -> u32 {
    // SAFETY: setfsuid takes an integer and has no memory effects; u32::MAX
    // is rejected by the kernel without changing the uid.
    let prev = unsafe { libc::setfsuid(libc::uid_t::MAX) };
    // The kernel returns a uid, as an int.
    prev.cast_unsigned()
}

/// The calling thread's filesystem gid, read the same way.
pub(crate) fn fsgid() -> u32 {
    // SAFETY: as for `fsuid`.
    let prev = unsafe { libc::setfsgid(libc::gid_t::MAX) };
    prev.cast_unsigned()
}

/// Sets `IFF_UP` on the loopback interface, through `sock`, any socket in
/// the init's network namespace. Read first so no other flag changes.
pub(crate) fn loopback_up(sock: impl AsFd) -> io::Result<()> {
    // SAFETY: `ifreq` is a name array and a union of plain integers and
    // structs of integers, for all of which zero is a valid value.
    let mut req: libc::ifreq = unsafe { MaybeUninit::zeroed().assume_init() };
    for (dst, src) in req.ifr_name.iter_mut().zip(b"lo") {
        *dst = libc::c_char::from_ne_bytes([*src]);
    }
    let fd = sock.as_fd().as_raw_fd();
    // SAFETY: SIOCGIFFLAGS reads the NUL-terminated name (the array is
    // zeroed past "lo") and writes `ifru_flags` within `req`, which is a
    // whole, writable `struct ifreq`. The descriptor is borrowed.
    if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as libc::Ioctl, &raw mut req) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel has just written `ifru_flags`, the union's active
    // member for these two requests.
    let flags = unsafe { req.ifr_ifru.ifru_flags };
    // IFF_UP is 1, which fits a short.
    req.ifr_ifru.ifru_flags = flags | 1;
    // SAFETY: as above; SIOCSIFFLAGS only reads `req`.
    if unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as libc::Ioctl, &raw mut req) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

const _: () = assert!(libc::IFF_UP == 1);

/// What [`fork`] returned, in each process.
pub(crate) enum Forked {
    /// In the new process.
    Child,
    /// In the caller, with the child's pid.
    Parent(i32),
}

/// `fork(2)`. Only while the process has one thread: the child is a copy of
/// the calling thread alone, so a lock another thread held would stay held
/// in it for good. Boot step 9 runs before the worker thread starts, and
/// the test image's `init probe orphans` has only its one thread.
pub(crate) fn fork() -> io::Result<Forked> {
    // SAFETY: fork touches no memory of ours. The child runs only code that
    // the caller's single thread could have run, and glibc's fork resets its
    // own state (the cached thread id, its locks) for the child.
    let pid = unsafe { libc::fork() };
    match pid {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(Forked::Child),
        pid => Ok(Forked::Parent(pid)),
    }
}

/// Closes every fd from `first` to `last`, both included.
pub(crate) fn close_range(first: u32, last: u32) -> io::Result<()> {
    // SAFETY: close_range takes no pointers. Closing fds an `OwnedFd` still
    // names is the caller's to avoid: the one caller, a launcher, never
    // returns to the code that owns them and never drops them.
    if unsafe { libc::close_range(first, last, 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Ends the process at once, without running anything registered with
/// `atexit` or flushing what the parent's copy of the program buffered.
/// For a forked launcher, which must never return into PID 1's code.
pub(crate) fn exit_now(code: i32) -> ! {
    // SAFETY: _exit takes no pointers and does not return.
    unsafe { libc::_exit(code) }
}

/// `struct fsxattr` from <linux/fs.h>: the flags, the extent size hint,
/// the extent count, the project id and the copy-on-write hint, then 8
/// bytes of padding.
#[repr(C)]
#[derive(Default)]
struct Fsxattr {
    xflags: u32,
    extsize: u32,
    nextents: u32,
    projid: u32,
    cowextsize: u32,
    pad: [u8; 8],
}

/// `struct xfs_fsop_geom_v1`, what `XFS_IOC_FSGEOMETRY_V1` fills: eight
/// `u32`s (block size to `imaxpct`), then the data blocks, then fields
/// the volumes partition doesn't read.
#[repr(C)]
#[derive(Default)]
struct XfsGeomV1 {
    blocksize: u32,
    rtextsize: u32,
    agblocks: u32,
    agcount: u32,
    logblocks: u32,
    sectsize: u32,
    inodesize: u32,
    imaxpct: u32,
    datablocks: u64,
    rest: [u64; 9],
}

/// `struct xfs_growfs_data`: the new size in blocks and the share of space
/// inodes may take, padded to 16 bytes.
#[repr(C)]
struct XfsGrowfsData {
    newblocks: u64,
    imaxpct: u32,
}

/// `_IOR('X', 100, struct xfs_fsop_geom_v1)` and
/// `_IOW('X', 110, struct xfs_growfs_data)`, in the generic encoding.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
const XFS_IOC_FSGEOMETRY_V1: libc::Ioctl = (2 << 30)
    | ((size_of::<XfsGeomV1>() as libc::Ioctl) << 16)
    | ((b'X' as libc::Ioctl) << 8)
    | 100;
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
const XFS_IOC_FSGROWFSDATA: libc::Ioctl = (1 << 30)
    | ((size_of::<XfsGrowfsData>() as libc::Ioctl) << 16)
    | ((b'X' as libc::Ioctl) << 8)
    | 110;

// Checked against <xfs/xfs_fs.h> on x86_64.
const _: () = {
    assert!(size_of::<XfsGeomV1>() == 112);
    assert!(size_of::<XfsGrowfsData>() == 16);
    assert!(XFS_IOC_FSGEOMETRY_V1 == 0x8070_5864);
    assert!(XFS_IOC_FSGROWFSDATA == 0x4010_586e);
};

/// The XFS file system open on `fd` (any file or directory in it): its data
/// blocks and the share of space inodes may take, in percent.
pub(crate) fn xfs_size(fd: impl AsFd) -> io::Result<(u64, u32)> {
    let mut geom = XfsGeomV1::default();
    // SAFETY: the request writes one `struct xfs_fsop_geom_v1`, whose layout
    // `XfsGeomV1` has (checked above), to the pointer, which is valid for
    // the call. The descriptor is borrowed for the call.
    let rc = unsafe { libc::ioctl(fd.as_fd().as_raw_fd(), XFS_IOC_FSGEOMETRY_V1, &raw mut geom) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((geom.datablocks, geom.imaxpct))
}

/// Grows the XFS file system open on `fd` to `blocks`, keeping `imaxpct`.
/// The kernel journals it, so a power cut leaves the old size or the new.
pub(crate) fn xfs_grow(fd: impl AsFd, blocks: u64, imaxpct: u32) -> io::Result<()> {
    let grow = XfsGrowfsData {
        newblocks: blocks,
        imaxpct,
    };
    // SAFETY: the request reads one `struct xfs_growfs_data`, whose layout
    // `XfsGrowfsData` has (checked above), from the pointer, which is valid
    // for the call. The descriptor is borrowed for the call.
    let rc = unsafe {
        libc::ioctl(
            fd.as_fd().as_raw_fd(),
            XFS_IOC_FSGROWFSDATA,
            &raw const grow,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `EXT4_IOC_RESIZE_FS`, `_IOW('f', 16, __u64)` in the generic encoding.
const EXT4_IOC_RESIZE_FS: libc::Ioctl = 0x4008_6610;

/// Grows the ext4 file system open on `fd` to `blocks`; one that has them
/// already is left as it is. The kernel journals each group it adds, so a
/// power cut leaves a file system between the old size and the new.
pub(crate) fn ext4_grow(fd: impl AsFd, blocks: u64) -> io::Result<()> {
    // SAFETY: the request reads one `__u64` from the pointer, which is valid
    // for the call. The descriptor is borrowed for the call.
    let rc = unsafe {
        libc::ioctl(
            fd.as_fd().as_raw_fd(),
            EXT4_IOC_RESIZE_FS,
            &raw const blocks,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `FS_XFLAG_PROJINHERIT`: what is created in the directory takes its
/// project id.
const FS_XFLAG_PROJINHERIT: u32 = 0x200;

/// `_IOC(dir, 'X', nr, sizeof(struct fsxattr))`, in the generic encoding.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
const fn fsxattr_ioctl(dir: libc::Ioctl, nr: u8) -> libc::Ioctl {
    (dir << 30)
        | ((size_of::<Fsxattr>() as libc::Ioctl) << 16)
        | ((b'X' as libc::Ioctl) << 8)
        | nr as libc::Ioctl
}

const FS_IOC_FSGETXATTR: libc::Ioctl = fsxattr_ioctl(2, 31);
const FS_IOC_FSSETXATTR: libc::Ioctl = fsxattr_ioctl(1, 32);

// Checked against <linux/fs.h> on x86_64.
const _: () = {
    assert!(size_of::<Fsxattr>() == 28);
    assert!(FS_IOC_FSGETXATTR == 0x801c_581f);
    assert!(FS_IOC_FSSETXATTR == 0x401c_5820);
};

/// Gives the directory open on `fd` the project id `project`, and sets or
/// clears project inheritance, keeping its other flags.
pub(crate) fn set_project(fd: impl AsFd, project: u32, inherit: bool) -> io::Result<()> {
    let fd = fd.as_fd().as_raw_fd();
    let mut attr = Fsxattr::default();
    // SAFETY: FS_IOC_FSGETXATTR copies one `struct fsxattr`, 28 bytes
    // (checked above), to the pointer, which points to a writable value of
    // that size. The descriptor is borrowed for the call.
    if unsafe { libc::ioctl(fd, FS_IOC_FSGETXATTR, &raw mut attr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    attr.projid = project;
    if inherit {
        attr.xflags |= FS_XFLAG_PROJINHERIT;
    } else {
        attr.xflags &= !FS_XFLAG_PROJINHERIT;
    }
    // SAFETY: FS_IOC_FSSETXATTR reads one `struct fsxattr` from the pointer,
    // which points to an initialised value of that size.
    if unsafe { libc::ioctl(fd, FS_IOC_FSSETXATTR, &raw const attr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// ext4's project quota type, `PRJQUOTA` in <linux/quota.h>.
const PRJQUOTA: libc::c_int = 2;
/// Quota limits are counted in 1 KiB blocks (`QIF_DQBLKSIZE`).
const QUOTA_BLOCK: u64 = 1024;

/// Sets the hard limits of project `project` on the filesystem `fd` is on:
/// `bytes`, rounded up to the 1 KiB unit, and `inodes`. No soft limits.
pub(crate) fn set_project_quota(
    fd: impl AsFd,
    project: u32,
    bytes: u64,
    inodes: u64,
) -> io::Result<()> {
    let blocks = bytes.div_ceil(QUOTA_BLOCK);
    // SAFETY: an all-zero `struct if_dqblk` is valid; only the fields named
    // in `dqb_valid` are read.
    let mut q: libc::dqblk = unsafe { MaybeUninit::zeroed().assume_init() };
    q.dqb_bhardlimit = blocks;
    q.dqb_ihardlimit = inodes;
    q.dqb_valid = libc::QIF_LIMITS;
    let cmd = libc::QCMD(libc::Q_SETQUOTA, PRJQUOTA);
    // SAFETY: quotactl_fd with Q_SETQUOTA reads one `struct if_dqblk` from
    // the pointer, which points to an initialised value of that type. The
    // descriptor is borrowed for the call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_quotactl_fd,
            fd.as_fd().as_raw_fd(),
            cmd,
            project,
            &raw const q,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `struct landlock_ruleset_attr` from <linux/landlock.h>, ABI 6.
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `struct landlock_path_beneath_attr`, which the kernel declares packed.
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// `struct landlock_net_port_attr`, ABI 4.
#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

const _: () = {
    assert!(size_of::<LandlockRulesetAttr>() == 24);
    assert!(size_of::<LandlockPathBeneathAttr>() == 12);
    assert!(size_of::<LandlockNetPortAttr>() == 16);
};

/// `LANDLOCK_CREATE_RULESET_VERSION`: ask for the ABI version instead.
const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
/// `LANDLOCK_RULE_PATH_BENEATH`.
const LANDLOCK_RULE_PATH_BENEATH: libc::c_int = 1;
/// `LANDLOCK_RULE_NET_PORT`.
const LANDLOCK_RULE_NET_PORT: libc::c_int = 2;

/// `ptrace(PTRACE_SEIZE, pid, 0, 0)`, which only the test image's launcher
/// fault hook makes, on PID 1, to see it refused (`fault`). Seize, not
/// attach: if it is ever allowed, PID 1 is not stopped by it.
#[cfg(feature = "test-image")]
pub(crate) fn ptrace_seize(pid: i32) -> io::Result<()> {
    // SAFETY: with a null address and no options the kernel reads and
    // writes none of this process's memory.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_ptrace,
            libc::c_long::from(libc::PTRACE_SEIZE),
            libc::c_long::from(pid),
            0usize,
            0usize,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `lsm_list_modules` (Linux 6.8): one number on every architecture, and
/// in the `libc` crate only for m68k.
#[cfg(feature = "test-image")]
const SYS_LSM_LIST_MODULES: libc::c_long = 461;

/// The ids of the LSMs that run, in the kernel's order, which only the test
/// image's inspector reads (K8). The syscall needs no securityfs mount,
/// which the init does not make. 16 slots: the kernel has fewer LSMs than
/// that, and a larger set fails with `E2BIG`.
#[cfg(feature = "test-image")]
pub(crate) fn lsm_list_modules() -> io::Result<Vec<u64>> {
    let mut ids = [0u64; 16];
    let mut size = u32::try_from(size_of_val(&ids)).unwrap_or(u32::MAX);
    // SAFETY: the kernel writes at most `size` bytes into `ids`, which has
    // that many, and writes the size it needed into `size`.
    let rc = unsafe { libc::syscall(SYS_LSM_LIST_MODULES, ids.as_mut_ptr(), &raw mut size, 0u32) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = usize::try_from(rc).unwrap_or(usize::MAX);
    ids.get(..n)
        .map(<[u64]>::to_vec)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EOVERFLOW))
}

/// `perf_event_open` on the calling thread, any CPU, no group, close on
/// exec, with `attr` as the attribute (`perf_event_attr`, its size in its
/// second 32-bit word), which only the test image's inspector calls (K1).
/// On aarch64, built without perf events, this is `ENOSYS`.
#[cfg(feature = "test-image")]
pub(crate) fn perf_event_open_self(attr: &[u64; 13]) -> io::Result<OwnedFd> {
    // SAFETY: the kernel reads at most the size the attribute gives, 104
    // bytes, which `attr` has, and writes nothing into it.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            attr.as_ptr(),
            0 as libc::pid_t,
            -1 as libc::c_int,
            -1 as libc::c_int,
            libc::c_ulong::from(PERF_FLAG_FD_CLOEXEC),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?;
    // SAFETY: the kernel just returned this fd, and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `PERF_FLAG_FD_CLOEXEC` of `include/uapi/linux/perf_event.h`.
#[cfg(feature = "test-image")]
const PERF_FLAG_FD_CLOEXEC: u32 = 1 << 3;

/// A system call by number with six integer arguments, for the test
/// image's `probe nosys`, which calls what the kernel compiles out (K2,
/// K3). The result is what it returned, or its errno.
///
/// The caller passes integers and null pointers only, never an address in
/// this process, so whatever the call is, the kernel has nothing here to
/// read or write.
#[cfg(feature = "test-image")]
pub(crate) fn raw_syscall(nr: libc::c_long, args: [libc::c_long; 6]) -> io::Result<libc::c_long> {
    let [a, b, c, d, e, f] = args;
    // SAFETY: every argument is an integer or a null pointer (see above),
    // so the kernel dereferences no memory of this process.
    let rc = unsafe { libc::syscall(nr, a, b, c, d, e, f) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

/// `process_vm_readv` of 8 bytes at `addr` in process `pid`, which only the
/// test image's `probe trace` makes, to see it refused (kernel.md, K7).
/// The result is how many bytes were read.
#[cfg(feature = "test-image")]
pub(crate) fn process_vm_read(pid: i32, addr: usize) -> io::Result<usize> {
    let mut buf = [0u8; 8];
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: std::ptr::without_provenance_mut(addr),
        iov_len: buf.len(),
    };
    // SAFETY: `local` names this function's 8-byte buffer, which outlives
    // the call, and the kernel writes at most its `iov_len` bytes there; it
    // reads the two iovecs, which outlive the call too. `remote` is an
    // address in the other process and is never dereferenced here.
    let rc = unsafe { libc::process_vm_readv(pid, &raw const local, 1, &raw const remote, 1, 0) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(rc).unwrap_or(0))
}

/// `kill(pid, sig)` with any signal number, real-time ones included, which
/// only the test image's `probe escalate` sends, at processes that must
/// refuse it. rustix takes only the signals it names.
#[cfg(feature = "test-image")]
pub(crate) fn kill(pid: i32, sig: i32) -> io::Result<()> {
    // SAFETY: `kill` takes two integers and touches no memory of this
    // process.
    let rc = unsafe { libc::kill(pid, sig) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The kernel's Landlock ABI version; `EOPNOTSUPP` if Landlock is built in
/// but disabled, `ENOSYS` if it is not built.
pub(crate) fn landlock_abi() -> io::Result<u32> {
    // SAFETY: with the version flag the kernel reads no pointer and the
    // size must be 0.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    u32::try_from(rc).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

/// A new, close-on-exec Landlock ruleset handling `fs` and `net` rights
/// and the `scoped` scopes.
pub(crate) fn landlock_ruleset(fs: u64, net: u64, scoped: u64) -> io::Result<OwnedFd> {
    let attr = LandlockRulesetAttr {
        handled_access_fs: fs,
        handled_access_net: net,
        scoped,
    };
    // SAFETY: the kernel reads `size_of::<LandlockRulesetAttr>()` bytes
    // from the pointer, which points to an initialised value of that size.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    let fd = RawFd::try_from(rc).map_err(|_| io::Error::last_os_error())?;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Adds a rule granting `access` beneath the file or directory open on
/// `parent` (an `O_PATH` fd is enough) to `ruleset`.
pub(crate) fn landlock_add_path(
    ruleset: impl AsFd,
    access: u64,
    parent: impl AsFd,
) -> io::Result<()> {
    let attr = LandlockPathBeneathAttr {
        allowed_access: access,
        parent_fd: parent.as_fd().as_raw_fd(),
    };
    // SAFETY: the kernel reads one `struct landlock_path_beneath_attr`, 12
    // bytes (checked above), from the pointer, which points to an
    // initialised value of that size. Both descriptors are borrowed for
    // the call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_fd().as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            &raw const attr,
            0u32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Adds a rule granting the network `access` on TCP `port` to `ruleset`.
pub(crate) fn landlock_add_port(ruleset: impl AsFd, access: u64, port: u16) -> io::Result<()> {
    let attr = LandlockNetPortAttr {
        allowed_access: access,
        port: u64::from(port),
    };
    // SAFETY: the kernel reads one `struct landlock_net_port_attr`, 16
    // bytes (checked above), from the pointer, which points to an
    // initialised value of that size. The descriptor is borrowed for the
    // call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_fd().as_raw_fd(),
            LANDLOCK_RULE_NET_PORT,
            &raw const attr,
            0u32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Puts the calling thread in a new Landlock domain made from `ruleset`,
/// nested inside any it is already in. Needs `no_new_privs`.
pub(crate) fn landlock_restrict_self(ruleset: impl AsFd) -> io::Result<()> {
    // SAFETY: the call takes a borrowed descriptor and flags, no pointer.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            ruleset.as_fd().as_raw_fd(),
            0u32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `struct sock_fprog`: the length and a pointer to the instructions.
#[repr(C)]
struct SockFprog {
    len: libc::c_ushort,
    filter: *const Insn,
}

// `Insn` must be `struct sock_filter` exactly.
const _: () = {
    assert!(size_of::<Insn>() == 8);
    assert!(align_of::<Insn>() == align_of::<u32>());
};

/// `SECCOMP_SET_MODE_FILTER`.
const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
/// `SECCOMP_FILTER_FLAG_TSYNC`.
const SECCOMP_FILTER_FLAG_TSYNC: libc::c_uint = 1;

/// Adds `program` to the calling thread's seccomp filters. Needs
/// `no_new_privs`; the kernel checks the program and refuses one it cannot
/// run (`EINVAL`).
pub(crate) fn seccomp_filter(program: &[Insn]) -> io::Result<()> {
    match seccomp(program, 0)? {
        0 => Ok(()),
        _ => Err(io::Error::from_raw_os_error(libc::EINVAL)),
    }
}

/// Adds `program` to every thread of the process at once. A thread the
/// kernel could not move to it makes the call return that thread's id,
/// and nothing changes; that is `ESRCH` here.
pub(crate) fn seccomp_filter_all_threads(program: &[Insn]) -> Result<(), i32> {
    match seccomp(program, SECCOMP_FILTER_FLAG_TSYNC) {
        Ok(0) => Ok(()),
        Ok(_) => Err(libc::ESRCH),
        Err(e) => Err(e.raw_os_error().unwrap_or(libc::EINVAL)),
    }
}

fn seccomp(program: &[Insn], flags: libc::c_uint) -> io::Result<libc::c_long> {
    let len = libc::c_ushort::try_from(program.len())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let fprog = SockFprog {
        len,
        filter: program.as_ptr(),
    };
    // SAFETY: the kernel reads one `struct sock_fprog` from the pointer,
    // and `len` instructions from its `filter`, which points into the
    // borrowed slice of exactly that many. It copies them before returning.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            flags,
            &raw const fprog,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

/// `struct clone_args` up to `cgroup` (`CLONE_ARGS_SIZE_VER2`).
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

const _: () = assert!(size_of::<CloneArgs>() == 88);

const CLONE_PIDFD: u64 = 0x1000;
const CLONE_PARENT: u64 = 0x8000;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

pub(crate) enum Cloned {
    /// In the new process.
    Child,
    /// In the caller, with a pidfd for the new process.
    Parent(OwnedFd),
}

/// `clone3(CLONE_PARENT | CLONE_INTO_CGROUP | CLONE_PIDFD)` into the cgroup
/// open on `cgroup`: the new process is the caller's parent's child, in
/// that group from its first instruction, and the caller gets a pidfd
/// naming it. As with [`fork`], only while the process has one thread.
pub(crate) fn clone_into(cgroup: impl AsFd) -> io::Result<Cloned> {
    let mut pidfd: libc::c_int = -1;
    let args = CloneArgs {
        flags: CLONE_PARENT | CLONE_INTO_CGROUP | CLONE_PIDFD,
        pidfd: (&raw mut pidfd) as u64,
        cgroup: u64::try_from(cgroup.as_fd().as_raw_fd())
            .map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?,
        ..CloneArgs::default()
    };
    // SAFETY: the kernel reads `size_of::<CloneArgs>()` bytes from `args`
    // and writes one int to `pidfd`, both alive across the call. No stack
    // is given and `CLONE_VM` is not set, so the child runs on its own copy
    // of this stack, as after `fork`. The one caller, a launcher, is
    // single-threaded and its child only makes system calls.
    let rc = unsafe { libc::syscall(libc::SYS_clone3, &raw const args, size_of::<CloneArgs>()) };
    match rc {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(Cloned::Child),
        _ => {
            let fd = RawFd::try_from(pidfd)
                .ok()
                .filter(|fd| *fd >= 0)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?;
            // SAFETY: the kernel wrote a new descriptor that nothing else
            // owns.
            Ok(Cloned::Parent(unsafe { OwnedFd::from_raw_fd(fd) }))
        }
    }
}

/// `clone3(CLONE_PIDFD)`, and `CLONE_INTO_CGROUP` into the group open on
/// `cgroup` if one is given, with `SIGCHLD` as the exit signal: unlike
/// [`clone_into`], the new process is the caller's own child, so the caller
/// can reap it through the pidfd. A slot's launcher starts its children
/// this way (0017), since it reports their exits itself. As with [`fork`],
/// only while the process has one thread, or with a child that only makes
/// system calls.
pub(crate) fn clone_child(cgroup: Option<BorrowedFd<'_>>) -> io::Result<Cloned> {
    let mut pidfd: libc::c_int = -1;
    let (flags, group) = match cgroup {
        Some(fd) => (
            CLONE_INTO_CGROUP | CLONE_PIDFD,
            u64::try_from(fd.as_raw_fd()).map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?,
        ),
        None => (CLONE_PIDFD, 0),
    };
    let args = CloneArgs {
        flags,
        pidfd: (&raw mut pidfd) as u64,
        exit_signal: u64::try_from(libc::SIGCHLD).unwrap_or(17),
        cgroup: group,
        ..CloneArgs::default()
    };
    // SAFETY: as in `clone_into`: the kernel reads `args` and writes one
    // int to `pidfd`, both alive across the call; no stack and no
    // `CLONE_VM`, so the child runs on its own copy of this stack.
    let rc = unsafe { libc::syscall(libc::SYS_clone3, &raw const args, size_of::<CloneArgs>()) };
    match rc {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(Cloned::Child),
        _ => {
            let fd = RawFd::try_from(pidfd)
                .ok()
                .filter(|fd| *fd >= 0)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?;
            // SAFETY: the kernel wrote a new descriptor that nothing else
            // owns.
            Ok(Cloned::Parent(unsafe { OwnedFd::from_raw_fd(fd) }))
        }
    }
}

/// The kernel's `struct sigaction` on x86_64 and aarch64: the handler, the
/// flags, the restorer, then a 64-bit mask.
#[repr(C)]
struct KernelSigaction {
    handler: usize,
    flags: u64,
    restorer: usize,
    mask: u64,
}

/// Empties the signal mask and sets every signal but `SIGKILL` and
/// `SIGSTOP` to its default action, by the system calls themselves, so no
/// C library keeps a signal of its own.
pub(crate) fn reset_signals() -> io::Result<()> {
    let empty: u64 = 0;
    // SAFETY: the kernel reads 8 bytes, the size given, from `empty` and
    // writes nothing (the old-mask pointer is null).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            libc::SIG_SETMASK,
            &raw const empty,
            ptr::null_mut::<u64>(),
            size_of::<u64>(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let default = KernelSigaction {
        handler: libc::SIG_DFL,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    for signal in 1..=64 {
        if signal == libc::SIGKILL || signal == libc::SIGSTOP {
            continue;
        }
        // SAFETY: the kernel reads one `KernelSigaction` from `default`
        // and writes nothing (the old-action pointer is null).
        let rc = unsafe {
            libc::syscall(
                libc::SYS_rt_sigaction,
                signal,
                &raw const default,
                ptr::null_mut::<KernelSigaction>(),
                size_of::<u64>(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Makes `new` a copy of `old`, without close-on-exec.
pub(crate) fn dup3(old: RawFd, new: RawFd) -> io::Result<()> {
    // SAFETY: dup3 takes no pointers. It replaces whatever `new` named,
    // which each caller, a launcher putting its output pipe on its stdio or
    // a child about to `execve`, means it to.
    if unsafe { libc::syscall(libc::SYS_dup3, old, new, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// What `fstat` says of the fd numbered `fd`, which need not be open:
/// `EBADF` when it is not. The type and mode, the device it is on, its
/// inode and, for a device file, the device it is. For the test image's
/// count of a launcher's own fds.
#[cfg(feature = "test-image")]
pub(crate) fn fd_stat(fd: RawFd) -> io::Result<(u32, u64, u64, u64)> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes one `struct stat` through the pointer, which
    // points at room for exactly one, and does not take or keep the fd; a
    // number that names no open fd gives EBADF.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat returned 0, so it filled the whole struct.
    let st = unsafe { st.assume_init() };
    Ok((st.st_mode, st.st_dev, st.st_ino, st.st_rdev))
}

/// `STA_UNSYNC` in `adjtimex`'s status: the clock is not synchronized.
const STA_UNSYNC: libc::c_int = 0x0040;

/// Whether the kernel reports the clock synchronized: `adjtimex` with no
/// modes, which needs no capability and changes nothing, and `STA_UNSYNC`
/// clear (T69).
pub(crate) fn clock_synced() -> io::Result<bool> {
    let mut tx = MaybeUninit::<libc::timex>::zeroed();
    // SAFETY: `tx` is a zeroed `timex`, so `modes` is 0 and the kernel only
    // fills it in; the pointer is valid for the whole call.
    if unsafe { libc::adjtimex(tx.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: zeroed is a valid `timex` (every field is a plain integer),
    // and the call above succeeded.
    let tx = unsafe { tx.assume_init() };
    Ok(tx.status & STA_UNSYNC == 0)
}

/// `ADJ_MAXERROR`, `ADJ_ESTERROR` and `ADJ_STATUS`: which fields of `timex`
/// `adjtimex` takes.
const ADJ_MARK: libc::c_uint = 0x0004 | 0x0008 | 0x0010;

/// Tells the kernel that the clock is synchronized, without moving it: clears
/// `STA_UNSYNC` and sets the error bounds, which grow again from there, to
/// half the second an RTC counts in. Needs `CAP_SYS_TIME`.
pub(crate) fn mark_clock_synced() -> io::Result<()> {
    let mut tx = MaybeUninit::<libc::timex>::zeroed();
    // SAFETY: zeroed is a valid `timex` (every field is a plain integer).
    let marked = unsafe { tx.assume_init_mut() };
    marked.modes = ADJ_MARK;
    marked.maxerror = 500_000;
    marked.esterror = 500_000;
    // SAFETY: `tx` is a whole `timex`, and the pointer is valid for the whole
    // call, which reads it and fills it in.
    if unsafe { libc::adjtimex(tx.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `CLOSE_RANGE_CLOEXEC`.
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

/// Marks every fd from `first` up close-on-exec, without closing any.
pub(crate) fn cloexec_from(first: u32) -> io::Result<()> {
    // SAFETY: close_range takes no pointers, and with this flag closes
    // nothing.
    if unsafe { libc::syscall(libc::SYS_close_range, first, u32::MAX, CLOSE_RANGE_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A null-terminated array of C strings for `execve`, built before the
/// clone so the child allocates nothing.
pub(crate) struct Argv {
    _strings: Vec<CString>,
    pointers: Vec<*const c_char>,
}

impl Argv {
    pub(crate) fn new(strings: Vec<CString>) -> Argv {
        let mut pointers: Vec<*const c_char> = strings.iter().map(|s| s.as_ptr()).collect();
        pointers.push(ptr::null());
        Argv {
            _strings: strings,
            pointers,
        }
    }
}

/// `execve`. Returns only on failure.
pub(crate) fn execve(path: &CStr, argv: &Argv, env: &Argv) -> io::Error {
    // SAFETY: every pointer is to a NUL-terminated string `argv` or `env`
    // owns, each array ends with a null pointer, and all of it lives until
    // the call returns, which it does only on failure.
    unsafe {
        libc::syscall(
            libc::SYS_execve,
            path.as_ptr(),
            argv.pointers.as_ptr(),
            env.pointers.as_ptr(),
        )
    };
    io::Error::last_os_error()
}

/// `ioprio_set(which, who, ioprio)`, which rustix does not wrap. Only the
/// test image's probe of the rules every service's filter keeps makes it
/// (`probe::limits`). Plain numbers: the kernel reads no memory.
#[cfg(feature = "test-image")]
pub(crate) fn ioprio_set(which: i32, who: i32, ioprio: i32) -> io::Result<()> {
    // SAFETY: every argument is a number; the kernel reads and writes none
    // of this process's memory.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_ioprio_set,
            libc::c_long::from(which),
            libc::c_long::from(who),
            libc::c_long::from(ioprio),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Which call [`sched_set_other`] makes.
#[cfg(feature = "test-image")]
#[derive(Clone, Copy, Debug)]
pub(crate) enum SchedCall {
    Attr,
    Scheduler,
    Param,
}

/// `struct sched_attr` as `SCHED_ATTR_SIZE_VER0` lays it out.
#[cfg(feature = "test-image")]
#[repr(C)]
struct SchedAttr {
    size: u32,
    policy: u32,
    flags: u64,
    nice: i32,
    priority: u32,
    runtime: u64,
    deadline: u64,
    period: u64,
}

/// Sets `pid` (0 for the calling thread) to `SCHED_OTHER` with `call`:
/// nice `nice` for `sched_setattr`, priority 0 for the others, which
/// rustix does not wrap. For the test image's probe (`probe::limits`):
/// asked of a thread already there, it changes nothing.
#[cfg(feature = "test-image")]
pub(crate) fn sched_set_other(call: SchedCall, pid: i32, nice: i32) -> io::Result<()> {
    let attr = SchedAttr {
        size: 48,
        policy: 0,
        flags: 0,
        nice,
        priority: 0,
        runtime: 0,
        deadline: 0,
        period: 0,
    };
    let param: libc::c_int = 0;
    let pid = libc::c_long::from(pid);
    let rc = match call {
        // SAFETY: the kernel reads `size` bytes of `attr`, 48, the
        // struct's own size, alive for the call, and writes none.
        SchedCall::Attr => unsafe {
            libc::syscall(libc::SYS_sched_setattr, pid, &raw const attr, 0usize)
        },
        // SAFETY: the kernel reads one `int` of `param`, alive for the
        // call, and writes none.
        SchedCall::Scheduler => unsafe {
            libc::syscall(libc::SYS_sched_setscheduler, pid, 0usize, &raw const param)
        },
        // SAFETY: as for `sched_setscheduler`.
        SchedCall::Param => unsafe {
            libc::syscall(libc::SYS_sched_setparam, pid, &raw const param)
        },
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `PR_SCHED_CORE` (`<linux/prctl.h>`, Linux 5.14+): per-process-group core
/// scheduling cookie so sibling slots and host services never share an SMT
/// core (T56, #347).
const PR_SCHED_CORE: libc::c_int = 62;
const PR_SCHED_CORE_CREATE: libc::c_ulong = 1;
const PR_SCHED_CORE_SCOPE_PROCESS_GROUP: libc::c_ulong = 2;

/// Creates a fresh core-scheduling cookie for the caller's process group.
/// Returns `EINVAL` or `ENOSYS` on kernels built without `CONFIG_SCHED_CORE`,
/// and `ENODEV` when `CONFIG_SCHED_CORE` is enabled on a CPU without SMT
/// (`!sched_smt_present`).
pub(crate) fn sched_core_create() -> io::Result<()> {
    // SAFETY: `PR_SCHED_CORE` with `PR_SCHED_CORE_CREATE`, pid `0`, scope
    // `PR_SCHED_CORE_SCOPE_PROCESS_GROUP`, and `uaddr` `0` takes integer
    // arguments only (no pointers) and tags only the caller's process group.
    let rc = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            PR_SCHED_CORE_CREATE,
            0 as libc::c_ulong,
            PR_SCHED_CORE_SCOPE_PROCESS_GROUP,
            0 as libc::c_ulong,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `struct file_attr` as `FILE_ATTR_SIZE_VER0` lays it out.
#[cfg(feature = "test-image")]
#[repr(C)]
struct FileAttr {
    xflags: u64,
    extsize: u32,
    nextents: u32,
    projid: u32,
    cowextsize: u32,
}

/// `file_setattr(fd, "", attr, 24, AT_EMPTY_PATH)` with project `projid`
/// (Linux 6.17), which every service's filter refuses and neither libc
/// nor rustix wraps. For the test image's probe (`probe::limits`).
#[cfg(feature = "test-image")]
pub(crate) fn file_setattr_project(fd: impl AsFd, projid: u32) -> io::Result<()> {
    let attr = FileAttr {
        xflags: 0,
        extsize: 0,
        nextents: 0,
        projid,
        cowextsize: 0,
    };
    let empty = c"";
    // SAFETY: the kernel reads the empty, NUL-terminated path and the
    // 24-byte struct, both alive for the call, and writes neither; the fd
    // is borrowed for the call.
    let rc = unsafe {
        libc::syscall(
            crate::service_filter::SYS_FILE_SETATTR,
            libc::c_long::from(fd.as_fd().as_raw_fd()),
            empty.as_ptr(),
            &raw const attr,
            size_of::<FileAttr>(),
            libc::c_long::from(libc::AT_EMPTY_PATH),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// One syscall invocation to test against a loaded seccomp filter in a forked
/// child (`run_seccomp_in_kernel`).
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct SeccompProbe {
    pub(crate) nr: libc::c_long,
    pub(crate) args: [u64; 6],
}

/// What the real Linux kernel returned for one [`SeccompProbe`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeVerdict {
    /// The call passed seccomp and returned `>= 0`.
    AllowedOk,
    /// The call returned `-1` with this `errno` (`EKEYREJECTED` when our
    /// filters deny it; any other errno proves seccomp let it through to the
    /// kernel).
    Errno(i32),
}

/// Outcome of loading `program` into the real Linux kernel in a forked child
/// and running a batch of probes (#271).
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum KernelSeccompResult {
    /// The kernel accepted the BPF program and every probe completed.
    Probed(Vec<ProbeVerdict>),
    /// `seccomp(SECCOMP_SET_MODE_FILTER)` failed with this errno (e.g.
    /// `EINVAL` when the kernel BPF verifier rejects a malformed program).
    LoadFailed(i32),
    /// The child was terminated by a signal (e.g. `SIGSYS` on
    /// `SECCOMP_RET_KILL_PROCESS` or `SECCOMP_RET_TRAP`).
    Signaled(i32),
}

#[cfg(test)]
fn raw_errno() -> i32 {
    // SAFETY: `__errno_location` is async-signal-safe and returns a valid
    // thread-local pointer to `c_int`.
    let ptr = unsafe { libc::__errno_location() };
    // SAFETY: `__errno_location` always returns a non-null aligned pointer
    // for the calling thread.
    unsafe { *ptr }
}

#[cfg(test)]
fn write_all_raw(fd: RawFd, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: `bytes` points to `bytes.len()` readable bytes.
        let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if n <= 0 {
            break;
        }
        if let Ok(written) = usize::try_from(n)
            && let Some(rest) = bytes.get(written..)
        {
            bytes = rest;
        } else {
            break;
        }
    }
}

/// Runs inside the forked child using only async-signal-safe raw syscalls
/// (no allocations, no locks, no formatting): sets `PR_SET_NO_NEW_PRIVS`,
/// loads `fprog` via `SECCOMP_SET_MODE_FILTER`, runs each probe, writes the
/// results to `wfd`, and exits via `_exit`.
#[cfg(test)]
fn child_seccomp_probe(rfd: RawFd, wfd: RawFd, fprog: &SockFprog, probes: &[SeccompProbe]) -> ! {
    // SAFETY: closing the unused read end of the pipe in the child.
    unsafe { libc::close(rfd) };
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes plain integers and touches no memory.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        write_all_raw(wfd, &(-1i32).to_ne_bytes());
        write_all_raw(wfd, &raw_errno().to_ne_bytes());
        // SAFETY: closing the pipe before exiting.
        unsafe { libc::close(wfd) };
        exit_now(1);
    }
    // SAFETY: `fprog` and its backing `Insn` slice live on the parent's stack
    // copied across `fork`, valid until `_exit`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0u32,
            ptr::from_ref(fprog),
        )
    };
    if rc != 0 {
        write_all_raw(wfd, &(-2i32).to_ne_bytes());
        write_all_raw(wfd, &raw_errno().to_ne_bytes());
        // SAFETY: closing the pipe before exiting.
        unsafe { libc::close(wfd) };
        exit_now(2);
    }
    write_all_raw(wfd, &[0u8; 8]);
    for probe in probes {
        let [a0, a1, a2, a3, a4, a5] = probe.args;
        // SAFETY: caller provides non-destructive probe arguments; the kernel
        // validates pointers/fds when allowed or returns `EKEYREJECTED` when
        // denied by seccomp.
        let rc = unsafe { libc::syscall(probe.nr, a0, a1, a2, a3, a4, a5) };
        let word: i32 = if rc < 0 { raw_errno() } else { 0 };
        write_all_raw(wfd, &word.to_ne_bytes());
    }
    // SAFETY: closing the write end of the pipe before exiting.
    unsafe { libc::close(wfd) };
    exit_now(0)
}

/// Forks an unprivileged child, sets `PR_SET_NO_NEW_PRIVS`, loads `program`
/// into the real Linux kernel with `seccomp(SECCOMP_SET_MODE_FILTER)`, runs
/// `probes`, and returns every kernel verdict. The loaded program must allow
/// `write`, `close`, and `exit_group` unless the test expects a signal or a
/// load failure.
#[cfg(test)]
pub(crate) fn run_seccomp_in_kernel(
    program: &[Insn],
    probes: &[SeccompProbe],
) -> io::Result<KernelSeccompResult> {
    use std::io::Read as _;

    let len = libc::c_ushort::try_from(program.len())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let fprog = SockFprog {
        len,
        filter: program.as_ptr(),
    };
    let (read_fd, write_fd) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
        .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    let rfd = read_fd.as_raw_fd();
    let wfd = write_fd.as_raw_fd();
    // SAFETY: the child immediately runs `child_seccomp_probe`, which only
    // invokes async-signal-safe raw syscalls (`close`, `prctl`, `syscall`,
    // `write`, `_exit`) and never allocates or touches Rust runtime locks.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        child_seccomp_probe(rfd, wfd, &fprog, probes);
    }
    drop(write_fd);
    let mut reader = std::fs::File::from(read_fd);
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `pid` is our live child and `status` is a valid `c_int`.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if waited < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        break;
    }
    if libc::WIFSIGNALED(status) {
        return Ok(KernelSeccompResult::Signaled(libc::WTERMSIG(status)));
    }
    let Some((header, rest)) = buf.split_at_checked(8) else {
        return Err(io::Error::other(format!(
            "child exited with status {status:#x} and {} bytes",
            buf.len()
        )));
    };
    let tag = i32::from_ne_bytes([
        header.first().copied().unwrap_or(0),
        header.get(1).copied().unwrap_or(0),
        header.get(2).copied().unwrap_or(0),
        header.get(3).copied().unwrap_or(0),
    ]);
    let code = i32::from_ne_bytes([
        header.get(4).copied().unwrap_or(0),
        header.get(5).copied().unwrap_or(0),
        header.get(6).copied().unwrap_or(0),
        header.get(7).copied().unwrap_or(0),
    ]);
    if tag == -2 {
        return Ok(KernelSeccompResult::LoadFailed(code));
    }
    if tag != 0 || !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err(io::Error::from_raw_os_error(code));
    }
    let (chunks, rem) = rest.as_chunks::<4>();
    if !rem.is_empty() || chunks.len() != probes.len() {
        return Err(io::Error::other(format!(
            "expected {} probe verdicts, got {} ({} trailing bytes)",
            probes.len(),
            chunks.len(),
            rem.len()
        )));
    }
    let verdicts = chunks
        .iter()
        .map(|&bytes| match i32::from_ne_bytes(bytes) {
            0 => ProbeVerdict::AllowedOk,
            errno => ProbeVerdict::Errno(errno),
        })
        .collect();
    Ok(KernelSeccompResult::Probed(verdicts))
}
