//! Isolated Linux syscall layer for `nl-runner` (decision 0005: all `unsafe`
//! lives exclusively in `mod sys` with a `// SAFETY:` justification on every
//! block and at most one unsafe operation per block).
//!
//! Zero external crates: calls standard Linux libc functions directly so the
//! guest PID 1 binary stays minimal and self-contained across `x86_64` and
//! `aarch64`.

use std::ffi::{CString, c_char, c_int, c_long, c_uint, c_ulong, c_void};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{Duration, Instant};

use nl_runner::dhcp::{self, DHCP_ACK, DHCP_OFFER, Lease};
use nl_runner::passwd::Ids;
use nl_runner::plan::{CAPABILITIES, DEVICES, Launch, MASKED, READ_ONLY};

// Linux mount flags
pub(crate) const MS_RDONLY: c_ulong = 1;
const MS_NOSUID: c_ulong = 2;
const MS_NODEV: c_ulong = 4;
const MS_NOEXEC: c_ulong = 8;
const MS_REMOUNT: c_ulong = 32;
const MS_BIND: c_ulong = 4096;
const MS_MOVE: c_ulong = 8192;
const MS_REC: c_ulong = 16384;
const MS_PRIVATE: c_ulong = 1 << 18;
const MNT_DETACH: c_int = 2;

// Linux unshare / clone flags (shared netns so containers talk on 127.0.0.1)
const CLONE_NEWNS: c_int = 0x0002_0000;
const CLONE_NEWUTS: c_int = 0x0400_0000;
const CLONE_NEWIPC: c_int = 0x0800_0000;
const CLONE_NEWPID: c_int = 0x2000_0000;

// Linux prctl constants
const PR_CAPBSET_DROP: c_int = 24;
const PR_SET_NO_NEW_PRIVS: c_int = 38;

// Linux capability v3 header/data
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

// Signals
pub(crate) const SIGKILL: c_int = 9;
pub(crate) const SIGTERM: c_int = 15;
const WNOHANG: c_int = 1;

// File / socket / ioctl constants
const O_CLOEXEC: c_int = 0o200_0000;
const O_NONBLOCK: c_int = 0o4000;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const S_IFCHR: u32 = 0o02_0000;
const AF_NETLINK: c_int = 16;
const SOCK_RAW: c_int = 3;
const SOCK_CLOEXEC: c_int = 0o200_0000;
const NETLINK_ROUTE: c_int = 0;
const SOL_SOCKET: c_int = 1;
const SO_BROADCAST: c_int = 6;
const SO_BINDTODEVICE: c_int = 25;
const BLKGETSIZE64: c_ulong = 0x8008_1272;
const LINUX_REBOOT_CMD_POWER_OFF: c_uint = 0x4321_fedc;

// Architecture-specific syscall numbers for pivot_root and capset.
#[cfg(target_arch = "x86_64")]
const SYS_PIVOT_ROOT: c_long = 155;
#[cfg(target_arch = "aarch64")]
const SYS_PIVOT_ROOT: c_long = 41;

#[cfg(target_arch = "x86_64")]
const SYS_CAPSET: c_long = 126;
#[cfg(target_arch = "aarch64")]
const SYS_CAPSET: c_long = 91;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[repr(C)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[repr(C)]
struct StatVfs {
    f_bsize: c_ulong,
    f_frsize: c_ulong,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_favail: u64,
    f_fsid: c_ulong,
    f_flag: c_ulong,
    f_namemax: c_ulong,
    _spare: [c_int; 16],
}

// SAFETY: Standard Linux libc symbols linked by Rust's std on Linux targets.
unsafe extern "C" {
    fn mount(
        source: *const c_char,
        target: *const c_char,
        fstype: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn umount2(target: *const c_char, flags: c_int) -> c_int;
    fn mknod(pathname: *const c_char, mode: u32, dev: u64) -> c_int;
    fn chmod(pathname: *const c_char, mode: u32) -> c_int;
    fn chown(pathname: *const c_char, owner: u32, group: u32) -> c_int;
    fn fork() -> c_int;
    fn unshare(flags: c_int) -> c_int;
    fn prctl(option: c_int, arg2: c_ulong, arg3: c_ulong, arg4: c_ulong, arg5: c_ulong) -> c_int;
    fn setgroups(size: usize, list: *const u32) -> c_int;
    fn setgid(gid: u32) -> c_int;
    fn setuid(uid: u32) -> c_int;
    fn chdir(path: *const c_char) -> c_int;
    fn chroot(path: *const c_char) -> c_int;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn sethostname(name: *const c_char, len: usize) -> c_int;
    fn execve(
        filename: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    fn _exit(status: c_int) -> !;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn getrandom(buf: *mut c_void, buflen: usize, flags: c_uint) -> isize;
    fn statvfs(path: *const c_char, buf: *mut StatVfs) -> c_int;
    fn sync();
    fn reboot(cmd: c_uint) -> c_int;
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn syscall(num: c_long, ...) -> c_long;
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))
}

fn cpath(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in path"))
}

fn check_rc(rc: c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Wrapper around `mount(2)`.
pub(crate) fn mount_fs(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let c_src = source.map(cstr).transpose()?;
    let c_tgt = cstr(target)?;
    let c_fs = fstype.map(cstr).transpose()?;
    let c_data = data.map(cstr).transpose()?;
    let p_src = c_src.as_ref().map_or(ptr::null(), |s| s.as_ptr());
    let p_fs = c_fs.as_ref().map_or(ptr::null(), |s| s.as_ptr());
    let p_data = c_data
        .as_ref()
        .map_or(ptr::null(), |s| s.as_ptr().cast::<c_void>());
    // SAFETY: All non-null pointers reference NUL-terminated CStrings alive for this call.
    let rc = unsafe { mount(p_src, c_tgt.as_ptr(), p_fs, flags, p_data) };
    check_rc(rc)
}

/// Lazily unmounts `target` (`umount2(target, MNT_DETACH)`).
pub(crate) fn umount_lazy(target: &str) -> io::Result<()> {
    let c_tgt = cstr(target)?;
    // SAFETY: c_tgt is a valid NUL-terminated path string.
    let rc = unsafe { umount2(c_tgt.as_ptr(), MNT_DETACH) };
    check_rc(rc)
}

/// Mounts `/proc`, `/sys`, `/dev` (devtmpfs), and `/run/nl` (tmpfs) when
/// booting as PID 1 inside the minimal guest initramfs.
pub(crate) fn init_guest_fs() -> io::Result<()> {
    for dir in ["/proc", "/sys", "/dev", "/run", "/run/nl", "/etc"] {
        let _ = fs::create_dir_all(dir);
    }
    let _ = mount_fs(
        Some("proc"),
        "/proc",
        Some("proc"),
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        None,
    );
    let _ = mount_fs(
        Some("sysfs"),
        "/sys",
        Some("sysfs"),
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        None,
    );
    let _ = mount_fs(Some("devtmpfs"), "/dev", Some("devtmpfs"), MS_NOSUID, None);
    mount_fs(
        Some("tmpfs"),
        "/run/nl",
        Some("tmpfs"),
        MS_NOSUID | MS_NODEV,
        Some("mode=0755"),
    )?;
    for sub in ["images", "volumes", "roots", "upper", "work"] {
        fs::create_dir_all(format!("/run/nl/{sub}"))?;
    }
    Ok(())
}

/// Resolves a virtio block device by its `serial` (e.g. `"app"`, `"c0"`,
/// `"v-data"`). Checks `/dev/disk/by-id/virtio-<serial>` first and falls back
/// to scanning `/sys/block/vd*/serial` because the minimal initramfs runs
/// without udev.
pub(crate) fn resolve_virtio_disk(serial: &str) -> Option<PathBuf> {
    let by_id = PathBuf::from(format!("/dev/disk/by-id/virtio-{serial}"));
    if by_id.exists() {
        return Some(by_id);
    }
    let entries = fs::read_dir("/sys/block").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("vd") {
            continue;
        }
        let serial_path = entry.path().join("serial");
        if let Ok(raw) = fs::read_to_string(&serial_path) {
            let trimmed = raw.trim_end_matches(['\0', '\n', '\r', ' ']);
            if trimmed == serial {
                let dev = PathBuf::from(format!("/dev/{name_str}"));
                if dev.exists() {
                    return Some(dev);
                }
            }
        }
    }
    None
}

/// Returns the byte length of a block device or regular file.
pub(crate) fn block_device_len(file: &File) -> io::Result<u64> {
    let mut size = 0u64;
    let fd = file.as_raw_fd();
    // SAFETY: BLKGETSIZE64 writes a u64 byte count into &mut size for an open fd.
    let rc = unsafe { ioctl(fd, BLKGETSIZE64, &mut size as *mut u64) };
    if rc == 0 {
        return Ok(size);
    }
    Ok(file.metadata()?.len())
}

/// Fills `buf` with cryptographically strong random bytes from `getrandom(2)`.
pub(crate) fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let rem = buf
            .get_mut(offset..)
            .ok_or_else(|| io::Error::other("random slice"))?;
        let ptr = rem.as_mut_ptr().cast::<c_void>();
        let len = rem.len();
        // SAFETY: ptr points to len writable bytes of rem for the duration of getrandom.
        let n = unsafe { getrandom(ptr, len, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let got = usize::try_from(n).unwrap_or(0);
        if got == 0 {
            return Err(io::Error::other("getrandom returned 0"));
        }
        offset = offset.saturating_add(got);
    }
    Ok(())
}

/// Returns `(used_bytes, free_bytes)` for a mounted filesystem via `statvfs(2)`.
pub(crate) fn stat_volume(path: &str) -> Option<(u64, u64)> {
    let c_path = cstr(path).ok()?;
    let mut st = StatVfs {
        f_bsize: 0,
        f_frsize: 0,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        f_files: 0,
        f_ffree: 0,
        f_favail: 0,
        f_fsid: 0,
        f_flag: 0,
        f_namemax: 0,
        _spare: [0; 16],
    };
    // SAFETY: c_path is NUL-terminated and st is valid writable storage for statvfs.
    let rc = unsafe { statvfs(c_path.as_ptr(), &mut st as *mut StatVfs) };
    if rc != 0 {
        return None;
    }
    let unit = st.f_frsize.max(1);
    let total = st.f_blocks.saturating_mul(unit);
    let free = st.f_bavail.saturating_mul(unit);
    let used = total.saturating_sub(st.f_bfree.saturating_mul(unit));
    Some((used, free))
}

/// Sets `O_NONBLOCK` on an open file descriptor.
pub(crate) fn set_nonblocking(fd: c_int) -> io::Result<()> {
    // SAFETY: F_GETFL takes no pointer arguments and operates on a valid fd.
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_SETFL updates descriptor flags with O_NONBLOCK.
    let rc = unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sends one rtnetlink request and drains the kernel ACK.
pub(crate) fn send_rtnl(msg: &[u8]) -> io::Result<()> {
    // SAFETY: Creating a local NETLINK_ROUTE socket with CLOEXEC.
    let raw = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a freshly created valid socket fd owned exclusively here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut local = SockAddrNl {
        nl_family: u16::try_from(AF_NETLINK).unwrap_or(16),
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    let addr_len = u32::try_from(std::mem::size_of::<SockAddrNl>()).unwrap_or(12);
    // SAFETY: local is a valid sockaddr_nl of size addr_len.
    let b_rc = unsafe { bind(fd.as_raw_fd(), (&raw mut local).cast::<c_void>(), addr_len) };
    check_rc(b_rc)?;

    let kernel = SockAddrNl {
        nl_family: u16::try_from(AF_NETLINK).unwrap_or(16),
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    // SAFETY: msg and kernel are valid readable buffers for sendto.
    let sent = unsafe {
        sendto(
            fd.as_raw_fd(),
            msg.as_ptr().cast::<c_void>(),
            msg.len(),
            0,
            (&raw const kernel).cast::<c_void>(),
            addr_len,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut ack = [0u8; 512];
    // SAFETY: ack is a valid writable buffer for recv.
    let got = unsafe {
        recv(
            fd.as_raw_fd(),
            ack.as_mut_ptr().cast::<c_void>(),
            ack.len(),
            0,
        )
    };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    // Check NLMSG_ERROR (type 2): error code at bytes 16..20 (0 = ACK, -EEXIST is fine).
    if let (Some(ty), Some(code)) = (
        ack.get(4..6).and_then(|s| <[u8; 2]>::try_from(s).ok()),
        ack.get(16..20).and_then(|s| <[u8; 4]>::try_from(s).ok()),
    ) {
        let kind = u16::from_ne_bytes(ty);
        let errno = i32::from_ne_bytes(code);
        if kind == 2 && errno < 0 && errno != -17 {
            return Err(io::Error::from_raw_os_error(errno.saturating_neg()));
        }
    }
    Ok(())
}

/// Brings up loopback (`127.0.0.1/8`) and attempts DHCPv4 on every
/// non-loopback network interface (`eth0`, `eth1`, ...), returning the
/// generated `/etc/resolv.conf`.
pub(crate) fn bring_up_network() -> String {
    let mut seq = 1u32;
    if let Some(lo_idx) = read_ifindex("lo") {
        let _ = send_rtnl(&dhcp::rtnl_link_up(lo_idx, seq));
        seq = seq.saturating_add(1);
        let _ = send_rtnl(&dhcp::rtnl_add_addr(lo_idx, Ipv4Addr::LOCALHOST, 8, seq));
        seq = seq.saturating_add(1);
    }

    let nics = guest_nics();
    if nics.is_empty() {
        return String::new();
    }

    let budget = if nics.len() == 1 {
        Duration::from_secs(8)
    } else {
        Duration::from_secs(6)
    };
    let mut default_route_set = false;
    let mut dns_servers: Vec<Ipv4Addr> = Vec::new();

    for ifname in nics {
        let Some(ifindex) = read_ifindex(&ifname) else {
            continue;
        };
        let _ = send_rtnl(&dhcp::rtnl_link_up(ifindex, seq));
        seq = seq.saturating_add(1);

        let mac_text =
            fs::read_to_string(format!("/sys/class/net/{ifname}/address")).unwrap_or_default();
        let Some(mac) = dhcp::parse_mac(&mac_text) else {
            continue;
        };

        let Some(lease) = run_dhcp(&ifname, mac, budget) else {
            continue;
        };
        let _ = send_rtnl(&dhcp::rtnl_add_addr(
            ifindex,
            lease.address,
            lease.prefix_len,
            seq,
        ));
        seq = seq.saturating_add(1);
        if !default_route_set && let Some(gw) = lease.router {
            let _ = send_rtnl(&dhcp::rtnl_default_route(ifindex, gw, seq));
            seq = seq.saturating_add(1);
            default_route_set = true;
        }
        for dns in lease.dns {
            if !dns_servers.contains(&dns) {
                dns_servers.push(dns);
            }
        }
    }

    let resolv = dhcp::format_resolv_conf(&dns_servers);
    if !resolv.is_empty() {
        let _ = fs::write("/etc/resolv.conf", &resolv);
    }
    resolv
}

fn read_ifindex(ifname: &str) -> Option<i32> {
    fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex"))
        .ok()?
        .trim()
        .parse::<i32>()
        .ok()
}

fn guest_nics() -> Vec<String> {
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != "lo")
        .collect();
    names.sort();
    names
}

fn run_dhcp(ifname: &str, mac: [u8; 6], budget: Duration) -> Option<Lease> {
    let sock =
        UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68))).ok()?;
    let one: c_int = 1;
    let fd = sock.as_raw_fd();
    // SAFETY: one is a valid c_int for SO_BROADCAST.
    let _ = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_BROADCAST,
            (&raw const one).cast::<c_void>(),
            u32::try_from(std::mem::size_of::<c_int>()).unwrap_or(4),
        )
    };
    if let Ok(c_if) = cstr(ifname) {
        let bytes = c_if.as_bytes_with_nul();
        // SAFETY: bytes is a valid NUL-terminated interface name for SO_BINDTODEVICE.
        let _ = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_BINDTODEVICE,
                bytes.as_ptr().cast::<c_void>(),
                u32::try_from(bytes.len()).unwrap_or(0),
            )
        };
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(750)));
    let mut xid_bytes = [0u8; 4];
    let _ = fill_random(&mut xid_bytes);
    let xid = u32::from_be_bytes(xid_bytes);
    let bcast = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 67));

    let deadline = Instant::now()
        .checked_add(budget)
        .unwrap_or_else(Instant::now);
    let discover = dhcp::build_discover(mac, xid);
    let mut buf = [0u8; 1500];
    let mut offered: Option<Lease> = None;

    while Instant::now() < deadline {
        if offered.is_none() {
            let _ = sock.send_to(&discover, bcast);
        } else if let Some(off) = &offered {
            let req = dhcp::build_request(mac, xid, off.address, off.server_id);
            let _ = sock.send_to(&req, bcast);
        }
        if let Ok((n, _)) = sock.recv_from(&mut buf)
            && let Some(pkt) = buf.get(..n)
            && let Some(lease) = dhcp::parse_reply(pkt, xid, mac)
        {
            if lease.msg_type == DHCP_ACK {
                return Some(lease);
            }
            if lease.msg_type == DHCP_OFFER && offered.is_none() {
                offered = Some(lease);
            }
        }
    }
    offered
}

/// Running container process handle owned by PID 1.
pub(crate) struct SpawnedContainer {
    pub(crate) pid: c_int,
    pub(crate) stdout: File,
    pub(crate) stderr: File,
}

fn make_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as c_int; 2];
    // SAFETY: fds has space for two c_int file descriptors written by pipe2.
    let rc = unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) };
    check_rc(rc)?;
    // SAFETY: pipe2 succeeded and returned two freshly opened valid descriptors.
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: pipe2 succeeded and returned two freshly opened valid descriptors.
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((r, w))
}

fn make_dev(major: u64, minor: u64) -> u64 {
    ((major & 0xffff_f000) << 32)
        | ((major & 0x0fff) << 8)
        | ((minor & 0xffff_ff00) << 12)
        | (minor & 0xff)
}

fn device_numbers(name: &str) -> Option<(u64, u64)> {
    match name {
        "null" => Some((1, 3)),
        "zero" => Some((1, 5)),
        "full" => Some((1, 7)),
        "random" => Some((1, 8)),
        "urandom" => Some((1, 9)),
        "tty" => Some((5, 0)),
        _ => None,
    }
}

fn capability_number(name: &str) -> Option<u32> {
    match name {
        "CHOWN" => Some(0),
        "DAC_OVERRIDE" => Some(1),
        "FOWNER" => Some(3),
        "FSETID" => Some(4),
        "KILL" => Some(5),
        "SETGID" => Some(6),
        "SETUID" => Some(7),
        "SETPCAP" => Some(8),
        "NET_BIND_SERVICE" => Some(10),
        "SYS_CHROOT" => Some(18),
        "SETFCAP" => Some(31),
        _ => None,
    }
}

/// Prepares the overlayfs root, minimal `/dev` (R8: zero serial/block devices),
/// volume/secret binds, namespaces (`CLONE_NEWNS|PID|IPC|UTS`, shared netns),
/// `pivot_root`, masked/RO `/proc` and `/sys`, capability drop, `no_new_privs`,
/// uid/gid drop, and `execve` of the container command.
pub(crate) fn spawn_container(
    launch: &Launch,
    ids: &Ids,
    hostname: &str,
    resolv_conf: &str,
) -> io::Result<SpawnedContainer> {
    let upper = format!("/run/nl/upper/{}", launch.name);
    let work = format!("/run/nl/work/{}", launch.name);
    let _ = umount_lazy(&launch.root);
    let _ = fs::remove_dir_all(&upper);
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&launch.root)?;
    fs::create_dir_all(&upper)?;
    fs::create_dir_all(&work)?;

    let opts = format!("lowerdir={},upperdir={upper},workdir={work}", launch.image);
    mount_fs(
        Some("overlay"),
        &launch.root,
        Some("overlay"),
        0,
        Some(&opts),
    )?;

    if !resolv_conf.is_empty() {
        let etc = format!("{}/etc", launch.root);
        let _ = fs::create_dir_all(&etc);
        let _ = fs::write(format!("{etc}/resolv.conf"), resolv_conf);
    }

    // Ensure /tmp exists and is world-writable with sticky bit so non-root
    // containers (such as OpenBao running as 100:1000) can create temp files.
    let tmp_dir = format!("{}/tmp", launch.root);
    let _ = fs::create_dir_all(&tmp_dir);
    if let Ok(c_tmp) = cstr(&tmp_dir) {
        // SAFETY: c_tmp is a valid NUL-terminated path under the container overlay root.
        let _ = unsafe { chmod(c_tmp.as_ptr(), 0o1777) };
    }

    // Prepare bind targets inside the container root before forking.
    for bind in &launch.binds {
        let dst = format!("{}{}", launch.root, bind.to);
        let src_meta = fs::metadata(&bind.from)?;
        if src_meta.is_dir() {
            if !bind.read_only && (ids.uid != 0 || ids.gid != 0) {
                use std::os::unix::fs::MetadataExt as _;
                if src_meta.uid() == 0
                    && src_meta.gid() == 0
                    && let Ok(c_from) = cstr(&bind.from)
                {
                    // SAFETY: c_from is a valid NUL-terminated path to the volume data directory.
                    let _ = unsafe { chown(c_from.as_ptr(), ids.uid, ids.gid) };
                }
            }
            fs::create_dir_all(&dst)?;
        } else {
            if let Some(parent) = Path::new(&dst).parent() {
                fs::create_dir_all(parent)?;
            }
            let _ = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(&dst)?;
        }
        mount_fs(Some(&bind.from), &dst, None, MS_BIND, None)?;
        if bind.read_only {
            mount_fs(None, &dst, None, MS_BIND | MS_REMOUNT | MS_RDONLY, None)?;
        }
    }

    let (out_r, out_w) = make_pipe()?;
    let (err_r, err_w) = make_pipe()?;
    set_nonblocking(out_r.as_raw_fd())?;
    set_nonblocking(err_r.as_raw_fd())?;

    // Prepare CStrings before fork so the child performs zero heap allocations
    // after fork if possible.
    let mut env_vec = launch.env.clone();
    if !env_vec.iter().any(|e| e.starts_with("PATH=")) {
        env_vec
            .push("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned());
    }
    if !env_vec.iter().any(|e| e.starts_with("HOME=")) {
        env_vec.push(format!("HOME={}", ids.home));
    }
    let c_args: Vec<CString> = launch
        .args
        .iter()
        .map(|a| cstr(a))
        .collect::<io::Result<_>>()?;
    let c_envs: Vec<CString> = env_vec.iter().map(|e| cstr(e)).collect::<io::Result<_>>()?;
    let c_dir = cstr(&launch.dir)?;
    let c_root = cstr(&launch.root)?;
    let c_host = cstr(hostname)?;

    // SAFETY: fork creates a child process; child immediately isolates namespaces and execs.
    let pid = unsafe { fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        drop(out_r);
        drop(err_r);
        child_setup_and_exec(
            &launch.root,
            &c_root,
            &c_dir,
            &c_host,
            &c_args,
            &c_envs,
            ids,
            launch.no_new_privs,
            out_w.as_raw_fd(),
            err_w.as_raw_fd(),
        );
    }

    drop(out_w);
    drop(err_w);
    let stdout = File::from(out_r);
    let stderr = File::from(err_r);
    Ok(SpawnedContainer {
        pid,
        stdout,
        stderr,
    })
}

fn write_all_fd(fd: c_int, bytes: &[u8]) {
    // SAFETY: bytes points to bytes.len() valid readable bytes; best-effort diagnostic write.
    let _ = unsafe { write(fd, bytes.as_ptr().cast::<c_void>(), bytes.len()) };
}

fn fail_with_errno(step: &str, errno: Option<i32>, code: c_int) -> ! {
    use std::io::Write as _;
    let mut buf = [0u8; 160];
    let mut cursor = io::Cursor::new(buf.as_mut_slice());
    let _ = match errno {
        Some(e) => writeln!(
            cursor,
            "nl-runner: container setup failed at {step} (errno {e})"
        ),
        None => writeln!(cursor, "nl-runner: container setup failed at {step}"),
    };
    let n = usize::try_from(cursor.position())
        .unwrap_or(0)
        .min(buf.len());
    if let Some(msg) = buf.get(..n) {
        write_all_fd(2, msg);
    }
    // SAFETY: Exiting failed child immediately without running parent destructors.
    unsafe { _exit(code) }
}

#[allow(clippy::too_many_arguments)]
fn child_setup_and_exec(
    root_str: &str,
    c_root: &CString,
    c_dir: &CString,
    c_host: &CString,
    c_args: &[CString],
    c_envs: &[CString],
    ids: &Ids,
    no_new_privs: bool,
    out_fd: c_int,
    err_fd: c_int,
) -> ! {
    // SAFETY: dup2 redirects stdout (1) to container log pipe.
    if unsafe { dup2(out_fd, 1) } < 0 {
        fail_with_errno(
            "dup2(stdout)",
            io::Error::last_os_error().raw_os_error(),
            126,
        );
    }
    // SAFETY: dup2 redirects stderr (2) to container log pipe.
    if unsafe { dup2(err_fd, 2) } < 0 {
        fail_with_errno(
            "dup2(stderr)",
            io::Error::last_os_error().raw_os_error(),
            126,
        );
    }
    // SAFETY: unshare isolates mount, PID, IPC, and UTS namespaces (shared netns).
    if unsafe { unshare(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS) } != 0 {
        fail_with_errno("unshare", io::Error::last_os_error().raw_os_error(), 126);
    }
    // Double-fork so the container process becomes PID 1 inside its own PID namespace.
    // SAFETY: Second fork enters the new PID namespace created by unshare(CLONE_NEWPID).
    let inner = unsafe { fork() };
    if inner < 0 {
        fail_with_errno(
            "fork(pidns)",
            io::Error::last_os_error().raw_os_error(),
            126,
        );
    }
    if inner > 0 {
        // Wait for inner PID 1 and exit with its code.
        let mut status: c_int = 0;
        // SAFETY: waitpid waits on direct child inner.
        let _ = unsafe { waitpid(inner, &mut status as *mut c_int, 0) };
        let code = decode_exit_status(status);
        // SAFETY: Relay child exit status to runner PID 1.
        unsafe { _exit(code) }
    }

    // Make mounts private so container mounts never propagate back to host PID 1.
    let _ = mount_fs(None, "/", None, MS_REC | MS_PRIVATE, None);

    // Mount minimal /dev tmpfs inside container root with ONLY plan::DEVICES (R8).
    let dev_dir = format!("{root_str}/dev");
    let _ = fs::create_dir_all(&dev_dir);
    if let Err(err) = mount_fs(
        Some("tmpfs"),
        &dev_dir,
        Some("tmpfs"),
        MS_NOSUID | MS_NOEXEC,
        Some("mode=0755,size=64k"),
    ) {
        fail_with_errno("mount(/dev)", err.raw_os_error(), 126);
    }
    for dev in DEVICES {
        if let Some((maj, min)) = device_numbers(dev) {
            let path = format!("{dev_dir}/{dev}");
            if let Ok(cp) = cstr(&path) {
                let num = make_dev(maj, min);
                // SAFETY: cp is a valid NUL-terminated path under container /dev.
                let _ = unsafe { mknod(cp.as_ptr(), S_IFCHR | 0o666, num) };
                // SAFETY: cp is a valid NUL-terminated path; ensure world rw on standard devices.
                let _ = unsafe { chmod(cp.as_ptr(), 0o666) };
            }
        }
    }
    let shm_dir = format!("{dev_dir}/shm");
    let _ = fs::create_dir_all(&shm_dir);
    let _ = mount_fs(
        Some("tmpfs"),
        &shm_dir,
        Some("tmpfs"),
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        Some("mode=1777,size=64m"),
    );

    // Switch root into the container's overlayfs mount.
    // On a block rootfs, pivot_root(2) detaches the old root cleanly. When
    // nl-runner boots from an initramfs (rootfs, rdinit=/init), Linux's
    // pivot_root(2) returns EINVAL because rootfs has no parent mount; fall
    // back to the standard switch_root/runc sequence: MS_MOVE onto "/"
    // followed by chroot(".") and chdir("/").
    let put_old = format!("{root_str}/.old_root");
    let _ = fs::create_dir_all(&put_old);
    // SAFETY: c_root is a valid NUL-terminated path.
    if unsafe { chdir(c_root.as_ptr()) } != 0 {
        fail_with_errno(
            "chdir(root)",
            io::Error::last_os_error().raw_os_error(),
            126,
        );
    }
    let Ok(c_dot) = cstr(".") else {
        fail_with_errno("cstr(.)", None, 126);
    };
    let Ok(c_old) = cstr(".old_root") else {
        fail_with_errno("cstr(.old_root)", None, 126);
    };
    let Ok(c_slash) = cstr("/") else {
        fail_with_errno("cstr(/)", None, 126);
    };
    // SAFETY: pivot_root syscall with two valid NUL-terminated directory paths.
    let pivot_rc = unsafe { syscall(SYS_PIVOT_ROOT, c_dot.as_ptr(), c_old.as_ptr()) };
    if pivot_rc == 0 {
        // SAFETY: chdir to new root "/".
        if unsafe { chdir(c_slash.as_ptr()) } != 0 {
            fail_with_errno("chdir(/)", io::Error::last_os_error().raw_os_error(), 126);
        }
        let _ = umount_lazy("/.old_root");
        let _ = fs::remove_dir("/.old_root");
    } else {
        let _ = fs::remove_dir(".old_root");
        if let Err(err) = mount_fs(Some("."), "/", None, MS_MOVE, None) {
            fail_with_errno("mount(MS_MOVE, /)", err.raw_os_error(), 126);
        }
        // SAFETY: c_dot is a valid NUL-terminated path (".").
        if unsafe { chroot(c_dot.as_ptr()) } != 0 {
            fail_with_errno("chroot(.)", io::Error::last_os_error().raw_os_error(), 126);
        }
        // SAFETY: chdir to new root "/".
        if unsafe { chdir(c_slash.as_ptr()) } != 0 {
            fail_with_errno("chdir(/)", io::Error::last_os_error().raw_os_error(), 126);
        }
    }

    // Mount private /proc and /sys inside the container.
    let _ = fs::create_dir_all("/proc");
    let _ = fs::create_dir_all("/sys");
    let _ = mount_fs(
        Some("proc"),
        "/proc",
        Some("proc"),
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        None,
    );
    let _ = mount_fs(
        Some("sysfs"),
        "/sys",
        Some("sysfs"),
        MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY,
        None,
    );

    // Mask sensitive kernel paths (plan::MASKED).
    for path in MASKED {
        if let Ok(meta) = fs::metadata(path) {
            if meta.is_dir() {
                let _ = mount_fs(
                    Some("tmpfs"),
                    path,
                    Some("tmpfs"),
                    MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                    Some("size=0"),
                );
            } else {
                let _ = mount_fs(Some("/dev/null"), path, None, MS_BIND, None);
            }
        }
    }

    // Remount sensitive paths read-only (plan::READ_ONLY).
    for path in READ_ONLY {
        if Path::new(path).exists() {
            let _ = mount_fs(Some(path), path, None, MS_BIND, None);
            let _ = mount_fs(None, path, None, MS_BIND | MS_REMOUNT | MS_RDONLY, None);
        }
    }

    // Set container UTS hostname.
    let host_bytes = c_host.as_bytes();
    // SAFETY: c_host points to host_bytes.len() valid bytes.
    let _ = unsafe { sethostname(c_host.as_ptr(), host_bytes.len()) };

    // Drop capabilities to plan::CAPABILITIES.
    drop_capabilities();

    if no_new_privs {
        // SAFETY: PR_SET_NO_NEW_PRIVS takes only integer arguments.
        let _ = unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    }

    // Drop supplementary groups, gid, and uid.
    let g_ptr = if ids.groups.is_empty() {
        ptr::null()
    } else {
        ids.groups.as_ptr()
    };
    // SAFETY: g_ptr is either null (when len == 0) or points to ids.groups.len() u32 gids.
    let _ = unsafe { setgroups(ids.groups.len(), g_ptr) };
    // SAFETY: setgid switches process group id.
    let _ = unsafe { setgid(ids.gid) };
    // SAFETY: setuid switches process user id.
    let _ = unsafe { setuid(ids.uid) };

    // SAFETY: c_dir is a valid NUL-terminated working directory path.
    let _ = unsafe { chdir(c_dir.as_ptr()) };

    // Resolve executable path (absolute or via standard PATH).
    let Some(first_arg) = c_args.first() else {
        fail_with_errno("empty argv", None, 126);
    };
    let prog = resolve_executable(first_arg);
    let mut argv: Vec<*const c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv.push(ptr::null());
    let mut envp: Vec<*const c_char> = c_envs.iter().map(|s| s.as_ptr()).collect();
    envp.push(ptr::null());

    // SAFETY: prog, argv, and envp are valid NUL-terminated C string arrays.
    let _ = unsafe { execve(prog.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    fail_with_errno("execve", io::Error::last_os_error().raw_os_error(), 127);
}

fn resolve_executable(cmd: &CString) -> CString {
    let raw = cmd.to_string_lossy();
    if raw.contains('/') {
        return cmd.clone();
    }
    for dir in [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ] {
        let candidate = PathBuf::from(dir).join(raw.as_ref());
        if candidate.is_file()
            && let Ok(c) = cpath(&candidate)
        {
            return c;
        }
    }
    cmd.clone()
}

fn drop_capabilities() {
    let mut allowed_mask: u32 = 0;
    for cap_name in CAPABILITIES {
        if let Some(bit) = capability_number(cap_name)
            && bit < 32
        {
            allowed_mask |= 1u32 << bit;
        }
    }
    let last_cap: u32 = fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(40)
        .min(63);
    for cap in 0..=last_cap {
        let keep = cap < 32 && (allowed_mask & (1u32 << cap)) != 0;
        if !keep {
            // SAFETY: PR_CAPBSET_DROP takes only integer arguments.
            let _ = unsafe { prctl(PR_CAPBSET_DROP, c_ulong::from(cap), 0, 0, 0) };
        }
    }
    let hdr = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [
        CapData {
            effective: allowed_mask,
            permitted: allowed_mask,
            inheritable: 0,
        },
        CapData::default(),
    ];
    // SAFETY: SYS_CAPSET reads a valid CapHeader and 2-element CapData array for version 3.
    let _ = unsafe { syscall(SYS_CAPSET, &raw const hdr, data.as_ptr()) };
}

fn decode_exit_status(status: c_int) -> i32 {
    if (status & 0x7f) == 0 {
        (status >> 8) & 0xff
    } else {
        128i32.saturating_add(status & 0x7f)
    }
}

/// Non-blocking wait for any exited child process (`waitpid(-1, ..., WNOHANG)`).
pub(crate) fn reap_any() -> Option<(c_int, i32)> {
    let mut status: c_int = 0;
    // SAFETY: waitpid with pid -1 and WNOHANG reaps any zombie child non-blockingly.
    let pid = unsafe { waitpid(-1, &mut status as *mut c_int, WNOHANG) };
    if pid > 0 {
        Some((pid, decode_exit_status(status)))
    } else {
        None
    }
}

/// Sends a POSIX signal to `pid`.
pub(crate) fn send_signal(pid: c_int, sig: c_int) -> io::Result<()> {
    // SAFETY: kill sends sig to an active child pid.
    let rc = unsafe { kill(pid, sig) };
    check_rc(rc)
}

/// Flushes filesystems and powers off the guest VM.
pub(crate) fn sync_and_poweroff() -> ! {
    // SAFETY: sync flushes kernel page cache to disks before poweroff.
    unsafe { sync() };
    // SAFETY: LINUX_REBOOT_CMD_POWER_OFF shuts down the VM cleanly.
    let _ = unsafe { reboot(LINUX_REBOOT_CMD_POWER_OFF) };
    // SAFETY: Fallback exit if not running with CAP_SYS_BOOT (e.g. non-PID1 test).
    unsafe { _exit(0) }
}
