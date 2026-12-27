//! bpf(2). Each command has a part of `union bpf_attr` (include/uapi/linux/
//! bpf.h) as a struct of its own here, cut after the last field that is used:
//! the kernel takes what isn't sent as zeros.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};

const MAP_CREATE: libc::c_long = 0;
const MAP_LOOKUP_ELEM: libc::c_long = 1;
const MAP_UPDATE_ELEM: libc::c_long = 2;
const MAP_DELETE_ELEM: libc::c_long = 3;
const MAP_GET_NEXT_KEY: libc::c_long = 4;
const PROG_LOAD: libc::c_long = 5;
const OBJ_PIN: libc::c_long = 6;
const OBJ_GET: libc::c_long = 7;
const PROG_ATTACH: libc::c_long = 8;
const PROG_TEST_RUN: libc::c_long = 10;

/// `BPF_PROG_TYPE_SCHED_CLS`.
const SCHED_CLS: u32 = 3;

/// Calls bpf(2) with `attr`, one of the structs here.
fn bpf<T>(command: libc::c_long, attr: &mut T) -> io::Result<i32> {
    // SAFETY: each caller gives the struct that its command reads, of plain
    // integers with no padding between them, and every address in it is of
    // memory that outlives the call and is as long as the command says.
    let got = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command,
            std::ptr::from_mut(attr),
            size_of::<T>(),
        )
    };
    match i32::try_from(got) {
        Ok(got) if got >= 0 => Ok(got),
        _ => Err(io::Error::last_os_error()),
    }
}

fn owned(fd: i32) -> OwnedFd {
    // SAFETY: the kernel just made it for this call, and nobody else has it.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn address<T: ?Sized>(of: &T) -> u64 {
    std::ptr::from_ref(of).cast::<u8>().addr() as u64
}

fn named(name: &str) -> [u8; 16] {
    let mut out = [0; 16];
    for (to, from) in out.iter_mut().zip(name.bytes().take(15)) {
        *to = from;
    }
    out
}

/// What a map is made as.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Shape {
    pub(crate) kind: u32,
    pub(crate) key: u32,
    pub(crate) value: u32,
    pub(crate) most: u32,
}

pub(crate) fn map_create(name: &str, shape: Shape) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct Attr {
        kind: u32,
        key: u32,
        value: u32,
        most: u32,
        flags: u32,
        inner: u32,
        node: u32,
        name: [u8; 16],
    }
    let mut attr = Attr {
        kind: shape.kind,
        key: shape.key,
        value: shape.value,
        most: shape.most,
        flags: 0,
        inner: 0,
        node: 0,
        name: named(name),
    };
    bpf(MAP_CREATE, &mut attr).map(owned)
}

#[repr(C)]
struct Elem {
    map: RawFd,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

fn elem(map: BorrowedFd<'_>, key: u64, value: u64) -> Elem {
    Elem {
        map: map.as_raw_fd(),
        pad: 0,
        key,
        value,
        flags: 0,
    }
}

/// Writes one element. The two have to be as long as the map was made for,
/// which the callers' types see to.
pub(crate) fn map_update<const K: usize, const V: usize>(
    map: BorrowedFd<'_>,
    key: &[u8; K],
    value: &[u8; V],
) -> io::Result<()> {
    let mut attr = elem(map, address(key), address(value));
    bpf(MAP_UPDATE_ELEM, &mut attr).map(drop)
}

/// Reads one element, if it is there.
pub(crate) fn map_lookup<const K: usize, const V: usize>(
    map: BorrowedFd<'_>,
    key: &[u8; K],
) -> io::Result<Option<[u8; V]>> {
    let mut value = [0u8; V];
    let to = std::ptr::from_mut(&mut value).expose_provenance() as u64;
    let mut attr = elem(map, address(key), to);
    match bpf(MAP_LOOKUP_ELEM, &mut attr) {
        Ok(_) => Ok(Some(value)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether it was there.
pub(crate) fn map_delete<const K: usize>(map: BorrowedFd<'_>, key: &[u8; K]) -> io::Result<bool> {
    let mut attr = elem(map, address(key), 0);
    match bpf(MAP_DELETE_ELEM, &mut attr) {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The key after `key`, or the first.
pub(crate) fn map_next<const K: usize>(
    map: BorrowedFd<'_>,
    key: Option<&[u8; K]>,
) -> io::Result<Option<[u8; K]>> {
    let mut next = [0u8; K];
    let to = std::ptr::from_mut(&mut next).expose_provenance() as u64;
    let mut attr = elem(map, key.map_or(0, address), to);
    match bpf(MAP_GET_NEXT_KEY, &mut attr) {
        Ok(_) => Ok(Some(next)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Loads a program for tcx. An error has the end of what the kernel's
/// verifier says, which names the instruction.
pub(crate) fn prog_load(name: &str, insns: &[u8], attach: u32) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct Attr {
        kind: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        flags: u32,
        name: [u8; 16],
        ifindex: u32,
        attach: u32,
    }
    let license: &CStr = c"MIT";
    let mut log = vec![0u8; 256 << 10];
    let mut attr = Attr {
        kind: SCHED_CLS,
        insn_cnt: u32::try_from(insns.len() / 8).unwrap_or(0),
        insns: address(insns),
        license: address(license),
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        flags: 0,
        name: named(name),
        ifindex: 0,
        attach,
    };
    match bpf(PROG_LOAD, &mut attr) {
        Ok(fd) => return Ok(owned(fd)),
        Err(e)
            if e.raw_os_error() != Some(libc::EINVAL) && e.raw_os_error() != Some(libc::EACCES) =>
        {
            return Err(e);
        }
        Err(_) => {}
    }
    // Again, to hear why.
    attr.log_level = 1;
    attr.log_size = u32::try_from(log.len()).unwrap_or(0);
    attr.log_buf = log.as_mut_ptr().expose_provenance() as u64;
    match bpf(PROG_LOAD, &mut attr) {
        Ok(fd) => Ok(owned(fd)),
        Err(e) => {
            let said = log.split(|b| *b == 0).next().unwrap_or_default();
            let from = said.len().saturating_sub(4096);
            let said = String::from_utf8_lossy(said.get(from..).unwrap_or_default()).into_owned();
            Err(io::Error::new(e.kind(), format!("{e}\n{said}")))
        }
    }
}

/// Attaches a program to an interface, for as long as the interface is there.
pub(crate) fn prog_attach(prog: BorrowedFd<'_>, ifindex: u32, attach: u32) -> io::Result<()> {
    #[repr(C)]
    struct Attr {
        ifindex: u32,
        prog: RawFd,
        attach: u32,
        flags: u32,
    }
    let mut attr = Attr {
        ifindex,
        prog: prog.as_raw_fd(),
        attach,
        flags: 0,
    };
    bpf(PROG_ATTACH, &mut attr).map(drop)
}

#[repr(C)]
struct Obj {
    path: u64,
    fd: u32,
    flags: u32,
}

/// Gives a map or a program a name in a bpf file system.
pub(crate) fn pin(fd: BorrowedFd<'_>, path: &CStr) -> io::Result<()> {
    let mut attr = Obj {
        path: address(path),
        fd: fd.as_raw_fd().cast_unsigned(),
        flags: 0,
    };
    bpf(OBJ_PIN, &mut attr).map(drop)
}

/// The map or the program with this name, a map to `read` alone or to write too.
pub(crate) fn get(path: &CStr, read: bool) -> io::Result<OwnedFd> {
    let mut attr = Obj {
        path: address(path),
        fd: 0,
        // BPF_F_RDONLY.
        flags: if read { 1 << 3 } else { 0 },
    };
    bpf(OBJ_GET, &mut attr).map(owned)
}

/// What the program says of `frame`, which comes in on, or goes out by, the
/// interface with this index: for tests.
pub(crate) fn test_run(prog: BorrowedFd<'_>, frame: &[u8], ifindex: u32) -> io::Result<u32> {
    #[repr(C)]
    struct Attr {
        prog: RawFd,
        retval: u32,
        size_in: u32,
        size_out: u32,
        data_in: u64,
        data_out: u64,
        repeat: u32,
        duration: u32,
        ctx_size_in: u32,
        ctx_size_out: u32,
        ctx_in: u64,
        ctx_out: u64,
    }
    // `struct __sk_buff` up to and with `ifindex`; all but it is zero.
    let mut ctx = [0u32; 11];
    if let Some(at) = ctx.last_mut() {
        *at = ifindex;
    }
    let mut attr = Attr {
        prog: prog.as_raw_fd(),
        retval: 0,
        size_in: u32::try_from(frame.len()).unwrap_or(0),
        size_out: 0,
        data_in: address(frame),
        data_out: 0,
        repeat: 1,
        duration: 0,
        ctx_size_in: 44,
        ctx_size_out: 0,
        ctx_in: address(&ctx),
        ctx_out: 0,
    };
    bpf(PROG_TEST_RUN, &mut attr)?;
    Ok(attr.retval)
}
