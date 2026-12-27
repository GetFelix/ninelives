//! The maps and the program in the kernel (vm-rules.md, "Who holds what").
//! Whoever loads them needs `CAP_BPF` and `CAP_NET_ADMIN`; whoever attaches
//! the program, `CAP_NET_ADMIN`; and whoever writes a port's entry, the map's
//! descriptor and nothing more.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use crate::program::{FLOW, Way, program};
use crate::rule::ENTRY;
use crate::sys;

/// `BPF_MAP_TYPE_HASH` and `BPF_MAP_TYPE_LRU_HASH`.
const HASH: u32 = 1;
const LRU_HASH: u32 = 9;

/// The most ports of a machine: each of its VMs' cards.
pub const MOST_PORTS: u32 = 4096;
/// How many things that guests began are remembered. Past that the kernel
/// forgets what wasn't used for the longest time.
pub const MOST_FLOWS: u32 = 131_072;

fn attach_type(way: Way) -> u32 {
    match way {
        // BPF_TCX_INGRESS, BPF_TCX_EGRESS.
        Way::FromGuest => 46,
        Way::ToGuest => 47,
    }
}

fn path(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

/// The ports' entries.
#[derive(Debug)]
pub struct Ports(OwnedFd);

impl Ports {
    /// The map that is pinned at `at`.
    pub fn open(at: &Path) -> io::Result<Self> {
        sys::get(&path(at)?, false).map(Self)
    }

    pub fn write(&self, port: u32, entry: &[u8; ENTRY]) -> io::Result<()> {
        sys::map_update(self.0.as_fd(), &port.to_ne_bytes(), entry)
    }

    pub fn read(&self, port: u32) -> io::Result<Option<[u8; ENTRY]>> {
        sys::map_lookup(self.0.as_fd(), &port.to_ne_bytes())
    }

    /// Whether there was one.
    pub fn remove(&self, port: u32) -> io::Result<bool> {
        sys::map_delete(self.0.as_fd(), &port.to_ne_bytes())
    }

    /// The ports that have an entry.
    pub fn all(&self) -> io::Result<Vec<u32>> {
        let mut all = Vec::new();
        let mut at = None;
        while let Some(next) = sys::map_next(self.0.as_fd(), at.as_ref())? {
            // One that is taken out meanwhile begins the walk again.
            if all.len() > MOST_PORTS as usize {
                break;
            }
            all.push(u32::from_ne_bytes(next));
            at = Some(next);
        }
        all.sort_unstable();
        all.dedup();
        Ok(all)
    }
}

/// The program, one way.
#[derive(Debug)]
pub struct Program {
    way: Way,
    fd: OwnedFd,
}

impl Program {
    /// The program that is pinned at `at`, for this way, which whoever may read
    /// it there may open.
    pub fn open(at: &Path, way: Way) -> io::Result<Self> {
        let fd = sys::get(&path(at)?, true)?;
        Ok(Self { way, fd })
    }

    /// Holds the interface `port` to its entry, one way, for as long as the
    /// interface is there.
    pub fn attach(&self, port: u32) -> io::Result<()> {
        sys::prog_attach(self.fd.as_fd(), port, attach_type(self.way))
    }

    /// Whether it passes `frame` at `port`, without sending it anywhere.
    pub fn passes(&self, frame: &[u8], port: u32) -> io::Result<bool> {
        match sys::test_run(self.fd.as_fd(), frame, port)? {
            0 => Ok(true),
            2 => Ok(false),
            other => Err(io::Error::other(format!("the program says {other}"))),
        }
    }
}

/// All of it, made and not yet anybody's.
#[derive(Debug)]
pub struct Loaded {
    pub ports: Ports,
    flows: OwnedFd,
    pub from_guest: Program,
    pub to_guest: Program,
}

impl Loaded {
    pub fn load() -> io::Result<Self> {
        let map = |name, kind, key, value, most| {
            let shape = sys::Shape {
                kind,
                key,
                value,
                most,
            };
            sys::map_create(name, shape)
        };
        let entry = u32::try_from(ENTRY).unwrap_or(0);
        let ports = map("nl_ports", HASH, 4, entry, MOST_PORTS)?;
        let flow = u32::try_from(FLOW).unwrap_or(0);
        let flows = map("nl_flows", LRU_HASH, flow, 8, MOST_FLOWS)?;
        let load = |name, way| {
            use std::os::fd::AsRawFd as _;
            let maps = [ports.as_raw_fd(), flows.as_raw_fd()];
            let insns = program(way, maps).ok_or_else(|| io::Error::other("no program"))?;
            let fd = sys::prog_load(name, &insns, attach_type(way))?;
            Ok::<_, io::Error>(Program { way, fd })
        };
        Ok(Self {
            from_guest: load("nl_from_guest", Way::FromGuest)?,
            to_guest: load("nl_to_guest", Way::ToGuest)?,
            ports: Ports(ports),
            flows,
        })
    }

    /// Gives each its name in `dir`, a bpf file system's directory:
    /// `ports`, `flows`, `from-guest` and `to-guest`.
    pub fn pin(&self, dir: &Path) -> io::Result<()> {
        for (name, fd) in [
            (PORTS, &self.ports.0),
            ("flows", &self.flows),
            (FROM_GUEST, &self.from_guest.fd),
            (TO_GUEST, &self.to_guest.fd),
        ] {
            sys::pin(fd.as_fd(), &path(&dir.join(name))?)?;
        }
        Ok(())
    }
}

/// The names that [`Loaded::pin`] gives.
pub const PORTS: &str = "ports";
pub const FROM_GUEST: &str = "from-guest";
pub const TO_GUEST: &str = "to-guest";
