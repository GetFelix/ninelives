//! An NBD relay between a VM's QEMU and the service that offers its disk,
//! which carries the disk over a restart of that service. QEMU in its jail
//! (#345) makes no socket, so it can't connect again by itself: it gets a
//! connection whose other end this relay holds, in a process that isn't the
//! service. When the service's side is lost, the relay asks for a connection
//! again, negotiates the export again, and sends every request not yet
//! answered once more, in order. QEMU sees a request take longer.
//!
//! What makes that safe:
//!
//! - A reply reaches QEMU only whole: the relay reads all of it from the
//!   service first, so a service that dies part way through a reply leaves
//!   QEMU's stream as it was.
//! - The service answers in the order it was asked (it takes one request at
//!   a time, [`crate::nbd::transmit`]), so the requests not yet answered are
//!   always the last ones sent. Sending them again in order can't put an
//!   older write over a newer one that was answered.
//! - Sending a request again is safe for every command the service takes: a
//!   read, a write or a write of zeroes leaves the same bytes however often
//!   it is applied, and a flush more is only slower.
//! - The service writes both copies before it answers, at the epoch its
//!   open was accepted at; a restarted service opens again at a higher one.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};

use crate::nbd::{self, Ended, MAX_PAYLOAD};

const IHAVEOPT: u64 = 0x4948_4156_454f_5054;
const NBDMAGIC: u64 = 0x4e42_444d_4147_4943;
const REQUEST_MAGIC: u32 = 0x2560_9513;
const SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;
const OPT_EXPORT_NAME: u32 = 1;
const CLIENT_FIXED_NEWSTYLE: u32 = 1;
const CLIENT_NO_ZEROES: u32 = 2;
const CMD_READ: u16 = 0;
const CMD_WRITE: u16 = 1;
const CMD_DISC: u16 = 2;
/// The most requests QEMU may have waiting on the relay at once; QEMU's own
/// NBD client keeps 16 in flight.
pub const MAX_PENDING: usize = 64;

/// The client's side of the negotiation, with the service: fixed newstyle,
/// no zeroes, the export by name. Gives the export's length and flags.
pub fn negotiate_client<S: Read + Write>(stream: &mut S, export: &str) -> io::Result<(u64, u16)> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    let mut greeting = [0u8; 18];
    stream.read_exact(&mut greeting)?;
    if u64_at(&greeting, 0) != NBDMAGIC || u64_at(&greeting, 8) != IHAVEOPT {
        return Err(bad("not an NBD server"));
    }
    let name = export.as_bytes();
    let len = u32::try_from(name.len()).map_err(|_| bad("export name"))?;
    let mut out = (CLIENT_FIXED_NEWSTYLE | CLIENT_NO_ZEROES)
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(&IHAVEOPT.to_be_bytes());
    out.extend_from_slice(&OPT_EXPORT_NAME.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(name);
    stream.write_all(&out)?;
    let mut export = [0u8; 10];
    stream.read_exact(&mut export)?;
    let flags = u16::from_be_bytes([export[8], export[9]]);
    Ok((u64_at(&export, 0), flags))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    if let Some(s) = b.get(at..at.saturating_add(8)) {
        v.copy_from_slice(s);
    }
    u64::from_be_bytes(v)
}

/// One request as QEMU sent it, header and payload, and how many bytes its
/// reply carries.
struct Request {
    handle: u64,
    bytes: Vec<u8>,
    reply_data: usize,
}

struct Shared {
    /// Sent and not answered, in the order sent.
    pending: VecDeque<Request>,
    /// The service's side, to send on; `None` while it is being replaced.
    to_service: Option<UnixStream>,
    /// QEMU said it was done, or the relay gave up.
    over: bool,
}

/// Relays `qemu`'s connection to the service until QEMU disconnects or no
/// connection to the service can be had. `connect` gives a new connection to
/// the service's NBD socket each time it is called, asking the service to
/// open the volume again first where it must, or `None` when the volume is
/// over here (another start, or another holder); it may wait as long as it
/// takes. The export must keep `length`.
pub fn relay(
    mut qemu: UnixStream,
    export: &str,
    length: u64,
    mut connect: impl FnMut() -> Option<UnixStream>,
) -> Ended {
    if let Err(e) = nbd::negotiate(&mut qemu, export, length) {
        return e;
    }
    let Some(first) = service(&mut connect, export, length) else {
        return Ended::Disconnected;
    };
    let shared = Arc::new(Mutex::new(Shared {
        pending: VecDeque::new(),
        to_service: first.try_clone().ok(),
        over: false,
    }));
    let requests = match qemu.try_clone() {
        Ok(r) => r,
        Err(e) => return Ended::Io(e),
    };
    let sender = shared.clone();
    let taking = std::thread::spawn(move || {
        let ended = take_requests(requests, &sender);
        // However QEMU's side ended, the service's side ends with it, so
        // the replies' loop isn't left waiting.
        let mut s = lock(&sender);
        s.over = true;
        if let Some(to) = s.to_service.as_ref() {
            let _ = to.shutdown(std::net::Shutdown::Both);
        }
        ended
    });
    let ended = replies(&mut qemu, first, &shared, &mut || {
        service(&mut connect, export, length)
    });
    lock(&shared).over = true;
    // QEMU's side ends here, which ends the requests' thread too.
    let _ = qemu.shutdown(std::net::Shutdown::Both);
    let _ = taking.join();
    ended
}

fn lock(shared: &Mutex<Shared>) -> std::sync::MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A connection to the service, negotiated, for the same export at the same
/// length; tried until one holds or `connect` gives up.
fn service(
    connect: &mut impl FnMut() -> Option<UnixStream>,
    export: &str,
    length: u64,
) -> Option<UnixStream> {
    loop {
        let mut s = connect()?;
        match negotiate_client(&mut s, export) {
            Ok((len, _)) if len == length => return Some(s),
            Ok(_) => return None,
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(200)),
        }
    }
}

/// Reads QEMU's requests and sends each to the service, keeping it until it
/// is answered. A send that fails is left to the reconnect, which sends
/// every request still kept.
fn take_requests(mut qemu: UnixStream, shared: &Mutex<Shared>) -> Ended {
    loop {
        let mut header = [0u8; 28];
        if let Err(e) = qemu.read_exact(&mut header) {
            return Ended::Io(e);
        }
        let magic = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if magic != REQUEST_MAGIC {
            return Ended::Protocol("request magic");
        }
        let command = u16::from_be_bytes([header[6], header[7]]);
        let handle = u64_at(&header, 8);
        let length = u32::from_be_bytes([header[24], header[25], header[26], header[27]]);
        if (command == CMD_WRITE || command == CMD_READ) && length > MAX_PAYLOAD {
            return Ended::Protocol("request too long");
        }
        let mut bytes = header.to_vec();
        if command == CMD_WRITE {
            let start = bytes.len();
            bytes.resize(start.saturating_add(length as usize), 0);
            if let Err(e) = qemu.read_exact(bytes.get_mut(start..).unwrap_or_default()) {
                return Ended::Io(e);
            }
        }
        let reply_data = if command == CMD_READ {
            length as usize
        } else {
            0
        };
        let mut s = lock(shared);
        if s.over {
            return Ended::Disconnected;
        }
        if command == CMD_DISC {
            if let Some(to) = s.to_service.as_mut() {
                let _ = to.write_all(&bytes);
            }
            s.over = true;
            return Ended::Disconnected;
        }
        if s.pending.len() >= MAX_PENDING {
            return Ended::Protocol("too many requests waiting");
        }
        if let Some(to) = s.to_service.as_mut()
            && to.write_all(&bytes).is_err()
        {
            s.to_service = None;
        }
        s.pending.push_back(Request {
            handle,
            bytes,
            reply_data,
        });
    }
}

/// Reads the service's replies, each whole, and gives it to QEMU. When the
/// service's side is lost, connects again and sends every request still
/// waiting, in order.
fn replies(
    qemu: &mut UnixStream,
    mut from: UnixStream,
    shared: &Mutex<Shared>,
    again: &mut impl FnMut() -> Option<UnixStream>,
) -> Ended {
    loop {
        match reply(&mut from, shared) {
            Ok(Some(whole)) => {
                if let Err(e) = qemu.write_all(&whole) {
                    return Ended::Io(e);
                }
            }
            Ok(None) => return Ended::Disconnected,
            Err(_) => {
                if lock(shared).over {
                    return Ended::Disconnected;
                }
                lock(shared).to_service = None;
                let Some(fresh) = again() else {
                    return Ended::Disconnected;
                };
                let Ok(mut to) = fresh.try_clone() else {
                    continue;
                };
                let mut s = lock(shared);
                let sent = s.pending.iter().try_for_each(|r| to.write_all(&r.bytes));
                if sent.is_ok() {
                    s.to_service = Some(to);
                }
                drop(s);
                from = fresh;
            }
        }
    }
}

/// One whole reply from the service, for the request it answers (the
/// oldest waiting), or `None` once QEMU has said it is done.
fn reply(from: &mut UnixStream, shared: &Mutex<Shared>) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 16];
    from.read_exact(&mut header)?;
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    if u32::from_be_bytes([header[0], header[1], header[2], header[3]]) != SIMPLE_REPLY_MAGIC {
        return Err(bad("reply magic"));
    }
    let error = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let handle = u64_at(&header, 8);
    let data = {
        let s = lock(shared);
        if s.over && s.pending.is_empty() {
            return Ok(None);
        }
        let oldest = s
            .pending
            .front()
            .ok_or_else(|| bad("a reply nobody asked for"))?;
        if oldest.handle != handle {
            return Err(bad("a reply out of order"));
        }
        if error == 0 { oldest.reply_data } else { 0 }
    };
    let mut whole = header.to_vec();
    whole.resize(16usize.saturating_add(data), 0);
    from.read_exact(whole.get_mut(16..).unwrap_or_default())?;
    lock(shared).pending.pop_front();
    Ok(Some(whole))
}

#[cfg(test)]
mod tests;
