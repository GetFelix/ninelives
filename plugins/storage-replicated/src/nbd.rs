//! The NBD server QEMU's client attaches a volume through, on the volume's
//! Unix socket. NBD from QEMU is hostile input (T95): QEMU parses what the
//! guest sends and may be taken over by it. So this side is small and
//! bounded: fixed newstyle negotiation with `NBD_OPT_GO` (and the older
//! `NBD_OPT_EXPORT_NAME`), one export, simple replies, and the commands
//! read, write, write zeroes, flush and disconnect. Every length is checked
//! before anything is read into memory, and every request against the
//! export's length before it reaches the disk.

use std::io::{self, Read, Write};

/// The most bytes one request moves, offered to the client as its maximum
/// block size. A write longer than this is refused without being read.
pub const MAX_PAYLOAD: u32 = 4 << 20;
/// The longest option body taken during negotiation.
pub const MAX_OPTION: u32 = 4096;

const NBDMAGIC: u64 = 0x4e42_444d_4147_4943;
const IHAVEOPT: u64 = 0x4948_4156_454f_5054;
const OPT_REPLY_MAGIC: u64 = 0x0003_e889_0455_65a9;
const REQUEST_MAGIC: u32 = 0x2560_9513;
const SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;

const FLAG_FIXED_NEWSTYLE: u16 = 1;
const FLAG_NO_ZEROES: u16 = 2;
const CLIENT_FIXED_NEWSTYLE: u32 = 1;
const CLIENT_NO_ZEROES: u32 = 2;

const OPT_EXPORT_NAME: u32 = 1;
const OPT_ABORT: u32 = 2;
const OPT_GO: u32 = 7;

const REP_ACK: u32 = 1;
const REP_INFO: u32 = 3;
const REP_ERR_UNSUP: u32 = (1 << 31) | 1;
const REP_ERR_INVALID: u32 = (1 << 31) | 3;
const REP_ERR_UNKNOWN: u32 = (1 << 31) | 6;

const INFO_EXPORT: u16 = 0;
const INFO_BLOCK_SIZE: u16 = 3;

const TF_HAS_FLAGS: u16 = 1;
const TF_SEND_FLUSH: u16 = 4;
const TF_SEND_WRITE_ZEROES: u16 = 64;
/// What this server does: flush and write zeroes, nothing else.
pub const TRANSMISSION_FLAGS: u16 = TF_HAS_FLAGS | TF_SEND_FLUSH | TF_SEND_WRITE_ZEROES;

const CMD_READ: u16 = 0;
const CMD_WRITE: u16 = 1;
const CMD_DISC: u16 = 2;
const CMD_FLUSH: u16 = 3;
const CMD_WRITE_ZEROES: u16 = 6;
const CMD_FLAG_FUA: u16 = 1;
const CMD_FLAG_NO_HOLE: u16 = 2;

/// Error numbers sent to the client, as NBD defines them.
pub const EPERM: u32 = 1;
pub const EIO: u32 = 5;
pub const EINVAL: u32 = 22;
pub const ENOSPC: u32 = 28;
pub const EOVERFLOW: u32 = 75;
pub const ESHUTDOWN: u32 = 108;

/// The volume as the server sees it. Each call may block, as while the
/// holder waits for the record to drop a lost peer; an `Err` is the error
/// number the client gets.
pub trait Disk {
    fn length(&self) -> u64;
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), u32>;
    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), u32>;
    fn zero(&mut self, offset: u64, length: u64) -> Result<(), u32>;
    fn flush(&mut self) -> Result<(), u32>;
}

/// Why the connection ended.
#[derive(Debug)]
pub enum Ended {
    /// The client sent `NBD_CMD_DISC`, or `NBD_OPT_ABORT`.
    Disconnected,
    /// The client broke the protocol; nothing more is read from it.
    Protocol(&'static str),
    Io(io::Error),
}

impl From<io::Error> for Ended {
    fn from(e: io::Error) -> Ended {
        Ended::Io(e)
    }
}

fn u16_of(stream: &mut impl Read) -> io::Result<u16> {
    let mut b = [0u8; 2];
    stream.read_exact(&mut b)?;
    Ok(u16::from_be_bytes(b))
}

fn u32_of(stream: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    stream.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b))
}

fn u64_of(stream: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 8];
    stream.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}

fn option_reply(stream: &mut impl Write, option: u32, kind: u32, data: &[u8]) -> io::Result<()> {
    let mut out = OPT_REPLY_MAGIC.to_be_bytes().to_vec();
    out.extend_from_slice(&option.to_be_bytes());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(data);
    stream.write_all(&out)
}

fn info_export(length: u64) -> Vec<u8> {
    let mut d = INFO_EXPORT.to_be_bytes().to_vec();
    d.extend_from_slice(&length.to_be_bytes());
    d.extend_from_slice(&TRANSMISSION_FLAGS.to_be_bytes());
    d
}

fn info_block_size() -> Vec<u8> {
    let mut d = INFO_BLOCK_SIZE.to_be_bytes().to_vec();
    d.extend_from_slice(&1u32.to_be_bytes());
    d.extend_from_slice(&4096u32.to_be_bytes());
    d.extend_from_slice(&MAX_PAYLOAD.to_be_bytes());
    d
}

/// Whether a `NBD_OPT_GO` body is well formed and names `export`.
fn go_names(body: &[u8], export: &str) -> Result<bool, ()> {
    let len = body
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or(())?;
    let len = usize::try_from(len).map_err(|_| ())?;
    let name_end = 4usize.checked_add(len).ok_or(())?;
    let name = body.get(4..name_end).ok_or(())?;
    let n = body
        .get(name_end..name_end.checked_add(2).ok_or(())?)
        .and_then(|b| b.try_into().ok())
        .map(u16::from_be_bytes)
        .ok_or(())?;
    let infos = usize::from(n)
        .checked_mul(2)
        .and_then(|x| x.checked_add(name_end))
        .and_then(|x| x.checked_add(2));
    if infos != Some(body.len()) {
        return Err(());
    }
    Ok(name == export.as_bytes())
}

/// Runs the handshake for the one export this socket offers. `Ok(())` is
/// the start of transmission.
pub fn negotiate<S: Read + Write>(stream: &mut S, export: &str, length: u64) -> Result<(), Ended> {
    let mut hello = NBDMAGIC.to_be_bytes().to_vec();
    hello.extend_from_slice(&IHAVEOPT.to_be_bytes());
    hello.extend_from_slice(&(FLAG_FIXED_NEWSTYLE | FLAG_NO_ZEROES).to_be_bytes());
    stream.write_all(&hello)?;
    stream.flush()?;
    let client = u32_of(stream)?;
    if client & CLIENT_FIXED_NEWSTYLE == 0
        || client & !(CLIENT_FIXED_NEWSTYLE | CLIENT_NO_ZEROES) != 0
    {
        return Err(Ended::Protocol("client flags"));
    }
    loop {
        if u64_of(stream)? != IHAVEOPT {
            return Err(Ended::Protocol("option magic"));
        }
        let option = u32_of(stream)?;
        let len = u32_of(stream)?;
        if len > MAX_OPTION {
            return Err(Ended::Protocol("option too long"));
        }
        let mut body =
            vec![0u8; usize::try_from(len).map_err(|_| Ended::Protocol("option too long"))?];
        stream.read_exact(&mut body)?;
        match option {
            OPT_ABORT => {
                option_reply(stream, option, REP_ACK, &[])?;
                stream.flush()?;
                return Err(Ended::Disconnected);
            }
            OPT_GO => match go_names(&body, export) {
                Ok(true) => {
                    option_reply(stream, option, REP_INFO, &info_export(length))?;
                    option_reply(stream, option, REP_INFO, &info_block_size())?;
                    option_reply(stream, option, REP_ACK, &[])?;
                    stream.flush()?;
                    return Ok(());
                }
                Ok(false) => option_reply(stream, option, REP_ERR_UNKNOWN, &[])?,
                Err(()) => option_reply(stream, option, REP_ERR_INVALID, &[])?,
            },
            OPT_EXPORT_NAME => {
                // No error reply exists for this option: a wrong name closes.
                if body != export.as_bytes() {
                    return Err(Ended::Protocol("export name"));
                }
                let mut out = length.to_be_bytes().to_vec();
                out.extend_from_slice(&TRANSMISSION_FLAGS.to_be_bytes());
                if client & CLIENT_NO_ZEROES == 0 {
                    out.extend_from_slice(&[0u8; 124]);
                }
                stream.write_all(&out)?;
                stream.flush()?;
                return Ok(());
            }
            _ => option_reply(stream, option, REP_ERR_UNSUP, &[])?,
        }
        stream.flush()?;
    }
}

fn reply(stream: &mut impl Write, error: u32, handle: u64, data: &[u8]) -> io::Result<()> {
    let mut out = SIMPLE_REPLY_MAGIC.to_be_bytes().to_vec();
    out.extend_from_slice(&error.to_be_bytes());
    out.extend_from_slice(&handle.to_be_bytes());
    if error == 0 {
        out.extend_from_slice(data);
    }
    stream.write_all(&out)?;
    stream.flush()
}

/// Serves requests until the client disconnects or breaks the protocol.
/// Requests are taken one at a time, in order.
pub fn transmit<S: Read + Write>(stream: &mut S, disk: &mut impl Disk) -> Ended {
    match transmission(stream, disk) {
        Ok(ended) | Err(ended) => ended,
    }
}

fn transmission<S: Read + Write>(stream: &mut S, disk: &mut impl Disk) -> Result<Ended, Ended> {
    loop {
        if u32_of(stream)? != REQUEST_MAGIC {
            return Err(Ended::Protocol("request magic"));
        }
        let flags = u16_of(stream)?;
        let command = u16_of(stream)?;
        let handle = u64_of(stream)?;
        let offset = u64_of(stream)?;
        let length = u32_of(stream)?;
        let known = match command {
            CMD_WRITE => CMD_FLAG_FUA,
            CMD_WRITE_ZEROES => CMD_FLAG_FUA | CMD_FLAG_NO_HOLE,
            _ => 0,
        };
        if flags & !known != 0 {
            return Err(Ended::Protocol("command flags"));
        }
        let in_range = offset
            .checked_add(u64::from(length))
            .is_some_and(|end| end <= disk.length());
        match command {
            CMD_DISC => return Ok(Ended::Disconnected),
            CMD_READ => {
                if length > MAX_PAYLOAD {
                    // The reply would carry the data, so the stream can't
                    // be kept in step without sending it: close.
                    return Err(Ended::Protocol("read too long"));
                }
                let mut data = vec![
                    0u8;
                    usize::try_from(length)
                        .map_err(|_| Ended::Protocol("read too long"))?
                ];
                let error = if in_range {
                    disk.read(offset, &mut data).err().unwrap_or(0)
                } else {
                    EINVAL
                };
                reply(stream, error, handle, &data)?;
            }
            CMD_WRITE => {
                // The payload follows the request whatever is answered, so
                // one past the limit can't be skipped without reading it.
                if length > MAX_PAYLOAD {
                    return Err(Ended::Protocol("write too long"));
                }
                let mut data = vec![
                    0u8;
                    usize::try_from(length)
                        .map_err(|_| Ended::Protocol("write too long"))?
                ];
                stream.read_exact(&mut data)?;
                let mut error = if in_range {
                    disk.write(offset, &data).err().unwrap_or(0)
                } else {
                    ENOSPC
                };
                if error == 0 && flags & CMD_FLAG_FUA != 0 {
                    error = disk.flush().err().unwrap_or(0);
                }
                reply(stream, error, handle, &[])?;
            }
            CMD_WRITE_ZEROES => {
                let mut error = if in_range {
                    disk.zero(offset, u64::from(length)).err().unwrap_or(0)
                } else {
                    ENOSPC
                };
                if error == 0 && flags & CMD_FLAG_FUA != 0 {
                    error = disk.flush().err().unwrap_or(0);
                }
                reply(stream, error, handle, &[])?;
            }
            CMD_FLUSH => {
                let error = if offset == 0 && length == 0 {
                    disk.flush().err().unwrap_or(0)
                } else {
                    EINVAL
                };
                reply(stream, error, handle, &[])?;
            }
            _ => reply(stream, EINVAL, handle, &[])?,
        }
    }
}

#[cfg(test)]
mod tests;
