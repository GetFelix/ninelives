//! The disk as QEMU sees it: fixed-newstyle NBD on a Unix socket.

use std::io::{BufReader, Error, Read, Result, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex, mpsc};

use crate::disk::{Data, Disk};

const WORKERS: usize = 32;
const FLAGS: u16 = 1 | 4 | 8 | 32 | 64 | 256; // flags, flush, FUA, trim, zeroes, multi-conn

fn be<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

pub fn listen(d: Arc<Disk>, path: &str) {
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let d = d.clone();
            std::thread::spawn(move || serve(&d, c));
        }
    });
}

fn serve(d: &Arc<Disk>, c: UnixStream) -> Result<()> {
    let mut r = BufReader::with_capacity(256 << 10, c.try_clone()?);
    let mut w = c.try_clone()?;
    w.write_all(b"NBDMAGICIHAVEOPT\0\x03")?;
    let _: [u8; 4] = be(&mut r)?;
    loop {
        let _: [u8; 8] = be(&mut r)?;
        let opt = u32::from_be_bytes(be(&mut r)?);
        let mut body = vec![0; u32::from_be_bytes(be(&mut r)?).min(65536) as usize];
        r.read_exact(&mut body)?;
        let mut rep = |kind: u32, data: &[u8]| {
            let mut m = 0x3e889045565a9u64.to_be_bytes().to_vec();
            for x in [opt, kind, data.len() as u32] {
                m.extend(x.to_be_bytes());
            }
            m.extend(data);
            w.write_all(&m)
        };
        match opt {
            1 => {
                w.write_all(&d.vol.store.len.to_be_bytes())?;
                w.write_all(&FLAGS.to_be_bytes())?;
                break;
            }
            6 | 7 => {
                let mut i = 0u16.to_be_bytes().to_vec();
                i.extend(d.vol.store.len.to_be_bytes());
                i.extend(FLAGS.to_be_bytes());
                rep(3, &i)?;
                let mut i = 3u16.to_be_bytes().to_vec();
                for x in [4096u32, 65536, 32 << 20] {
                    i.extend(x.to_be_bytes());
                }
                rep(3, &i)?;
                rep(1, &[])?;
                if opt == 7 {
                    break;
                }
            }
            2 => return rep(1, &[]),
            _ => rep(0x8000_0001, &[])?,
        }
    }
    let (tx, rx) = mpsc::sync_channel::<(u16, u16, [u8; 8], u64, u32, Vec<u8>)>(WORKERS);
    let (rx, w) = (Arc::new(Mutex::new(rx)), Arc::new(Mutex::new(w)));
    for _ in 0..WORKERS {
        let (rx, w, d) = (rx.clone(), w.clone(), d.clone());
        std::thread::spawn(move || {
            loop {
                let Ok((flags, cmd, cookie, off, len, body)) = ({ rx.lock().unwrap().recv() })
                else {
                    return;
                };
                let mut out = 0x67446698u32.to_be_bytes().to_vec();
                let mut data = vec![];
                let res = match cmd {
                    0 => {
                        data.resize(len as usize, 0);
                        d.read(off, &mut data)
                    }
                    1 => d.write(off, Data::Bytes(&body)),
                    3 => d.flush(),
                    4 | 6 => d.write(off, Data::Zero(len as usize)),
                    _ => Err(Error::other("command")),
                };
                let res = if flags & 1 != 0 && matches!(cmd, 1 | 4 | 6) {
                    res.and_then(|()| d.flush())
                } else {
                    res
                };
                out.extend(if res.is_ok() { 0u32 } else { 5 }.to_be_bytes());
                out.extend(cookie);
                if res.is_ok() {
                    out.extend(data);
                }
                if w.lock().unwrap().write_all(&out).is_err() {
                    return;
                }
            }
        });
    }
    loop {
        let _: [u8; 4] = be(&mut r)?;
        let flags = u16::from_be_bytes(be(&mut r)?);
        let cmd = u16::from_be_bytes(be(&mut r)?);
        let cookie = be(&mut r)?;
        let off = u64::from_be_bytes(be(&mut r)?);
        let len = u32::from_be_bytes(be(&mut r)?);
        let mut body = vec![];
        if cmd == 1 {
            body.resize(len as usize, 0);
            r.read_exact(&mut body)?;
        }
        if cmd == 2 || tx.send((flags, cmd, cookie, off, len, body)).is_err() {
            return Ok(());
        }
    }
}
