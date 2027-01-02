#![allow(clippy::arithmetic_side_effects)]

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

use super::*;

const LENGTH: usize = 300_000;

/// A box in memory. It answers what is under way at once out of order, reads
/// and writes less than asked, and forgets unflushed writes when it restarts.
#[derive(Default)]
struct Box_ {
    disk: Vec<u8>,
    memory: Vec<u8>,
    run: u64,
    calls: u32,
    /// The next answers, each in place of the right one.
    instead: Vec<Vec<u8>>,
}

type Shared = Arc<Mutex<Box_>>;

fn one_call(stream: &mut std::net::TcpStream) -> Option<(u32, u32, u32, Vec<u8>)> {
    let mut mark = [0u8; 4];
    stream.read_exact(&mut mark).ok()?;
    let n = u32::from_be_bytes(mark) & 0x7fff_ffff;
    let mut call = vec![0u8; usize::try_from(n).unwrap()];
    stream.read_exact(&mut call).ok()?;
    let mut r = In(&call);
    let xid = r.u32().unwrap();
    assert_eq!((r.u32(), r.u32()), (Ok(0), Ok(2)));
    let (program, _version, procedure) = (r.u32().unwrap(), r.u32(), r.u32().unwrap());
    assert_eq!(r.u32(), Ok(1));
    r.opaque(400).unwrap();
    r.take(8).unwrap();
    Some((xid, program, procedure, r.0.to_vec()))
}

fn attrs(length: usize) -> Out {
    Out::default()
        .u32(1)
        .u32(1)
        .bytes(&[0; 16])
        .u64(length as u64)
        .bytes(&[0; 56])
}

fn answer(b: &mut Box_, program: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
    if let Some(i) = b.instead.pop() {
        return i;
    }
    b.calls += 1;
    let out = Out::default().u32(0);
    if program == MOUNT.0 {
        return out.opaque(b"root").u32(1).u32(1).0;
    }
    let mut r = In(args);
    let _file = r.opaque(64).unwrap();
    let less = |n: usize| {
        if b.calls.is_multiple_of(3) && n > 8 {
            n / 2
        } else {
            n
        }
    };
    match procedure {
        FSINFO => {
            out.u32(0)
                .u32(65_536)
                .u32(65_536)
                .u32(1)
                .u32(32_768)
                .bytes(&[0; 28])
                .0
        }
        LOOKUP => out.opaque(b"file").bytes(&attrs(LENGTH).0).u32(0).0,
        READ => {
            let at = usize::try_from(r.u64().unwrap()).unwrap();
            let n = less(usize::try_from(r.u32().unwrap()).unwrap());
            let data = &b.memory[at..at + n];
            out.bytes(&attrs(LENGTH).0)
                .u32(n as u32)
                .u32(0)
                .opaque(data)
                .0
        }
        WRITE => {
            let at = usize::try_from(r.u64().unwrap()).unwrap();
            let asked = usize::try_from(r.u32().unwrap()).unwrap();
            assert_eq!(r.u32(), Ok(UNSTABLE));
            let data = r.opaque(1 << 20).unwrap();
            assert_eq!(data.len(), asked);
            let n = less(asked);
            if b.calls.is_multiple_of(47) {
                b.memory = b.disk.clone();
                b.run += 1;
            }
            b.memory[at..at + n].copy_from_slice(&data[..n]);
            out.u32(0).u32(0).u32(n as u32).u32(UNSTABLE).u64(b.run).0
        }
        COMMIT => {
            if b.calls.is_multiple_of(5) {
                b.memory = b.disk.clone();
                b.run += 1;
            }
            b.disk = b.memory.clone();
            out.u32(0).u32(0).u64(b.run).0
        }
        n => panic!("call {n}"),
    }
}

fn serve(shared: &Shared) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let shared = shared.clone();
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let mut waiting: Vec<Vec<u8>> = Vec::new();
                while let Some((xid, program, procedure, args)) = one_call(&mut stream) {
                    let result = answer(&mut shared.lock().unwrap(), program, procedure, &args);
                    let body = Out::default().u32(xid).u32(1).u32(0).u32(0).u32(0).u32(0);
                    let body = body.bytes(&result).0;
                    // In two fragments.
                    let (a, b) = body.split_at(10);
                    let whole = Out::default().u32(10).bytes(a);
                    let whole = whole.u32((b.len() as u32) | 1 << 31).bytes(b).0;
                    waiting.push(whole);
                    // More that was sent already is answered first.
                    let mut more = [0u8; 1];
                    std::thread::sleep(std::time::Duration::from_micros(300));
                    stream.set_nonblocking(true).unwrap();
                    let next = stream.peek(&mut more).is_ok_and(|n| n > 0);
                    stream.set_nonblocking(false).unwrap();
                    while !next && let Some(w) = waiting.pop() {
                        stream.write_all(&w).unwrap();
                    }
                }
            });
        }
    });
    at
}

fn a_box() -> (Shared, SocketAddr) {
    let shared = Arc::new(Mutex::new(Box_ {
        disk: vec![0; LENGTH],
        memory: vec![0; LENGTH],
        ..Box_::default()
    }));
    let at = serve(&shared);
    (shared, at)
}

struct To(SocketAddr);
impl crate::held::Connect for To {
    type Remote = File;
    fn connect(&mut self) -> Result<File, Fail> {
        Share::open_at(self.0, self.0, "/vms", User::default())?.volume("v", LENGTH as u64)
    }
}

/// Reads and writes that are cut short, answered out of order and forgotten
/// come out right.
#[test]
fn a_box_that_forgets_and_answers_as_it_likes() {
    use nl_storage_replicated::nbd::Disk as _;
    let (shared, at) = a_box();
    let mut disk = crate::held::Held::open(To(at), LENGTH as u64).unwrap();
    let mut copy = vec![0u8; LENGTH];
    let mut n = 7u64;
    for step in 0..120u64 {
        n = n
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let length = 1 + usize::try_from((n >> 33) % 200_000).unwrap();
        let offset = usize::try_from((n >> 20) % (LENGTH - length) as u64).unwrap();
        if step % 5 == 4 {
            assert_eq!(disk.flush(), Ok(()));
            assert!(shared.lock().unwrap().disk == copy, "step {step}");
        } else if step % 5 == 3 {
            let mut data = vec![0u8; length];
            assert_eq!(disk.read(offset as u64, &mut data), Ok(()));
            assert!(data == copy[offset..offset + length], "step {step}");
        } else {
            let data: Vec<u8> = (0..length).map(|i| (i as u64 * step + 1) as u8).collect();
            assert_eq!(disk.write(offset as u64, &data), Ok(()));
            copy[offset..offset + length].copy_from_slice(&data);
        }
    }
    assert!(shared.lock().unwrap().run > 5);
}

#[test]
fn what_a_box_says_no_with() {
    let (shared, at) = a_box();
    let open = || Share::open_at(at, at, "/vms", User::default());
    let mut share = open().unwrap();
    let said = |status: u32, share: &mut Share| {
        shared.lock().unwrap().instead = vec![Out::default().u32(status).u32(0).0];
        share.find("x")
    };
    assert_eq!(said(NO_ENTRY, &mut share), Ok(None));
    assert_eq!(said(28, &mut share), Err(Fail::Full));
    assert!(matches!(said(13, &mut share), Err(Fail::Refused(_))));
    assert!(matches!(said(70, &mut share), Err(Fail::Away(_))));
    assert!(matches!(said(10_008, &mut share), Err(Fail::Away(_))));
    // No share, one with Kerberos alone, one that isn't ours to open.
    for (answer, says) in [
        (Out::default().u32(2), "no share"),
        (Out::default().u32(13), "isn't open"),
        (
            Out::default().u32(0).opaque(b"root").u32(1).u32(390_003),
            "Kerberos",
        ),
    ] {
        shared.lock().unwrap().instead = vec![answer.0];
        let no = open().unwrap_err().to_string();
        assert!(no.contains(says), "{no}");
    }
}

/// A box that is taken over: whatever it answers ends in a refusal.
#[test]
fn garbled_answers() {
    let (shared, at) = a_box();
    let good = |b: &mut Box_, procedure| {
        let args = Out::default().opaque(b"file").u64(0).u32(16).u32(0);
        answer(b, NFS.0, procedure, &args.opaque(&[1; 16]).0)
    };
    let mut to = [0u8; 16];
    for procedure in [READ, WRITE] {
        let whole = good(&mut shared.lock().unwrap(), procedure);
        for cut in 0..whole.len() {
            let part = whole.get(..cut).unwrap();
            assert!(has_read(part, &mut to).is_err() || procedure == READ);
            assert!(has_written(part, 16).is_err());
        }
        for at in 0..whole.len() {
            let mut bad = whole.clone();
            bad[at] ^= 0xff;
            let _ = (has_read(&bad, &mut to), has_written(&bad, 16));
        }
    }
    // More than was asked for, and a length that never ends.
    let long = Out::default().u32(0).u32(0).u32(99).u32(0).opaque(&[1; 99]);
    assert!(has_read(&long.0, &mut to).is_err());
    let endless = Out::default().u32(0).u32(0).u32(16).u32(0).u32(u32::MAX);
    assert!(has_read(&endless.0, &mut to).is_err());
    let mut share = Share::open_at(at, at, "/vms", User::default()).unwrap();
    shared.lock().unwrap().instead = vec![vec![0; 2]];
    assert!(share.find("x").is_err());
    // A record longer than any answer we ask for.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let liar = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.write_all(&[0xff; 64]).unwrap();
        let _ = s.read(&mut [0; 64]);
    });
    assert!(Share::open_at(liar, liar, "/vms", User::default()).is_err());
}

/// An in-memory multi-file NFSv3 server supporting LOOKUP/CREATE/READ/WRITE/COMMIT/REMOVE/RENAME
/// to verify monotonic `.epoch` sidecar fencing end-to-end.
#[test]
fn nfs_epoch_fencing_blocks_stale_writer() {
    use std::collections::BTreeMap;

    struct Nas {
        next_handle: u32,
        /// filename -> handle bytes
        names: BTreeMap<String, Vec<u8>>,
        /// handle bytes -> file contents
        files: BTreeMap<Vec<u8>, Vec<u8>>,
    }

    let mut nas = Nas {
        next_handle: 1,
        names: BTreeMap::new(),
        files: BTreeMap::new(),
    };
    nas.names.insert("vol.raw".to_owned(), b"h0".to_vec());
    nas.files.insert(b"h0".to_vec(), vec![0u8; 4096]);
    let state = Arc::new(Mutex::new(nas));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let srv_state = state.clone();
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let st = srv_state.clone();
            std::thread::spawn(move || {
                while let Some((xid, program, procedure, args)) = one_call(&mut stream) {
                    let mut n = st.lock().unwrap();
                    let out = Out::default().u32(0);
                    let result = if program == MOUNT.0 {
                        out.opaque(b"root").u32(1).u32(1).0
                    } else {
                        let mut r = In(&args);
                        let handle = r.opaque(64).unwrap().to_vec();
                        match procedure {
                            FSINFO => {
                                out.u32(0)
                                    .u32(65_536)
                                    .u32(65_536)
                                    .u32(1)
                                    .u32(32_768)
                                    .bytes(&[0; 28])
                                    .0
                            }
                            LOOKUP => {
                                let name = std::str::from_utf8(r.opaque(256).unwrap())
                                    .unwrap()
                                    .to_owned();
                                if let Some(h) = n.names.get(&name).cloned() {
                                    let len = n.files.get(&h).map_or(0, Vec::len);
                                    out.opaque(&h).bytes(&attrs(len).0).u32(0).0
                                } else {
                                    Out::default().u32(NO_ENTRY).u32(0).0
                                }
                            }
                            CREATE => {
                                let name = std::str::from_utf8(r.opaque(256).unwrap())
                                    .unwrap()
                                    .to_owned();
                                if n.names.contains_key(&name) {
                                    Out::default().u32(EXISTS).u32(0).u32(0).0
                                } else {
                                    n.next_handle += 1;
                                    let h = format!("h{}", n.next_handle).into_bytes();
                                    n.names.insert(name, h.clone());
                                    n.files.insert(h, Vec::new());
                                    out.u32(0).u32(0).u32(0).u32(0).0
                                }
                            }
                            REMOVE => {
                                let name = std::str::from_utf8(r.opaque(256).unwrap())
                                    .unwrap()
                                    .to_owned();
                                if n.names.remove(&name).is_some() {
                                    out.u32(0).u32(0).0
                                } else {
                                    Out::default().u32(NO_ENTRY).u32(0).u32(0).0
                                }
                            }
                            RENAME => {
                                let from = std::str::from_utf8(r.opaque(256).unwrap())
                                    .unwrap()
                                    .to_owned();
                                let _to_dir = r.opaque(64).unwrap();
                                let to = std::str::from_utf8(r.opaque(256).unwrap())
                                    .unwrap()
                                    .to_owned();
                                if let Some(h) = n.names.remove(&from) {
                                    n.names.insert(to, h);
                                    out.u32(0).u32(0).u32(0).u32(0).0
                                } else {
                                    Out::default().u32(NO_ENTRY).u32(0).u32(0).0
                                }
                            }
                            READ => {
                                let off = usize::try_from(r.u64().unwrap()).unwrap();
                                let len = usize::try_from(r.u32().unwrap()).unwrap();
                                let data = n.files.get(&handle).unwrap();
                                let slice = &data[off..off + len.min(data.len() - off)];
                                out.bytes(&attrs(data.len()).0)
                                    .u32(slice.len() as u32)
                                    .u32(1)
                                    .opaque(slice)
                                    .0
                            }
                            WRITE => {
                                let off = usize::try_from(r.u64().unwrap()).unwrap();
                                let asked = usize::try_from(r.u32().unwrap()).unwrap();
                                let stable = r.u32().unwrap();
                                let data = r.opaque(1 << 20).unwrap();
                                assert_eq!(data.len(), asked);
                                let f = n.files.get_mut(&handle).unwrap();
                                if f.len() < off + data.len() {
                                    f.resize(off + data.len(), 0);
                                }
                                f[off..off + data.len()].copy_from_slice(data);
                                out.u32(0)
                                    .u32(0)
                                    .u32(data.len() as u32)
                                    .u32(stable)
                                    .u64(1)
                                    .0
                            }
                            COMMIT => out.u32(0).u32(0).u64(1).0,
                            other => panic!("unexpected NFS procedure {other}"),
                        }
                    };
                    let body = Out::default()
                        .u32(xid)
                        .u32(1)
                        .u32(0)
                        .u32(0)
                        .u32(0)
                        .u32(0)
                        .bytes(&result)
                        .0;
                    let framed = Out::default()
                        .u32((body.len() as u32) | (1 << 31))
                        .bytes(&body)
                        .0;
                    if stream.write_all(&framed).is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Host A opens volume at epoch 1 and writes.
    let mut host_a = Share::open_at(at, at, "/vms", User::default())
        .unwrap()
        .open_fenced("vol.raw", 4096, 1)
        .unwrap();
    host_a.write(0, b"host-a-v1").unwrap();
    host_a.flush().unwrap();

    // Host B takes over at epoch 2.
    let mut host_b = Share::open_at(at, at, "/vms", User::default())
        .unwrap()
        .open_fenced("vol.raw", 4096, 2)
        .unwrap();
    host_b.write(0, b"host-b-v2").unwrap();
    host_b.flush().unwrap();

    // Host A's next flush is immediately fenced!
    assert!(matches!(host_a.flush(), Err(Fail::Fenced(_))));

    // Host A trying to reconnect at stale epoch 1 is also refused with Fail::Fenced!
    let stale = Share::open_at(at, at, "/vms", User::default())
        .unwrap()
        .open_fenced("vol.raw", 4096, 1);
    assert!(matches!(stale, Err(Fail::Fenced(_))));

    // Host B reconnecting at its own epoch 2 succeeds cleanly.
    let mut host_b_again = Share::open_at(at, at, "/vms", User::default())
        .unwrap()
        .open_fenced("vol.raw", 4096, 2)
        .unwrap();
    let mut buf = [0u8; 9];
    host_b_again.read(0, &mut buf).unwrap();
    assert_eq!(&buf, b"host-b-v2");
}

#[test]
fn export_path_validation() {
    for ok in [
        "/",
        "/vms",
        "/volume1/vms",
        "/export/prod_2026/a-b.c",
        "/a:/b",
    ] {
        assert!(validate_export_path(ok).is_ok(), "should accept {ok}");
    }
    for bad in [
        "",
        "vms",
        "volume1/vms",
        "/../etc",
        "/volume1/../secret",
        "/volume1/..",
        "/volume1/./vms",
        "/.",
        "//volume1/vms",
        "/volume1//vms",
        "/volume1/my vms",
        "/volume1/\tvms",
        "/volume1/\nvms",
        &format!("/{}", "a".repeat(MAX_EXPORT_PATH_LEN)),
    ] {
        assert!(validate_export_path(bad).is_err(), "should reject {bad:?}");
    }
}
