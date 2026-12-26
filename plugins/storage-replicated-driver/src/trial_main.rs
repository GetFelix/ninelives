//! `nl-replicated-trial`: the parts of two machines' storage-replicated on one
//! host, with a stand-in for the record, so a script can lose a machine, cut
//! the network between the copies or freeze the holder under load and check
//! what the guest was told (scripts/replicated_kill_test.py). The record's
//! rules are volume-copies' own (`Record::ask`); the copies, the keepers over
//! TLS, the disks offered to the VM driver and the catching up are the
//! service's. Only Felix is left out: the record is a process of its own here,
//! read by each machine every 20 ms.
//!
//! ```text
//! nl-replicated-trial record --socket S --volume V --length N --peer NAME=ADDR...
//! nl-replicated-trial start --record S --volume V --number N --machine NAME
//! nl-replicated-trial get --record S --volume V
//! nl-replicated-trial machine --name NAME --dir D --record S --listen ADDR --attach S
//! nl-replicated-trial load --attach S --volume V --start N --tag T --blocks B --log F [--inflight K]
//! nl-replicated-trial read --attach S --volume V --start N --blocks B --out F
//! ```
//!
//! Built only with the `trial` feature; no image carries it.

#![deny(unsafe_code)]
// A test harness, built only with `trial`: numbers it makes stay small, and
// what it reads comes from its own processes.
#![allow(
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::large_enum_variant,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, BufRead, BufReader, Read as _, Write};
use std::net::TcpListener;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use nl_storage_replicated::keeper::Caller;
use nl_storage_replicated::relay::negotiate_client;
use nl_storage_replicated::store::Store;
use nl_storage_replicated_driver::book::{Book, Read};
use nl_storage_replicated_driver::disks::{self, Disks, Reply, Request};
use nl_storage_replicated_driver::keeper;
use nl_storage_replicated_driver::plugin::Asks;
use nl_storage_replicated_driver::tls::TlsKeepers;
use nl_volume_copies::{Ask, Record, Start};
use serde::{Deserialize, Serialize};

const BLOCK: u64 = 4096;

fn flags(args: &[String]) -> Result<BTreeMap<String, Vec<String>>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let name = flag
            .strip_prefix("--")
            .ok_or_else(|| anyhow!("{flag}: not a flag"))?;
        let value = it.next().ok_or_else(|| anyhow!("{flag} needs a value"))?;
        out.entry(name.to_owned()).or_default().push(value.clone());
    }
    Ok(out)
}

fn one<'a>(f: &'a BTreeMap<String, Vec<String>>, name: &str) -> Result<&'a str> {
    f.get(name)
        .and_then(|v| v.first())
        .map(String::as_str)
        .ok_or_else(|| anyhow!("--{name} is needed"))
}

fn number<T: std::str::FromStr>(f: &BTreeMap<String, Vec<String>>, name: &str) -> Result<T> {
    one(f, name)?
        .parse()
        .map_err(|_| anyhow!("--{name} is a number"))
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_ansi(false)
        .init();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((command, rest)) = argv.split_first() else {
        eprintln!("usage: nl-replicated-trial record|start|machine|load|read ...");
        return ExitCode::from(2);
    };
    let done = flags(rest).and_then(|f| match command.as_str() {
        "record" => record(&f),
        "start" => start(&f),
        "get" => get(&f),
        "machine" => machine(&f),
        "load" => load(&f),
        "read" => read(&f),
        other => bail!("no command {other}"),
    });
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nl-replicated-trial {command}: {e:#}");
            ExitCode::FAILURE
        }
    }
}

// The record.

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ToRecord {
    Get(String),
    Ask {
        from: String,
        volume: String,
        ask: Ask,
    },
    Start {
        volume: String,
        start: Start,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum FromRecord {
    Read {
        record: Record,
        peers: BTreeMap<String, String>,
    },
    Done,
    Refused(String),
}

fn call(socket: &Path, line: &ToRecord) -> Result<FromRecord> {
    let conn = UnixStream::connect(socket).context("the record")?;
    conn.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut bytes = serde_json::to_vec(line)?;
    bytes.push(b'\n');
    (&conn).write_all(&bytes)?;
    let mut reply = String::new();
    BufReader::new(&conn).read_line(&mut reply)?;
    Ok(serde_json::from_str(&reply)?)
}

fn record(f: &BTreeMap<String, Vec<String>>) -> Result<()> {
    let volume = one(f, "volume")?.to_owned();
    let mut peers = BTreeMap::new();
    for p in f.get("peer").into_iter().flatten() {
        let (name, at) = p
            .split_once('=')
            .ok_or_else(|| anyhow!("--peer NAME=ADDR"))?;
        peers.insert(name.to_owned(), at.to_owned());
    }
    let state = Mutex::new(Record {
        length: number(f, "length")?,
        placed: peers.keys().cloned().collect::<BTreeSet<_>>(),
        ..Record::default()
    });
    let socket = PathBuf::from(one(f, "socket")?);
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    for conn in listener.incoming() {
        let conn = conn?;
        let mut line = String::new();
        if BufReader::new(&conn).read_line(&mut line).is_err() {
            continue;
        }
        let reply = match serde_json::from_str::<ToRecord>(&line) {
            Err(e) => FromRecord::Refused(format!("unreadable: {e}")),
            Ok(ToRecord::Get(v)) if v == volume => FromRecord::Read {
                record: state.lock().map_err(|_| anyhow!("poisoned"))?.clone(),
                peers: peers.clone(),
            },
            Ok(ToRecord::Get(_)) => FromRecord::Refused("unknown".to_owned()),
            Ok(ToRecord::Ask {
                from,
                volume: v,
                ask,
            }) if v == volume => {
                let mut r = state.lock().map_err(|_| anyhow!("poisoned"))?;
                match r.ask(&from, &ask) {
                    Ok(next) => {
                        eprintln!(
                            "record: {from} {ask:?} -> epoch {} holder {:?} current {:?}",
                            next.epoch, next.holder, next.current
                        );
                        *r = next;
                        FromRecord::Done
                    }
                    Err(why) => {
                        eprintln!("record: {from} {ask:?} refused {why:?}");
                        FromRecord::Refused(format!("{why:?}"))
                    }
                }
            }
            Ok(ToRecord::Start { volume: v, start }) if v == volume => {
                let mut r = state.lock().map_err(|_| anyhow!("poisoned"))?;
                if r.newest.as_ref().is_some_and(|n| n.number >= start.number) {
                    FromRecord::Refused("stale start".to_owned())
                } else {
                    eprintln!("record: newest start {} on {}", start.number, start.machine);
                    r.newest = Some(start);
                    r.generation += 1;
                    FromRecord::Done
                }
            }
            Ok(_) => FromRecord::Refused("unknown".to_owned()),
        };
        let mut out = serde_json::to_vec(&reply)?;
        out.push(b'\n');
        let _ = (&conn).write_all(&out);
    }
    Ok(())
}

fn start(f: &BTreeMap<String, Vec<String>>) -> Result<()> {
    let reply = call(
        Path::new(one(f, "record")?),
        &ToRecord::Start {
            volume: one(f, "volume")?.to_owned(),
            start: Start {
                number: number(f, "number")?,
                machine: one(f, "machine")?.to_owned(),
            },
        },
    )?;
    match reply {
        FromRecord::Done => Ok(()),
        FromRecord::Refused(why) => bail!("{why}"),
        FromRecord::Read { .. } => bail!("an answer out of turn"),
    }
}

/// Prints the record as JSON.
fn get(f: &BTreeMap<String, Vec<String>>) -> Result<()> {
    match call(
        Path::new(one(f, "record")?),
        &ToRecord::Get(one(f, "volume")?.to_owned()),
    )? {
        FromRecord::Read { record, .. } => {
            println!("{}", serde_json::to_string(&record)?);
            Ok(())
        }
        FromRecord::Refused(why) => bail!("{why}"),
        FromRecord::Done => bail!("an answer out of turn"),
    }
}

// A machine.

struct RecordAsks {
    socket: PathBuf,
    me: String,
    book: Arc<Book>,
}

impl RecordAsks {
    fn refresh(&self, volume: &str) -> Result<()> {
        if let FromRecord::Read { record, peers } =
            call(&self.socket, &ToRecord::Get(volume.to_owned()))?
        {
            self.book.read(volume, Some(Read { record, peers }));
        }
        Ok(())
    }
}

impl Asks for RecordAsks {
    async fn ask(&self, volume: &str, ask: &Ask, _epoch: u64) -> Result<()> {
        let _ = call(
            &self.socket,
            &ToRecord::Ask {
                from: self.me.clone(),
                volume: volume.to_owned(),
                ask: ask.clone(),
            },
        )?;
        self.refresh(volume)
    }
}

fn machine(f: &BTreeMap<String, Vec<String>>) -> Result<()> {
    let me = one(f, "name")?.to_owned();
    let dir = PathBuf::from(one(f, "dir")?);
    let socket = PathBuf::from(one(f, "record")?);
    let volume = one(f, "volume").unwrap_or("v").to_owned();
    let book = Arc::new(Book::default());
    let named = book.clone();
    let authorize =
        Box::new(move |v: &str, ticket, caller: &dyn Caller| named.authorize(v, ticket, caller));
    let store = Arc::new(Store::open(
        &dir.join("copies"),
        &BTreeMap::new(),
        authorize,
    )?);
    let asks = Arc::new(RecordAsks {
        socket: socket.clone(),
        me: me.clone(),
        book: book.clone(),
    });
    asks.refresh(&volume)?;
    // This machine's copy, made once, as the service makes what volume-copies places.
    if store.copy_id(&volume)?.is_none() {
        let length = book.get(&volume).map(|r| r.record.length).unwrap_or(0);
        let copy = store.make(&volume, length)?;
        call(
            &socket,
            &ToRecord::Ask {
                from: me.clone(),
                volume: volume.clone(),
                ask: Ask::Made { copy },
            },
        )?;
    }
    // The record, read again and again, as the host loop follows the view.
    let (reader, v) = (asks.clone(), volume.clone());
    std::thread::spawn(move || {
        loop {
            let _ = reader.refresh(&v);
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let listener = TcpListener::bind(one(f, "listen")?)?;
    let data = dir.join("data");
    let kept = store.clone();
    std::thread::spawn(move || keeper::serve(&listener, &data, kept));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mut d = Disks::new(
        me,
        (book, store),
        (
            asks,
            Arc::new(TlsKeepers {
                data: dir.join("data"),
            }),
        ),
        runtime.handle().clone(),
        dir.join("disks"),
    );
    d.within = Duration::from_secs(3);
    let disks = Arc::new(d);
    let attach = disks::listen(Path::new(one(f, "attach")?))?;
    let uid = std::fs::metadata(&dir)?.uid();
    eprintln!("machine up");
    disks::serve(&attach, uid, &disks)?;
    Ok(())
}

// The guest's side.

fn open_disk(f: &BTreeMap<String, Vec<String>>) -> Result<(UnixStream, u64)> {
    let attach = Path::new(one(f, "attach")?);
    let volume = one(f, "volume")?.to_owned();
    let request = Request::Open {
        volume: volume.clone(),
        start: number(f, "start")?,
        uid: std::fs::metadata("/proc/self")?.uid(),
    };
    let conn = UnixStream::connect(attach)?;
    let mut line = serde_json::to_vec(&request)?;
    line.push(b'\n');
    (&conn).write_all(&line)?;
    let mut reply = String::new();
    BufReader::new(&conn).read_line(&mut reply)?;
    match serde_json::from_str::<Reply>(&reply)? {
        Reply::Opened { socket, .. } => {
            let mut s = UnixStream::connect(socket)?;
            let (length, _) = negotiate_client(&mut s, &volume)?;
            Ok((s, length))
        }
        other => bail!("not opened: {}", serde_json::to_string(&other)?),
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn request(command: u16, handle: u64, offset: u64, length: u32) -> Vec<u8> {
    let mut r = 0x2560_9513u32.to_be_bytes().to_vec();
    r.extend_from_slice(&0u16.to_be_bytes());
    r.extend_from_slice(&command.to_be_bytes());
    r.extend_from_slice(&handle.to_be_bytes());
    r.extend_from_slice(&offset.to_be_bytes());
    r.extend_from_slice(&length.to_be_bytes());
    r
}

/// Where write `seq` goes: every block in turn, in a scattered order, so a
/// block's writes come in the order of their numbers.
fn block_of(seq: u64, blocks: u64) -> u64 {
    seq.wrapping_mul(2_654_435_761) % blocks
}

/// Writes numbered blocks until the disk refuses or the connection ends,
/// with up to `--inflight` unanswered, and logs each answered write as
/// `ack <block> <seq> <ms>` and each failed one as `err <block> <seq> <ms>`.
fn load(f: &BTreeMap<String, Vec<String>>) -> Result<()> {
    let (conn, length) = open_disk(f)?;
    let blocks: u64 = number(f, "blocks")?;
    if blocks * BLOCK > length {
        bail!("{blocks} blocks don't fit in {length} bytes");
    }
    let tag: u8 = number(f, "tag")?;
    let inflight: usize = f
        .get("inflight")
        .map_or(Ok(32), |_| number(f, "inflight"))?;
    let first: u64 = f.get("from").map_or(Ok(1), |_| number(f, "from"))?;
    let log = Arc::new(Mutex::new(io::LineWriter::new(std::fs::File::create(
        one(f, "log")?,
    )?)));
    let window = Arc::new((Mutex::new((VecDeque::<u64>::new(), false)), Condvar::new()));
    let mut reader = conn.try_clone()?;
    let (w, l) = (window.clone(), log.clone());
    let replies = std::thread::spawn(move || {
        let mut reply = [0u8; 16];
        loop {
            if reader.read_exact(&mut reply).is_err() {
                break;
            }
            let handle = u64::from_be_bytes(reply[8..].try_into().unwrap_or([0; 8]));
            let error = u32::from_be_bytes(reply[4..8].try_into().unwrap_or([0; 4]));
            let word = if error == 0 { "ack" } else { "err" };
            if let Ok(mut log) = l.lock() {
                let _ = writeln!(
                    log,
                    "{word} {} {handle} {}",
                    block_of(handle, blocks),
                    now_ms()
                );
            }
            let (lock, cv) = &*w;
            if let Ok(mut g) = lock.lock() {
                g.0.retain(|h| *h != handle);
                if error != 0 {
                    g.1 = true;
                }
                cv.notify_all();
            }
        }
        let (lock, cv) = &*w;
        if let Ok(mut g) = lock.lock() {
            g.1 = true;
        }
        cv.notify_all();
    });
    let mut writer = conn;
    let mut seq = first;
    loop {
        {
            let (lock, cv) = &*window;
            let mut g = lock.lock().map_err(|_| anyhow!("poisoned"))?;
            while g.0.len() >= inflight && !g.1 {
                g = cv.wait(g).map_err(|_| anyhow!("poisoned"))?;
            }
            if g.1 {
                break;
            }
            g.0.push_back(seq);
        }
        let value = (u64::from(tag) << 56) | seq;
        let mut r = request(1, seq, block_of(seq, blocks) * BLOCK, BLOCK as u32);
        for _ in 0..BLOCK / 8 {
            r.extend_from_slice(&value.to_le_bytes());
        }
        if writer.write_all(&r).is_err() {
            break;
        }
        seq += 1;
    }
    let _ = writer.shutdown(std::net::Shutdown::Both);
    let _ = replies.join();
    if let Ok(mut log) = log.lock() {
        let _ = writeln!(log, "end {seq} {}", now_ms());
    }
    Ok(())
}

/// Reads every block and writes `<block> <tag> <seq>` for each.
fn read(f: &BTreeMap<String, Vec<String>>) -> Result<()> {
    let (mut conn, _) = open_disk(f)?;
    let blocks: u64 = number(f, "blocks")?;
    let mut out = io::BufWriter::new(std::fs::File::create(one(f, "out")?)?);
    let started = Instant::now();
    for b in 0..blocks {
        conn.write_all(&request(0, b, b * BLOCK, BLOCK as u32))?;
        let mut reply = [0u8; 16];
        conn.read_exact(&mut reply)?;
        let error = u32::from_be_bytes(reply[4..8].try_into().unwrap_or([0; 4]));
        if error != 0 {
            bail!("block {b}: error {error}");
        }
        let mut data = vec![0u8; BLOCK as usize];
        conn.read_exact(&mut data)?;
        let value = u64::from_le_bytes(data[..8].try_into().unwrap_or([0; 8]));
        // A block is one write: every word the same.
        let whole = data.chunks(8).all(|c| c == &data[..8]);
        writeln!(
            out,
            "{b} {} {} {}",
            value >> 56,
            value & ((1 << 56) - 1),
            if whole { "whole" } else { "torn" }
        )?;
    }
    out.flush()?;
    eprintln!("read {blocks} blocks in {:?}", started.elapsed());
    let _ = conn.write_all(&request(2, 0, 0, 0));
    Ok(())
}
