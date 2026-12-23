//! A throwaway prototype of a replicated VM disk (decision 0022): one process
//! per machine serves each local VM's disk over NBD on a Unix socket, writes
//! it to a local file and to the peer's, and asks a record service (standing
//! in for the log and its controller) which copies count. It exists to test
//! the protocol. It has no TLS, no authentication and no input limits.

mod disk;
mod nbd;
mod peer;
mod record;
mod store;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What one machine's process knows.
pub struct Node {
    pub name: String,
    pub dir: PathBuf,
    pub record: SocketAddr,
    pub peers: HashMap<String, SocketAddr>,
    pub volatile: bool,
    pub timeout: Duration,
    pub ack_delay: Duration,
    /// New in every process, so a holder can tell a restart from a dropped connection.
    pub instance: u64,
    pub vols: Mutex<HashMap<String, Arc<peer::Vol>>>,
}

impl Node {
    pub fn vol(&self, name: &str) -> std::io::Result<Arc<peer::Vol>> {
        let mut vols = self.vols.lock().unwrap();
        if let Some(v) = vols.get(name) {
            return Ok(v.clone());
        }
        let v = Arc::new(peer::Vol::open(&self.dir, name, self.volatile)?);
        vols.insert(name.into(), v.clone());
        Ok(v)
    }
}

/// Leaves one rule out, to show the test notices.
pub fn broken(what: &str) -> bool {
    static B: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    B.get_or_init(|| std::env::var("RDISK_BREAK").unwrap_or_default()) == what
}

pub fn random() -> u64 {
    let mut b = [0u8; 8];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut b).unwrap();
    u64::from_le_bytes(b)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let opt = |k: &str| {
        args.iter()
            .position(|a| a == k)
            .map(|i| args[i + 1].clone())
    };
    let ms = |k: &str, d: u64| opt(k).map_or(d, |v| v.parse().unwrap());
    if args[1] == "record" {
        return record::serve(TcpListener::bind(opt("--listen").unwrap()).unwrap());
    }
    let node = Arc::new(Node {
        name: opt("--name").unwrap(),
        dir: opt("--dir").unwrap().into(),
        record: opt("--record").unwrap().parse().unwrap(),
        peers: args
            .iter()
            .filter_map(|a| a.strip_prefix("--peer="))
            .map(|p| p.split_once('=').unwrap())
            .map(|(n, a)| (n.into(), a.parse().unwrap()))
            .collect(),
        volatile: args.iter().any(|a| a == "--volatile"),
        timeout: Duration::from_millis(ms("--timeout-ms", 1500)),
        ack_delay: Duration::from_micros(ms("--ack-delay-us", 0)),
        instance: random(),
        vols: Mutex::default(),
    });
    let listener = TcpListener::bind(opt("--listen").unwrap()).unwrap();
    let n = node.clone();
    std::thread::spawn(move || peer::serve(&n, listener));

    let ctl = node.dir.join("ctl");
    let _ = std::fs::remove_file(&ctl);
    let ctl = UnixListener::bind(ctl).unwrap();
    let mut disks: HashMap<String, Arc<disk::Disk>> = HashMap::new();
    for c in ctl.incoming().flatten() {
        let mut line = String::new();
        let _ = BufReader::new(&c).read_line(&mut line);
        let w: Vec<&str> = line.split_whitespace().collect();
        let reply = match w[..] {
            ["standby", vol, peer, sock] => disk::Disk::standby(&node, vol, peer).map(|d| {
                nbd::listen(d.clone(), sock);
                disks.insert(vol.into(), d);
                "ok".into()
            }),
            ["promote", vol] => disks
                .get(vol)
                .ok_or("not open".into())
                .and_then(|d| d.open())
                .map(|e| format!("ok epoch={e}")),
            // Served only once it is open, so a holder nobody confirmed never answers a read.
            ["open", vol, peer, sock] => disk::Disk::standby(&node, vol, peer).and_then(|d| {
                let e = d.open()?;
                nbd::listen(d.clone(), sock);
                disks.insert(vol.into(), d);
                Ok(format!("ok epoch={e}"))
            }),
            ["stat", vol] => disks.get(vol).map(|d| d.stat()).ok_or("not open".into()),
            ["close", vol] => disks
                .get(vol)
                .ok_or("not open".into())
                .and_then(|d| d.close()),
            _ => Err("what?".into()),
        };
        let _ = writeln!(&c, "{}", reply.unwrap_or_else(|e| format!("no {e}")));
    }
}
