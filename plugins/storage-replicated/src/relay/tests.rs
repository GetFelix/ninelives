#![allow(
    clippy::type_complexity,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use super::*;
use crate::nbd::Disk;

const LEN: u64 = 1 << 20;

/// The service's disk: bytes in memory, and a connection that dies after a
/// given number of writes, the last one applied and never answered.
struct Dying {
    bytes: Arc<Mutex<Vec<u8>>>,
    writes: Arc<AtomicUsize>,
    die_at: usize,
    conn: UnixStream,
}

impl Disk for Dying {
    fn length(&self) -> u64 {
        LEN
    }
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), u32> {
        let b = self.bytes.lock().unwrap();
        data.copy_from_slice(&b[offset as usize..offset as usize + data.len()]);
        Ok(())
    }
    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), u32> {
        self.bytes.lock().unwrap()[offset as usize..offset as usize + data.len()]
            .copy_from_slice(data);
        if self.writes.fetch_add(1, Ordering::SeqCst) + 1 == self.die_at {
            let _ = self.conn.shutdown(std::net::Shutdown::Both);
        }
        Ok(())
    }
    fn zero(&mut self, offset: u64, length: u64) -> Result<(), u32> {
        self.bytes.lock().unwrap()[offset as usize..(offset + length) as usize].fill(0);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), u32> {
        Ok(())
    }
}

/// A service whose connections each die after `every` writes.
fn service(
    every: usize,
) -> (
    impl FnMut() -> Option<UnixStream>,
    Arc<Mutex<Vec<u8>>>,
    Arc<AtomicUsize>,
) {
    let bytes = Arc::new(Mutex::new(vec![0u8; LEN as usize]));
    let connects = Arc::new(AtomicUsize::new(0));
    let (b, c) = (bytes.clone(), connects.clone());
    let connect = move || {
        c.fetch_add(1, Ordering::SeqCst);
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let disk = Dying {
            bytes: b.clone(),
            writes: Arc::new(AtomicUsize::new(0)),
            die_at: every,
            conn: theirs.try_clone().unwrap(),
        };
        thread::spawn(move || {
            let mut disk = disk;
            if nbd::negotiate(&mut theirs, "v1", LEN).is_ok() {
                nbd::transmit(&mut theirs, &mut disk);
            }
        });
        Some(ours)
    };
    (connect, bytes, connects)
}

fn request(command: u16, handle: u64, offset: u64, length: u32) -> Vec<u8> {
    let mut r = REQUEST_MAGIC.to_be_bytes().to_vec();
    r.extend_from_slice(&0u16.to_be_bytes());
    r.extend_from_slice(&command.to_be_bytes());
    r.extend_from_slice(&handle.to_be_bytes());
    r.extend_from_slice(&offset.to_be_bytes());
    r.extend_from_slice(&length.to_be_bytes());
    r
}

/// QEMU's side: 64 writes of 4 KiB, eight at a time in flight, each
/// answered in order, then every block read back.
#[test]
fn every_answered_write_is_there_though_the_service_dies_again_and_again() {
    let (connect, bytes, connects) = service(5);
    let (mut qemu, relayed) = UnixStream::pair().unwrap();
    let relay = thread::spawn(move || super::relay(relayed, "v1", LEN, connect));
    let (len, _) = negotiate_client(&mut qemu, "v1").unwrap();
    assert_eq!(len, LEN);
    let block = |n: u64| vec![(n as u8).wrapping_add(1); 4096];
    for batch in 0..8u64 {
        for i in 0..8u64 {
            let n = batch * 8 + i;
            let mut w = request(CMD_WRITE, n, n * 4096, 4096);
            w.extend_from_slice(&block(n));
            qemu.write_all(&w).unwrap();
        }
        for i in 0..8u64 {
            let mut r = [0u8; 16];
            qemu.read_exact(&mut r).unwrap();
            assert_eq!(u64_at(&r, 8), batch * 8 + i, "in order");
            assert_eq!(&r[4..8], &[0, 0, 0, 0], "no error");
        }
    }
    for n in 0..64u64 {
        qemu.write_all(&request(CMD_READ, 1000 + n, n * 4096, 4096))
            .unwrap();
        let mut r = vec![0u8; 16 + 4096];
        qemu.read_exact(&mut r).unwrap();
        assert_eq!(u64_at(&r, 8), 1000 + n);
        assert_eq!(&r[16..], &block(n)[..]);
    }
    assert_eq!(&bytes.lock().unwrap()[..4096], &block(0)[..]);
    // Dying every 5 writes, 64 writes took at least 13 connections.
    assert!(connects.load(Ordering::SeqCst) >= 13);
    qemu.write_all(&request(CMD_DISC, 9999, 0, 0)).unwrap();
    assert!(matches!(relay.join().unwrap(), Ended::Disconnected));
}

/// Requests far larger than the sockets hold, reads and writes in flight
/// together, across lost connections: the service takes no request while it
/// writes a reply, so a relay that sent and read replies in turn would wait
/// on it for good.
#[test]
fn large_reads_and_writes_in_flight_together_are_all_answered() {
    let (connect, _, connects) = service(3);
    let (mut qemu, relayed) = UnixStream::pair().unwrap();
    let relay = thread::spawn(move || super::relay(relayed, "v1", LEN, connect));
    negotiate_client(&mut qemu, "v1").unwrap();
    let mut asks = qemu.try_clone().unwrap();
    let asking = thread::spawn(move || {
        for n in 0..48u64 {
            let whole = LEN as u32;
            if n % 2 == 0 {
                asks.write_all(&request(CMD_READ, n, 0, whole)).unwrap();
            } else {
                let mut w = request(CMD_WRITE, n, 0, whole);
                w.resize(28 + whole as usize, n as u8);
                asks.write_all(&w).unwrap();
            }
        }
    });
    let mut last = 0;
    for n in 0..48u64 {
        let mut r = [0u8; 16];
        qemu.read_exact(&mut r).unwrap();
        assert_eq!((u64_at(&r, 8), &r[4..8]), (n, &[0u8; 4][..]));
        if n % 2 == 0 {
            let mut data = vec![0u8; LEN as usize];
            qemu.read_exact(&mut data).unwrap();
            assert!(data.iter().all(|b| *b == last), "the last answered write");
        } else {
            last = n as u8;
        }
    }
    asking.join().unwrap();
    assert!(connects.load(Ordering::SeqCst) > 1);
    drop(qemu);
    relay.join().unwrap();
}

/// When no connection can be had any more (the volume is over here), the
/// relay lets QEMU's side go, and QEMU's NBD client then fails its requests.
#[test]
fn a_volume_that_is_over_ends_qemus_connection() {
    let (mut connect, _, connects) = service(2);
    let mut gave = 0;
    let once = move || {
        gave += 1;
        if gave > 1 { None } else { connect() }
    };
    let (mut qemu, relayed) = UnixStream::pair().unwrap();
    let relay = thread::spawn(move || super::relay(relayed, "v1", LEN, once));
    negotiate_client(&mut qemu, "v1").unwrap();
    for n in 0..3u64 {
        let mut w = request(CMD_WRITE, n, 0, 512);
        w.extend_from_slice(&[7u8; 512]);
        let _ = qemu.write_all(&w);
    }
    let mut r = [0u8; 16];
    // One answered, then the end.
    qemu.read_exact(&mut r).unwrap();
    assert!(qemu.read_exact(&mut r).is_err());
    relay.join().unwrap();
    assert_eq!(connects.load(Ordering::SeqCst), 1);
}

/// QEMU's side going without a word ends the relay, though the service's
/// side is quiet.
#[test]
fn qemu_gone_ends_the_relay() {
    let (connect, _, _) = service(1000);
    let (mut qemu, relayed) = UnixStream::pair().unwrap();
    let relay = thread::spawn(move || super::relay(relayed, "v1", LEN, connect));
    negotiate_client(&mut qemu, "v1").unwrap();
    drop(qemu);
    relay.join().unwrap();
}
