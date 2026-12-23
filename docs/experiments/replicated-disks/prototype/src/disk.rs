//! The machine that runs the VM: one disk, written to both copies.
//!
//! The rule everything here serves: a write is answered only once every copy
//! the record may call current has it.

use std::collections::BTreeSet;
use std::io::{Error, Result};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::peer::{CHUNK, FLUSH, HASH, REGION, Session, Vol, WRITE, ZERO, hashes};
use crate::record::{No, ask};
use crate::store::Store;
use crate::{Node, broken};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    /// Offered to an incoming VM that has not taken over yet: reads see this
    /// copy, writes wait.
    Standby,
    /// Given up cleanly, for another machine to open.
    Closed,
    /// Both copies count; a write waits for both.
    Both,
    /// The peer failed and the record does not say so yet; writes wait.
    Hold,
    /// The record says this copy is the only current one.
    One,
    /// Another holder took over, or this disk was closed.
    Over,
}

struct St {
    mode: Mode,
    generation: u64,
    /// Whether the record may name the peer. True from before the add is sent.
    may_count: bool,
    sess: Option<Arc<Session>>,
    /// Regions the peer lacks, if `trusted`; else only the ones known so far.
    dirty: BTreeSet<u64>,
    /// Regions the peer has answered for but may still lose with its power.
    unflushed: BTreeSet<u64>,
    trusted: bool,
    held: Duration,
    copied: u64,
    compared: u64,
}

pub enum Data<'a> {
    Bytes(&'a [u8]),
    Zero(usize),
}

pub struct Disk {
    node: Arc<Node>,
    pub vol: Arc<Vol>,
    /// This disk's session at its own copy.
    own: AtomicU64,
    name: String,
    peer: String,
    epoch: AtomicU64,
    st: Mutex<St>,
    cv: Condvar,
    ranges: Mutex<Vec<(u64, u64)>>,
    freed: Condvar,
}

struct Range<'a>(&'a Disk, (u64, u64));
impl Drop for Range<'_> {
    fn drop(&mut self) {
        let mut r = self.0.ranges.lock().unwrap();
        let i = r.iter().position(|x| *x == self.1).unwrap();
        r.swap_remove(i);
        self.0.freed.notify_all();
    }
}

fn regions(off: u64, len: usize) -> std::ops::RangeInclusive<u64> {
    off / REGION as u64..=(off + len as u64 - 1) / REGION as u64
}

impl Disk {
    /// The disk on a machine that may take the VM later.
    pub fn standby(
        node: &Arc<Node>,
        name: &str,
        peer: &str,
    ) -> std::result::Result<Arc<Self>, String> {
        let vol = node.vol(name).map_err(|e| e.to_string())?;
        Ok(Arc::new(Self {
            node: node.clone(),
            vol,
            own: AtomicU64::new(0),
            name: name.into(),
            peer: peer.into(),
            epoch: AtomicU64::new(0),
            st: Mutex::new(St {
                mode: Mode::Standby,
                generation: 0,
                may_count: false,
                sess: None,
                dirty: BTreeSet::new(),
                unflushed: BTreeSet::new(),
                trusted: false,
                held: Duration::ZERO,
                copied: 0,
                compared: 0,
            }),
            cv: Condvar::new(),
            ranges: Mutex::default(),
            freed: Condvar::new(),
        }))
    }

    /// Takes the volume: the record first, then the fence, then anything else (0013).
    pub fn open(self: &Arc<Self>) -> std::result::Result<u64, String> {
        let r = ask(
            self.node.record,
            "open",
            &self.name,
            &self.node.name,
            0,
            0,
            "-",
        )
        .map_err(|e| match e {
            No::Fenced(s) => s,
            _ => "record unreachable".into(),
        })?;
        let own = self
            .vol
            .fence(r.epoch, None)
            .map_err(|e| format!("this copy has seen epoch {e}"))?;
        self.own.store(own, SeqCst);
        self.epoch.store(r.epoch, SeqCst);
        let both = r.current.contains(&self.peer);
        {
            let mut st = self.st.lock().unwrap();
            st.mode = if both { Mode::Hold } else { Mode::One };
            st.generation = r.generation;
            st.may_count = both;
            st.trusted = both || broken("compare");
        }
        if both {
            match self.connect() {
                Ok(s) => {
                    let mut st = self.st.lock().unwrap();
                    st.sess = Some(s);
                    st.mode = Mode::Both;
                }
                Err(_) => self.settle(),
            }
        }
        self.cv.notify_all();
        let bg = self.clone();
        std::thread::spawn(move || {
            while !bg.over() {
                std::thread::sleep(Duration::from_millis(100));
                let _ = bg.catch_up();
            }
        });
        Ok(r.epoch)
    }

    fn over(&self) -> bool {
        matches!(self.st.lock().unwrap().mode, Mode::Over | Mode::Closed)
    }

    fn connect(&self) -> Result<Arc<Session>> {
        Session::connect(
            self.node.peers[&self.peer],
            &self.name,
            self.epoch.load(SeqCst),
            self.node.timeout,
        )
    }

    /// Two writes to the same bytes must land in the same order on both
    /// copies, and a region being copied must not change under the copy.
    fn lock(&self, off: u64, len: usize) -> Range<'_> {
        let end = off + len as u64;
        let mut r = self.ranges.lock().unwrap();
        while !broken("overlap") && r.iter().any(|(a, b)| off < *b && *a < end) {
            r = self.freed.wait(r).unwrap();
        }
        r.push((off, end));
        Range(self, (off, end))
    }

    pub fn read(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        if self.over() {
            return Err(Error::other("fenced"));
        }
        self.vol.store.read(off, buf)
    }

    pub fn write(&self, off: u64, data: Data) -> Result<()> {
        let len = match data {
            Data::Bytes(b) => b.len(),
            Data::Zero(n) => n,
        };
        if len == 0 {
            return Ok(());
        }
        let _range = self.lock(off, len);
        let sess = {
            let mut st = self.st.lock().unwrap();
            while matches!(st.mode, Mode::Hold | Mode::Standby) {
                st = self.cv.wait(st).unwrap();
            }
            if matches!(st.mode, Mode::Over | Mode::Closed) {
                return Err(Error::other("fenced"));
            }
            // While catching up, a region still to be copied needs no send.
            let skip = regions(off, len).any(|r| st.dirty.contains(&r));
            let s = if skip { None } else { st.sess.clone() };
            if s.is_none() {
                st.dirty.extend(regions(off, len));
            }
            s
        };
        let pending = sess.as_ref().map(|s| match data {
            Data::Bytes(b) => s.call(WRITE, off, 0, b),
            Data::Zero(n) => s.call(ZERO, off, n as u32, &[]),
        });
        self.vol.local(self.own.load(SeqCst), |s| match data {
            Data::Bytes(b) => s.write(off, b),
            Data::Zero(n) => s.zero(off, n),
        })?;
        let (Some(sess), Some(p)) = (sess, pending) else {
            return self.settled();
        };
        let ok = p.wait().is_some();
        {
            let mut st = self.st.lock().unwrap();
            if ok && st.sess.as_ref().is_some_and(|s| Arc::ptr_eq(s, &sess)) {
                st.unflushed.extend(regions(off, len));
            } else {
                st.dirty.extend(regions(off, len));
            }
        }
        if !ok {
            self.lost(&sess);
        }
        self.settled()
    }

    pub fn flush(&self) -> Result<()> {
        let (sess, set) = {
            let mut st = self.st.lock().unwrap();
            while matches!(st.mode, Mode::Hold | Mode::Standby) {
                st = self.cv.wait(st).unwrap();
            }
            if st.mode == Mode::Closed {
                return Ok(()); // everything was flushed when it closed
            }
            match st.sess.clone() {
                Some(s) => (Some(s), std::mem::take(&mut st.unflushed)),
                None => (None, BTreeSet::new()),
            }
        };
        let p = sess.as_ref().map(|s| s.call(FLUSH, 0, 0, &[]));
        self.vol.local(self.own.load(SeqCst), Store::flush)?;
        if let (Some(s), Some(p)) = (sess, p)
            && p.wait().is_none()
        {
            self.st.lock().unwrap().dirty.extend(set);
            self.lost(&s);
        }
        self.settled()
    }

    /// Waits until the record's state is known, so an answer is never given
    /// while the record may still call a copy current that lacks the write.
    fn settled(&self) -> Result<()> {
        let mut st = self.st.lock().unwrap();
        while matches!(st.mode, Mode::Hold | Mode::Standby) {
            st = self.cv.wait(st).unwrap();
        }
        if st.mode == Mode::Over {
            Err(Error::other("fenced"))
        } else {
            Ok(())
        }
    }

    /// The peer's session failed. Once per session: everything it may lack is
    /// dirty again, and if the record may name it, writes stop until it does not.
    fn lost(&self, sess: &Arc<Session>) {
        let mut st = self.st.lock().unwrap();
        if !st.sess.as_ref().is_some_and(|s| Arc::ptr_eq(s, sess)) {
            return;
        }
        st.sess = None;
        let u = std::mem::take(&mut st.unflushed);
        if !broken("unflushed") {
            st.dirty.extend(u);
        }
        if !st.may_count {
            return;
        }
        // Going on at once, as QEMU's mirror job does, is the bug to avoid.
        st.mode = if broken("hold") {
            Mode::One
        } else {
            Mode::Hold
        };
        drop(st);
        self.settle();
    }

    /// Gets the peer out of the record, however long that takes.
    fn settle(&self) {
        let start = Instant::now();
        let mut g = self.st.lock().unwrap().generation;
        let end = loop {
            match ask(
                self.node.record,
                "drop",
                &self.name,
                &self.node.name,
                self.epoch.load(SeqCst),
                g,
                &self.peer,
            ) {
                Ok(r) => break Some(r.generation),
                Err(No::Stale(r))
                    if r.epoch == self.epoch.load(SeqCst) && r.holder == self.node.name =>
                {
                    g = r.generation
                }
                Err(No::Unreachable) => std::thread::sleep(Duration::from_millis(100)),
                Err(_) => break None,
            }
        };
        let mut st = self.st.lock().unwrap();
        if let Some(g) = end {
            st.generation = g;
            st.may_count = false;
            st.mode = Mode::One;
        } else {
            st.mode = Mode::Over;
        }
        st.held += start.elapsed();
        self.cv.notify_all();
    }

    /// With one copy current: find the peer, find what it lacks, send it, and
    /// ask for it to count again.
    fn catch_up(&self) -> Result<()> {
        {
            let st = self.st.lock().unwrap();
            if st.mode != Mode::One || st.sess.is_some() {
                return Ok(());
            }
        }
        let sess = self.connect()?;
        let trusted = {
            let mut st = self.st.lock().unwrap();
            st.sess = Some(sess.clone()); // writes to clean regions go to both from here
            st.trusted
        };
        let r = self.fill(&sess, trusted);
        if r.is_err() {
            sess.kill();
            self.lost(&sess);
        }
        r
    }

    fn fill(&self, sess: &Arc<Session>, trusted: bool) -> Result<()> {
        let gone = || Error::other("peer gone");
        if !trusted {
            let zeros = *blake3::hash(&[0; REGION]).as_bytes();
            let mut off = 0;
            while off < self.vol.store.len {
                let len = CHUNK.min((self.vol.store.len - off) as usize);
                let _r = self.lock(off, len);
                let theirs = sess.call(HASH, off, len as u32, &[]);
                let ours = hashes(&self.vol.store, off, len)?;
                let theirs = theirs.wait().ok_or_else(gone)?.body;
                let mut st = self.st.lock().unwrap();
                st.compared += if ours.is_empty() && theirs.is_empty() {
                    0
                } else {
                    len as u64
                };
                for (i, r) in regions(off, len).enumerate() {
                    // A hole on one side reads as zeros, so it matches written zeros.
                    if ours.get(i).unwrap_or(&zeros)[..]
                        != *theirs.get(i * 32..i * 32 + 32).unwrap_or(&zeros)
                    {
                        st.dirty.insert(r);
                    }
                }
                off += len as u64;
            }
            self.st.lock().unwrap().trusted = true;
        }
        let mut buf = vec![0; REGION];
        // The generation the add names is the one from the moment writes began
        // to wait for the peer. If the session is lost after that, the drop
        // moves the record on and the add is refused.
        let mut base = 0;
        loop {
            let Some(r) = ({
                let mut st = self.st.lock().unwrap();
                let r = st.dirty.first().copied();
                if r.is_none() {
                    // From here a write that cannot reach the peer holds,
                    // though the record does not count it yet.
                    if st.mode != Mode::One {
                        return Err(gone());
                    }
                    st.may_count = true;
                    st.mode = Mode::Both;
                    base = st.generation;
                }
                r
            }) else {
                break;
            };
            let off = r * REGION as u64;
            let n = REGION.min((self.vol.store.len - off) as usize);
            let _r = self.lock(off, n);
            self.vol.store.read(off, &mut buf[..n])?;
            sess.call(WRITE, off, 0, &buf[..n])
                .wait()
                .ok_or_else(gone)?;
            let mut st = self.st.lock().unwrap();
            if !st.sess.as_ref().is_some_and(|s| Arc::ptr_eq(s, sess)) {
                return Err(gone());
            }
            st.dirty.remove(&r);
            st.unflushed.insert(r);
            st.copied += n as u64;
        }
        self.flush()?;
        if broken("generation") {
            base = self.st.lock().unwrap().generation;
        }
        match ask(
            self.node.record,
            "add",
            &self.name,
            &self.node.name,
            self.epoch.load(SeqCst),
            base,
            &self.peer,
        ) {
            Ok(r) => {
                let mut st = self.st.lock().unwrap();
                st.generation = st.generation.max(r.generation);
                Ok(())
            }
            Err(_) => Err(Error::other("not added")),
        }
    }

    pub fn close(&self) -> std::result::Result<String, String> {
        self.flush().map_err(|e| e.to_string())?;
        let mut st = self.st.lock().unwrap();
        st.mode = Mode::Closed;
        let both = st.may_count;
        self.cv.notify_all();
        match ask(
            self.node.record,
            "close",
            &self.name,
            &self.node.name,
            self.epoch.load(SeqCst),
            st.generation,
            "-",
        ) {
            Ok(_) => Ok(format!("ok both={both}")),
            Err(_) => Err("record".into()),
        }
    }

    pub fn stat(&self) -> String {
        let st = self.st.lock().unwrap();
        let mode = if st.mode == Mode::One && st.sess.is_some() {
            "Catching".into()
        } else {
            format!("{:?}", st.mode)
        };
        format!(
            "ok mode={mode} dirty={} copied={} compared={} held_ms={} instance={}",
            st.dirty.len() * REGION,
            st.copied,
            st.compared,
            st.held.as_millis(),
            st.sess
                .as_ref()
                .map_or(0, |s| if s.alive() { s.instance } else { 0 })
        )
    }
}
