//! The proxy's service: [`crate::proxy::Proxy`] with its I/O. It reads the
//! `in` streams of the VMs the driver runs here, writes records and `out`
//! messages, asks the driver for consoles and moves bytes between each
//! console and its session, all through two traits, so the loop runs the
//! same over Felix and over the fakes its tests use.
//!
//! Order is the proxy's (C3): an open record is written and acknowledged
//! before the driver is asked; a close record is written, in the loop,
//! before `closed` goes out. Records and publishes run one at a time in the
//! loop; the open record's wait and the driver's answers run beside it and
//! come back as events, so one slow open holds no other session's bytes.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::proxy::{Action, Proxy};
use crate::session::{MAX_DATA, Out, Record, SessionId};
use crate::wire::Which;

/// How often the driver is asked which VMs run here.
pub const POLL: Duration = Duration::from_secs(5);

/// What reaches the loop.
#[derive(Debug)]
pub enum Event {
    /// An event on `vm`'s `in` stream, with the principal Felix stamped.
    Input {
        vm: String,
        publisher: Option<Vec<u8>>,
        bytes: Vec<u8>,
    },
    /// Bytes from a session's console.
    Output { session: SessionId, bytes: Vec<u8> },
    /// A session's console closed from the other side.
    Gone { session: SessionId },
    /// The open record was acknowledged, or not.
    Recorded { session: SessionId, ok: bool },
    /// The driver's answer for a session.
    Console {
        session: SessionId,
        console: Option<OwnedFd>,
    },
    /// The VMs the driver runs here now.
    Running(Vec<String>),
}

/// Felix, as the proxy uses it.
pub trait Bus: Send + Sync + 'static {
    /// Reads `vm`'s `in` stream from its tail on, sending an
    /// [`Event::Input`] for each event, until the task is aborted.
    fn watch(&self, vm: String, events: mpsc::Sender<Event>) -> JoinHandle<()>;
    /// Writes a record on `plg.vm.console.sessions` and waits for Felix's
    /// acknowledgement.
    fn record(&self, record: Record) -> impl Future<Output = Result<(), String>> + Send;
    /// Publishes on `vm`'s `out` stream.
    fn publish(&self, vm: String, message: Out) -> impl Future<Output = Result<(), String>> + Send;
}

/// The driver's console socket. Both calls block.
pub trait Consoles: Send + Sync + 'static {
    fn running(&self) -> Result<Vec<String>, String>;
    fn ask(&self, vm: &str, which: Which) -> Result<OwnedFd, String>;
}

/// The socket path's [`Consoles`].
pub struct Driver(pub std::path::PathBuf);

impl Consoles for Driver {
    fn running(&self) -> Result<Vec<String>, String> {
        crate::driver::running(&self.0).map_err(|e| e.to_string())
    }

    fn ask(&self, vm: &str, which: Which) -> Result<OwnedFd, String> {
        crate::driver::ask(&self.0, vm, which).map_err(|e| e.to_string())
    }
}

/// One open console: where its bytes go, and the task that reads it.
struct Open {
    writer: OwnedWriteHalf,
    reader: JoinHandle<()>,
}

/// The service's state beside the proxy's.
pub struct Service<B: Bus, C: Consoles> {
    bus: Arc<B>,
    consoles: Arc<C>,
    proxy: Proxy,
    events: mpsc::Sender<Event>,
    watched: BTreeMap<String, JoinHandle<()>>,
    open: BTreeMap<SessionId, Open>,
    clock: Box<dyn Fn() -> u64 + Send>,
}

impl<B: Bus, C: Consoles> Service<B, C> {
    /// A service for `machine`; `clock` is milliseconds since the epoch.
    pub fn new(
        bus: Arc<B>,
        consoles: Arc<C>,
        machine: &str,
        clock: Box<dyn Fn() -> u64 + Send>,
    ) -> (Self, mpsc::Receiver<Event>) {
        let (events, rx) = mpsc::channel(1024);
        (
            Self {
                bus,
                consoles,
                proxy: Proxy::new(machine),
                events,
                watched: BTreeMap::new(),
                open: BTreeMap::new(),
                clock,
            },
            rx,
        )
    }

    /// Writes the close records of sessions an earlier proxy on this
    /// machine left open (from [`crate::session::unclosed`]).
    pub async fn restart(&mut self, unclosed: &[SessionId]) {
        let now = (self.clock)();
        let actions = self.proxy.restart(unclosed, now);
        self.act(actions).await;
    }

    /// Runs until the events end: every event, a tick each second for idle
    /// sessions, and the driver's VMs every [`POLL`].
    pub async fn run(mut self, mut rx: mpsc::Receiver<Event>, poll: Duration) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut ask = tokio::time::interval(poll);
        loop {
            tokio::select! {
                event = rx.recv() => match event {
                    Some(event) => self.handle(event).await,
                    None => return,
                },
                _ = tick.tick() => {
                    let now = (self.clock)();
                    let actions = self.proxy.tick(now);
                    self.act(actions).await;
                }
                _ = ask.tick() => self.poll(),
            }
        }
    }

    /// Asks the driver for its VMs, beside the loop.
    fn poll(&self) {
        let consoles = Arc::clone(&self.consoles);
        let events = self.events.clone();
        tokio::spawn(async move {
            let running = tokio::task::spawn_blocking(move || consoles.running()).await;
            // A failed ask changes nothing: the VMs are read again next
            // time, and a driver that is down runs no VM to reach.
            if let Ok(Ok(vms)) = running {
                let _ = events.send(Event::Running(vms)).await;
            }
        });
    }

    /// One event.
    pub async fn handle(&mut self, event: Event) {
        let now = (self.clock)();
        let actions = match event {
            Event::Input {
                vm,
                publisher,
                bytes,
            } => {
                if !self.watched.contains_key(&vm) {
                    return;
                }
                self.proxy.input(&vm, publisher.as_deref(), &bytes, now)
            }
            Event::Output { session, bytes } => self.proxy.output(&session, bytes),
            Event::Gone { session } => self.proxy.console_closed(&session, now),
            Event::Recorded { session, ok: true } => self.proxy.recorded(&session),
            Event::Recorded { session, ok: false } => self.proxy.record_failed(&session, now),
            Event::Console { session, console } => {
                let actions = self.proxy.console(&session, console.is_some(), now);
                let opened = actions.iter().any(|a| {
                    matches!(
                        a,
                        Action::Publish {
                            message: Out::Opened { .. },
                            ..
                        }
                    )
                });
                match console {
                    // A session that ended while the driver was asked lets
                    // the descriptor go here, as the proxy's Drop says.
                    Some(fd) if opened => match self.keep(session, fd) {
                        Ok(()) => actions,
                        Err(_) => {
                            let mut all = actions;
                            all.extend(self.proxy.console_closed(&session, now));
                            all
                        }
                    },
                    _ => actions,
                }
            }
            Event::Running(vms) => {
                self.running(vms, now).await;
                return;
            }
        };
        self.act(actions).await;
    }

    async fn running(&mut self, vms: Vec<String>, now: u64) {
        let now_set: BTreeSet<String> = vms.into_iter().collect();
        let gone: Vec<String> = self
            .watched
            .keys()
            .filter(|vm| !now_set.contains(*vm))
            .cloned()
            .collect();
        for vm in gone {
            if let Some(task) = self.watched.remove(&vm) {
                task.abort();
            }
            let actions = self.proxy.vm_gone(&vm, now);
            self.act(actions).await;
        }
        for vm in now_set {
            if !self.watched.contains_key(&vm) {
                let task = self.bus.watch(vm.clone(), self.events.clone());
                self.watched.insert(vm, task);
            }
        }
    }

    /// Holds a session's console: a task reads it into events, and the
    /// loop writes to it.
    fn keep(&mut self, session: SessionId, fd: OwnedFd) -> std::io::Result<()> {
        let stream = std::os::unix::net::UnixStream::from(fd);
        stream.set_nonblocking(true)?;
        let (mut read, writer) = tokio::net::UnixStream::from_std(stream)?.into_split();
        let events = self.events.clone();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DATA];
            loop {
                match read.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = events.send(Event::Gone { session }).await;
                        return;
                    }
                    Ok(n) => {
                        let bytes = buf.get(..n).unwrap_or_default().to_vec();
                        if events.send(Event::Output { session, bytes }).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        self.open.insert(session, Open { writer, reader });
        Ok(())
    }

    /// Takes the proxy's actions in order.
    async fn act(&mut self, actions: Vec<Action>) {
        let mut queue: std::collections::VecDeque<Action> = actions.into();
        while let Some(action) = queue.pop_front() {
            match action {
                Action::Record(record @ Record::Open { .. }) => {
                    let session = *record.session();
                    let bus = Arc::clone(&self.bus);
                    let events = self.events.clone();
                    tokio::spawn(async move {
                        let ok = bus.record(record).await.is_ok();
                        let _ = events.send(Event::Recorded { session, ok }).await;
                    });
                }
                Action::Record(record) => {
                    // A close record that is not written is written by the
                    // next proxy's restart; `closed` goes out regardless,
                    // since the console is already gone.
                    let _ = self.bus.record(record).await;
                }
                Action::Ask { session, vm, which } => {
                    let consoles = Arc::clone(&self.consoles);
                    let events = self.events.clone();
                    tokio::spawn(async move {
                        let answer =
                            tokio::task::spawn_blocking(move || consoles.ask(&vm, which)).await;
                        let console = match answer {
                            Ok(Ok(fd)) => Some(fd),
                            _ => None,
                        };
                        let _ = events.send(Event::Console { session, console }).await;
                    });
                }
                Action::Write { session, bytes } => {
                    let failed = match self.open.get_mut(&session) {
                        Some(open) => open.writer.write_all(&bytes).await.is_err(),
                        None => false,
                    };
                    if failed {
                        let now = (self.clock)();
                        queue.extend(self.proxy.console_closed(&session, now));
                    }
                }
                Action::Drop { session } => {
                    if let Some(open) = self.open.remove(&session) {
                        open.reader.abort();
                        drop(open.writer);
                    }
                }
                Action::Publish { vm, message } => {
                    // `out` is in memory: a message lost is one the
                    // person's client times out on, as on a lost packet.
                    let _ = self.bus.publish(vm, message).await;
                }
            }
        }
    }

    /// Sessions open or opening, for tests and the service's status.
    pub fn sessions(&self) -> usize {
        self.proxy.len()
    }
}
