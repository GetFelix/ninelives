//! The proxy's service: [`crate::proxy::Proxy`] with its I/O. It reads the
//! `in` streams of the VMs the driver runs here, writes records and `out`
//! messages, asks the driver for consoles and moves bytes between each
//! console and its session, all through two traits, so the loop runs the
//! same over Felix and over the fakes its tests use.
//!
//! Order is the proxy's (C3): an open record is written and acknowledged
//! before the driver is asked; a close record is written before `closed`
//! goes out.
//!
//! The loop itself waits for nobody: not for Felix, not for the driver and
//! not for a guest. What goes to Felix for a VM goes through that VM's own
//! task, in order; each console has a task that writes to it; the open
//! record's wait and the driver's answers come back as events. So a guest
//! that never reads its serial port, or one that prints without end, holds
//! back no other VM's sessions.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::proxy::{Action, Proxy};
use crate::session::{MAX_DATA, Out, Record, SessionId};
use crate::wire::Which;

/// How often the driver is asked which VMs run here.
pub const POLL: Duration = Duration::from_secs(5);

/// How many `data` messages wait for a guest to read them before its
/// session ends as failed: 4 MiB at most.
pub const UNWRITTEN: usize = 64;

/// How long a session the person closed may take to write what they sent
/// before.
const FLUSH: Duration = Duration::from_secs(1);

/// How many reads of one console wait for Felix before it is read again.
const UNPUBLISHED: usize = 4;

/// How many messages and records of one VM wait for Felix. Consoles' bytes
/// fill at most [`UNPUBLISHED`] for each of its sessions.
const OUTBOX: usize = 1024;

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
    /// Writes a record on the machine's `sessions` stream and waits for Felix's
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

/// One open console: where its bytes go, and the tasks that write and read
/// it.
struct Open {
    unwritten: mpsc::Sender<Vec<u8>>,
    writer: JoinHandle<()>,
    reader: JoinHandle<()>,
    /// The reads that may still go to Felix.
    unpublished: Arc<Semaphore>,
}

/// Something of a VM's for Felix.
struct Post {
    /// Written first: a session's close, before its `closed`.
    record: Option<Record>,
    message: Out,
    /// Given back once a console's bytes are published.
    unpublished: Option<Arc<Semaphore>>,
}

/// The service's state beside the proxy's.
pub struct Service<B: Bus, C: Consoles> {
    bus: Arc<B>,
    consoles: Arc<C>,
    proxy: Proxy,
    events: mpsc::Sender<Event>,
    watched: BTreeMap<String, JoinHandle<()>>,
    open: BTreeMap<SessionId, Open>,
    /// Each VM's task that takes its [`Post`]s to Felix.
    outboxes: BTreeMap<String, mpsc::Sender<Post>>,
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
                outboxes: BTreeMap::new(),
                clock,
            },
            rx,
        )
    }

    /// Writes the close records of sessions an earlier proxy on this
    /// machine left open (from [`crate::session::unclosed`]).
    pub async fn restart(&mut self, unclosed: &[SessionId]) {
        let now = (self.clock)();
        for action in self.proxy.restart(unclosed, now) {
            if let Action::Record(record) = action {
                let _ = self.bus.record(record).await;
            }
        }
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
                    self.act(actions);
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
            Event::Recorded { session, ok: true } => self.proxy.recorded(&session, now),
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
                self.running(vms, now);
                return;
            }
        };
        self.act(actions);
    }

    fn running(&mut self, vms: Vec<String>, now: u64) {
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
            self.act(actions);
            // Its task ends once it has sent what it holds.
            self.outboxes.remove(&vm);
        }
        for vm in now_set {
            if !self.watched.contains_key(&vm) {
                let task = self.bus.watch(vm.clone(), self.events.clone());
                self.watched.insert(vm, task);
            }
        }
    }

    /// Holds a session's console: one task reads it into events, and
    /// another writes what the loop hands it.
    fn keep(&mut self, session: SessionId, fd: OwnedFd) -> std::io::Result<()> {
        let stream = std::os::unix::net::UnixStream::from(fd);
        stream.set_nonblocking(true)?;
        let (mut read, mut write) = tokio::net::UnixStream::from_std(stream)?.into_split();
        let (unwritten, mut bytes) = mpsc::channel::<Vec<u8>>(UNWRITTEN);
        let events = self.events.clone();
        let writer = tokio::spawn(async move {
            while let Some(b) = bytes.recv().await {
                if write.write_all(&b).await.is_err() {
                    let _ = events.send(Event::Gone { session }).await;
                    return;
                }
            }
        });
        let unpublished = Arc::new(Semaphore::new(UNPUBLISHED));
        let permits = Arc::clone(&unpublished);
        let events = self.events.clone();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DATA];
            loop {
                // Given back when these bytes are published.
                match permits.acquire().await {
                    Ok(permit) => permit.forget(),
                    Err(_) => return,
                }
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
        self.open.insert(
            session,
            Open {
                unwritten,
                writer,
                reader,
                unpublished,
            },
        );
        Ok(())
    }

    /// Puts `post` in `vm`'s outbox. `out` is in memory, so a message that
    /// does not fit is lost, as on a lost packet; a record is written all
    /// the same.
    fn post(&mut self, vm: String, post: Post) {
        let bus = Arc::clone(&self.bus);
        let to = vm.clone();
        let left = !self.watched.contains_key(&vm);
        let outbox = self.outboxes.entry(vm.clone()).or_insert_with(|| {
            let (tx, mut rx) = mpsc::channel::<Post>(OUTBOX);
            tokio::spawn(async move {
                while let Some(post) = rx.recv().await {
                    if let Some(record) = post.record {
                        // One that is not written is written by the next
                        // proxy's restart; `closed` goes out regardless,
                        // since the console is already gone.
                        let _ = bus.record(record).await;
                    }
                    let _ = bus.publish(to.clone(), post.message).await;
                    if let Some(unpublished) = post.unpublished {
                        unpublished.add_permits(1);
                    }
                }
            });
            tx
        });
        let sent = outbox.try_send(post);
        if left {
            // A VM that is gone from here: its task ends with this one.
            self.outboxes.remove(&vm);
        }
        let Err(TrySendError::Full(post) | TrySendError::Closed(post)) = sent else {
            return;
        };
        if let Some(record) = post.record {
            let bus = Arc::clone(&self.bus);
            tokio::spawn(async move { bus.record(record).await });
        }
        if let Some(unpublished) = post.unpublished {
            unpublished.add_permits(1);
        }
    }

    /// Takes the proxy's actions in order.
    fn act(&mut self, actions: Vec<Action>) {
        let mut queue: std::collections::VecDeque<Action> = actions.into();
        // A session's close record, for its `closed` right after it.
        let mut closing: Option<Record> = None;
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
                Action::Record(record) => closing = Some(record),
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
                    // A writer that stopped says so itself, as `Gone`.
                    if let Some(open) = self.open.get(&session)
                        && let Err(TrySendError::Full(_)) = open.unwritten.try_send(bytes)
                    {
                        let now = (self.clock)();
                        queue.extend(self.proxy.stuck(&session, now));
                    }
                }
                Action::Drop { session, flush } => {
                    if let Some(open) = self.open.remove(&session) {
                        open.reader.abort();
                        if flush {
                            drop(open.unwritten);
                            let mut writer = open.writer;
                            tokio::spawn(async move {
                                if tokio::time::timeout(FLUSH, &mut writer).await.is_err() {
                                    writer.abort();
                                }
                            });
                        } else {
                            open.writer.abort();
                        }
                    }
                }
                Action::Publish { vm, message } => {
                    let unpublished = match &message {
                        Out::Data { session, .. } => self
                            .open
                            .get(session)
                            .map(|open| Arc::clone(&open.unpublished)),
                        _ => None,
                    };
                    let record = closing.take();
                    self.post(
                        vm,
                        Post {
                            record,
                            message,
                            unpublished,
                        },
                    );
                }
            }
        }
    }

    /// Sessions open or opening, for tests and the service's status.
    pub fn sessions(&self) -> usize {
        self.proxy.len()
    }
}
