//! QMP, QEMU's control protocol, on the socket the driver keeps the other
//! end of (fd 0 of the child, [`crate::Fd::Control`]): the handshake, the
//! few commands the driver sends, and the replies and events it reads.
//!
//! Everything QEMU writes is untrusted: a guest that escaped into QEMU
//! writes what it likes here. Lines are bounded, parsed by serde_json, and
//! anything that is not a message this module knows is an error that ends
//! the session; the driver then treats the VM as it would a QEMU that
//! stopped answering. A reply is waited for [`REPLY_LIMIT`] at most, so one
//! VM's QEMU cannot hold up the driver by answering a byte at a time; the
//! stream needs a read and a write timeout of its own, no longer than that,
//! since nothing here can end a blocked read.

use std::io::{IoSlice, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd};

use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

/// Longest line read from QEMU. Its replies to the commands here and its
/// events are a few hundred bytes.
pub const MAX_LINE: usize = 64 * 1024;
/// Longest a command waits for its reply, and a handshake for its greeting.
pub const REPLY_LIMIT: Duration = Duration::from_secs(10);
/// Most events kept until [`Session::take_events`]. The guest causes some,
/// such as `RTC_CHANGE`, so take them after every command.
pub const MAX_EVENTS: usize = 256;

/// A command the driver sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Leaves capabilities negotiation; the first command of a session.
    Capabilities,
    /// The run state.
    QueryStatus,
    /// ACPI power button.
    SystemPowerdown,
    /// Stops the guest's vCPUs, then writes what QEMU still holds for its
    /// disks and flushes them. The reply comes after the flush, and nothing
    /// else is answered before it.
    Stop,
    /// The guest goes on after a [`Self::Stop`]. Does nothing to one that
    /// runs.
    Cont,
    /// QEMU exits at once.
    Quit,
    /// Keeps the descriptor sent with the command as [`SCREEN_FD`].
    GetScreenFd,
    /// Makes [`SCREEN_FD`] a client of the VNC server, with no password:
    /// the descriptor is the only way in (vm-console.md).
    AddScreenClient,
    /// Each block device's counters, for the VM's figures (figures.md).
    QueryBlockstats,
    /// Queries live migration progress and state (`query-migrate`).
    QueryMigrate,
    /// Cancels an active live migration (`migrate_cancel`).
    MigrateCancel,
    /// Enables `pause-before-switchover` so the storage epoch handover happens
    /// while guest vCPUs are briefly paused before the target resumes.
    MigratePauseBeforeSwitchover,
    /// Resumes migration past `pre-switchover` once the storage handover is done.
    MigrateContinuePreSwitchover,
}

/// A disk added to a running guest, at its place in the VM's spec: its node
/// names are the start's own (`disk<index>`), its fd set is
/// [`HOT_FDSETS`] plus that place, and its port is `hp<index>`
/// ([`crate::HOT_PORTS`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotDisk {
    pub index: usize,
    /// Its volume, kept in QEMU as the fd set's note: an attach that got part
    /// of the way may have left another volume's disk at this place.
    pub volume: String,
    pub serial: String,
    pub read_only: bool,
}

/// Where the fd sets of disks added while the guest runs start: above every
/// fd the start passes, whose numbers are its sets'.
pub const HOT_FDSETS: usize = 100;

/// The name the screen's descriptor goes by between `getfd` and
/// `add_client`, which takes it.
pub const SCREEN_FD: &str = "nl-screen";

/// The name a live-migration stream descriptor goes by between `getfd` and
/// `migrate` / `migrate-incoming` (`fd:nl-migrate`).
pub const MIGRATE_FD: &str = "nl-migrate";

impl Command {
    fn name(self) -> &'static str {
        match self {
            Self::Capabilities => "qmp_capabilities",
            Self::QueryStatus => "query-status",
            Self::SystemPowerdown => "system_powerdown",
            Self::Stop => "stop",
            Self::Cont => "cont",
            Self::Quit => "quit",
            Self::GetScreenFd => "getfd",
            Self::AddScreenClient => "add_client",
            Self::QueryBlockstats => "query-blockstats",
            Self::QueryMigrate => "query-migrate",
            Self::MigrateCancel => "migrate_cancel",
            Self::MigratePauseBeforeSwitchover => "migrate-set-capabilities",
            Self::MigrateContinuePreSwitchover => "migrate-continue",
        }
    }

    /// The command as one line, with its id.
    pub fn line(self, id: u64) -> String {
        let mut m = Map::new();
        m.insert("execute".to_owned(), Value::from(self.name()));
        m.insert("id".to_owned(), Value::from(id));
        let mut args = Map::new();
        match self {
            Self::GetScreenFd => {
                args.insert("fdname".to_owned(), Value::from(SCREEN_FD));
            }
            Self::AddScreenClient => {
                args.insert("protocol".to_owned(), Value::from("vnc"));
                args.insert("fdname".to_owned(), Value::from(SCREEN_FD));
                args.insert("skipauth".to_owned(), Value::from(true));
            }
            Self::MigratePauseBeforeSwitchover => {
                args.insert(
                    "capabilities".to_owned(),
                    serde_json::json!([{"capability": "pause-before-switchover", "state": true}]),
                );
            }
            Self::MigrateContinuePreSwitchover => {
                args.insert("state".to_owned(), Value::from("pre-switchover"));
            }
            Self::Capabilities
            | Self::QueryStatus
            | Self::QueryBlockstats
            | Self::QueryMigrate
            | Self::MigrateCancel
            | Self::SystemPowerdown
            | Self::Stop
            | Self::Cont
            | Self::Quit => {}
        }
        if !args.is_empty() {
            m.insert("arguments".to_owned(), Value::Object(args));
        }
        let mut s = Value::Object(m).to_string();
        s.push('\n');
        s
    }
}

/// One message from QEMU.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    /// The greeting, with QEMU's version as `major.minor.micro`.
    Greeting { version: String },
    /// A command's reply.
    Return { id: u64, value: Value },
    /// A command's error.
    Error {
        id: u64,
        class: String,
        desc: String,
    },
    /// An event, such as `SHUTDOWN`, with its data.
    Event { name: String, data: Value },
}

/// Why a session ended.
#[derive(Debug)]
pub enum QmpError {
    Io(std::io::Error),
    /// QEMU closed the socket.
    Closed,
    /// A line longer than [`MAX_LINE`], or more events than [`MAX_EVENTS`]
    /// not taken.
    TooMuch,
    /// No whole reply in [`REPLY_LIMIT`].
    Slow,
    /// A line that is not a message this module knows.
    Message(&'static str),
    /// The reply's id is not the command's.
    Id,
    /// The command was refused: QMP's error class and description.
    Refused {
        class: String,
        desc: String,
    },
}

impl std::fmt::Display for QmpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "QMP socket: {e}"),
            Self::Closed => f.write_str("QEMU closed QMP"),
            Self::TooMuch => f.write_str("QMP sent too much"),
            Self::Slow => f.write_str("QMP reply took too long"),
            Self::Message(why) => write!(f, "QMP message: {why}"),
            Self::Id => f.write_str("QMP reply for another command"),
            Self::Refused { class, desc } => write!(f, "QMP refused: {class}: {desc}"),
        }
    }
}

impl std::error::Error for QmpError {}

fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// One line from QEMU, without its line end, as a message.
pub fn parse(line: &[u8]) -> Result<Message, QmpError> {
    let v: Value = serde_json::from_slice(line).map_err(|_| QmpError::Message("not JSON"))?;
    let Value::Object(m) = v else {
        return Err(QmpError::Message("not an object"));
    };
    let id = || {
        m.get("id")
            .and_then(Value::as_u64)
            .ok_or(QmpError::Message("no id"))
    };
    if let Some(q) = m.get("QMP") {
        let v = q.get("version").and_then(|v| v.get("qemu"));
        let n = |k: &str| v.and_then(|v| v.get(k)).and_then(Value::as_u64);
        return match (n("major"), n("minor"), n("micro")) {
            (Some(a), Some(b), Some(c)) => Ok(Message::Greeting {
                version: format!("{a}.{b}.{c}"),
            }),
            _ => Err(QmpError::Message("greeting without a version")),
        };
    }
    if let Some(value) = m.get("return") {
        return Ok(Message::Return {
            id: id()?,
            value: value.clone(),
        });
    }
    if let Some(e) = m.get("error") {
        let text = |k: &str| e.get(k).and_then(Value::as_str).map(short);
        return match (text("class"), text("desc")) {
            (Some(class), Some(desc)) => Ok(Message::Error {
                id: id()?,
                class,
                desc,
            }),
            _ => Err(QmpError::Message("error without class and desc")),
        };
    }
    if let Some(name) = m.get("event").and_then(Value::as_str) {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
        {
            return Err(QmpError::Message("event name"));
        }
        return Ok(Message::Event {
            name: name.to_owned(),
            data: m.get("data").cloned().unwrap_or(Value::Null),
        });
    }
    Err(QmpError::Message("unknown message"))
}

/// QEMU's run state, as `query-status` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunState {
    Running,
    Paused,
    Shutdown,
    /// A disk's write failed with no room on the host (`werror=enospc`,
    /// virtio-blk's default): QEMU stopped the guest and keeps the request.
    /// `cont` tries it again, and stops the guest again if there is still
    /// no room.
    IoError,
    /// The guest crashed (with a pvpanic device) or QEMU hit an internal
    /// error.
    Failed,
    /// Any other state QEMU names (prelaunch, inmigrate, …), as named.
    Other(String),
}

impl RunState {
    pub fn from_status(value: &Value) -> Result<Self, QmpError> {
        let s = value
            .get("status")
            .and_then(Value::as_str)
            .ok_or(QmpError::Message("status without a state"))?;
        Ok(match s {
            "running" => Self::Running,
            "paused" | "suspended" => Self::Paused,
            "shutdown" => Self::Shutdown,
            "io-error" => Self::IoError,
            "guest-panicked" | "internal-error" => Self::Failed,
            other => Self::Other(short(other)),
        })
    }
}

fn limit() -> Option<Instant> {
    Instant::now().checked_add(REPLY_LIMIT)
}

/// A QMP session on a connected stream. Any error but
/// [`QmpError::Refused`] ends it: what comes next on the stream may be an
/// earlier command's reply.
pub struct Session<S> {
    stream: S,
    buf: Vec<u8>,
    next_id: u64,
    /// QEMU's version, from the greeting.
    pub version: String,
    /// Events read so far and not yet taken.
    events: Vec<(String, Value)>,
}

impl<S: Read + Write> Session<S> {
    /// Reads the greeting and leaves capabilities negotiation.
    pub fn handshake(stream: S) -> Result<Self, QmpError> {
        let mut s = Self {
            stream,
            buf: Vec::new(),
            next_id: 1,
            version: String::new(),
            events: Vec::new(),
        };
        match s.read_message(limit())? {
            Message::Greeting { version } => s.version = version,
            _ => return Err(QmpError::Message("no greeting")),
        }
        s.execute(Command::Capabilities)?;
        Ok(s)
    }

    fn read_line(&mut self, until: Option<Instant>) -> Result<Vec<u8>, QmpError> {
        loop {
            if let Some(at) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=at).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(line);
            }
            if self.buf.len() > MAX_LINE {
                return Err(QmpError::TooMuch);
            }
            if until.is_some_and(|until| Instant::now() >= until) {
                return Err(QmpError::Slow);
            }
            let mut piece = [0u8; 4096];
            let n = self.stream.read(&mut piece).map_err(QmpError::Io)?;
            if n == 0 {
                return Err(QmpError::Closed);
            }
            self.buf
                .extend_from_slice(piece.get(..n).unwrap_or_default());
        }
    }

    fn read_message(&mut self, until: Option<Instant>) -> Result<Message, QmpError> {
        let line = self.read_line(until)?;
        if line.len() > MAX_LINE {
            return Err(QmpError::TooMuch);
        }
        parse(&line)
    }

    /// Sends `command` and waits for its reply, keeping the events that
    /// arrive first.
    pub fn execute(&mut self, command: Command) -> Result<Value, QmpError> {
        let id = self.take_id();
        self.stream
            .write_all(command.line(id).as_bytes())
            .and_then(|()| self.stream.flush())
            .map_err(QmpError::Io)?;
        self.reply(id)
    }

    fn take_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn reply(&mut self, id: u64) -> Result<Value, QmpError> {
        let until = limit();
        loop {
            match self.read_message(until)? {
                Message::Return { id: got, value } if got == id => return Ok(value),
                Message::Error {
                    id: got,
                    class,
                    desc,
                } if got == id => {
                    return Err(QmpError::Refused { class, desc });
                }
                Message::Return { .. } | Message::Error { .. } => return Err(QmpError::Id),
                Message::Event { name, data } => {
                    if self.events.len() >= MAX_EVENTS {
                        return Err(QmpError::TooMuch);
                    }
                    self.events.push((name, data));
                }
                Message::Greeting { .. } => return Err(QmpError::Message("a second greeting")),
            }
        }
    }

    /// Adds a volume's disk to the running guest (volumes-and-networks.md,
    /// "Attaching while a VM runs"): `add-fd` with `file` as `SCM_RIGHTS`,
    /// `blockdev-add` over that fd set as the start's command line opens a
    /// disk, then `device_add` of a virtio disk on its own hot-plug port.
    /// QEMU keeps its own copy of `file`; the caller's can be closed.
    pub fn attach_disk(&mut self, file: BorrowedFd<'_>, disk: &HotDisk) -> Result<(), QmpError>
    where
        S: AsFd,
    {
        let i = disk.index;
        let set = HOT_FDSETS.saturating_add(i);
        let ro = disk.read_only;
        // A step tried again after it got part of the way: what QEMU has
        // already is not added twice, which it would refuse.
        // By its place alone another volume's would pass for this one: a disk
        // of an entry that was given in part, whose successor names others.
        let sets = self.send_with_fd("query-fdsets", serde_json::json!({}), None)?;
        let there = sets.as_array().into_iter().flatten();
        let theirs = there
            .filter(|s| s.get("fdset-id").and_then(Value::as_u64) == u64::try_from(set).ok())
            .filter_map(|s| s.get("fds").and_then(Value::as_array))
            .flatten()
            .any(|fd| fd.get("opaque").and_then(Value::as_str) != Some(disk.volume.as_str()));
        if theirs {
            return Err(QmpError::Message("another disk is at that place"));
        }
        let peripherals = self.send_with_fd(
            "qom-list",
            serde_json::json!({"path": "/machine/peripheral"}),
            None,
        )?;
        let device = format!("disk{i}-dev");
        let named = |v: &Value, key: &str, name: &str| {
            v.as_array().is_some_and(|all| {
                all.iter()
                    .any(|e| e.get(key).and_then(Value::as_str) == Some(name))
            })
        };
        if named(&peripherals, "name", &device) {
            return Ok(());
        }
        let nodes = self.send_with_fd(
            "query-named-block-nodes",
            serde_json::json!({"flat": true}),
            None,
        )?;
        if named(&nodes, "node-name", &format!("disk{i}")) {
            return self.add_device(disk);
        }
        self.send_with_fd(
            "add-fd",
            serde_json::json!({"fdset-id": set, "opaque": disk.volume}),
            Some(file),
        )?;
        self.send_with_fd(
            "blockdev-add",
            serde_json::json!({
                "driver": "raw", "node-name": format!("disk{i}"), "read-only": ro,
                "discard": "unmap",
                "file": {"driver": "file", "node-name": format!("disk{i}-file"),
                    "filename": format!("/dev/fdset/{set}"), "cache": {"direct": true},
                    "aio": "native", "read-only": ro, "discard": "unmap"}
            }),
            None,
        )?;
        self.add_device(disk)
    }

    /// The virtio disk on its port, over the node `disk<index>`.
    fn add_device(&mut self, disk: &HotDisk) -> Result<(), QmpError>
    where
        S: AsFd,
    {
        let i = disk.index;
        self.send_with_fd(
            "device_add",
            serde_json::json!({
                "driver": "virtio-blk-pci", "id": format!("disk{i}-dev"),
                "drive": format!("disk{i}"), "serial": disk.serial, "bus": format!("hp{i}")
            }),
            None,
        )?;
        Ok(())
    }

    /// One command with its arguments, and a descriptor with its first byte
    /// when there is one.
    fn send_with_fd(
        &mut self,
        name: &str,
        arguments: Value,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<Value, QmpError>
    where
        S: AsFd,
    {
        let id = self.take_id();
        let mut line =
            serde_json::json!({"execute": name, "arguments": arguments, "id": id}).to_string();
        line.push('\n');
        let mut sent = 0;
        if let Some(fd) = fd {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            let fds = [fd];
            if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
                return Err(QmpError::Message("no room for the descriptor"));
            }
            sent = sendmsg(
                self.stream.as_fd(),
                &[IoSlice::new(line.as_bytes())],
                &mut control,
                SendFlags::NOSIGNAL,
            )
            .map_err(|e| QmpError::Io(e.into()))?;
        }
        let rest = line.as_bytes().get(sent..).unwrap_or_default();
        self.stream
            .write_all(rest)
            .and_then(|()| self.stream.flush())
            .map_err(QmpError::Io)?;
        self.reply(id)
    }

    /// Opens a client of the VM's screen: `getfd` with `client` as
    /// `SCM_RIGHTS`, then `add_client`. QEMU keeps its own copy; the
    /// caller's can be closed.
    pub fn add_screen_client(&mut self, client: BorrowedFd<'_>) -> Result<(), QmpError>
    where
        S: AsFd,
    {
        let id = self.take_id();
        let line = Command::GetScreenFd.line(id);
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let fds = [client];
        if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
            return Err(QmpError::Message("no room for the descriptor"));
        }
        let sent = sendmsg(
            self.stream.as_fd(),
            &[IoSlice::new(line.as_bytes())],
            &mut control,
            SendFlags::NOSIGNAL,
        )
        .map_err(|e| QmpError::Io(e.into()))?;
        // A short send carried the descriptor with its first byte; the
        // rest of the line follows on its own.
        let rest = line.as_bytes().get(sent..).unwrap_or_default();
        self.stream
            .write_all(rest)
            .and_then(|()| self.stream.flush())
            .map_err(QmpError::Io)?;
        self.reply(id)?;
        self.execute(Command::AddScreenClient)?;
        Ok(())
    }

    pub fn status(&mut self) -> Result<RunState, QmpError> {
        RunState::from_status(&self.execute(Command::QueryStatus)?)
    }

    /// Enables QEMU's `pause-before-switchover` capability so guest execution
    /// pauses right before final switchover while storage epochs hand over.
    pub fn enable_pause_before_switchover(&mut self) -> Result<(), QmpError> {
        self.execute(Command::MigratePauseBeforeSwitchover)?;
        Ok(())
    }

    /// Sets live migration bandwidth and target switchover downtime parameters
    /// (`migrate-set-parameters`).
    pub fn set_migrate_parameters(&mut self, params: &MigrateParameters) -> Result<(), QmpError>
    where
        S: AsFd,
    {
        let mut args = serde_json::Map::new();
        if let Some(bw) = params.max_bandwidth_bytes {
            args.insert("max-bandwidth".to_owned(), serde_json::json!(bw));
        }
        if let Some(dt) = params.downtime_limit_ms {
            args.insert("downtime-limit".to_owned(), serde_json::json!(dt));
        }
        if args.is_empty() {
            return Ok(());
        }
        self.send_with_fd("migrate-set-parameters", Value::Object(args), None)?;
        Ok(())
    }

    /// Passes an already-connected migration stream `fd` to QEMU as
    /// `fd:nl-migrate` and starts outgoing live migration (`migrate`).
    pub fn migrate_to_fd(&mut self, fd: BorrowedFd<'_>) -> Result<(), QmpError>
    where
        S: AsFd,
    {
        self.send_with_fd("getfd", serde_json::json!({"fdname": MIGRATE_FD}), Some(fd))?;
        self.send_with_fd(
            "migrate",
            serde_json::json!({"uri": format!("fd:{MIGRATE_FD}")}),
            None,
        )?;
        Ok(())
    }

    /// Passes an already-connected migration stream `fd` to a `-incoming defer`
    /// destination QEMU and starts receiving state (`migrate-incoming`).
    pub fn migrate_incoming_fd(&mut self, fd: BorrowedFd<'_>) -> Result<(), QmpError>
    where
        S: AsFd,
    {
        self.send_with_fd("getfd", serde_json::json!({"fdname": MIGRATE_FD}), Some(fd))?;
        self.send_with_fd(
            "migrate-incoming",
            serde_json::json!({"uri": format!("fd:{MIGRATE_FD}")}),
            None,
        )?;
        Ok(())
    }

    /// Continues a migration paused at `pre-switchover` once storage has been
    /// flushed on the source and opened at the new epoch on the target.
    pub fn migrate_continue(&mut self) -> Result<(), QmpError> {
        self.execute(Command::MigrateContinuePreSwitchover)?;
        Ok(())
    }

    /// Cancels an active live migration so the VM keeps running on its source.
    pub fn migrate_cancel(&mut self) -> Result<(), QmpError> {
        self.execute(Command::MigrateCancel)?;
        Ok(())
    }

    /// Queries the current live migration status and RAM convergence progress.
    pub fn query_migrate(&mut self) -> Result<MigrationInfo, QmpError> {
        MigrationInfo::from_value(&self.execute(Command::QueryMigrate)?)
    }

    /// The events read so far, oldest first, and forgets them.
    pub fn take_events(&mut self) -> Vec<(String, Value)> {
        std::mem::take(&mut self.events)
    }

    /// Reads one event, blocking until one comes, the stream's own timeout
    /// passes or the socket ends.
    pub fn wait_event(&mut self) -> Result<(String, Value), QmpError> {
        if !self.events.is_empty() {
            return Ok(self.events.remove(0));
        }
        match self.read_message(None)? {
            Message::Event { name, data } => Ok((name, data)),
            _ => Err(QmpError::Message("a reply with no command")),
        }
    }
}

/// Tunable live migration parameters passed to `migrate-set-parameters`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MigrateParameters {
    /// Maximum RAM transfer rate in bytes/sec (`max-bandwidth`).
    pub max_bandwidth_bytes: Option<u64>,
    /// Target maximum switchover pause in milliseconds (`downtime-limit`).
    pub downtime_limit_ms: Option<u64>,
}

/// QEMU's live migration state, as `query-migrate` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationStatus {
    None,
    Setup,
    Active,
    PreSwitchover,
    Device,
    Completed,
    Failed,
    Cancelling,
    Cancelled,
    Other(String),
}

/// Live migration progress parsed from `query-migrate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationInfo {
    pub status: MigrationStatus,
    pub total_ram_bytes: u64,
    pub remaining_ram_bytes: u64,
    pub downtime_ms: Option<u64>,
    pub error_desc: Option<String>,
}

impl MigrationInfo {
    pub fn from_value(value: &Value) -> Result<Self, QmpError> {
        let status = match value.get("status").and_then(Value::as_str) {
            None | Some("none") => MigrationStatus::None,
            Some("setup") => MigrationStatus::Setup,
            Some("active") => MigrationStatus::Active,
            Some("pre-switchover") => MigrationStatus::PreSwitchover,
            Some("device") => MigrationStatus::Device,
            Some("completed") => MigrationStatus::Completed,
            Some("failed") => MigrationStatus::Failed,
            Some("cancelling") => MigrationStatus::Cancelling,
            Some("cancelled") => MigrationStatus::Cancelled,
            Some(other) => MigrationStatus::Other(short(other)),
        };
        let ram = value.get("ram");
        let total_ram_bytes = ram
            .and_then(|r| r.get("total"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let remaining_ram_bytes = ram
            .and_then(|r| r.get("remaining"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let downtime_ms = value.get("downtime").and_then(Value::as_u64);
        let error_desc = value.get("error-desc").and_then(Value::as_str).map(short);
        Ok(Self {
            status,
            total_ram_bytes,
            remaining_ram_bytes,
            downtime_ms,
            error_desc,
        })
    }
}

/// The bytes the guest read from and wrote to its disks, from
/// `query-blockstats`' reply: the sum over every device but the firmware's
/// flash, whose reads at boot are QEMU's, not the guest's. None for a reply
/// that isn't a list of counters.
#[must_use]
pub fn disk_bytes(reply: &Value) -> Option<(u64, u64)> {
    let mut read = 0u64;
    let mut written = 0u64;
    for device in reply.as_array()? {
        let qdev = device.get("qdev").and_then(Value::as_str).unwrap_or("");
        if qdev.starts_with("/machine/system.flash") {
            continue;
        }
        let stats = device.get("stats")?;
        read = read.checked_add(stats.get("rd_bytes")?.as_u64()?)?;
        written = written.checked_add(stats.get("wr_bytes")?.as_u64()?)?;
    }
    Some((read, written))
}

#[cfg(test)]
mod tests;
