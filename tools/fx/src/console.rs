//! `fx vm console <vm> [--screen [--port <n>]]`: a VM's serial console in
//! the terminal, or its screen for a VNC viewer on this computer
//! (vm-console.md, "fx"). The bytes travel over Felix: fx opens a session on
//! the VM's `in` stream and shows what the proxy on the VM's machine
//! answers on its `out` stream ([`link`]). Felix decides who may, by the
//! `vm.console` grant on the VM.
//!
//! The serial console puts the terminal in raw mode, so every key goes to
//! the guest, Ctrl-C too; `Ctrl-]` leaves. The terminal is put back on
//! every way out: leaving, the console closing, an error, a signal and an
//! unwinding panic ([`Raw`]'s drop). The screen binds a port on 127.0.0.1
//! only, takes one viewer, and ends with it or with Ctrl-C.

#[cfg(test)]
mod tests;

pub(crate) mod link;
pub(crate) mod machine;

use std::future::Future;
use std::io::{Read as _, Write as _};
use std::process::ExitCode;
use std::time::Duration;

use nl_vm_console::session::{Ended, In, MAX_DATA, Out, SessionId};
use nl_vm_console::wire::{Which, vm_ok};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

use ninelives_reader::settings::Setting as Connection;

use crate::config::conn;
use crate::render::escape;

pub(crate) use link::{ConsoleInput, Link};

/// `Ctrl-]`, which leaves a serial console.
pub(crate) const ESCAPE: u8 = 0x1d;

/// How long the proxy may take to answer an `open`: it reads a VM's `in`
/// stream once its driver lists the VM, every 5 s, and writes the session's
/// record before it answers.
pub(crate) const OPEN_WITHIN: Duration = Duration::from_secs(30);

/// How often `open` goes out again until it is answered. The stream is in
/// memory, so one that is sent before the proxy reads it is lost, as in the
/// first moments of a VM on a machine. The proxy takes the first one it gets
/// and does nothing about another of the same session.
const OPEN_AGAIN: Duration = Duration::from_secs(3);

/// How often an open session says it is still there; the proxy ends one
/// after 90 s without.
pub(crate) const ALIVE: Duration = Duration::from_secs(30);

/// The most read from the terminal or the viewer at once.
const READ: usize = 16 * 1024;

/// How many reads wait to be sent, and how many outputs to be shown.
const WAITING: usize = 16;

/// `fx vm console`, as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ask {
    pub(crate) vm: String,
    /// The screen, for a viewer on `port`, in place of the serial console.
    pub(crate) screen: Option<u16>,
    pub(crate) conn: Box<ninelives_reader::conn::Conn>,
}

/// `fx vm console`'s words and flags, after the word `console`.
pub(crate) fn parse(args: &[String], env: &dyn Fn(&str) -> Option<String>) -> Result<Ask, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut screen = false;
    let mut port: Option<u16> = None;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "--screen" => screen = true,
            "--port" => {
                let v = value()?;
                let p = v
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p >= 1024)
                    .ok_or("--port is 1024 to 65535")?;
                if port.replace(p).is_some() {
                    return Err("--port given twice".to_owned());
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx vm console",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }
    let [vm] = words.as_slice() else {
        return Err("give fx vm console <name> [--screen [--port <n>]]".to_owned());
    };
    if !vm_ok(vm) {
        return Err(format!(
            "{:?} is not a VM's name: 1 to 64 of a to z, 0 to 9 and -",
            escape(vm.as_bytes())
        ));
    }
    if port.is_some() && !screen {
        return Err("--port is for --screen".to_owned());
    }
    Ok(Ask {
        vm: (*vm).to_owned(),
        screen: screen.then_some(port.unwrap_or(0)),
        conn: conn(&given, env)?,
    })
}

/// Why a console did not open, or stopped.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stopped {
    /// The cluster said no, or nobody answered: exit 1.
    Refused(String),
    /// Felix or this computer failed: exit 2.
    Failed(String),
}

/// How a session that opened ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Ending {
    /// The person left: `Ctrl-]`, the end of the input, the viewer gone or a
    /// signal. Its `close` was sent.
    Left,
    /// The proxy closed it.
    Ended(Ended),
}

/// What a refusal or an end says, for a person.
pub(crate) fn why(vm: &str, ended: Ended) -> String {
    match ended {
        Ended::Busy => format!(
            "{vm}'s console is busy: its serial console has a session open already, or the VM \
             has 16 (busy)"
        ),
        Ended::Moved => format!("{vm} stopped or left the machine it was on (moved)"),
        Ended::Failed => format!(
            "the console service on {vm}'s machine could not open it: the session's record was \
             not written, or the VM's driver gave no console (failed)"
        ),
        Ended::Idle => "nothing came from here for 90 s (idle)".to_owned(),
        Ended::Gone => format!("{vm}'s console went away: the VM ended, or QEMU dropped it (gone)"),
        Ended::Restart => {
            format!("the console service on {vm}'s machine started again (restart)")
        }
        Ended::Closed => "closed".to_owned(),
    }
}

/// Sends `open` and waits for the proxy's answer about `session`, skipping
/// what is about others' sessions. `outs` must already follow the `out`
/// stream.
pub(crate) async fn open(
    vm: &str,
    input: &impl ConsoleInput,
    outs: &mut mpsc::Receiver<Vec<u8>>,
    session: SessionId,
    which: Which,
    within: Duration,
) -> Result<(), Stopped> {
    let ask = async || {
        let sent = input
            .send_console(In::Open { session, which }.encode())
            .await;
        sent.map_err(|e| {
            Stopped::Refused(format!(
                "Felix did not take the request to open {vm}'s console: {e}. Opening it takes \
                 vm.console on {vm}, which is publish on {} and subscribe on {} in {}",
                nl_vm_console::session::in_stream("*", vm),
                nl_vm_console::session::out_stream("*", vm),
                nl_vm_console::session::NAMESPACE
            ))
        })
    };
    ask().await?;
    let mut again = tokio::time::interval(OPEN_AGAIN);
    again.reset();
    let answer = async {
        loop {
            let bytes = tokio::select! {
                bytes = outs.recv() => bytes,
                _ = again.tick() => {
                    ask().await?;
                    continue;
                }
            };
            let Some(bytes) = bytes else {
                return Err(Stopped::Failed(format!(
                    "Felix ended the subscription to {vm}'s console"
                )));
            };
            match Out::decode(&bytes) {
                Ok(Out::Opened { session: s }) if s == session => return Ok(()),
                Ok(Out::Closed { session: s, why: w }) if s == session => {
                    return Err(Stopped::Refused(why(vm, w)));
                }
                Ok(_) | Err(_) => {}
            }
        }
    };
    tokio::time::timeout(within, answer).await.unwrap_or_else(|_| {
        Err(Stopped::Refused(format!(
            "nothing answered in {} s: {vm} may not be running, or its machine's console service \
             may be down",
            within.as_secs()
        )))
    })
}

/// The bytes before `Ctrl-]` in `bytes`, and whether it was there.
pub(crate) fn before_escape(bytes: &[u8]) -> (&[u8], bool) {
    match bytes.iter().position(|b| *b == ESCAPE) {
        Some(at) => (bytes.get(..at).unwrap_or_default(), true),
        None => (bytes, false),
    }
}

/// Carries an open session until it ends: what `keys` reads goes out as
/// `data` (cut at `Ctrl-]` when `escape`), what the proxy sends for
/// `session` goes to `shown`, and `alive` goes out every [`ALIVE`]. Leaving
/// sends `close`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn carry(
    vm: &str,
    input: &impl ConsoleInput,
    outs: &mut mpsc::Receiver<Vec<u8>>,
    keys: &mut mpsc::Receiver<Vec<u8>>,
    shown: &mpsc::Sender<Vec<u8>>,
    session: SessionId,
    escape: bool,
    stop: impl Future<Output = ()>,
) -> Result<Ending, Stopped> {
    let send = |message: In| async move {
        input
            .send_console(message.encode())
            .await
            .map_err(|e| Stopped::Failed(format!("sending to {vm}'s console: {e}")))
    };
    let leave = || async { send(In::Close { session }).await.map(|()| Ending::Left) };
    let mut alive = tokio::time::interval(ALIVE);
    // The first tick is a period away, not now.
    alive.reset();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            key = keys.recv() => {
                let Some(bytes) = key else {
                    return leave().await;
                };
                let (bytes, left) = if escape { before_escape(&bytes) } else { (bytes.as_slice(), false) };
                for chunk in bytes.chunks(MAX_DATA) {
                    send(In::Data { session, bytes: chunk.to_vec() }).await?;
                }
                if left {
                    return leave().await;
                }
            }
            out = outs.recv() => {
                let Some(out) = out else {
                    return Err(Stopped::Failed(format!(
                        "Felix ended the subscription to {vm}'s console"
                    )));
                };
                match Out::decode(&out) {
                    Ok(Out::Data { session: s, bytes }) if s == session => {
                        if shown.send(bytes).await.is_err() {
                            return leave().await;
                        }
                    }
                    Ok(Out::Closed { session: s, why }) if s == session => {
                        return Ok(Ending::Ended(why));
                    }
                    Ok(_) | Err(_) => {}
                }
            }
            _ = alive.tick() => send(In::Alive { session }).await?,
            () = &mut stop => return leave().await,
        }
    }
}

/// A session id the proxy has not seen: 16 bytes from the system's source.
fn session_id() -> Result<SessionId, String> {
    let mut id = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut id))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(id)
}

/// The terminal in raw mode, put back as it was when dropped.
pub(crate) struct Raw {
    saved: rustix::termios::Termios,
}

impl Raw {
    /// Raw mode on standard input, when it is a terminal; `None` when it is
    /// not, so piped input works the same.
    fn enter() -> Result<Option<Raw>, String> {
        let stdin = std::io::stdin();
        if !rustix::termios::isatty(&stdin) {
            return Ok(None);
        }
        let saved = rustix::termios::tcgetattr(&stdin).map_err(|e| format!("the terminal: {e}"))?;
        let mut raw = saved.clone();
        raw.make_raw();
        rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &raw)
            .map_err(|e| format!("the terminal: {e}"))?;
        Ok(Some(Raw { saved }))
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            std::io::stdin(),
            rustix::termios::OptionalActions::Now,
            &self.saved,
        );
    }
}

/// Resolves when this process is asked to stop: SIGINT, SIGTERM or SIGHUP.
/// In raw mode the terminal sends Ctrl-C to the guest, not as a signal.
async fn signalled() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut int), Ok(mut term), Ok(mut hup)) = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
        signal(SignalKind::hangup()),
    ) else {
        // Not watched: a signal ends fx as it would without, and the proxy
        // ends the session after 90 s without `alive`.
        return std::future::pending().await;
    };
    tokio::select! {
        _ = int.recv() => {}
        _ = term.recv() => {}
        _ = hup.recv() => {}
    }
}

fn say(line: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = write!(stderr, "{line}");
    let _ = stderr.flush();
}

/// The exit status and words for how a console ended.
pub(crate) fn ended(vm: &str, result: Result<Ending, Stopped>) -> ExitCode {
    match result {
        Ok(Ending::Left) => {
            say(&format!("fx: left {vm}'s console\n"));
            ExitCode::SUCCESS
        }
        Ok(Ending::Ended(w)) => {
            say(&format!("fx: {vm}'s console closed: {}\n", why(vm, w)));
            ExitCode::from(1)
        }
        Err(Stopped::Refused(w)) => {
            say(&format!("fx: {}\n", escape(w.as_bytes())));
            ExitCode::from(1)
        }
        Err(Stopped::Failed(w)) => {
            say(&format!("fx: {}\n", escape(w.as_bytes())));
            ExitCode::from(2)
        }
    }
}

/// `fx vm console`, over `link`.
pub(crate) async fn run(ask: &Ask, link: &Link) -> ExitCode {
    match ask.screen {
        None => serial(&ask.vm, link).await,
        Some(port) => screen(&ask.vm, port, link).await,
    }
}

async fn serial(vm: &str, link: &Link) -> ExitCode {
    let session = match session_id() {
        Ok(s) => s,
        Err(e) => return ended(vm, Err(Stopped::Failed(e))),
    };
    let mut outs = match link.follow().await {
        Ok(o) => o,
        Err(e) => return ended(vm, Err(Stopped::Refused(e))),
    };
    if let Err(stopped) = open(vm, link, &mut outs, session, Which::Serial, OPEN_WITHIN).await {
        return ended(vm, Err(stopped));
    }
    say(&format!(
        "fx: {vm}'s serial console; Ctrl-] leaves. Press Enter for a prompt.\r\n"
    ));
    let raw = match Raw::enter() {
        Ok(raw) => raw,
        Err(e) => {
            let _ = link.send_console(In::Close { session }.encode()).await;
            return ended(vm, Err(Stopped::Failed(e)));
        }
    };
    // The terminal's reads, on a thread of their own: a read of standard
    // input cannot be stopped, and the process ends without waiting for it.
    let (key_tx, mut keys) = mpsc::channel::<Vec<u8>>(WAITING);
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; READ];
        while let Ok(n) = stdin.read(&mut buf) {
            let Some(bytes) = buf.get(..n).filter(|b| !b.is_empty()) else {
                return;
            };
            if key_tx.blocking_send(bytes.to_vec()).is_err() {
                return;
            }
        }
    });
    let (shown, mut to_show) = mpsc::channel::<Vec<u8>>(WAITING);
    let writer = std::thread::spawn(move || {
        let mut stdout = std::io::stdout().lock();
        while let Some(bytes) = to_show.blocking_recv() {
            if stdout
                .write_all(&bytes)
                .and_then(|()| stdout.flush())
                .is_err()
            {
                return;
            }
        }
    });
    let result = carry(
        vm,
        link,
        &mut outs,
        &mut keys,
        &shown,
        session,
        true,
        signalled(),
    )
    .await;
    // What came before the end is shown, then the terminal is put back.
    drop(shown);
    let _ = writer.join();
    drop(raw);
    say("\r\n");
    ended(vm, result)
}

async fn screen(vm: &str, port: u16, link: &Link) -> ExitCode {
    let session = match session_id() {
        Ok(s) => s,
        Err(e) => return ended(vm, Err(Stopped::Failed(e))),
    };
    // Only this computer's own address: the screen is the person's alone.
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(e) => return ended(vm, Err(Stopped::Failed(format!("127.0.0.1:{port}: {e}")))),
    };
    let address = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => return ended(vm, Err(Stopped::Failed(format!("127.0.0.1:{port}: {e}")))),
    };
    say(&format!(
        "fx: {vm}'s screen: point a VNC viewer at {address} (one viewer; Ctrl-C ends)\n"
    ));
    let viewer = tokio::select! {
        accepted = listener.accept() => match accepted {
            Ok((viewer, _)) => viewer,
            Err(e) => return ended(vm, Err(Stopped::Failed(format!("{address}: {e}")))),
        },
        () = signalled() => return ended(vm, Ok(Ending::Left)),
    };
    // One viewer: nobody else on this computer gets in after it.
    drop(listener);
    let mut outs = match link.follow().await {
        Ok(o) => o,
        Err(e) => return ended(vm, Err(Stopped::Refused(e))),
    };
    if let Err(stopped) = open(vm, link, &mut outs, session, Which::Screen, OPEN_WITHIN).await {
        return ended(vm, Err(stopped));
    }
    let (mut from_viewer, mut to_viewer) = viewer.into_split();
    let (key_tx, mut keys) = mpsc::channel::<Vec<u8>>(WAITING);
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; READ];
        while let Ok(n) = from_viewer.read(&mut buf).await {
            let Some(bytes) = buf.get(..n).filter(|b| !b.is_empty()) else {
                return;
            };
            if key_tx.send(bytes.to_vec()).await.is_err() {
                return;
            }
        }
    });
    let (shown, mut to_show) = mpsc::channel::<Vec<u8>>(WAITING);
    let writer = tokio::spawn(async move {
        while let Some(bytes) = to_show.recv().await {
            if to_viewer.write_all(&bytes).await.is_err() {
                return;
            }
        }
        let _ = to_viewer.shutdown().await;
    });
    let result = carry(
        vm,
        link,
        &mut outs,
        &mut keys,
        &shown,
        session,
        false,
        signalled(),
    )
    .await;
    reader.abort();
    drop(shown);
    let _ = writer.await;
    ended(vm, result)
}
