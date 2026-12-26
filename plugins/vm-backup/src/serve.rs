//! `nl-backup serve`: the steps done for a service on the same machine, over
//! the socket that [`crate::call`] describes. It runs all the time, as a user
//! of its own that may reach the bucket and nothing else.

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use rustix::fs::{AtFlags, CWD, Mode, chmodat, unlinkat};
use rustix::io::Errno;
use rustix::net::sockopt::{Timeout, set_socket_passcred, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags,
    SocketAddrUnix, SocketFlags, SocketType, bind, recvmsg, send, socket_with,
};

use crate::call::{MAX_CALL, MAX_FDS, MAX_PIECE, Outcome};
use crate::run::step;
use crate::service::{Command, StepError, Told, USAGE, UsageError};

/// Steps done at a time. More wait in the socket.
pub const AT_ONCE: usize = 4;

/// How long who asked may take to take in a piece of the answer.
const PEER: Duration = Duration::from_secs(10);

/// Binds the socket at `path`, in place of one that a previous run left. Who
/// may reach it is its directory's to say, and [`Service`] looks at who it is.
pub fn open(path: &Path) -> io::Result<OwnedFd> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    // The kernel then says of each message who sent it.
    set_socket_passcred(&fd, true)?;
    match unlinkat(CWD, path, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    chmodat(CWD, path, Mode::from_raw_mode(0o666), AtFlags::empty())?;
    Ok(fd)
}

/// The socket, the one user it serves, and where its steps are from.
pub struct Service {
    pub socket: OwnedFd,
    pub peer: u32,
    pub told: Told,
}

/// What a message asks for: where the answer goes, and the step with its
/// descriptors, or why it is none.
type Asked = (OwnedFd, Result<(Command, Vec<OwnedFd>), UsageError>);

impl Service {
    /// Does one step after another until the socket fails. [`AT_ONCE`]
    /// threads run this beside each other.
    pub fn run(&self) -> io::Error {
        loop {
            match self.asked() {
                // Who asked has gone: the step was done or not, as for a
                // process that nobody waits for.
                Ok(Some((to, asked))) => drop(answer(&to, asked)),
                Ok(None) | Err(Errno::INTR) => {}
                Err(e) => return e.into(),
            }
        }
    }

    /// The next message. `None` is one of another user, or with nowhere for
    /// an answer, whose descriptors are closed here.
    fn asked(&self) -> Result<Option<Asked>, Errno> {
        let mut line = vec![0; MAX_CALL];
        let mut space =
            [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS + 1), ScmCredentials(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let message = recvmsg(
            self.socket.as_fd(),
            &mut [io::IoSliceMut::new(&mut line)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC | RecvFlags::TRUNC,
        )?;
        let mut fds = Vec::new();
        let mut from = None;
        for part in control.drain() {
            match part {
                RecvAncillaryMessage::ScmRights(more) => fds.extend(more),
                RecvAncillaryMessage::ScmCredentials(who) => from = Some(who.uid.as_raw()),
                _ => {}
            }
        }
        if from != Some(self.peer) || fds.is_empty() {
            return Ok(None);
        }
        let to = fds.remove(0);
        let whole = !message
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC);
        let step = match line.get(..message.bytes).filter(|_| whole) {
            Some(line) => self.command(line).map(|command| (command, fds)),
            None => Err(UsageError::Args("the command line is too long".to_owned())),
        };
        Ok(Some((to, step)))
    }

    fn command(&self, line: &[u8]) -> Result<Command, UsageError> {
        let refused = |why: &str| Err(UsageError::Args(why.to_owned()));
        let Some(line) = std::str::from_utf8(line)
            .ok()
            .and_then(|line| line.strip_suffix('\0'))
        else {
            return refused("the command line doesn't read");
        };
        let args = line.split('\0').map(str::to_owned);
        match &self.told {
            Told::Config(config) => {
                let config = ["--config".to_owned(), config.clone()];
                Command::parse(config.into_iter().chain(args))
            }
            Told::Link(_) if line.split('\0').any(|arg| arg == "--config") => {
                refused("--config is not the caller's to give")
            }
            link => Command::parse_from(args, Some(link.clone())),
        }
    }
}

/// Does the step and says what came of it.
fn answer(to: &OwnedFd, asked: Result<(Command, Vec<OwnedFd>), UsageError>) -> io::Result<()> {
    set_socket_timeout(to, Timeout::Send, Some(PEER))?;
    let outcome = match asked {
        Ok((command, fds)) => done(&command, fds),
        Err(why) => failed(&StepError::Usage(why)),
    };
    let mut rest = vec![outcome.status];
    rest.extend_from_slice(outcome.text.as_bytes());
    for piece in rest.chunks(MAX_PIECE) {
        send(to, piece, SendFlags::NOSIGNAL)?;
    }
    Ok(())
}

/// Does the step. The descriptors are numbered from 3, as a child's would be,
/// and one that the command line doesn't name is closed.
fn done(command: &Command, fds: Vec<OwnedFd>) -> Outcome {
    let mut fds: Vec<Option<OwnedFd>> = fds.into_iter().map(Some).collect();
    let mut owned = |n: i32| {
        let at = usize::try_from(n).ok().and_then(|n| n.checked_sub(3));
        at.and_then(|at| fds.get_mut(at)?.take())
            .ok_or_else(|| UsageError::Args(format!("descriptor {n} was not passed")))
    };
    match step(command, &mut owned) {
        Ok(lines) => Outcome {
            status: 0,
            text: lines.into_iter().map(|line| line + "\n").collect(),
        },
        Err(why) => failed(&why),
    }
}

fn failed(why: &StepError) -> Outcome {
    Outcome {
        status: status(why),
        text: why.to_string(),
    }
}

/// The exit status of a step that isn't done.
pub fn status(why: &StepError) -> u8 {
    match why {
        StepError::Usage(_) => 2,
        StepError::Repo(_) | StepError::Image(_) => 1,
    }
}

/// `serve`'s own command line, after the word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub told: Told,
    pub socket: String,
    pub peer: u32,
}

impl Args {
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Args, UsageError> {
        let wrong = |why: String| UsageError::Args(format!("{why}\n{USAGE}"));
        let [mut config, mut ca, mut socket, mut peer] = [None, None, None, None];
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let slot = match arg.as_str() {
                "--config" => &mut config,
                "--ca" => &mut ca,
                "--socket" => &mut socket,
                "--peer" => &mut peer,
                _ => return Err(wrong(format!("serve takes no {arg}"))),
            };
            let value = args.next();
            let value = value.ok_or_else(|| wrong(format!("{arg} needs a value")))?;
            if slot.replace(value).is_some() {
                return Err(wrong(format!("{arg} given twice")));
            }
        }
        let path = |value: Option<String>, name: &str| {
            value
                .filter(|p| p.starts_with('/'))
                .ok_or_else(|| wrong(format!("{name} is an absolute path")))
        };
        let uid = peer.and_then(|uid| uid.parse().ok());
        Ok(Args {
            told: match (config, ca) {
                (Some(_), Some(_)) => {
                    return Err(wrong("--ca is for a machine with no config".to_owned()));
                }
                (None, None) => Told::Link(None),
                (None, ca) => Told::Link(Some(path(ca, "--ca")?)),
                (config, None) => Told::Config(path(config, "--config")?),
            },
            socket: path(socket, "--socket")?,
            peer: uid.ok_or_else(|| wrong("--peer is a uid".to_owned()))?,
        })
    }
}
