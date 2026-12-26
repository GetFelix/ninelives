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
use rustix::net::sockopt::{Timeout, set_socket_timeout, socket_peercred};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags,
    SocketAddrUnix, SocketFlags, SocketType, accept_with, bind, listen as listen_on, recvmsg, send,
    socket_with,
};

use crate::call::{MAX_CALL, MAX_FDS, MAX_PIECE, Outcome};
use crate::run::step;
use crate::service::{Command, StepError, Told, USAGE, UsageError};

/// Steps done at a time. More wait to be accepted.
pub const AT_ONCE: usize = 4;

/// How long a connection may take to say what it wants, and to take in a piece
/// of the answer.
const PEER: Duration = Duration::from_secs(10);

/// Binds the socket at `path`, in place of one that a previous run left. Who
/// may reach it is its directory's to say, and [`Service`] looks at who it is.
pub fn listen(path: &Path) -> io::Result<OwnedFd> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    match unlinkat(CWD, path, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    chmodat(CWD, path, Mode::from_raw_mode(0o666), AtFlags::empty())?;
    listen_on(&fd, 16)?;
    Ok(fd)
}

/// The listener, the one user it serves, and where its steps are from.
pub struct Service {
    pub listener: OwnedFd,
    pub peer: u32,
    pub told: Told,
}

impl Service {
    /// Serves one connection after another until the listener fails.
    /// [`AT_ONCE`] threads run this beside each other.
    pub fn run(&self) -> io::Error {
        loop {
            let conn = match accept_with(&self.listener, SocketFlags::CLOEXEC) {
                Ok(conn) => conn,
                Err(Errno::CONNABORTED | Errno::INTR) => continue,
                Err(e) => return e.into(),
            };
            match socket_peercred(&conn) {
                Ok(peer) if peer.uid.as_raw() == self.peer => {}
                _ => continue,
            }
            // Who asked has gone: the step was done or not, as for a process
            // that nobody waits for.
            let _ = self.serve(&conn);
        }
    }

    fn serve(&self, conn: &OwnedFd) -> io::Result<()> {
        set_socket_timeout(conn, Timeout::Recv, Some(PEER))?;
        set_socket_timeout(conn, Timeout::Send, Some(PEER))?;
        let outcome = match self.asked(conn)? {
            Ok((command, fds)) => done(&command, fds),
            Err(why) => failed(&StepError::Usage(why)),
        };
        let mut rest = vec![outcome.status];
        rest.extend_from_slice(outcome.text.as_bytes());
        for piece in rest.chunks(MAX_PIECE) {
            send(conn, piece, SendFlags::NOSIGNAL)?;
        }
        Ok(())
    }

    /// The step that a connection asks for, with its descriptors.
    fn asked(&self, conn: &OwnedFd) -> io::Result<Result<(Command, Vec<OwnedFd>), UsageError>> {
        let refused = |why: &str| Ok(Err(UsageError::Args(why.to_owned())));
        let mut line = vec![0; MAX_CALL];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let message = recvmsg(
            conn.as_fd(),
            &mut [io::IoSliceMut::new(&mut line)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC | RecvFlags::TRUNC,
        )?;
        let mut fds = Vec::new();
        for part in control.drain() {
            if let RecvAncillaryMessage::ScmRights(more) = part {
                fds.extend(more);
            }
        }
        let cut = ReturnFlags::TRUNC | ReturnFlags::CTRUNC;
        let Some(line) = line.get(..message.bytes) else {
            return refused("the command line is too long");
        };
        if message.flags.intersects(cut) {
            return refused("the command line is too long");
        }
        let Some(line) = std::str::from_utf8(line)
            .ok()
            .and_then(|line| line.strip_suffix('\0'))
        else {
            return refused("the command line doesn't read");
        };
        let args = line.split('\0').map(str::to_owned);
        let command = match &self.told {
            Told::Config(config) => {
                let config = ["--config".to_owned(), config.clone()];
                Command::parse(config.into_iter().chain(args))
            }
            Told::Link(_) if line.split('\0').any(|arg| arg == "--config") => {
                return refused("--config is not the caller's to give");
            }
            link => Command::parse_from(args, Some(link.clone())),
        };
        Ok(command.map(|command| (command, fds)))
    }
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
