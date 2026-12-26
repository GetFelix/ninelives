//! net-bridge's socket (net-bridge.md, "The taps socket"): one request, one
//! answer and a connection for each.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use nl_net_bridge::taps::wire::{MAX_MESSAGE, Reply, Request};
use nl_net_bridge::wg::{self, Machine};
use nl_tunnel_list::{Key, Place};
use rustix::io::Errno;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect, recv,
    send, socket_with,
};

/// How long an answer may take. A long list on many networks is a few thousand
/// netlink messages.
const WITHIN: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct NetBridge(pub PathBuf);

impl NetBridge {
    /// This machine's public key, which net-bridge makes once in a boot.
    pub async fn key(&self) -> Result<Key> {
        match self.ask(Request::Key).await? {
            Reply::Public(key) => Ok(Key(key.0)),
            other => bail!("net-bridge answered the question for its key with {other:?}"),
        }
    }

    /// Makes `others` the machines that guests' frames go to. When this returns
    /// no other machine is reached.
    pub async fn reach(&self, others: &[Place]) -> Result<()> {
        let others = others.iter().map(|other| Machine {
            key: wg::Key(other.key.0),
            address: other.address,
        });
        match self.ask(Request::Machines(others.collect())).await? {
            Reply::Reached => Ok(()),
            Reply::Refused(why) => bail!("net-bridge refused the list: {why}"),
            other => bail!("net-bridge answered the list with {other:?}"),
        }
    }

    async fn ask(&self, request: Request) -> Result<Reply> {
        let socket = self.0.clone();
        tokio::task::spawn_blocking(move || ask(&socket, &request)).await?
    }
}

fn ask(path: &Path, request: &Request) -> Result<Reply> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    set_socket_timeout(&socket, Timeout::Send, Some(WITHIN))?;
    set_socket_timeout(&socket, Timeout::Recv, Some(WITHIN))?;
    let reach = || format!("reach net-bridge at {}", path.display());
    connect(&socket, &SocketAddrUnix::new(path)?).with_context(reach)?;
    let bytes = request.encode();
    let answer = send(&socket, &bytes, SendFlags::NOSIGNAL).and_then(|_| {
        let mut buf = [0; MAX_MESSAGE];
        let (_, len) = recv(&socket, buf.as_mut_slice(), RecvFlags::empty())?;
        Ok((buf, len))
    });
    match answer {
        // It closes the connection of a user that may not ask.
        Ok((_, 0)) | Err(Errno::PIPE | Errno::CONNRESET) => {
            bail!("net-bridge closed the connection without an answer")
        }
        Err(Errno::AGAIN) => bail!("net-bridge did not answer within {WITHIN:?}"),
        Err(e) => Err(e).context("ask net-bridge"),
        Ok((buf, len)) => Ok(Reply::decode(buf.get(..len).unwrap_or_default())?),
    }
}

#[cfg(test)]
pub(crate) mod tests;
