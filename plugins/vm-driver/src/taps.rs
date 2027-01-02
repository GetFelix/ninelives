//! [`Taps`] over net-bridge's taps socket (net-bridge.md, "The taps
//! socket"): one `tap` per NIC, in the spec's order, each fenced by the
//! claim's epoch; `close` raises the fence. A connection per request, on a
//! blocking thread, as storage-local's.

#[cfg(test)]
mod tests;

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use nl_net_bridge::taps::wire::{MAX_MESSAGE, Reason, Reply, Request, VmId as WireVm};
use nl_vm_qemu::{VmId, VmSpec};
use rustix::io::Errno;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect, recvmsg,
    sendmsg, socket_with,
};

use crate::qemu::{Fenced, Taps};

/// Where the image puts net-bridge's taps socket.
pub const SOCKET: &str = "/run/ninelives/net-bridge/taps";

/// How long a reply may take: the helper makes a bridge, an uplink and a
/// port over rtnetlink, which takes milliseconds.
const REPLY_WITHIN: Duration = Duration::from_secs(30);

/// The VM's taps from net-bridge on this machine.
#[derive(Debug, Clone)]
pub struct NetBridge {
    socket: PathBuf,
}

impl NetBridge {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    async fn ask(&self, request: Request) -> Result<(Reply, Option<OwnedFd>)> {
        let socket = self.socket.clone();
        tokio::task::spawn_blocking(move || ask(&socket, &request))
            .await
            .map_err(|e| anyhow!("taps request: {e}"))?
    }
}

fn wire_vm(vm: &VmId) -> Result<WireVm> {
    WireVm::new(vm.as_str()).ok_or_else(|| anyhow!("{:?} is not a VM id", vm.as_str()))
}

/// A refusal as the host sees it: `Fenced` tells it a newer holder has the
/// VM.
fn refused(what: &str, reason: Reason) -> anyhow::Error {
    match reason {
        Reason::Fenced => anyhow::Error::new(Fenced).context(what.to_owned()),
        other => anyhow!("{what}: {other}"),
    }
}

fn wire_firewall(nic: &nl_vm_qemu::Nic) -> Result<nl_net_bridge::firewall::NicFirewall> {
    use nl_net_bridge::firewall as nb;
    let rules = nic
        .firewall
        .iter()
        .map(|r| {
            let ports = r
                .ports
                .map(|p| nb::PortRange::new(p.start, p.end))
                .transpose()
                .map_err(|e| anyhow!("firewall ports: {e}"))?;
            let cidr = r
                .cidr
                .map(|c| nb::CidrV4::new(c.addr, c.prefix))
                .transpose()
                .map_err(|e| anyhow!("firewall cidr: {e}"))?;
            Ok(nb::FirewallRule {
                direction: match r.direction {
                    nl_vm_qemu::FirewallDirection::Ingress => nb::Direction::Ingress,
                    nl_vm_qemu::FirewallDirection::Egress => nb::Direction::Egress,
                },
                action: match r.action {
                    nl_vm_qemu::FirewallAction::Allow => nb::Action::Allow,
                    nl_vm_qemu::FirewallAction::Drop => nb::Action::Drop,
                },
                protocol: match r.protocol {
                    nl_vm_qemu::FirewallProtocol::Any => nb::Protocol::Any,
                    nl_vm_qemu::FirewallProtocol::Tcp => nb::Protocol::Tcp,
                    nl_vm_qemu::FirewallProtocol::Udp => nb::Protocol::Udp,
                    nl_vm_qemu::FirewallProtocol::Icmp => nb::Protocol::Icmp,
                },
                ports,
                cidr,
                comment: r.comment.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let fw = nb::NicFirewall {
        security_groups: nic.security_groups.clone(),
        rules,
    };
    fw.check().map_err(|e| anyhow!("firewall: {e}"))?;
    Ok(fw)
}

impl Taps for NetBridge {
    /// One tap per NIC, in order. A NIC refused part way drops the taps
    /// already made, which takes their ports away with them.
    async fn open(&self, spec: &VmSpec, epoch: u64) -> Result<Vec<OwnedFd>> {
        let vm = wire_vm(&spec.id)?;
        let mut taps = Vec::with_capacity(spec.nics.len());
        for (i, nic) in spec.nics.iter().enumerate() {
            // One with its cable out has nothing behind it.
            let Some(vlan) = nic.vlan else { continue };
            let what = format!("NIC {i} of {}", spec.id.as_str());
            let request = Request::Tap {
                vm: vm.clone(),
                nic: u8::try_from(i).context("NIC index")?,
                vlan,
                mac: nic.mac.bytes(),
                epoch,
                firewall: wire_firewall(nic)?,
            };
            match self.ask(request).await? {
                (Reply::Opened { .. }, Some(tap)) => taps.push(tap),
                (Reply::Refused(reason), _) => return Err(refused(&what, reason)),
                (other, _) => bail!("{what}: net-bridge answered {other:?}"),
            }
        }
        Ok(taps)
    }

    async fn close(&self, vm: &VmId, epoch: u64) -> Result<()> {
        let request = Request::Close {
            vm: wire_vm(vm)?,
            epoch,
        };
        match self.ask(request).await? {
            (Reply::Closed, _) => Ok(()),
            (Reply::Refused(reason), _) => Err(refused(vm.as_str(), reason)),
            (other, _) => bail!("VM {}: close answered {other:?}", vm.as_str()),
        }
    }
}

/// One request on a connection of its own, and its reply with the tap an
/// `opened` carries.
fn ask(socket: &Path, request: &Request) -> Result<(Reply, Option<OwnedFd>)> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    set_socket_timeout(&fd, Timeout::Recv, Some(REPLY_WITHIN))?;
    set_socket_timeout(&fd, Timeout::Send, Some(REPLY_WITHIN))?;
    connect(&fd, &SocketAddrUnix::new(socket)?)
        .with_context(|| format!("connecting to {}", socket.display()))?;
    let dropped =
        || anyhow!("net-bridge closed the connection without a reply (not the VM driver's uid?)");
    let bytes = request.encode();
    let mut none: [MaybeUninit<u8>; 0] = [];
    let sent = match sendmsg(
        &fd,
        &[io::IoSlice::new(&bytes)],
        &mut SendAncillaryBuffer::new(&mut none),
        SendFlags::NOSIGNAL,
    ) {
        Ok(sent) => sent,
        Err(Errno::PIPE | Errno::CONNRESET) => return Err(dropped()),
        Err(e) => return Err(e.into()),
    };
    if sent != bytes.len() {
        bail!("short send to net-bridge");
    }
    let mut buf = [0u8; MAX_MESSAGE];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = match recvmsg(
        &fd,
        &mut [io::IoSliceMut::new(&mut buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    ) {
        Ok(msg) => msg,
        Err(Errno::CONNRESET) => return Err(dropped()),
        Err(Errno::AGAIN) => bail!("net-bridge did not answer within {REPLY_WITHIN:?}"),
        Err(e) => return Err(e.into()),
    };
    let mut files = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = message {
            files.extend(fds);
        }
    }
    if msg.bytes == 0 {
        return Err(dropped());
    }
    if msg.flags.contains(ReturnFlags::TRUNC) || msg.flags.contains(ReturnFlags::CTRUNC) {
        bail!("net-bridge's reply did not fit");
    }
    let reply = Reply::decode(buf.get(..msg.bytes).unwrap_or_default())?;
    let tap = files.pop();
    match (&reply, &tap) {
        (Reply::Opened { .. }, Some(_)) if files.is_empty() => Ok((reply, tap)),
        (Reply::Opened { .. }, _) => bail!("net-bridge's opened reply did not carry one tap"),
        (_, None) => Ok((reply, None)),
        (_, Some(_)) => bail!("net-bridge sent a descriptor with {reply:?}"),
    }
}
