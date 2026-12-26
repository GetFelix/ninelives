//! What this machine says of itself.

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Context as _, Result, bail};
use felix_client::{AckMode, Client, Seed};
use nl_machine_felix::Felix;
use nl_tunnel_list::is_reachable;
use nl_tunnel_list::report::{Report, STREAM};
use tokio::net::{UdpSocket, lookup_host};

/// The address by which this machine reaches the brokers, which is the one
/// the others reach it by: they are all on the machines' network. The kernel
/// says it for a socket that is connected and sends nothing.
pub async fn address(brokers: &[Seed]) -> Result<Ipv4Addr> {
    for broker in brokers {
        let found = match broker {
            Seed::Addr(address) => vec![*address],
            Seed::Name(name) => match lookup_host(name).await {
                Ok(found) => found.collect(),
                Err(_) => continue,
            },
        };
        for to in found.into_iter().filter(|a| a.is_ipv4()) {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
            if socket.connect(to).await.is_err() {
                continue;
            }
            if let IpAddr::V4(own) = socket.local_addr()?.ip()
                && is_reachable(own)
            {
                return Ok(own);
            }
        }
    }
    bail!("no broker is reached from an address that other machines can reach")
}

/// Appends one report. A report whose answer was lost may be there twice, which
/// changes nothing.
pub async fn say(client: &Client, felix: &Felix, report: &Report) -> Result<()> {
    let Felix {
        tenant, namespace, ..
    } = felix;
    // Without a key: a felixd workload reads the stream's first shard.
    client
        .publish(tenant, namespace, STREAM, report.write(), AckMode::PerBatch)
        .await
        .with_context(|| format!("append to {STREAM}"))?;
    Ok(())
}

#[cfg(test)]
mod tests;
