//! Passing on what a backup's step asks (vm-backup.md, "Keys and
//! credentials"): `nl-backup` has no connection to Felix and this program has
//! no way out to the bucket, so a step's ask for signed links comes here over a
//! descriptor, goes to `nl-links` with the step's name in front, and its answer
//! goes back as it came, sealed to the step.

#[cfg(test)]
mod tests;

use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use felix_client::{AckMode, Client, ClusterSubscription};
use nl_vm_backup::asks::{ASK, For, ID, MAX_MESSAGE, NONE, Of, REPLY, SEALED, id_of};
use nl_vm_images::links::split_reply;
use rustix::fs::{OFlags, fcntl_setfl};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
use tokio::net::UnixDatagram;

/// How long `nl-links` has to answer an ask, and how often it is asked. A
/// backup may run for hours, and a storage machine that starts again is no
/// reason to begin anew.
const ANSWER: Duration = Duration::from_secs(20);
const TRIES: u32 = 6;
const AGAIN: Duration = Duration::from_secs(5);

/// Where asks go and answers come from, for one step.
pub trait Links: Send {
    /// Sends `record`, and gives the first answer to the ask `id`.
    fn ask(
        &mut self,
        record: Vec<u8>,
        id: [u8; ID],
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

/// The two ends of a step's asks: ours and the step's.
pub fn ends() -> io::Result<(OwnedFd, OwnedFd)> {
    let pair = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    Ok(pair)
}

/// Passes on the asks that come over `conn` until its other end is closed.
/// `record` puts the step's name in front.
pub async fn pass(
    conn: OwnedFd,
    links: &mut impl Links,
    record: impl Fn(&[u8]) -> Option<Vec<u8>>,
) -> io::Result<()> {
    // `recv` and `send` are the same for messages in order as for datagrams.
    fcntl_setfl(&conn, OFlags::RDWR | OFlags::NONBLOCK)?;
    let conn = UnixDatagram::from_std(conn.into())?;
    // One more than there is, so that a longer one shows.
    let mut bytes = vec![0; MAX_MESSAGE.saturating_add(1)];
    loop {
        let n = conn.recv(&mut bytes).await?;
        if n == 0 {
            return Ok(());
        }
        let asked = bytes.get(..n).filter(|_| n <= MAX_MESSAGE);
        let answer = match asked.and_then(|a| Some((record(a)?, *id_of(a)?))) {
            Some((record, id)) => tried(links, &record, id).await,
            None => Err("the step's ask doesn't read".to_owned()),
        };
        let mut message = match &answer {
            Ok(_) => vec![SEALED],
            Err(_) => vec![NONE],
        };
        match answer {
            Ok(sealed) => message.extend(sealed),
            Err(why) => message.extend(why.into_bytes()),
        }
        conn.send(&message).await?;
    }
}

/// Asks until there is an answer, or for long enough.
async fn tried(links: &mut impl Links, record: &[u8], id: [u8; ID]) -> Result<Vec<u8>, String> {
    let mut why = String::new();
    for n in 0..TRIES {
        if n > 0 {
            tokio::time::sleep(AGAIN).await;
        }
        match links.ask(record.to_vec(), id).await {
            Ok(sealed) if sealed.len() < MAX_MESSAGE => return Ok(sealed),
            Ok(_) => return Err("nl-links's answer is too long".to_owned()),
            Err(e) => why = format!("{e:#}"),
        }
    }
    Err(why)
}

/// `nl-links`, over the driver's connection.
pub struct Felix {
    pub client: Arc<Client>,
    pub tenant: String,
    pub namespace: String,
    /// This machine, and which joining of the cluster it is by.
    pub host: String,
    pub incarnation: String,
}

impl Felix {
    /// Passes on what the step `of` asks over `conn`, until it ends.
    pub async fn pass(&self, conn: OwnedFd, of: Of) -> io::Result<()> {
        let whose = For {
            host: self.host.clone(),
            incarnation: self.incarnation.clone(),
            of,
        };
        let mut links = Followed {
            felix: self,
            replies: None,
        };
        pass(conn, &mut links, |asked| whose.record(asked)).await
    }
}

/// The answers' stream, followed for as long as the step runs.
struct Followed<'a> {
    felix: &'a Felix,
    replies: Option<ClusterSubscription>,
}

impl Followed<'_> {
    async fn once(&mut self, record: Vec<u8>, id: [u8; ID]) -> Result<Vec<u8>> {
        let Felix {
            client,
            tenant,
            namespace,
            ..
        } = self.felix;
        // Before the ask goes out, so that the answer can't come first.
        let mut replies = match self.replies.take() {
            Some(replies) => replies,
            None => client
                .subscribe(tenant, namespace, REPLY)
                .await
                .with_context(|| format!("follow {REPLY}"))?,
        };
        client
            .publish(tenant, namespace, ASK, record, AckMode::PerMessage)
            .await
            .with_context(|| format!("append to {ASK}"))?;
        while let Some(event) = replies.next_event().await? {
            if let Some((of, sealed)) = split_reply(&event.payload)
                && *of == id
            {
                let sealed = sealed.to_vec();
                // Any that failed is dropped, and followed anew.
                self.replies = Some(replies);
                return Ok(sealed);
            }
        }
        bail!("{REPLY} ended")
    }
}

impl Links for Followed<'_> {
    async fn ask(&mut self, record: Vec<u8>, id: [u8; ID]) -> Result<Vec<u8>> {
        match tokio::time::timeout(ANSWER, self.once(record, id)).await {
            Ok(answer) => answer,
            Err(_) => bail!("nl-links did not answer"),
        }
    }
}
