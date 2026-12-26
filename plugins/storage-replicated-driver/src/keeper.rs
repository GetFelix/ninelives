//! The keeper's side between machines (storage-replicated.md, "Between
//! machines"): one TCP port, TLS 1.3 with both machines' storage peer
//! certificates (0029), and a session only from the machine the volume's
//! record names as its holder, at the epoch it names.
//!
//! The chain says only "a storage peer". Which one may hold a volume is the
//! record's word, which the volume's loop reads ([`Holders`]); a session
//! whose hello names another machine, another epoch, or a volume not kept
//! here ends unanswered.

use std::collections::BTreeMap;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use nl_storage_replicated::gate::Ticket;
use nl_storage_replicated::keeper::{self, Caller, Ended, Volumes};
use nl_storage_replicated::link::{self, Credentials};
use nl_volume_copies::Record;

/// The port, where `--listen` doesn't say.
pub const PORT: u16 = 7439;
/// The most sessions at once: one a volume's holder keeps for each volume
/// of which this machine has the other copy.
pub const MAX_SESSIONS: usize = 1024;

/// Each volume's holder and epoch, as its record says, read by its loop.
#[derive(Debug, Default)]
pub struct Holders(Mutex<BTreeMap<String, (String, u64)>>);

impl Holders {
    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, (String, u64)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What `record` says of `volume`'s holder; `None` for a deleted volume.
    pub fn read(&self, volume: &str, record: Option<&Record>) {
        let holder = record.and_then(|r| Some((r.holder.clone()?, r.epoch)));
        match holder {
            Some(h) => {
                self.map().insert(volume.to_owned(), h);
            }
            None => {
                self.map().remove(volume);
            }
        }
    }

    /// Whether `caller` is the volume's holder at the ticket's epoch.
    pub fn authorize(&self, volume: &str, ticket: Ticket, caller: &dyn Caller) -> bool {
        self.map()
            .get(volume)
            .is_some_and(|(holder, epoch)| *epoch == ticket.epoch && caller.is(holder))
    }
}

/// Takes sessions on `listener` until it fails: each on a thread of its own,
/// with the credentials under `data` read again for each, since they renew
/// every 12 hours. Past [`MAX_SESSIONS`] a connection is closed at once.
pub fn serve(
    listener: &TcpListener,
    data: &Path,
    volumes: Arc<impl Volumes + Send + Sync + 'static>,
) -> io::Result<()> {
    let open = Arc::new(AtomicUsize::new(0));
    loop {
        let (stream, from) = listener.accept()?;
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_SESSIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            drop(stream);
            continue;
        }
        let (open, volumes, data) = (open.clone(), volumes.clone(), data.to_owned());
        std::thread::spawn(move || {
            session(stream, from, &data, volumes.as_ref());
            open.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn session(stream: TcpStream, from: SocketAddr, data: &Path, volumes: &impl Volumes) {
    let config = Credentials::load(&link::credentials_dir(data), &link::trust_file(data))
        .and_then(|c| c.keeper());
    let config = match config {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(%from, error = %e, "no storage peer certificate to take a session with");
            return;
        }
    };
    let (mut stream, caller) = match link::accept(config, stream) {
        Ok(s) => s,
        Err(e) => {
            tracing::info!(%from, error = %e, "a connection that is not a storage peer's");
            return;
        }
    };
    match keeper::serve(&mut stream, &caller, volumes) {
        Ended::Closed => {}
        ended => tracing::info!(%from, ?ended, "a session ended"),
    }
}

/// The address to listen on, where `--listen` doesn't say: every address,
/// on [`PORT`]. The machine's packet filter lets only the machines' own
/// networks reach it.
pub fn default_listen() -> SocketAddr {
    SocketAddr::from(([0u16; 8], PORT))
}

/// Where the credentials are, under the machine's data directory.
pub fn data_default() -> PathBuf {
    PathBuf::from("/var/lib/ninelives")
}

#[cfg(test)]
mod tests;
