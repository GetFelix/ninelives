//! The other copies' keepers over TLS (0029), as the service and the trial
//! harness reach them.

use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use nl_storage_replicated::gate::Ticket;
use nl_storage_replicated::link::{self, Credentials, ToKeeper};
use nl_storage_replicated::peer::{PeerError, PeerSession};

use crate::disks::Keepers;

/// The other copies' keepers, over TLS with the storage peer certificate
/// under the data directory, read again for each session (0029). The
/// keeper's certificate must name the machine the record names.
pub struct TlsKeepers {
    pub data: PathBuf,
}

/// How long a keeper has to take the connection.
const CONNECT_WITHIN: Duration = Duration::from_secs(3);

impl Keepers for TlsKeepers {
    type Stream = ToKeeper;
    fn session(
        &self,
        machine: &str,
        address: &str,
        volume: &str,
        copy: &str,
        ticket: Ticket,
    ) -> Result<PeerSession<ToKeeper>, PeerError> {
        let other = |e: String| PeerError::Io(std::io::Error::other(e));
        let config = Credentials::load(
            &link::credentials_dir(&self.data),
            &link::trust_file(&self.data),
        )
        .and_then(|c| c.holder())
        .map_err(|e| other(e.to_string()))?;
        let at = address
            .parse()
            .map_err(|_| other(format!("{machine}: {address} is no address")))?;
        let tcp = TcpStream::connect_timeout(&at, CONNECT_WITHIN).map_err(PeerError::Io)?;
        let stream = link::connect(config, machine, tcp).map_err(|e| other(e.to_string()))?;
        PeerSession::open(stream, volume, copy, ticket)
    }
}
