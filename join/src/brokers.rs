//! `nl-renew`'s third duty: the storage brokers its service starts from, as
//! they are now (renew.md, "The brokers"). `join/env` has them as they were
//! at the join and is never written again. The first core machine joined
//! before any storage machine, so its list is empty, and a machine whose
//! brokers were all replaced has none that is left. The helper asks the
//! issuer and keeps what it answers in the service's own credential
//! directory, where the service's launcher reads it at each start (init.md,
//! "Launchers").

use std::time::Duration;

use crate::exchange::Channel;
use crate::felixtoken::CHECK_EVERY;
use crate::renewal::{RETRY_SLOW, RETRY_SOON, Service};
use crate::state::{CREDENTIALS, Data, MODE_CREDENTIAL};
use crate::wire::{Fetch, MAX_ENV_VALUE, Message, Refusal};

/// The file in the service's credential directory.
pub const FILE: &str = "brokers";

/// How long a list is good for: a service that runs learns of new brokers
/// from the ones it has, so this is only for its next start.
pub const EVERY: Duration = Duration::from_secs(3600);

/// Whether `service` starts from a list of brokers: every client of the
/// storage brokers, and neither the broker itself nor the control plane.
#[must_use]
pub fn starts_from_them(service: Service) -> bool {
    match service {
        Service::Felixd
        | Service::FelixdSystem
        | Service::Credentials
        | Service::Figures
        | Service::Tunnel
        | Service::VmQemu
        | Service::StorageLocal
        | Service::StorageReplicated
        | Service::StorageBox
        | Service::VmRules
        | Service::GuestDhcp
        | Service::VmConsole
        | Service::Links
        | Service::Apps => true,
        Service::Broker | Service::ControlPlane => false,
    }
}

/// A list the issuer could have sent: addresses and ports with commas
/// between, 1 to [`MAX_ENV_VALUE`] bytes. The launcher holds the file to the
/// same.
#[must_use]
pub fn is_list(list: &[u8]) -> bool {
    (1..=MAX_ENV_VALUE).contains(&list.len())
        && list
            .split(|b| *b == b',')
            .all(|one| std::str::from_utf8(one).is_ok_and(is_address))
}

fn is_address(one: &str) -> bool {
    one.parse::<std::net::SocketAddr>().is_ok()
}

/// What asking came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Got {
    /// The list was new, and is on the disk.
    Written,
    /// The list is the one on the disk.
    Same,
    /// No broker is there yet: ask again after this long.
    NoneYet(Duration),
    /// No answer: the connection ended.
    Nothing,
    /// The issuer refused, or sent what isn't a list. An older issuer
    /// refuses every Fetch.
    Refused,
    /// The list couldn't be written.
    Disk(std::io::ErrorKind),
}

impl Got {
    /// How long until the next time.
    #[must_use]
    pub fn wait(self) -> Duration {
        match self {
            Got::Written | Got::Same => EVERY,
            Got::NoneYet(wait) => wait,
            Got::Nothing => RETRY_SOON,
            Got::Refused | Got::Disk(_) => RETRY_SLOW,
        }
    }
}

/// Asks on a connection that presented `service`'s certificate, and keeps
/// the answer if it is another list than the one kept.
pub fn ask(data: &impl Data, service: Service, conn: &mut impl Channel) -> Got {
    if conn.send(&Message::Fetch(Fetch::Brokers)).is_err() {
        return Got::Nothing;
    }
    let list = match conn.receive() {
        Ok(Message::Fetched { value }) if is_list(&value) => value,
        Ok(Message::Refused(Refusal::Retry(wait))) => {
            return Got::NoneYet(wait.clamp(CHECK_EVERY, RETRY_SLOW));
        }
        Ok(_) => return Got::Refused,
        Err(_) => return Got::Nothing,
    };
    let path = format!("{CREDENTIALS}/{}/{FILE}", service.name());
    if data
        .read(&path, MAX_ENV_VALUE)
        .is_ok_and(|kept| *kept == list)
    {
        return Got::Same;
    }
    match data.write(&path, &list, MODE_CREDENTIAL) {
        Ok(()) => Got::Written,
        Err(e) => Got::Disk(e.kind()),
    }
}

#[cfg(test)]
mod tests;
