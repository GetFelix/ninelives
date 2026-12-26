//! What goes wrong, and what the init's log says of it.

use std::io::Write as _;
use std::time::Duration;

use crate::log_line;

/// The longest wait after something failed.
const LONGEST: Duration = Duration::from_secs(8);

/// Something that fails until it works again: said once, not every few seconds.
pub struct Trouble {
    service: &'static str,
    what: &'static str,
    waited: Option<Duration>,
}

impl Trouble {
    pub fn new(service: &'static str, what: &'static str) -> Trouble {
        Trouble {
            service,
            what,
            waited: None,
        }
    }

    /// How long to wait before the next try.
    pub fn wait(&mut self, why: &anyhow::Error) -> Duration {
        if self.waited.is_none() {
            say(self.service, &format!("{}: {why:#}", self.what));
        }
        let wait = self
            .waited
            .map_or(Duration::from_secs(1), |w| w.saturating_mul(2));
        let wait = wait.min(LONGEST);
        self.waited = Some(wait);
        wait
    }

    pub fn over(&mut self) {
        if self.waited.take().is_some() {
            say(self.service, &format!("no longer: {}", self.what));
        }
    }
}

/// A line for the init's log, from `service`.
pub fn say(service: &str, line: &str) {
    let _ = std::io::stderr().write_all(log_line(service, line).as_bytes());
}
