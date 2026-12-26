//! What a service says in the init's log.

use std::io::Write as _;
use std::time::Duration;

/// The longest wait after something failed.
const LONGEST: Duration = Duration::from_secs(8);

/// The log, with the name of the service that writes to it.
#[derive(Debug, Clone, Copy)]
pub struct Log(pub &'static str);

impl Log {
    /// Text from Felix may be in `line`, so what isn't printable is escaped.
    pub fn say(self, line: &str) {
        let _ = std::io::stderr().write_all(crate::log_line(self.0, line).as_bytes());
    }

    pub fn trouble(self, what: &'static str) -> Trouble {
        Trouble {
            log: self,
            what,
            waited: None,
            said: String::new(),
        }
    }
}

/// Something that fails until it works again. Each reason is said once, not
/// every few seconds.
#[derive(Debug)]
pub struct Trouble {
    log: Log,
    what: &'static str,
    waited: Option<Duration>,
    said: String,
}

impl Trouble {
    /// How long to wait before the next try.
    pub fn wait(&mut self, why: &anyhow::Error) -> Duration {
        let why = format!("{}: {why:#}", self.what);
        if self.said != why {
            self.log.say(&why);
            self.said = why;
        }
        let wait = self
            .waited
            .map_or(Duration::from_secs(1), |w| w.saturating_mul(2));
        let wait = wait.min(LONGEST);
        self.waited = Some(wait);
        wait
    }

    pub fn over(&mut self) {
        self.said.clear();
        if self.waited.take().is_some() {
            self.log.say(&format!("no longer: {}", self.what));
        }
    }
}
