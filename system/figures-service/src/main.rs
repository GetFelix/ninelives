//! `nl-figures` (docs/components/figures.md). See the library.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use nl_figures::report::EVERY_MS;
use nl_figures_service::config::{Config, USAGE};
use nl_figures_service::felix::Sender;
use nl_figures_service::reader::Reader;
use nl_figures_service::waiting::Waiting;
use tokio::sync::Notify;
use tokio::time::MissedTickBehavior;

/// The longest wait after a report that couldn't be sent.
const LONGEST: Duration = Duration::from_secs(8);

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let config = Config::from(std::env::args().skip(1), |key| std::env::var(key).ok());
    let config = match config {
        Ok(config) => config,
        Err(why) => {
            say(&format!("{why}\n\n{USAGE}"));
            return ExitCode::from(2);
        }
    };
    let (machine, incarnation) = (config.machine, config.incarnation);
    let Some(reader) = Reader::new(machine, incarnation, config.places, config.ports) else {
        say("can't read the kernel's boot id");
        return ExitCode::FAILURE;
    };
    let waiting = Queue::default();
    let sender = config.felix.map(Sender::new);
    tokio::join!(read(reader, &waiting), send(sender, &waiting));
    ExitCode::FAILURE
}

#[derive(Default)]
struct Queue {
    waiting: Mutex<Waiting>,
    pushed: Notify,
}

impl Queue {
    fn with<T>(&self, f: impl FnOnce(&mut Waiting) -> T) -> T {
        f(&mut self.waiting.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn first(&self) -> Option<(u64, Vec<u8>)> {
        let refused = |why| say(&format!("a report is left out: {why}"));
        self.with(|waiting| waiting.first(Instant::now(), refused))
    }
}

async fn read(mut reader: Reader, queue: &Queue) {
    let mut every = tokio::time::interval(Duration::from_millis(EVERY_MS));
    // After a stall, no burst of short spans.
    every.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        if let Some((ended, report)) = reader.report().await {
            queue.with(|waiting| waiting.push(ended, report));
            queue.pushed.notify_one();
        }
    }
}

/// Sends what waits, the oldest first. Without a sender, prints it.
async fn send(mut sender: Option<Sender>, queue: &Queue) {
    let mut failed: Option<Duration> = None;
    loop {
        let Some((number, raw)) = queue.first() else {
            queue.pushed.notified().await;
            continue;
        };
        let sent = match &mut sender {
            Some(sender) => sender.send(raw).await,
            None => std::io::stdout()
                .write_all(&[raw, b"\n".to_vec()].concat())
                .map_err(Into::into),
        };
        match sent {
            Ok(()) => {
                queue.with(|waiting| waiting.sent(number));
                if failed.take().is_some() {
                    say("reports are sent again");
                }
            }
            Err(why) => {
                // Said once, not every few seconds.
                if failed.is_none() {
                    say(&format!("reports wait: {why:#}"));
                }
                let wait = failed.map_or(Duration::from_secs(1), |w| w.saturating_mul(2));
                let wait = wait.min(LONGEST);
                failed = Some(wait);
                tokio::time::sleep(wait).await;
            }
        }
    }
}

/// A line for the init's log. Text from Felix may be in it, so what isn't
/// printable is escaped.
fn say(line: &str) {
    let mut out = String::from("nl-figures: ");
    for c in line.chars() {
        match c {
            '\n' | ' '..='~' => out.push(c),
            c => out.extend(c.escape_default()),
        }
    }
    out.push('\n');
    let _ = std::io::stderr().write_all(out.as_bytes());
}
