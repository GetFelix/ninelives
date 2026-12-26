//! A read that failed, in words for people.

use anyhow::anyhow;

use crate::path::StreamRef;
use crate::walk::ReadError;

/// A read error as an error, naming the stream.
pub fn failed(stream: &StreamRef, error: ReadError) -> anyhow::Error {
    match error {
        ReadError::Trimmed { oldest } => Trimmed {
            stream: stream.name.clone(),
            oldest,
        }
        .into(),
        ReadError::NotWritten => anyhow!("{} has no record there yet", stream.name),
        ReadError::NoStream => anyhow!("Felix knows no stream {}", stream.name),
        ReadError::Unassigned => anyhow!(
            "Felix knows no stream {}, or it was made a moment ago",
            stream.name
        ),
        ReadError::NotReady(why) | ReadError::Refused(why) | ReadError::Failed(why) => {
            anyhow!("reading {}: {why}", stream.name)
        }
    }
}

/// A read error as an error, for a caller that says what it was reading.
pub fn said(error: ReadError) -> anyhow::Error {
    match error {
        ReadError::Trimmed { oldest } => {
            anyhow!("Felix holds the stream only from offset {oldest}")
        }
        ReadError::NotWritten => anyhow!("past the stream's end"),
        ReadError::NoStream => anyhow!("Felix knows no such stream"),
        ReadError::Unassigned => {
            anyhow!("no broker has it: it does not exist, or was made a moment ago")
        }
        ReadError::NotReady(why) => anyhow!("no broker serves it right now: {why}"),
        ReadError::Refused(why) | ReadError::Failed(why) => anyhow!("{why}"),
    }
}

/// Felix holds `stream` only from `oldest` on.
#[derive(Debug)]
pub struct Trimmed {
    pub stream: String,
    pub oldest: u64,
}

impl std::fmt::Display for Trimmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} no longer holds records below offset {}",
            self.stream, self.oldest
        )
    }
}

impl std::error::Error for Trimmed {}
