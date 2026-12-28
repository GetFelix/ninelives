//! Reads the newest records a program wrote. In the desktop build only.

use std::collections::BTreeSet;
use std::time::Duration;

use ninelives_reader::records::{Listed, Recent, read_recent};
use ninelives_reader::walk::{StepResult, What};

use crate::connect;
use crate::feed::stamp;
use crate::follow::{clean, cut};
use crate::peek::{Peek, Written};

/// One read, as Felix takes it. A name written less often than this isn't
/// found, and a person can still type it.
const LAST: u64 = 256;
const WITHIN: Duration = Duration::from_secs(20);
/// The most names listed. A record's name can be anything.
const NAMES: usize = 12;

pub(crate) async fn peek(on: connect::Form, id: String) -> Peek {
    let Ok(conn) = crate::live::conn(&on) else {
        return Peek::Failed("The connection's settings changed.".to_string());
    };
    match read_recent(&conn, &id, LAST, WITHIN).await {
        Ok(recent) => Peek::Found(newest(&recent)),
        Err(why) => Peek::Failed(format!("Its records could not be read: {}.", clean(&why))),
    }
}

fn newest(recent: &Recent) -> Vec<Written> {
    let mut seen = BTreeSet::new();
    let written = recent.records.iter().rev().filter_map(written);
    let first = written.filter(|w| seen.insert(w.name.clone()));
    first.take(NAMES).collect()
}

fn written(record: &Listed) -> Option<Written> {
    let Ok(What::Step(step)) = &record.what else {
        return None;
    };
    let StepResult::Output { name, payload, .. } = &step.result else {
        return None;
    };
    // JSON has line ends between its parts alone, so they part nothing else.
    let text = String::from_utf8_lossy(&payload.kept).replace(['\n', '\r', '\t'], " ");
    Some(Written {
        name: clean(name),
        at: record.at.path(),
        time: stamp(record.meta.timestamp_micros / 1000),
        record: cut(&text, payload.kept.len()),
        cut: payload.len > payload.kept.len(),
    })
}

#[cfg(test)]
mod tests {
    use ninelives_reader::records::recent;
    use ninelives_reader::testing::{pipeline, run};

    use super::*;

    #[test]
    fn the_newest_of_each_name_is_found_and_no_claim() {
        let recent = run(recent(&pipeline(), "stats", LAST)).unwrap();
        let all: Vec<Written> = recent.records.iter().filter_map(written).collect();
        assert!(!all.is_empty() && all.len() < recent.records.len());
        let found = newest(&recent);
        let names: BTreeSet<&str> = found.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(names.len(), found.len());
        assert_eq!(found.first(), all.last());
    }
}
