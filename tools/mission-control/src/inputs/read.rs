//! What a cluster's program reads and whether data comes, in the words the
//! pages show. In the desktop build only.

use std::time::Duration;

use ninelives_reader::cluster::Standing;
use ninelives_reader::expect::{self, Last, Pace, words};
use ninelives_reader::felix::Felix;
use ninelives_reader::path::{StreamRef, parse_path};

use super::{Expected, Input, Lately, Now, parts};
use crate::connect::Form;
use crate::feed::{Millis, stamp};
use crate::follow::{clean, said};

/// For the last records of one stream.
const WITHIN: Duration = Duration::from_secs(20);

/// The inputs of a program that was found as `at` says, at the time `now`.
pub(crate) fn inputs(at: &Standing, now: Millis) -> Vec<Input> {
    let now = now.saturating_mul(1_000);
    let inputs = (1..).zip(&at.spec.inputs);
    inputs
        .map(|(number, stream)| Input {
            number,
            path: clean(&StreamRef::named(stream).path()),
            expected: at
                .expected
                .iter()
                .find(|e| e.input == number)
                .map(|e| expected(e, now)),
        })
        .collect()
}

fn expected(found: &expect::Expected, now: u64) -> Expected {
    let (every, in_words) = match &found.pace {
        Ok(pace) => (pace.to_string(), words(pace.seconds())),
        Err(_) => (String::new(), "a time this app cannot read".to_string()),
    };
    let last = match found.last {
        Last::At { micros, .. } => Some(stamp(micros / 1_000)),
        _ => None,
    };
    let now = match found.stands(now) {
        expect::Standing::Arrives { .. } => Now::Arrives,
        expect::Standing::Stopped { ago } => Now::Stopped(ago.map(words)),
        expect::Standing::Waits => Now::Waits,
        expect::Standing::NeverCame { waited } => Now::NeverCame(words(waited)),
        expect::Standing::Unknown => Now::Unknown(match (&found.pace, &found.last) {
            (Err(why), _) => clean(why),
            (_, Last::Unread(error)) => said(error),
            _ => "the stream ends in records of felixd's own".to_string(),
        }),
    };
    Expected {
        every,
        words: in_words,
        now,
        last,
    }
}

/// How long nothing may come when data is expected every `every`, in words, or
/// why that is no time.
pub(crate) fn allows(every: &str) -> Result<String, String> {
    match Pace::read(every) {
        Ok(pace) => Ok(words(pace.allows())),
        Err(_) => {
            Err("Give a whole number, for a second at least and 30 days at most.".to_string())
        }
    }
}

/// How data came lately on the stream at `path`, over a connection of its own.
pub(crate) async fn lately(form: Form, path: String) -> Result<Lately, String> {
    let conn =
        crate::live::conn(&form).map_err(|_| "The connection's settings changed.".to_string())?;
    let stream = parse_path(&path).map_err(|why| clean(&why.to_string()))?;
    let read = async {
        let felix = Felix::connect(&conn)
            .await
            .map_err(|why| clean(&format!("{why:#}")))?;
        let times = expect::recent(&felix, &stream.name).await;
        times.map_err(|why| said(&why))
    };
    let late = |_| Err("the cluster is slow to answer".to_string());
    let times = tokio::time::timeout(WITHIN, read)
        .await
        .unwrap_or_else(late)?;
    Ok(Lately {
        last: times.last().map(|micros| stamp(micros / 1_000)),
        keeps: expect::suggest(&times).and_then(|pace| {
            let (number, unit) = parts(&pace.to_string())?;
            Some((number, unit, words(pace.seconds())))
        }),
    })
}
