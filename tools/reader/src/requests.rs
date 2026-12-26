//! The latest requests on `sys.intake`, and what admission answered.

use std::time::Duration;

use felixd_core::admission::{Decision, Outcome, Request};
use felixd_core::spec::WorkloadState;
use felixd_core::{names, output};

use crate::cluster::{end_from, end_of};
use crate::conn::Conn;
use crate::once;
use crate::path::StreamRef;
use crate::walk::{Log, ReadError, Rec, known_tail};

/// Admission writes claims and trims between its answers, so a look goes
/// further back for those than for the requests.
const ANSWERS_PER_REQUEST: u64 = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// The request's offset on `sys.intake`.
    pub offset: u64,
    /// When it was written, in microseconds since 1970.
    pub micros: u64,
    /// Who the broker let write it, when it recorded that.
    pub by: Option<String>,
    /// The workload it names, and whether it stops it. `None` when it does
    /// not decode; anyone who may publish there can write anything.
    pub what: Option<(String, Change)>,
    pub answer: Answer,
    /// The answer's offset on admission's output stream.
    pub answered_at: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Run it, or change it if it runs.
    Run,
    Stop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Admission has not got to it.
    Waiting,
    Accepted,
    Refused {
        reason: String,
        detail: String,
    },
    /// Admission is past it, and its answer was not found or not read.
    Unknown,
}

/// The last `most` requests, newest first.
pub async fn latest<L: Log>(log: &L, most: u64) -> Result<Vec<Asked>, ReadError> {
    let (_, asked) = end_of(log, names::INTAKE, most).await?;
    if asked.is_empty() {
        return Ok(Vec::new());
    }
    let (_, answered) = answers(log, most).await?;
    Ok(matched(&asked, &answered, false))
}

/// The last requests, and how much of `sys.intake` was read to find them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadBack {
    /// Newest first.
    pub asked: Vec<Asked>,
    /// Every offset from this one up to `tail` was read.
    pub from: u64,
    /// The offset the next request gets.
    pub tail: u64,
    /// The oldest offset Felix holds. Above 0, the ones before are gone.
    /// Between this and `from`, it holds requests that were not read.
    pub oldest: u64,
}

impl ReadBack {
    /// The last offset read, when any was.
    pub fn last(&self) -> Option<u64> {
        self.tail.checked_sub(1).filter(|last| *last >= self.from)
    }
}

/// As [`latest`], and says what was read. A request whose answer may be
/// before the answers read is [`Answer::Unknown`], not waiting.
///
/// It is an error when Felix knows no `sys.intake`, never an empty answer: the
/// stream is made with the cluster, and a broker that just came up may not know
/// one that has records.
pub async fn read_back<L: Log>(log: &L, most: u64) -> Result<ReadBack, ReadError> {
    let intake = StreamRef::named(names::INTAKE);
    if known_tail(log, &intake).await?.is_none() {
        return Err(ReadError::Unassigned);
    }
    let (tail, from, asked) = end_from(log, names::INTAKE, most).await?;
    let asked = if asked.is_empty() {
        Vec::new()
    } else {
        let decided = StreamRef::named(&names::output_stream(names::ADMISSION));
        let unserved = known_tail(log, &decided).await?.is_none();
        let (answers_from, answered) = answers(log, most).await?;
        matched(&asked, &answered, answers_from > 0 || unserved)
    };
    // Reading offset 0 says whether what is before the window is still held.
    let oldest = if from == 0 {
        0
    } else {
        match log.page(&intake, 0, 1).await {
            Ok(_) => 0,
            // A trim since the read took nothing this read missed.
            Err(ReadError::Trimmed { oldest }) => oldest.min(from),
            Err(e) => return Err(e),
        }
    };
    Ok(ReadBack {
        asked,
        from,
        tail,
        oldest,
    })
}

/// Connects and reads them once, for `within` at most.
pub async fn read_back_once(
    conn: &Conn,
    most: u64,
    within: Duration,
) -> Result<ReadBack, ReadError> {
    let log = once::connect(conn, within)
        .await
        .map_err(ReadError::Failed)?;
    read_back(&log, most).await
}

/// The end of admission's answers, and the offset it was read from. Read after
/// the requests, so an answer to the last one can be in it.
async fn answers<L: Log>(log: &L, most: u64) -> Result<(u64, Vec<Rec>), ReadError> {
    let stream = names::output_stream(names::ADMISSION);
    let look = most.saturating_mul(ANSWERS_PER_REQUEST);
    let (_, from, answered) = end_from(log, &stream, look).await?;
    Ok((from, answered))
}

/// Each request with its answer, newest first. `cut` says that answers before
/// those given were not read.
fn matched(asked: &[Rec], answered: &[Rec], cut: bool) -> Vec<Asked> {
    let answered: Vec<(u64, u64, Answer)> = answered
        .iter()
        .filter_map(|r| answer(r).map(|(request, answer)| (request, r.offset, answer)))
        .collect();
    let upto = answered.iter().map(|(request, ..)| *request).max();
    asked
        .iter()
        .rev()
        .map(|r| {
            let found = answered
                .iter()
                .rev()
                .find(|(request, ..)| *request == r.offset);
            Asked {
                offset: r.offset,
                micros: r.timestamp_micros,
                by: r.publisher.clone(),
                what: Request::decode(&r.payload).ok().map(|request| {
                    let change = match request.spec.state {
                        WorkloadState::Stopped => Change::Stop,
                        _ => Change::Run,
                    };
                    (request.id, change)
                }),
                answer: match found {
                    Some((_, _, answer)) => answer.clone(),
                    // Admission takes requests in order.
                    None if upto.map_or(cut, |upto| r.offset < upto) => Answer::Unknown,
                    None => Answer::Waiting,
                },
                answered_at: found.map(|(_, at, _)| *at),
            }
        })
        .collect()
}

/// The request a record of admission's answers, and the answer.
fn answer(record: &Rec) -> Option<(u64, Answer)> {
    match output::decode(&record.payload).ok()? {
        output::Record::Output(written, out) => Some(match Decision::decode(out.payload) {
            Ok(decision) => {
                let answer = match decision.outcome {
                    Outcome::Accepted { .. } => Answer::Accepted,
                    Outcome::Rejected { reason, detail } => Answer::Refused {
                        reason: reason.to_string(),
                        detail,
                    },
                };
                (decision.request, answer)
            }
            Err(_) => (written.header.input_offset, Answer::Unknown),
        }),
        // The step itself failed on the request.
        output::Record::Rejection(written, rejected) => Some((
            written.header.input_offset,
            Answer::Refused {
                reason: format!("code {}", rejected.code),
                detail: String::from_utf8_lossy(rejected.detail).into_owned(),
            },
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use felixd_core::admission::Reason;

    use super::*;
    use crate::testing::{MemLog, claim, module, output as written, run};

    fn request(id: &str, state: &str) -> Vec<u8> {
        let spec = format!(
            r#"{{"module":"{}","input":"sensors.temp","output":"wl.{id}.out","state":"{state}"}}"#,
            module('a')
        );
        format!(
            r#"{{"format":1,"id":"{id}","spec":{spec},"module_bytes":9,"replication_factor":3}}"#
        )
        .into_bytes()
    }

    fn decided(request: u64, outcome: Outcome) -> Vec<u8> {
        let decision = Decision {
            format: 1,
            request,
            id: String::new(),
            requester: None,
            reads: None,
            owned_inputs: Vec::new(),
            outcome,
        };
        written(1, request, &decision.encode())
    }

    fn refusal(detail: &str) -> Outcome {
        Outcome::Rejected {
            reason: Reason::NotOwner,
            detail: detail.to_owned(),
        }
    }

    fn accepted() -> Outcome {
        let asked = Request::decode(&request("a", "running")).unwrap();
        Outcome::Accepted {
            spec: asked.spec,
            module_bytes: 9,
            replication_factor: 3,
        }
    }

    const ANSWERS: &str = "wl.admission.out";

    #[test]
    fn each_request_has_its_own_answer_newest_first() {
        let mut log = MemLog::default();
        log.put("sys.intake", 4, request("a", "running"));
        log.put("sys.intake", 5, request("b", "stopped"));
        log.put("sys.intake", 6, b"{not json".to_vec());
        log.put(ANSWERS, 0, claim(1, None, "node-a"));
        log.put(ANSWERS, 1, decided(4, accepted()));
        log.put(ANSWERS, 2, decided(5, refusal("owned by sam")));

        let found = run(latest(&log, 10)).unwrap();
        let offsets: Vec<u64> = found.iter().map(|a| a.offset).collect();
        assert_eq!(offsets, [6, 5, 4]);
        assert_eq!(
            (&found[0].what, &found[0].answer),
            (&None, &Answer::Waiting)
        );
        assert_eq!(
            (found[0].answered_at, found[1].answered_at),
            (None, Some(2))
        );
        assert_eq!(found[1].what, Some(("b".to_owned(), Change::Stop)));
        assert_eq!(
            found[1].answer,
            Answer::Refused {
                reason: "not_owner".to_owned(),
                detail: "owned by sam".to_owned()
            }
        );
        assert_eq!(found[2].what, Some(("a".to_owned(), Change::Run)));
        assert_eq!(found[2].answer, Answer::Accepted);
        assert_eq!(found[2].by.as_deref(), Some("sys.intake-writer"));
    }

    #[test]
    fn a_request_admission_went_past_is_not_said_to_wait() {
        let mut log = MemLog::default();
        for (offset, id) in [(4, "a"), (5, "b"), (6, "c")] {
            log.put("sys.intake", offset, request(id, "running"));
        }
        log.put(ANSWERS, 9, written(1, 4, b"a newer kind of answer"));
        log.put(ANSWERS, 10, decided(5, accepted()));
        let answers: Vec<Answer> = run(latest(&log, 10))
            .unwrap()
            .into_iter()
            .map(|a| a.answer)
            .collect();
        assert_eq!(
            answers,
            [Answer::Waiting, Answer::Accepted, Answer::Unknown]
        );
    }

    #[test]
    fn a_cluster_nobody_asked_has_no_requests() {
        assert_eq!(run(latest(&MemLog::default(), 10)), Ok(Vec::new()));
    }

    /// Requests at offsets `0..count`, each accepted.
    fn answered(count: u64) -> MemLog {
        let mut log = MemLog::default();
        for offset in 0..count {
            log.put("sys.intake", offset, request("a", "running"));
            log.put(ANSWERS, offset, decided(offset, accepted()));
        }
        log
    }

    fn span(found: &ReadBack) -> (u64, Option<u64>, u64, u64) {
        (found.from, found.last(), found.tail, found.oldest)
    }

    #[test]
    fn a_read_from_the_first_request_has_offset_0() {
        let found = run(read_back(&answered(3), 10)).unwrap();
        assert_eq!(span(&found), (0, Some(2), 3, 0));
        let offsets: Vec<u64> = found.asked.iter().map(|a| a.offset).collect();
        assert_eq!(offsets, [2, 1, 0]);
        assert_eq!(found.asked[2].answer, Answer::Accepted);
    }

    #[test]
    fn a_window_smaller_than_the_stream_says_where_it_starts() {
        let found = run(read_back(&answered(10), 4)).unwrap();
        assert_eq!(span(&found), (6, Some(9), 10, 0));
        assert_eq!(found.asked.len(), 4);
    }

    #[test]
    fn a_trimmed_stream_says_the_oldest_it_holds() {
        let mut log = answered(10);
        log.floors.insert("sys.intake".to_owned(), 3);
        let all = run(read_back(&log, 20)).unwrap();
        assert_eq!(span(&all), (3, Some(9), 10, 3));
        assert_eq!(all.asked.len(), 7);
        // Trimmed, and more left out by the limit.
        let few = run(read_back(&log, 2)).unwrap();
        assert_eq!(span(&few), (8, Some(9), 10, 3));
        log.floors.insert("sys.intake".to_owned(), 10);
        let none = run(read_back(&log, 20)).unwrap();
        assert_eq!(span(&none), (10, None, 10, 10));
        assert!(none.asked.is_empty());
    }

    #[test]
    fn an_empty_stream_has_nothing_read_and_a_missing_one_is_an_error() {
        let mut log = MemLog::default();
        assert_eq!(run(read_back(&log, 10)), Err(ReadError::Unassigned));
        log.streams.insert("sys.intake".to_owned(), Vec::new());
        let found = run(read_back(&log, 10)).unwrap();
        assert_eq!(span(&found), (0, None, 0, 0));
        assert!(found.asked.is_empty());
    }

    #[test]
    fn without_admissions_answers_no_request_is_said_to_wait() {
        let mut log = MemLog::default();
        log.put("sys.intake", 0, request("a", "running"));
        let found = run(read_back(&log, 10)).unwrap();
        assert_eq!(found.asked[0].answer, Answer::Unknown);
    }

    #[test]
    fn an_answer_before_the_ones_read_is_not_said_to_be_waited_for() {
        let mut log = MemLog::default();
        log.put("sys.intake", 0, request("a", "running"));
        log.put(ANSWERS, 0, decided(0, accepted()));
        for offset in 1..=ANSWERS_PER_REQUEST {
            log.put(ANSWERS, offset, claim(1, None, "node-a"));
        }
        let found = run(read_back(&log, 1)).unwrap();
        assert_eq!(found.asked[0].answer, Answer::Unknown);
        // With all of admission's records read, no answer means none yet.
        log.streams.get_mut(ANSWERS).unwrap().remove(0);
        let found = run(read_back(&log, 10)).unwrap();
        assert_eq!(found.asked[0].answer, Answer::Waiting);
    }

    #[test]
    fn only_the_latest_are_read() {
        let mut log = MemLog::default();
        for offset in 0..90 {
            log.put("sys.intake", offset, request("a", "running"));
        }
        let found = run(latest(&log, 5)).unwrap();
        assert_eq!((found.len(), found[0].offset), (5, 89));
        assert!(log.reads.get() <= 5);
    }
}
