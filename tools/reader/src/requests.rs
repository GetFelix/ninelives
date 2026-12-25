//! The latest requests on `sys.intake`, and what admission answered.

use felixd_core::admission::{Decision, Outcome, Request};
use felixd_core::spec::WorkloadState;
use felixd_core::{names, output};

use crate::cluster::end_of;
use crate::walk::{Log, ReadError, Rec};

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
    // Read after the requests, so an answer to the last one can be in it.
    let answers = names::output_stream(names::ADMISSION);
    let look = most.saturating_mul(ANSWERS_PER_REQUEST);
    let (_, answered) = end_of(log, &answers, look).await?;
    let answered: Vec<(u64, u64, Answer)> = answered
        .iter()
        .filter_map(|r| answer(r).map(|(request, answer)| (request, r.offset, answer)))
        .collect();
    let upto = answered.iter().map(|(request, ..)| *request).max();
    Ok(asked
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
                    None if upto.is_some_and(|upto| r.offset < upto) => Answer::Unknown,
                    None => Answer::Waiting,
                },
                answered_at: found.map(|(_, at, _)| *at),
            }
        })
        .collect())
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
