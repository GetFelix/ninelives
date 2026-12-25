//! Following a cluster: look, say what was found, look again.
//!
//! It polls. Felix can push a cache's changes, but how far behind a workload
//! is comes from the ends of its streams, and those have to be asked for.

use std::pin::pin;
use std::time::Duration;

use futures_util::future::join4;
use tokio::time::{sleep, timeout};

use crate::cluster::{self, Caches, Look, Memory, Unread};
use crate::conn::{self, Conn};
use crate::felix::Felix;
use crate::names::{self, Names};
use crate::requests::{self, Asked};
use crate::resources::{self, Kind, Listed};
use crate::walk::{Log, ReadError};

/// Between two looks.
const EVERY: Duration = Duration::from_secs(2);
/// Before connecting again.
const AGAIN: Duration = Duration::from_secs(5);
/// A look that takes longer makes the last one an old one: felixd moves a
/// lost node's workloads in about this time.
const SLOW: Duration = Duration::from_secs(10);
/// A look that takes longer, and longer than one answer may, is given up.
const TOO_LONG: Duration = Duration::from_secs(30);
/// How many of the latest requests a look reads.
const REQUESTS: u64 = 50;
/// How long the names, or a kind's resources, may take in one look, so that
/// neither holds up the workloads.
const PART: Duration = Duration::from_secs(5);

/// What came of following the cluster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum News {
    Cluster(Result<Look, ReadError>),
    Requests(Result<Vec<Asked>, ReadError>),
    /// The name service's tree.
    Names {
        /// The view of the principal the token names, as [`names::list`] takes
        /// it, when it has one of its own.
        own: Option<String>,
        found: Result<Names, names::Unread>,
    },
    /// Every resource of a kind that has computed paths.
    Resources(&'static Kind, Result<Listed, ReadError>),
    /// A look is still under way, and what was last found is getting old.
    Slow,
    /// Nothing can be read, and why. It connects again.
    Lost(String),
}

/// Follows the cluster until the caller drops this. Each connection reads the
/// token and certificate files again, so a new token is taken up.
pub async fn follow(conn: &Conn, mut tell: impl FnMut(News)) -> ! {
    let memory = Memory::default();
    loop {
        let files = conn::changed(conn);
        let renewed = || conn::changed(conn) != files;
        match Felix::check(conn).await {
            Ok(felix) => {
                let token = conn::read_token(&conn.token_file).ok();
                let own = token
                    .and_then(|token| names::principal(&token))
                    .and_then(|principal| names::own_view(&principal));
                watch(&felix, &memory, own, conn.timeout, &renewed, &mut tell).await;
            }
            Err(faults) => {
                let why: Vec<String> = faults.into_iter().map(|(_, why)| why).collect();
                tell(News::Lost(why.join(" ")));
            }
        }
        sleep(AGAIN).await;
    }
}

/// Whether the token may not read something a look reads.
fn refused(
    look: &Result<Look, ReadError>,
    asked: &Result<Vec<Asked>, ReadError>,
    tree: &Result<Names, names::Unread>,
    kinds: &[(&Kind, Result<Listed, ReadError>)],
) -> bool {
    let no = |e: &ReadError| matches!(e, ReadError::Refused(_));
    asked.as_ref().is_err_and(no)
        || matches!(tree, Err(names::Unread::Read { error, .. }) if no(error))
        || kinds.iter().any(|(_, k)| k.as_ref().is_err_and(no))
        || match look {
            Err(e) => no(e),
            Ok(look) => {
                let row = |e: &Unread| matches!(e, Unread::Read(e) if no(e));
                look.nodes.as_ref().is_err_and(no)
                    || look
                        .workloads
                        .iter()
                        .any(|w| w.found.as_ref().is_err_and(row))
            }
        }
}

/// Looks again and again until the connection fails, or something is refused
/// and the files the connection reads are `renewed`.
async fn watch<L: Log + Caches>(
    log: &L,
    memory: &Memory,
    own: Option<String>,
    answer: Duration,
    renewed: &impl Fn() -> bool,
    tell: &mut impl FnMut(News),
) {
    let most = answer.max(TOO_LONG);
    let mut tree = None;
    loop {
        let mut looking = pin!(join4(
            cluster::look(log, memory),
            requests::latest(log, REQUESTS),
            tree_of(log, tree.take()),
            kinds(log),
        ));
        let found = match timeout(SLOW, &mut looking).await {
            Ok(found) => Ok(found),
            Err(_) => {
                tell(News::Slow);
                timeout(most.saturating_sub(SLOW), looking).await
            }
        };
        let Ok((look, asked, names, kinds)) = found else {
            tell(News::Lost(format!(
                "The cluster could not be read within {} seconds.",
                most.as_secs()
            )));
            return;
        };
        let again = matches!(look, Err(ReadError::Failed(_)))
            || (refused(&look, &asked, &names, &kinds) && renewed());
        if let Ok(Names::Read(read)) = &names {
            tree = Some(read.clone());
        }
        tell(News::Cluster(look));
        tell(News::Requests(asked));
        tell(News::Names {
            own: own.clone(),
            found: names,
        });
        for (kind, listed) in kinds {
            tell(News::Resources(kind, listed));
        }
        if again {
            return;
        }
        sleep(EVERY).await;
    }
}

/// The name service's tree, given what the last look read of it.
async fn tree_of<L: Log>(log: &L, before: Option<names::Read>) -> Result<Names, names::Unread> {
    let read = async {
        match before {
            Some(read) => names::again(log, read).await,
            None => names::read(log).await,
        }
    };
    timeout(PART, read).await.unwrap_or_else(|_| {
        Err(names::Unread::Read {
            what: format!("the outputs of {}", names::WORKLOAD),
            error: late(),
        })
    })
}

/// The resources of every kind that has computed paths.
async fn kinds<L: Caches>(log: &L) -> Vec<(&'static Kind, Result<Listed, ReadError>)> {
    let mut all = Vec::new();
    for kind in &resources::KINDS {
        let listed = timeout(PART, resources::list(log, kind)).await;
        all.push((kind, listed.unwrap_or_else(|_| Err(late()))));
    }
    all
}

fn late() -> ReadError {
    ReadError::NotReady(format!("no answer within {} seconds", PART.as_secs()))
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;
    use crate::testing::names::{put_change, running};
    use crate::testing::{MemLog, run};

    /// What `watch` says of `log` in its first `within`, and when.
    fn heard(log: &MemLog, within: Duration, renewed: bool) -> Vec<(u64, News)> {
        let mut news = Vec::new();
        run(async {
            let began = Instant::now();
            let mut tell = |n| news.push((began.elapsed().as_secs(), n));
            let memory = Memory::default();
            let answer = Duration::from_secs(5);
            let renewed = || renewed;
            let watching = watch(log, &memory, None, answer, &renewed, &mut tell);
            let _ = timeout(within, watching).await;
        });
        news
    }

    #[test]
    fn it_looks_again_and_again() {
        let news = heard(&MemLog::default(), Duration::from_secs(5), true);
        let looks: Vec<u64> = news
            .iter()
            .filter(|(_, n)| matches!(n, News::Cluster(Ok(_))))
            .map(|(at, _)| *at)
            .collect();
        assert_eq!(looks, [0, 2, 4]);
    }

    #[test]
    fn each_look_has_the_names_and_the_resources() {
        let mut log = running();
        put_change(&mut log, 0, 0, "root:/svc/a", Some("a"));
        let key = ("desired".to_owned(), "vm-qemu.vm.db".to_owned());
        log.caches.insert(key, b"{}".to_vec());
        let news = heard(&log, Duration::from_secs(5), true);
        let of = |at: u64| {
            let mine = news.iter().filter(move |(t, _)| *t == at);
            mine.map(|(_, n)| n)
        };
        for at in [0, 2, 4] {
            let names = of(at).find_map(|n| match n {
                News::Names {
                    found: Ok(Names::Read(read)),
                    ..
                } => Some(read.tree.len()),
                _ => None,
            });
            assert_eq!(names, Some(1), "{at}");
            let vms = of(at).find_map(|n| match n {
                News::Resources(kind, Ok(listed)) => Some((kind.dir, listed.resources.len())),
                _ => None,
            });
            assert_eq!(vms, Some(("vm", 1)), "{at}");
        }
    }

    #[test]
    fn names_that_do_not_answer_do_not_hold_up_the_workloads() {
        // The spec is there and its streams are not served.
        let mut log = running();
        log.streams.clear();
        let news = heard(&log, Duration::from_secs(6), true);
        assert!(
            news.iter()
                .any(|(at, n)| *at == 5 && matches!(n, News::Cluster(Ok(_)))),
            "{news:?}"
        );
        assert!(
            news.iter()
                .any(|(_, n)| matches!(n, News::Names { found: Err(_), .. }))
        );
    }

    #[test]
    fn a_slow_look_is_said_before_it_is_given_up() {
        let log = MemLog {
            delay: Duration::from_secs(12),
            ..MemLog::default()
        };
        let news = heard(&log, Duration::from_secs(100), false);
        assert_eq!(news[0], (10, News::Slow));
        assert!(matches!(news.last(), Some((30, News::Lost(_)))), "{news:?}");
    }

    #[test]
    fn a_failed_connection_ends_it_and_a_refusal_does_not() {
        let mut log = MemLog {
            broken: Some(ReadError::Failed("closed".into())),
            ..MemLog::default()
        };
        let news = heard(&log, Duration::from_secs(9), false);
        assert_eq!(news.len(), 4, "{news:?}");
        log.broken = Some(ReadError::Refused("no".into()));
        assert!(heard(&log, Duration::from_secs(9), false).len() > 4);
        // Until there may be a token that is allowed to.
        assert_eq!(heard(&log, Duration::from_secs(9), true).len(), 4);
    }
}
