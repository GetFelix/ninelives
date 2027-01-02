//! Following a cluster: look, say what was found, look again.
//!
//! It polls. Felix can push a cache's changes, but how far behind a workload
//! is comes from the ends of its streams, and those have to be asked for.

use std::cell::RefCell;
use std::pin::pin;
use std::time::Duration;

use futures_util::future::{join, select};
use tokio::time::{Instant, sleep, timeout};

use crate::apps::{self, Apps};
use crate::cluster::{self, Caches, Look, Memory, Unread};
use crate::conn::{self, Conn};
use crate::felix::Felix;
use crate::images::{self, Images};
use crate::names::{self, Names};
use crate::networks::{self, Networks};
use crate::requests::{self, Asked};
use crate::resources::{self, Kind, Listed};
use crate::volumes::{self, Volumes};
use crate::walk::{Log, ReadError};

/// Between two looks, or as long as the last one took if that was longer, so
/// that following a large cluster takes at most half of the time.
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
/// Names or a kind's resources that take longer to read are said to be late.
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
    /// Every volume, folded from `vm-placement`'s records on from where the
    /// last look stopped, as `fx ls /vol` folds them from the start; and what
    /// the same records say of each VM.
    Volumes(Result<Volumes, ReadError>),
    /// Every network and lease, folded on in the same way from the address
    /// controller's records.
    Networks(Result<Networks, ReadError>),
    /// Every deployed app folded from admission's accepted app decisions (`/app`).
    Apps(Result<Apps, ReadError>),
    /// Every image listed in the `images` controller's `views` output.
    Images(Result<Images, ReadError>),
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
                let beside = |namespace: &str| felix.beside(namespace);
                let workers_ns = (conn.namespace == volumes::NAMESPACE).then_some("default");
                let watching = watch(
                    &felix,
                    &beside,
                    workers_ns,
                    &memory,
                    own,
                    conn.timeout,
                    &renewed,
                    &mut tell,
                );
                watching.await;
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
fn refused(look: &Result<Look, ReadError>, asked: &Result<Vec<Asked>, ReadError>) -> bool {
    asked.as_ref().is_err_and(no)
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

fn no(error: &ReadError) -> bool {
    matches!(error, ReadError::Refused(_))
}

/// Looks again and again until the connection fails, or something is refused
/// and the files the connection reads are `renewed`. The names and the
/// resources are read apart from the workloads, so neither holds them up.
/// `beside` makes a reader of another namespace, where a kind's desired
/// entries are kept ([`Kind::control`]). When `workers_ns` is set (such as
/// `"default"` while connected to `"system"`), worker/compute/storage nodes
/// and driver observations from `workers_ns` are merged into the view.
#[allow(clippy::too_many_arguments)]
async fn watch<L: Log + Caches, C: Log + Caches>(
    log: &L,
    beside: &impl Fn(&str) -> C,
    workers_ns: Option<&str>,
    memory: &Memory,
    own: Option<String>,
    answer: Duration,
    renewed: &impl Fn() -> bool,
    tell: &mut impl FnMut(News),
) {
    let tell = RefCell::new(tell);
    let tell = |news| tell.borrow_mut()(news);
    let cluster = pin!(watch_cluster(
        log, beside, workers_ns, memory, answer, renewed, &tell
    ));
    let names = pin!(watch_names(log, own, renewed, &tell));
    let kinds = pin!(watch_kinds(log, beside, workers_ns, renewed, &tell));
    select(cluster, select(names, kinds)).await;
}

async fn watch_cluster<L: Log + Caches, C: Caches>(
    log: &L,
    beside: &impl Fn(&str) -> C,
    workers_ns: Option<&str>,
    memory: &Memory,
    answer: Duration,
    renewed: &impl Fn() -> bool,
    tell: &impl Fn(News),
) {
    let most = answer.max(TOO_LONG);
    let extra_reader = workers_ns.map(beside);
    let mut last_extra: std::collections::BTreeMap<String, crate::cluster::Node> =
        std::collections::BTreeMap::new();
    loop {
        let began = Instant::now();
        let mut looking = pin!(join(
            cluster::look(log, memory),
            requests::latest(log, REQUESTS),
        ));
        let found = match timeout(SLOW, &mut looking).await {
            Ok(found) => Ok(found),
            Err(_) => {
                tell(News::Slow);
                timeout(most.saturating_sub(SLOW), looking).await
            }
        };
        let Ok((mut look, asked)) = found else {
            tell(News::Lost(format!(
                "The cluster could not be read within {} seconds.",
                most.as_secs()
            )));
            return;
        };
        if let (Some(extra_reader), Ok(found_look)) = (&extra_reader, &mut look)
            && let Ok(nodes) = &mut found_look.nodes
        {
            if let Ok(Ok(extra)) = timeout(SLOW, cluster::machines(extra_reader)).await {
                last_extra = extra;
            }
            for (id, node) in &last_extra {
                nodes.entry(id.clone()).or_insert_with(|| node.clone());
            }
        }
        let took = began.elapsed();
        let failed = match &look {
            Err(ReadError::Failed(why)) => Some(why.clone()),
            _ => None,
        };
        let again = refused(&look, &asked) && renewed();
        tell(News::Cluster(look));
        tell(News::Requests(asked));
        if let Some(why) = failed {
            // This ends the other reads too, so what they gave gets old.
            tell(News::Lost(why));
            return;
        }
        if again {
            return;
        }
        sleep(EVERY.max(took)).await;
    }
}

/// The name service's tree, each time from what was last read of it.
async fn watch_names<L: Log>(
    log: &L,
    own: Option<String>,
    renewed: &impl Fn() -> bool,
    tell: &impl Fn(News),
) {
    let mut tree: Option<names::Read> = None;
    loop {
        let reading = async {
            match tree.clone() {
                Some(read) => names::again(log, read).await,
                None => names::read(log).await,
            }
        };
        let say = |found| {
            tell(News::Names {
                own: own.clone(),
                found,
            });
        };
        let found = patient(reading, || {
            say(Err(names::Unread::Read {
                what: format!("the outputs of {}", names::WORKLOAD),
                error: late(),
            }));
        })
        .await;
        let again = matches!(&found, Err(names::Unread::Read { error, .. }) if no(error));
        match &found {
            Ok(Names::Read(read)) => tree = Some(read.clone()),
            Ok(Names::NotRunning) => tree = None,
            // The next look goes on from what is known.
            Err(_) => {}
        }
        say(found);
        if again && renewed() {
            return;
        }
        sleep(EVERY).await;
    }
}

/// The resources of every kind that has computed paths, each with its
/// desired entries read in its control namespace and its observed ones in
/// the driver namespace (`workers_ns`, or the namespace connected to), as
/// `fx ls` reads them; and the volumes and the networks, from their
/// controllers' records, folded on from the last look.
async fn watch_kinds<L: Caches, C: Log + Caches>(
    log: &L,
    beside: &impl Fn(&str) -> C,
    workers_ns: Option<&str>,
    renewed: &impl Fn() -> bool,
    tell: &impl Fn(News),
) {
    let kind_controls: Vec<_> = resources::KINDS.iter().map(|k| beside(k.control)).collect();
    let drivers = workers_ns.map(beside);
    let volumes_control = beside(volumes::NAMESPACE);
    let networks_control = beside(networks::NAMESPACE);
    let apps_control = beside(apps::NAMESPACE);
    let images_control = beside(images::NAMESPACE);
    let mut folded = Volumes::default();
    let mut networks = Networks::default();
    let mut folded_apps = Apps::default();
    loop {
        let mut again = false;
        for (kind, control) in resources::KINDS.iter().zip(&kind_controls) {
            let listed = if let Some(drivers) = &drivers {
                let listing = resources::list(control, drivers, kind);
                patient(listing, || tell(News::Resources(kind, Err(late())))).await
            } else {
                let listing = resources::list(control, log, kind);
                patient(listing, || tell(News::Resources(kind, Err(late())))).await
            };
            again |= listed.as_ref().is_err_and(no);
            tell(News::Resources(kind, listed));
        }
        let more = folded.more(&volumes_control);
        match patient(more, || tell(News::Volumes(Err(late())))).await {
            Ok(()) => tell(News::Volumes(Ok(folded.clone()))),
            Err(error) => {
                again |= no(&error);
                tell(News::Volumes(Err(error)));
            }
        }
        let more = networks.more(&networks_control);
        match patient(more, || tell(News::Networks(Err(late())))).await {
            Ok(()) => tell(News::Networks(Ok(networks.clone()))),
            Err(error) => {
                again |= no(&error);
                tell(News::Networks(Err(error)));
            }
        }
        let more = folded_apps.more(&apps_control);
        match patient(more, || tell(News::Apps(Err(late())))).await {
            Ok(()) => tell(News::Apps(Ok(folded_apps.clone()))),
            Err(error) => {
                again |= no(&error);
                tell(News::Apps(Err(error)));
            }
        }
        let listed_images = images::list(&images_control);
        let listed_images = patient(listed_images, || tell(News::Images(Err(late())))).await;
        again |= listed_images.as_ref().is_err_and(no);
        tell(News::Images(listed_images));
        if again && renewed() {
            return;
        }
        sleep(EVERY).await;
    }
}

/// Waits for `reading` however long it takes, and calls `late` once if that
/// is longer than [`PART`]. Giving up would start it over at each look, and
/// what takes that long once would never be read.
async fn patient<T>(reading: impl Future<Output = T>, late: impl FnOnce()) -> T {
    let mut reading = pin!(reading);
    match timeout(PART, &mut reading).await {
        Ok(found) => found,
        Err(_) => {
            late();
            reading.await
        }
    }
}

fn late() -> ReadError {
    ReadError::NotReady(format!("no answer within {} seconds", PART.as_secs()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::drivers;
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
            let beside = |_: &str| log;
            let watching = watch(
                log, &beside, None, &memory, None, answer, &renewed, &mut tell,
            );
            let _ = timeout(within, watching).await;
        });
        news
    }

    #[test]
    fn system_follow_merges_worker_nodes_and_vm_observations_from_default() {
        let mut system = running();
        let mut default_ns = MemLog::default();
        system.caches.insert(
            ("nodes".to_owned(), "core-1".to_owned()),
            br#"{"version":"0.2.0-preview.7","max_workloads":64}"#.to_vec(),
        );
        default_ns.caches.insert(
            ("nodes".to_owned(), "compute-1".to_owned()),
            br#"{"version":"0.2.0-preview.7","max_workloads":64}"#.to_vec(),
        );
        let entry = drivers::view_entry(3, &drivers::vm_entry("on"));
        drivers::put_view(&mut system, "vm-qemu.vm.db", entry);
        default_ns.caches.insert(
            ("vm-qemu".to_owned(), "vm-qemu.vm.db".to_owned()),
            br#"{"format":1,"value":{"resource":"vm-qemu.vm.db","observed":{"status":{"here":true,"state":"running","version":3},"acted_on":3,"epoch":1,"host":"compute-1"}}}"#
                .to_vec(),
        );

        let mut news = Vec::new();
        run(async {
            let mut tell = |n| news.push(n);
            let memory = Memory::default();
            let answer = Duration::from_secs(5);
            let renewed = || false;
            let beside = |ns: &str| match ns {
                "default" => &default_ns,
                _ => &system,
            };
            let watching = watch(
                &system,
                &beside,
                Some("default"),
                &memory,
                None,
                answer,
                &renewed,
                &mut tell,
            );
            let _ = timeout(Duration::from_secs(1), watching).await;
        });

        let nodes = news
            .iter()
            .find_map(|n| match n {
                News::Cluster(Ok(look)) => look.nodes.as_ref().ok(),
                _ => None,
            })
            .expect("cluster look with nodes");
        assert!(nodes.contains_key("core-1"), "missing core-1: {nodes:?}");
        assert!(
            nodes.contains_key("compute-1"),
            "missing merged compute-1: {nodes:?}"
        );

        let vms = news
            .iter()
            .find_map(|n| match n {
                News::Resources(kind, Ok(listed)) if kind.dir == "vm" => Some(listed),
                _ => None,
            })
            .expect("vm listing");
        assert_eq!(vms.resources.len(), 1);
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
    fn it_rests_as_long_as_a_look_took() {
        // Four caches, a second each.
        let log = MemLog {
            delay: Duration::from_secs(1),
            streams: [("sys.intake".to_owned(), Vec::new())].into(),
            ..MemLog::default()
        };
        let news = heard(&log, Duration::from_secs(13), true);
        let looks = news
            .iter()
            .filter(|(_, n)| matches!(n, News::Cluster(Ok(_))));
        assert_eq!(looks.map(|(at, _)| *at).collect::<Vec<_>>(), [4, 12]);
    }

    #[test]
    fn each_look_has_the_names_and_the_resources() {
        let mut log = running();
        put_change(&mut log, 0, 0, "root:/svc/a", Some("a"));
        let entry = drivers::view_entry(3, &drivers::vm_entry("on"));
        drivers::put_view(&mut log, "vm-qemu.vm.db", entry);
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
    fn each_look_has_the_volumes_and_networks_folded_on_from_the_last() {
        use felixd_core::output::{self, Addressed, OutputHeader};
        let record = |key: &str, payload: &[u8]| {
            let header = OutputHeader {
                input_offset: 1,
                index: 0,
            };
            let addressed = Addressed {
                name: "out",
                key: Some(key.as_bytes()),
                payload,
            };
            output::encode_addressed(header, 2, addressed).unwrap()
        };
        let volume = br#"{"format":1,"id":"v1","length":1,"owner":"ann","made":1}"#;
        let vm = br#"{"format":1,"host":"pve-1","owner":"ann","made":1}"#;
        let mut log = running();
        log.put("wl.vm-placement.out", 0, record("volume/pg", volume));
        log.put("wl.vm-placement.out", 1, record("vm/db", vm));
        log.put("wl.ipam.out", 0, record("network/lab", b"{}"));
        let news = heard(&log, Duration::from_secs(5), true);
        let folded: Vec<_> = news
            .iter()
            .filter_map(|(at, n)| match n {
                News::Volumes(Ok(v)) => Some((*at, "vol", v.volumes.len(), v.vms.len(), v.next)),
                News::Networks(Ok(n)) => {
                    Some((*at, "net", n.networks.len(), n.leases.len(), n.next))
                }
                _ => None,
            })
            .collect();
        let look = |at| [(at, "vol", 1, 1, 2), (at, "net", 1, 0, 1)];
        assert_eq!(folded, [look(0), look(2), look(4)].concat());
    }

    #[test]
    fn names_that_do_not_answer_do_not_hold_up_the_workloads() {
        // The spec is there and its streams are not served.
        let mut log = running();
        log.streams.clear();
        let news = heard(&log, Duration::from_secs(6), true);
        assert!(
            [0, 2, 4].iter().all(|look| news
                .iter()
                .any(|(at, n)| at == look && matches!(n, News::Cluster(Ok(_))))),
            "{news:?}"
        );
        assert!(
            news.iter()
                .any(|(_, n)| matches!(n, News::Names { found: Err(_), .. }))
        );
    }

    /// The names said each time, by how many there are.
    fn names_heard(news: &[(u64, News)]) -> Vec<(u64, Option<usize>)> {
        let names = news.iter().filter_map(|(at, n)| match n {
            News::Names { found, .. } => Some((*at, found)),
            _ => None,
        });
        names
            .map(|(at, found)| match found {
                Ok(Names::Read(read)) => (at, Some(read.tree.len())),
                _ => (at, None),
            })
            .collect()
    }

    #[test]
    fn a_tree_that_takes_long_to_read_is_said_late_and_then_read() {
        let mut log = running();
        put_change(&mut log, 0, 0, "root:/svc/a", Some("a"));
        let out = "wl.names.out".to_owned();
        log.slow.insert(out, Duration::from_secs(12));
        // Asking for a stream that is not there would hold up each look.
        log.streams.insert("sys.intake".to_owned(), Vec::new());
        let news = heard(&log, Duration::from_secs(15), true);
        // Only what is new is read the second time.
        assert_eq!(
            names_heard(&news),
            [(5, None), (12, Some(1)), (14, Some(1))]
        );
        let looks = news.iter().filter(|(_, n)| matches!(n, News::Cluster(_)));
        assert_eq!(looks.count(), 8);
    }

    #[test]
    fn a_slow_look_is_said_before_it_is_given_up() {
        let log = MemLog {
            delay: Duration::from_secs(12),
            ..MemLog::default()
        };
        let news = heard(&log, Duration::from_secs(100), false);
        assert!(news.contains(&(10, News::Slow)), "{news:?}");
        assert!(matches!(news.last(), Some((30, News::Lost(_)))), "{news:?}");
    }

    #[test]
    fn a_failed_connection_ends_it_and_a_refusal_does_not() {
        let mut log = MemLog {
            broken: Some(ReadError::Failed("closed".into())),
            streams: [("sys.intake".to_owned(), Vec::new())].into(),
            ..MemLog::default()
        };
        let news = heard(&log, Duration::from_secs(9), false);
        assert_eq!(news.last(), Some(&(0, News::Lost("closed".into()))));
        log.broken = Some(ReadError::Refused("no".into()));
        let last = |renewed| {
            heard(&log, Duration::from_secs(9), renewed)
                .last()
                .map(|(at, _)| *at)
        };
        assert_eq!(last(false), Some(8));
        // Until there may be a token that is allowed to.
        assert_eq!(last(true), Some(0));
    }
}
