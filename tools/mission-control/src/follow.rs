//! A cluster's answers, as the pages read them. In the desktop build only.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use dioxus::prelude::*;
use ninelives_reader::cluster::{Look, Node, Unread, Workload as Found};
use ninelives_reader::follow::{News, follow};
use ninelives_reader::names::Unread as Unnamed;
use ninelives_reader::requests::{Answer, Asked, Change};
use ninelives_reader::status::{NodeInfo, State, WorkloadState};
use ninelives_reader::walk::ReadError;

use crate::audit::{Entry, Outcome, Source};
use crate::connect::Form;
use crate::data::{Lag, Stand, Workload, thousands};
use crate::feed::{Feed, Host, Millis, Problem, Read, Report, Says};
use crate::inputs::read::inputs;
use crate::links::Ties;
use crate::names::read;
use crate::{networks, trouble, vms, volumes};

/// How long a machine that stopped reporting stays listed. After that it is
/// taken to be gone for good.
const LOST_FOR_MS: Millis = 3_600_000;
/// The most characters of a record's own words a page shows.
const MOST: usize = 300;
/// The most labels or effect kinds shown of one machine.
const MOST_LISTED: usize = 32;

/// Follows the cluster `form` names and fills `feed`, until the scope that
/// calls this goes.
pub(crate) fn begin(form: Form, feed: Feed) {
    spawn(async move {
        // The form passed its check, so its settings are good.
        let Ok(conn) = crate::live::conn(&form) else {
            return;
        };
        let mut seen = Seen::default();
        follow(&conn, |news| tell(feed, &mut seen, news, now())).await;
    });
}

pub(crate) fn now() -> Millis {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| {
        Millis::try_from(d.as_millis()).unwrap_or(Millis::MAX)
    })
}

fn tell(feed: Feed, seen: &mut Seen, news: News, at: Millis) {
    let all = |why: &str| {
        again(feed.workloads, failed(why), at);
        again(feed.machines, failed(why), at);
        again(feed.requests, failed(why), at);
        again(feed.names, failed(why), at);
        again(feed.vms, failed(why), at);
        again(feed.placed, failed(why), at);
        again(feed.runs, failed(why), at);
        again(feed.volumes, failed(why), at);
        again(feed.networks, failed(why), at);
        again(feed.apps, failed(why), at);
        again(feed.images, failed(why), at);
    };
    match news {
        News::Cluster(Ok(Look { workloads, nodes })) => {
            let listed = rows(&workloads, nodes.as_ref().ok(), at);
            let hosts = nodes
                .map(|nodes| seen.hosts(nodes, &workloads, at))
                .map_err(|e| problem(e, "cache.read on nodes and drains"));
            again(feed.machines, hosts, at);
            again(feed.workloads, Ok(listed), at);
        }
        News::Cluster(Err(error)) => {
            again(
                feed.workloads,
                Err(problem(error.clone(), "cache.read on workloads and leases")),
                at,
            );
            // They are read together, and only the first refusal is known.
            again(
                feed.machines,
                failed(&format!("The programs could not be read: {}", said(&error))),
                at,
            );
        }
        News::Requests(asked) => again(
            feed.requests,
            asked
                .map(|all| all.into_iter().map(entry).collect())
                .map_err(|e| problem(e, "stream.subscribe on sys.intake and wl.admission.out")),
            at,
        ),
        News::Names { own, found } => again(
            feed.names,
            found
                .map(|found| read::bound(own.as_deref(), &found))
                .map_err(unnamed),
            at,
        ),
        // The one kind there is: VMs.
        News::Resources(_, listed) => {
            let listed = listed.map_err(|e| problem(e, vms::RUNS_GRANT));
            again(
                feed.vms,
                listed.as_ref().map(read::vms).map_err(Clone::clone),
                at,
            );
            again(feed.runs, listed.map(|all| vms::read::runs(&all)), at);
        }
        // The records of where the VMs are, are on the same stream.
        News::Volumes(found) => {
            let found = found.map_err(|e| problem(e, volumes::kept::GRANT));
            again(
                feed.placed,
                found.as_ref().map(vms::read::placed).map_err(Clone::clone),
                at,
            );
            again(feed.volumes, found.map(|all| volumes::read::kept(&all)), at);
        }
        News::Networks(found) => again(
            feed.networks,
            found
                .map(|found| networks::read::kept(&found))
                .map_err(|e| problem(e, networks::kept::GRANT)),
            at,
        ),
        News::Apps(found) => again(
            feed.apps,
            found
                .map(|all| {
                    all.apps
                        .into_iter()
                        .map(|(name, app)| crate::feed::DeployedApp {
                            name: clean(&name),
                            entry: clean(&app.entry),
                            version: clean(&app.version),
                            set_at: app.set_at,
                            stopped_at: app.stopped_at,
                            items: app
                                .items
                                .into_iter()
                                .map(|(item, target)| {
                                    let mapped = match target {
                                        ninelives_reader::apps::Target::Workload(id) => {
                                            crate::feed::DeployedTarget::Workload(clean(&id))
                                        }
                                        ninelives_reader::apps::Target::Vm(vm) => {
                                            crate::feed::DeployedTarget::Vm(clean(&vm))
                                        }
                                    };
                                    (clean(&item), mapped)
                                })
                                .collect(),
                        })
                        .collect()
                })
                .map_err(|e| problem(e, "stream.subscribe on wl.admission.out")),
            at,
        ),
        News::Images(found) => again(
            feed.images,
            found
                .map(|all| {
                    all.images
                        .into_iter()
                        .map(|img| crate::feed::ClusterImage {
                            name: clean(&img.name),
                            kind: clean(&img.kind),
                            length: img.length,
                            state: clean(&img.state),
                        })
                        .collect()
                })
                .map_err(|e| problem(e, "cache.read on views in system")),
            at,
        ),
        News::Slow => all("The cluster is slow to answer."),
        News::Lost(why) => all(&clean(&why)),
    }
}

fn again<T: Clone + 'static>(mut read: Signal<Read<T>>, found: Result<T, Problem>, at: Millis) {
    let before = read.peek().clone();
    read.set(before.then(found, at));
}

fn failed<T>(why: &str) -> Result<T, Problem> {
    Err(Problem::Failed {
        why: why.to_string(),
    })
}

fn problem(error: ReadError, grant: &str) -> Problem {
    match error {
        ReadError::Refused(_) => Problem::Refused {
            grant: grant.to_string(),
        },
        error => Problem::Failed { why: said(&error) },
    }
}

/// Why the name service's tree was not read.
fn unnamed(why: Unnamed) -> Problem {
    match why {
        Unnamed::Read {
            error: ReadError::Refused(_),
            ..
        } => Problem::Refused {
            grant:
                "cache.read on workloads, and stream.subscribe on wl.names.snap and wl.names.out"
                    .to_string(),
        },
        why => Problem::Failed {
            why: clean(&why.to_string()),
        },
    }
}

pub(crate) fn said(error: &ReadError) -> String {
    match error {
        ReadError::Refused(why) | ReadError::NotReady(why) | ReadError::Failed(why) => clean(why),
        ReadError::NoStream => "Felix does not serve it.".to_string(),
        ReadError::Unassigned => {
            "No broker has it: it does not exist, or was made a moment ago.".to_string()
        }
        ReadError::Trimmed { .. } | ReadError::NotWritten => {
            "It moved while it was read.".to_string()
        }
    }
}

/// Whether `c` moves, turns or hides the text around it.
pub(crate) fn hides(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// Text from a record or a peer, safe to show in a line: no control
/// characters, none that turn or hide the text around them, and not too long.
pub(crate) fn clean(text: &str) -> String {
    cut(text, MOST)
}

/// [`clean`], of `most` characters.
pub(crate) fn cut(text: &str, most: usize) -> String {
    let mut out: String = text
        .chars()
        .take(most)
        .map(|c| if hides(c) { '\u{fffd}' } else { c })
        .collect();
    if text.chars().nth(most).is_some() {
        out.push('…');
    }
    out
}

/// The workloads as the pages list them: those that need someone first,
/// felixd's own last.
fn rows(found: &[Found], nodes: Option<&BTreeMap<String, Node>>, now: Millis) -> Vec<Workload> {
    let mut rows: Vec<Workload> = found.iter().map(|w| row(w, nodes, now)).collect();
    rows.sort_by(|a, b| {
        let key = |w: &Workload| (!w.needs_operator(), !w.misses_data(), w.system);
        key(a).cmp(&key(b)).then_with(|| a.name.cmp(&b.name))
    });
    rows
}

fn row(found: &Found, nodes: Option<&BTreeMap<String, Node>>, now: Millis) -> Workload {
    let (stand, state, behind, last, written) = match &found.found {
        Ok(at) => {
            let (stand, state) = match &at.state {
                State::Running => (Stand::Runs, "running".to_string()),
                State::Claiming => (Stand::Waits, "starting".to_string()),
                State::Waiting => (Stand::Waits, "waiting for a machine".to_string()),
                State::Stopped => (Stand::Stopped, "stopped".to_string()),
                State::Removed => (Stand::Stopped, "removed".to_string()),
                state @ State::Degraded(_) => (Stand::Waits, clean(&state.to_string())),
                state @ (State::Failed(_) | State::NeedsOperator(_)) => {
                    (Stand::NeedsYou, clean(&state.to_string()))
                }
            };
            let last = at.outputs.checked_sub(1);
            // The id is good, or there would be no standing.
            let written = at.last_written.map(|n| format!("/proc/{}@{n}", found.id));
            let behind = at.behind.map(|b| Lag {
                at_least: b.at_least,
                at_most: b.at_most,
            });
            (stand, state, behind, last, written)
        }
        // Nothing of it was ever written, so the rest is known too.
        Err(Unread::Short(held)) => {
            let short = held.short;
            let (stand, state) = match held.spec.state {
                WorkloadState::Stopped => (Stand::Stopped, "stopped, never started".to_string()),
                WorkloadState::Removed => (Stand::Stopped, "removed".to_string()),
                WorkloadState::Running | WorkloadState::Failed => {
                    let machines = if short.up == 1 { "machine" } else { "machines" };
                    let state = format!(
                        "can't start: {} copies, {} storage {machines}",
                        short.copies, short.up
                    );
                    (Stand::NeedsYou, state)
                }
            };
            (stand, state, None, None, None)
        }
        Err(why) => {
            let why = match why {
                Unread::Records(why) => clean(why),
                Unread::Read(ReadError::NotReady(_)) => {
                    "its records can't be read right now".to_string()
                }
                Unread::Read(error) => said(error),
                Unread::Short(_) => String::new(),
            };
            let state = format!("not known: {why}");
            (Stand::Unknown, state, None, None, None)
        }
    };
    let spec =
        trouble::spec(found).map_or_else(Vec::new, |spec| crate::spec::facts(&found.id, spec));
    let at = found.found.as_ref();
    let inputs = at.map_or_else(|_| Vec::new(), |at| inputs(at, now));
    let ties = at.map_or_else(|_| Ties::default(), crate::spec::ties);
    let known = stand != Stand::Unknown;
    let (holder, epoch) = match &found.holder {
        Ok(Some(lease)) => (clean(&lease.owner), lease.epoch.to_string()),
        Ok(None) => ("none".to_string(), "–".to_string()),
        Err(_) => ("not known".to_string(), "–".to_string()),
    };
    Workload {
        name: clean(&found.id),
        holder,
        epoch,
        stand,
        state,
        lag: behind.map_or_else(|| "not known".to_string(), |lag| lag.to_string()),
        behind,
        last: match last {
            Some(offset) => format!("@{}", thousands(offset)),
            None if known => "none".to_string(),
            None => "not known".to_string(),
        },
        written,
        spec,
        inputs,
        ties,
        system: found.system,
        trouble: match stand {
            Stand::Stopped => None,
            _ => trouble::of(found, nodes),
        },
    }
}

/// What a typed request asks, as people say it: "create vm" for
/// `ninelives:vm/create@1`, or the type itself when it isn't of that shape.
fn typed(kind: &str) -> String {
    let said = || {
        let (_, rest) = kind.split_once(':')?;
        let (resource, rest) = rest.split_once('/')?;
        let (action, _) = rest.split_once('@')?;
        Some(format!("{action} {resource}"))
    };
    clean(&said().unwrap_or_else(|| kind.to_string()))
}

pub(crate) fn entry(asked: Asked) -> Entry {
    let (what, object) = match asked.what {
        Some((id, Change::Run)) => ("run".to_string(), clean(&id)),
        Some((id, Change::Stop)) => ("stop".to_string(), clean(&id)),
        Some((key, Change::Typed(kind))) => (typed(&kind), clean(&key)),
        None => ("unreadable request".to_string(), "–".to_string()),
    };
    let (outcome, detail) = match asked.answer {
        Answer::Waiting => (
            Outcome::Waiting,
            "Admission has not answered yet.".to_string(),
        ),
        Answer::Accepted => (Outcome::Done, "accepted".to_string()),
        Answer::Refused { reason, detail } => {
            (Outcome::Refused, clean(&format!("{reason}: {detail}")))
        }
        Answer::Unknown => (Outcome::Unknown, "Its answer was not found.".to_string()),
    };
    // Admission's answer leads back to the request.
    let why = match asked.answered_at {
        Some(at) => format!("/proc/admission@{at}"),
        None => format!("/sys/intake@{}", asked.offset),
    };
    Entry {
        source: Source::Intake,
        seq: asked.offset,
        at_ms: asked.micros / 1000,
        who: asked
            .by
            .map_or_else(|| "not recorded".to_string(), |by| clean(&by)),
        what,
        object,
        outcome,
        detail,
        why: Some(why),
        verification: None,
    }
}

/// Every machine seen while the app was open. A machine's entry goes away when
/// it stops renewing it, so what is left to show of a lost one is what was
/// last seen.
#[derive(Default)]
struct Seen(BTreeMap<String, Last>);

struct Last {
    at: Millis,
    /// Its entry was read at `at`, not just a lease that names it.
    entry: bool,
    /// It was marked to drain and held nothing, so it was let go on purpose.
    let_go: bool,
}

impl Seen {
    /// The machines as of `at`: `nodes`, and those that stopped reporting.
    fn hosts(
        &mut self,
        nodes: BTreeMap<String, Node>,
        workloads: &[Found],
        at: Millis,
    ) -> Vec<Host> {
        for (id, node) in &nodes {
            let last = Last {
                at,
                entry: true,
                let_go: node.draining && node.leases == 0,
            };
            self.0.insert(id.clone(), last);
        }
        // A lease outlives its holder's entry for a while, so this finds a
        // machine lost just before the app was opened.
        for lease in workloads
            .iter()
            .filter_map(|w| w.holder.as_ref().ok()?.as_ref())
        {
            let unseen = Last {
                at,
                entry: false,
                let_go: false,
            };
            self.0.entry(lease.owner.clone()).or_insert(unseen);
        }
        self.0.retain(|id, last| {
            nodes.contains_key(id) || (!last.let_go && at.saturating_sub(last.at) < LOST_FOR_MS)
        });
        self.0
            .iter()
            .map(|(id, last)| {
                let node = nodes.get(id);
                let on_it = |w: &&Found| {
                    let held = w.holder.as_ref().ok().and_then(Option::as_ref);
                    held.is_some_and(|lease| lease.owner == *id)
                };
                Host {
                    id: clean(id),
                    group: "Machines".to_string(),
                    lost: node.is_none(),
                    word: node.map_or_else(|| "lost".to_string(), word),
                    draining: node.is_some_and(|n| n.draining),
                    holds: node
                        .map_or_else(|| workloads.iter().filter(on_it).count(), |n| n.leases),
                    report: match node.map(|n| &n.info) {
                        Some(Ok(info)) => Report::Read(Box::new(says(info))),
                        Some(Err(why)) => Report::Unreadable(clean(why)),
                        None => Report::Gone {
                            seen: last.entry.then_some(last.at),
                        },
                    },
                }
            })
            .collect()
    }
}

/// A machine's entry, its words cleaned.
fn says(info: &NodeInfo) -> Says {
    let labels = info.labels.iter().take(MOST_LISTED);
    let serves = info.serves.iter().take(MOST_LISTED);
    Says {
        version: clean(&info.version),
        max: info.max_workloads,
        held: info.held,
        blocked: info.blocked,
        acked_drain: info.draining.is_some(),
        claims: info.claims.name(),
        labels: labels.map(|(k, v)| clean(&format!("{k}={v}"))).collect(),
        serves: serves.map(|kind| clean(kind)).collect(),
        abi: info.abi.as_deref().map(clean),
        reads: info.reads,
        cores: info.resources.cores,
        memory_bytes: info.resources.memory_bytes,
        boot: info.machine.as_deref().map(clean),
    }
}

/// How a machine that reports is doing.
fn word(node: &Node) -> String {
    match &node.info {
        _ if node.draining => "draining".to_string(),
        Err(_) => "not readable".to_string(),
        Ok(info) if info.blocked => "takes no work".to_string(),
        Ok(info) => format!("{} of {}", node.leases, info.max_workloads),
    }
}

#[cfg(test)]
mod tests;
