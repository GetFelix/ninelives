//! Where the pages' data comes from: the sample, or a cluster.
//!
//! A page never asks for data and gets a bare value. It gets a [`Read`],
//! which says whether the value is there, how old it is, or why it is not,
//! so a page cannot show an old or missing answer as a current one.

// The sample only ever gives values. A cluster's reads use the other states.
#![cfg_attr(not(test), allow(dead_code))]

use dioxus::prelude::*;

mod big;

use crate::audit::{Entry, Source};
use crate::data::{self, Workload};
use crate::names::{self, Bound, Thing};
use crate::networks::kept as networks;
use crate::teams::{self, NOW_MS};
use crate::vms::{self, Placed, Runs};
use crate::volumes::kept::{self, Kept};

/// What the console is open on.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Place {
    /// The fixed sample. Its tenant is the session's, which can change.
    Sample,
    Cluster {
        /// The name in the brokers' certificate.
        name: String,
        tenant: String,
        namespace: String,
    },
}

impl Place {
    pub(crate) fn sample(&self) -> bool {
        *self == Place::Sample
    }

    pub(crate) fn name(&self) -> &str {
        match self {
            Place::Sample => "lab-west",
            Place::Cluster { name, .. } => name,
        }
    }

    pub(crate) fn tenant<'a>(&'a self, session: &'a teams::Session) -> &'a str {
        match self {
            Place::Sample => &session.tenant,
            Place::Cluster { tenant, .. } => tenant,
        }
    }
}

/// What one item of a deployed app (`/app/<name>`) points at.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum DeployedTarget {
    Workload(String),
    Vm(String),
}

/// One deployed app folded from admission's accepted app decisions (`/app/<name>`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct DeployedApp {
    pub(crate) name: String,
    pub(crate) entry: String,
    pub(crate) version: String,
    pub(crate) set_at: u64,
    pub(crate) stopped_at: Option<u64>,
    pub(crate) items: Vec<(String, DeployedTarget)>,
}

fn sample_apps() -> Vec<DeployedApp> {
    vec![
        DeployedApp {
            name: "vault".to_string(),
            entry: "getfelix/openbao".to_string(),
            version: "1.0.0".to_string(),
            set_at: 214,
            stopped_at: None,
            items: vec![(
                "vault".to_string(),
                DeployedTarget::Vm("vault-openbao".to_string()),
            )],
        },
        DeployedApp {
            name: "git".to_string(),
            entry: "getfelix/forgejo".to_string(),
            version: "1.0.0".to_string(),
            set_at: 238,
            stopped_at: None,
            items: vec![(
                "forgejo".to_string(),
                DeployedTarget::Vm("git-forgejo".to_string()),
            )],
        },
        DeployedApp {
            name: "alerts".to_string(),
            entry: "getfelix/threshold-alert".to_string(),
            version: "1.0.0".to_string(),
            set_at: 190,
            stopped_at: None,
            items: vec![(
                "alerts".to_string(),
                DeployedTarget::Workload("boiler-alert".to_string()),
            )],
        },
    ]
}

/// One image entry from the cluster's `images/out` view.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct ClusterImage {
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) length: u64,
    pub(crate) state: String,
}

impl ClusterImage {
    pub(crate) fn uploaded(&self) -> bool {
        self.state == "uploaded"
    }

    pub(crate) fn is_disk(&self) -> bool {
        self.kind == "disk"
    }
}

fn sample_images() -> Vec<ClusterImage> {
    [
        ("default/debian-13", 2_147_483_648),
        ("default/ubuntu-24.04", 2_361_393_152),
        ("default/fedora-41", 5_368_709_120),
        ("system/nl-runner", 268_435_456),
        ("system/app-openbao", 134_217_728),
    ]
    .into_iter()
    .map(|(name, length)| ClusterImage {
        name: name.to_string(),
        kind: "disk".to_string(),
        length,
        state: "uploaded".to_string(),
    })
    .collect()
}

/// What the pages read, one signal each. Whoever feeds it writes the signals,
/// and every page that read one follows.
#[derive(Clone, Copy)]
pub(crate) struct Feed {
    /// Every part of every page has something to show. A cluster fills only
    /// what is below; [`crate::pages::waits`] says what the rest waits for.
    pub(crate) whole: bool,
    /// The newest felixd whose records this app reads. The sample has none.
    pub(crate) reads_up_to: Option<&'static str>,
    pub(crate) machines: Signal<Read<Vec<Host>>>,
    pub(crate) workloads: Signal<Read<Vec<Workload>>>,
    /// Requests and what admission answered, newest first.
    pub(crate) requests: Signal<Read<Vec<Entry>>>,
    /// What the name service holds, as this person sees it.
    pub(crate) names: Signal<Read<Bound>>,
    /// The virtual machines, as the tree of names lists them.
    pub(crate) vms: Signal<Read<Vec<Thing>>>,
    /// Where each virtual machine is, and how it runs: two reads, each with a
    /// grant of its own.
    pub(crate) placed: Signal<Read<Placed>>,
    pub(crate) runs: Signal<Read<Runs>>,
    pub(crate) networks: Signal<Read<networks::Kept>>,
    pub(crate) volumes: Signal<Read<Kept>>,
    /// Deployed apps from `/app` (admission's accepted `app/start@1` decisions).
    pub(crate) apps: Signal<Read<Vec<DeployedApp>>>,
    /// Disk & ISO images in the cluster image library (`images/out/image/*`).
    pub(crate) images: Signal<Read<Vec<ClusterImage>>>,
}

impl Feed {
    /// The sample cluster, as it stands at 14:05:00. With a `state`, only the
    /// parts a cluster can fill, each read in that state, so the page check
    /// can look at them all without a cluster.
    pub(crate) fn sample(state: Option<State>) -> Feed {
        let (_, mut requests) = teams::audit();
        requests.retain(|e| matches!(e.source, Source::Intake | Source::NodeOps));
        requests.reverse();
        let s = state.unwrap_or(State::Ready);
        let (hosts, workloads) = match s {
            State::Big => (big::hosts(), big::workloads()),
            _ => (data::hosts(), data::workloads()),
        };
        let things = match state {
            None => crate::plugins::vms(),
            Some(_) => vms::sample_things(),
        };
        let (placed, runs) = vms::sample();
        Feed {
            whole: state.is_none(),
            reads_up_to: None,
            machines: Signal::new(s.of(hosts, "cache.read on nodes")),
            workloads: Signal::new(s.of(workloads, "cache.read on workloads")),
            requests: Signal::new(s.of(requests, "stream.subscribe on sys.intake")),
            names: Signal::new(s.of(names::sample(), "stream.subscribe on wl.names.out")),
            vms: Signal::new(s.of(things, vms::RUNS_GRANT)),
            placed: Signal::new(s.of(placed, vms::PLACED_GRANT)),
            runs: Signal::new(s.of(runs, vms::RUNS_GRANT)),
            networks: Signal::new(s.of(networks::sample(), networks::GRANT)),
            volumes: Signal::new(s.of(kept::sample(), kept::GRANT)),
            apps: Signal::new(s.of(sample_apps(), "stream.subscribe on wl.admission.out")),
            images: Signal::new(s.of(sample_images(), "cache.read on views in system")),
        }
    }
}

impl Feed {
    /// A cluster nothing has been read from yet.
    pub(crate) fn unread() -> Feed {
        Feed {
            whole: false,
            reads_up_to: None,
            machines: Signal::new(Read::Loading),
            workloads: Signal::new(Read::Loading),
            requests: Signal::new(Read::Loading),
            names: Signal::new(Read::Loading),
            vms: Signal::new(Read::Loading),
            placed: Signal::new(Read::Loading),
            runs: Signal::new(Read::Loading),
            networks: Signal::new(Read::Loading),
            volumes: Signal::new(Read::Loading),
            apps: Signal::new(Read::Loading),
            images: Signal::new(Read::Loading),
        }
    }

    /// Whether every read a page is made of is current. The names are the
    /// tree's, and the virtual machines, the volumes and the networks have
    /// pages of their own, which say so themselves.
    pub(crate) fn current(&self) -> bool {
        self.machines.read().current()
            && self.workloads.read().current()
            && self.requests.read().current()
    }

    /// What to tell the person about the reads that are not current. Reads in
    /// the same state share one line, so a lost connection is said once.
    pub(crate) fn notices(&self) -> Vec<Notice> {
        let (w, m, r) = (
            self.workloads.read(),
            self.machines.read(),
            self.requests.read(),
        );
        let mut all = together(&[
            ("programs", &|what| w.notice(what)),
            ("machines", &|what| m.notice(what)),
            ("requests", &|what| r.notice(what)),
        ]);
        let hosts = m.value().map_or(&[][..], Vec::as_slice);
        all.extend(self.reads_up_to.and_then(|known| ahead(hosts, known)));
        all
    }
}

impl Feed {
    /// What to tell the person about what the tree of names is made of. An
    /// empty part is not worth a line there.
    pub(crate) fn tree_notices(&self) -> Vec<Notice> {
        let (w, m) = (self.workloads.read(), self.machines.read());
        let (n, v) = (self.names.read(), self.vms.read());
        together(&[
            ("programs", &|what| w.unless_current(what)),
            ("machines", &|what| m.unless_current(what)),
            ("names", &|what| n.unless_current(what)),
            ("virtual machines", &|what| v.unless_current(what)),
        ])
    }
}

/// One machine, as its last report left it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Host {
    pub(crate) id: String,
    /// The heading it is listed under.
    pub(crate) group: String,
    /// It stopped reporting.
    pub(crate) lost: bool,
    /// A word on how it is, such as how busy.
    pub(crate) word: String,
    /// It is marked in `drains`.
    pub(crate) draining: bool,
    /// The leases that name it.
    pub(crate) holds: usize,
    pub(crate) report: Report,
}

/// What there is of a machine's entry in `nodes`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Report {
    Read(Box<Says>),
    /// It is there and this build cannot read it.
    Unreadable(String),
    /// It is gone. `seen` is when this app last read it, if it ever did: the
    /// entry carries no time of its own.
    Gone {
        seen: Option<Millis>,
    },
}

/// What a machine says of itself, ready to show.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Says {
    pub(crate) version: String,
    /// The most programs it takes.
    pub(crate) max: usize,
    /// How many it counts that it holds.
    pub(crate) held: usize,
    /// It cannot read its drain mark, so it claims nothing.
    pub(crate) blocked: bool,
    /// It has read a drain mark and has no claim under way.
    pub(crate) acked_drain: bool,
    /// Which programs it claims.
    pub(crate) claims: &'static str,
    /// Each as `key=value`.
    pub(crate) labels: Vec<String>,
    /// The effect kinds it performs.
    pub(crate) serves: Vec<String>,
    /// The determinism ABI of its build.
    pub(crate) abi: Option<String>,
    /// The record level its build reads.
    pub(crate) reads: u32,
    pub(crate) cores: Option<u32>,
    pub(crate) memory_bytes: Option<u64>,
    /// A hash of its kernel's boot id.
    pub(crate) boot: Option<String>,
}

/// The state to show the sample in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum State {
    Ready,
    Empty,
    Loading,
    Stale,
    Refused,
    Failed,
    /// Ready, with the machines and programs of a large cluster.
    Big,
}

impl State {
    pub(crate) fn named(name: &str) -> Option<State> {
        // How a start stands (src/start.rs), on a cluster that answers.
        if name.starts_with("start-") {
            return Some(State::Ready);
        }
        Some(match name {
            "ready" => State::Ready,
            "empty" => State::Empty,
            "loading" => State::Loading,
            "stale" => State::Stale,
            "refused" => State::Refused,
            "failed" => State::Failed,
            "big" => State::Big,
            _ => return None,
        })
    }

    fn of<T: Default>(self, value: T, grant: &str) -> Read<T> {
        let why = "The connection to the cluster closed.".to_string();
        match self {
            State::Ready | State::Big => Read::Ready { value, at: NOW_MS },
            State::Empty => Read::Ready {
                value: T::default(),
                at: NOW_MS,
            },
            State::Loading => Read::Loading,
            State::Stale => Read::Stale {
                value,
                at: NOW_MS.saturating_sub(95_000),
                why,
            },
            State::Refused => Read::Refused {
                grant: grant.to_string(),
            },
            State::Failed => Read::Failed { why },
        }
    }
}

/// Milliseconds since 1970, UTC.
pub(crate) type Millis = u64;

/// What is known of one thing a page reads.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum Read<T> {
    /// Asked for, nothing back yet.
    Loading,
    /// Read at `at`, and followed since.
    Ready { value: T, at: Millis },
    /// The last value read, at `at`; reading it again fails with `why`.
    Stale { value: T, at: Millis, why: String },
    /// The token does not hold `grant`.
    Refused { grant: String },
    /// Never read: `why`.
    Failed { why: String },
}

/// Why a read gave no value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Problem {
    Refused { grant: String },
    Failed { why: String },
}

/// A value that can hold nothing, so an empty answer reads as empty.
pub(crate) trait Hollow {
    fn hollow(&self) -> bool;
}

impl<T> Hollow for Vec<T> {
    fn hollow(&self) -> bool {
        self.is_empty()
    }
}

impl<T> Read<T> {
    /// Whether the value is there and not an old one.
    pub(crate) fn current(&self) -> bool {
        matches!(self, Read::Ready { .. })
    }

    /// What is known after reading again at `at`. A failure keeps the last
    /// value and says how old it is. A refusal drops it: a person who may no
    /// longer read something is not shown it.
    pub(crate) fn then(self, again: Result<T, Problem>, at: Millis) -> Read<T> {
        match (again, self) {
            (Ok(value), _) => Read::Ready { value, at },
            (Err(Problem::Refused { grant }), _) => Read::Refused { grant },
            (
                Err(Problem::Failed { why }),
                Read::Ready { value, at } | Read::Stale { value, at, .. },
            ) => Read::Stale { value, at, why },
            (Err(Problem::Failed { why }), _) => Read::Failed { why },
        }
    }
}

impl<T: Hollow> Read<T> {
    /// The value to show, current or not. `None` is not known, which is not
    /// the same as an empty value.
    pub(crate) fn value(&self) -> Option<&T> {
        match self {
            Read::Ready { value, .. } | Read::Stale { value, .. } => Some(value),
            _ => None,
        }
    }

    /// Whether the value is an old one.
    pub(crate) fn stale(&self) -> bool {
        matches!(self, Read::Stale { .. })
    }

    /// As [`Read::notice`], but nothing for a current value with nothing in it.
    fn unless_current(&self, what: &str) -> Option<Notice> {
        self.notice(what).filter(|_| !self.current())
    }

    /// What to tell the person about `what` (such as "programs"), unless it
    /// is current.
    pub(crate) fn notice(&self, what: &str) -> Option<Notice> {
        let (title, detail, bad) = match self {
            Read::Ready { value, .. } if value.hollow() => {
                (format!("No {what} yet."), String::new(), false)
            }
            Read::Ready { .. } => return None,
            Read::Loading => (format!("Reading {what}…"), String::new(), false),
            Read::Stale { value, at, why } => (
                if value.hollow() {
                    format!("Out of date: there were no {what} at {}.", utc(*at))
                } else {
                    format!("Out of date: these {what} were read at {}.", utc(*at))
                },
                why.clone(),
                true,
            ),
            Read::Refused { grant } => (
                format!("Your token may not read {what}."),
                format!("It needs the grant {grant}."),
                true,
            ),
            Read::Failed { why } => (format!("Could not read {what}."), why.clone(), true),
        };
        Some(Notice { title, detail, bad })
    }
}

/// One line on a read that is not current, and why.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Notice {
    pub(crate) title: String,
    pub(crate) detail: String,
    /// Something is wrong, rather than not there yet.
    pub(crate) bad: bool,
}

/// What to say when a machine runs a felixd newer than `known`. Records it
/// writes in a new form are said to be unreadable where they are shown; this
/// says why, and what to do.
fn ahead(hosts: &[Host], known: &str) -> Option<Notice> {
    let versions = hosts.iter().filter_map(|h| match &h.report {
        Report::Read(says) => Some((release(&says.version)?, &says.version)),
        _ => None,
    });
    let (newest, name) = versions.max()?;
    (newest > release(known)?).then(|| Notice {
        title: format!("This cluster runs felixd {name}, which is newer than this app."),
        detail: format!(
            "The app reads what felixd {known} and earlier write. Something may be missing or shown as not readable. A newer version of the app reads it."
        ),
        bad: false,
    })
}

/// `1.2.3` or `1.2.3-preview.4` in the order of releases: a preview comes
/// before the release it leads to.
fn release(version: &str) -> Option<([u32; 3], u32)> {
    let (numbers, preview) = match version.split_once("-preview.") {
        Some((numbers, n)) => (numbers, n.parse().ok()?),
        None => (version, u32::MAX),
    };
    let mut parts = numbers.split('.').map(|n| n.parse::<u32>().ok());
    let numbers = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some((numbers, preview))
}

/// A thing that is read, and its notice under a given name.
type Named<'a> = (&'a str, &'a dyn Fn(&str) -> Option<Notice>);

fn together(reads: &[Named]) -> Vec<Notice> {
    let mut groups: Vec<(Notice, Vec<&str>, Named)> = Vec::new();
    for read in reads {
        let Some(state) = read.1("") else { continue };
        match groups.iter_mut().find(|g| g.0 == state) {
            Some(g) => g.1.push(read.0),
            None => groups.push((state, vec![read.0], *read)),
        }
    }
    groups
        .into_iter()
        .filter_map(|(_, names, (_, notice))| notice(&list(&names)))
        .collect()
}

/// `a`, `a and b`, `a, b and c`.
fn list(names: &[&str]) -> String {
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => names.concat(),
    }
}

/// `YYYY-MM-DD HH:MM:SS UTC`. The date is by Howard Hinnant's algorithm, whose
/// terms are named as there.
#[allow(clippy::arithmetic_side_effects)] // Far below the limit for any u64.
pub(crate) fn stamp(at: Millis) -> String {
    let z = at / 86_400_000 + 719_468;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + z / 146_097 * 400 + u64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {}", utc(at))
}

/// `HH:MM:SS UTC`.
pub(crate) fn utc(at: Millis) -> String {
    format!("{} UTC", clock_utc(at))
}

/// `HH:MM:SS` in UTC for compact live log rows.
pub(crate) fn clock_utc(at: Millis) -> String {
    let s = at / 1000;
    format!("{:02}:{:02}:{:02}", (s / 3600) % 24, (s / 60) % 60, s % 60)
}

/// Shortens a 64-hex Felix principal id (`2a221179…fd4b`) for compact display
/// while leaving human names and `role:*` subjects untouched.
pub(crate) fn short_principal(who: &str) -> String {
    if who.len() == 64
        && who.bytes().all(|b| b.is_ascii_hexdigit())
        && let (Some(head), Some(tail)) = (who.get(..8), who.get(who.len().saturating_sub(4)..))
    {
        return format!("{head}…{tail}");
    }
    who.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_principal_compacts_hex_and_preserves_names() {
        let hex = "2a221179ad82f1d07f3065f8a3b1218785a26e648a7b875ca94b8e76f7acfd4b";
        assert_eq!(short_principal(hex), "2a221179…fd4b");
        assert_eq!(short_principal("alice"), "alice");
        assert_eq!(short_principal("role:ops"), "role:ops");
    }

    const AT: Millis = 1_797_689_100_000;

    fn ready(value: Vec<u8>) -> Read<Vec<u8>> {
        Read::Ready { value, at: AT }
    }

    fn failed() -> Problem {
        Problem::Failed {
            why: "the connection closed".to_string(),
        }
    }

    fn refused() -> Problem {
        Problem::Refused {
            grant: "cache.read on workloads".to_string(),
        }
    }

    #[test]
    fn a_stamp_has_the_date() {
        assert_eq!(stamp(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(stamp(951_782_400_000), "2000-02-29 00:00:00 UTC");
        assert_eq!(stamp(1_798_186_197_700), "2026-12-25 08:09:57 UTC");
    }

    #[test]
    fn a_first_read_is_ready_empty_refused_or_failed() {
        let first = |r| Read::Loading.then(r, AT);
        assert_eq!(
            first(Ok(vec![1])),
            Read::Ready {
                value: vec![1],
                at: AT
            }
        );
        assert_eq!(first(Ok(vec![])).value(), Some(&vec![]));
        assert!(matches!(first(Err(refused())), Read::Refused { .. }));
        assert!(matches!(first(Err(failed())), Read::Failed { .. }));
    }

    #[test]
    fn a_failure_keeps_the_last_value_and_the_time_it_was_read() {
        let once = ready(vec![1]).then(Err(failed()), AT + 5_000);
        let twice = once.clone().then(Err(failed()), AT + 9_000);
        for read in [once, twice] {
            assert_eq!(read.value(), Some(&vec![1]));
            let said = read.notice("workloads").unwrap();
            assert!(said.bad);
            assert!(said.title.contains(&utc(AT)), "{}", said.title);
            assert_eq!(said.detail, "the connection closed");
        }
    }

    #[test]
    fn a_failure_after_an_empty_answer_still_says_there_was_nothing() {
        let read = ready(vec![]).then(Err(failed()), AT + 5_000);
        assert!(read.stale());
        assert_eq!(read.value(), Some(&vec![]));
        let said = read.notice("workloads").unwrap();
        assert!(said.bad);
        assert!(
            said.title.contains("there were no workloads at"),
            "{}",
            said.title
        );
    }

    #[test]
    fn a_refusal_takes_the_value_away() {
        let stale = ready(vec![1]).then(Err(failed()), AT);
        for before in [ready(vec![1]), stale] {
            let read = before.then(Err(refused()), AT);
            assert_eq!(read.value(), None);
            let said = read.notice("workloads").unwrap();
            assert!(said.detail.contains("cache.read on workloads"));
        }
    }

    #[test]
    fn a_good_read_ends_every_other_state() {
        let states = [
            Read::Loading,
            ready(vec![]),
            ready(vec![1]).then(Err(failed()), AT),
            Read::Refused {
                grant: String::new(),
            },
            Read::Failed { why: String::new() },
        ];
        for before in states {
            let read = before.then(Ok(vec![2]), AT + 1);
            assert_eq!(read.value(), Some(&vec![2]));
            assert!(read.current());
            assert_eq!(read.notice("workloads"), None);
        }
    }

    #[test]
    fn nothing_there_is_not_a_fault() {
        let said = ready(vec![]).notice("workloads");
        assert_eq!(said.map(|n| n.bad), Some(false));
        let said = Read::<Vec<u8>>::Loading.notice("workloads");
        assert_eq!(said.map(|n| n.bad), Some(false));
    }

    #[test]
    fn a_state_shows_the_sample_only_where_there_is_a_value() {
        for (name, shows) in [
            ("ready", true),
            ("big", true),
            ("empty", true),
            ("stale", true),
            ("loading", false),
            ("refused", false),
            ("failed", false),
        ] {
            let read = State::named(name).map(|s| s.of(vec![1], "a grant"));
            assert_eq!(read.map(|r| r.value().is_some()), Some(shows), "{name}");
        }
        assert_eq!(State::named("live"), None);
    }

    #[test]
    fn a_cluster_newer_than_the_app_is_said() {
        let mut hosts = crate::data::hosts();
        // The sample's machines run 0.2.0, and one of them is lost.
        assert!(ahead(&hosts, "0.2.0").is_none());
        assert!(ahead(&hosts, "0.2.1-preview.1").is_none());
        let said = ahead(&hosts, "0.2.0-preview.5").unwrap();
        assert!(said.title.contains("felixd 0.2.0,"), "{}", said.title);
        assert!(!said.bad);
        // One machine is enough, as in the middle of an upgrade.
        let says = hosts.iter_mut().find_map(|h| match &mut h.report {
            Report::Read(says) => Some(says),
            _ => None,
        });
        says.unwrap().version = "0.10.0".to_string();
        let said = ahead(&hosts, "0.9.0").unwrap();
        assert!(said.title.contains("0.10.0"), "{}", said.title);
        assert!(ahead(&[], "0.9.0").is_none());
    }

    #[test]
    fn releases_are_in_order_and_other_words_are_none() {
        let order = [
            "0.1.1",
            "0.2.0-preview.5",
            "0.2.0-preview.10",
            "0.2.0",
            "0.10.0",
        ];
        let all: Vec<_> = order.map(|v| release(v).unwrap()).into();
        assert!(all.is_sorted());
        for odd in ["", "0.2", "0.2.0.1", "0.2.x", "0.2.0-rc.1", "a build"] {
            assert!(release(odd).is_none(), "{odd}");
        }
    }

    #[test]
    fn reads_in_the_same_state_share_a_line() {
        let stale = ready(vec![1]).then(Err(failed()), AT);
        let late = Read::Ready {
            value: vec![1],
            at: AT + 1_000,
        }
        .then(Err(failed()), AT);
        let titles = |a: &Read<Vec<u8>>, b: &Read<Vec<u8>>, c: &Read<Vec<u8>>| -> Vec<String> {
            together(&[
                ("a", &|n| a.notice(n)),
                ("b", &|n| b.notice(n)),
                ("c", &|n| c.notice(n)),
            ])
            .into_iter()
            .map(|n| n.title)
            .collect()
        };
        assert_eq!(titles(&stale, &stale, &stale).len(), 1);
        assert!(
            titles(&stale, &stale, &stale)
                .concat()
                .contains("a, b and c")
        );
        assert_eq!(titles(&stale, &late, &stale).len(), 2);
        assert_eq!(
            titles(&Read::Loading, &ready(vec![1]), &Read::Loading),
            ["Reading a and c…"]
        );
        assert!(titles(&ready(vec![1]), &ready(vec![1]), &ready(vec![1])).is_empty());
    }

    #[test]
    fn times_are_utc() {
        assert_eq!(utc(0), "00:00:00 UTC");
        assert_eq!(utc(86_399_999), "23:59:59 UTC");
    }
}
