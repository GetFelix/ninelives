//! What an entry holds, once checked.

use crate::rule::{Healthy, Op, When};
use crate::text::is_id;

/// The entry format this build reads.
pub const FORMAT: i64 = 1;
/// The newest settings and page parts this build knows (`needs-client`).
pub const CLIENT: i64 = 2;

/// One version of one entry.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: Id,
    pub version: Version,
    pub name: String,
    pub summary: String,
    pub licence: String,
    /// What kind of work it does, such as `alerts`, for clients to group by. A
    /// client that has no words for one shows the id itself.
    pub category: Option<String>,
    pub audience: Vec<Audience>,
    pub needs_client: i64,
    /// The felixd record level every node has to read.
    pub level: u32,
    /// The plugin interfaces it uses, such as `ninelives:vm/driver@1`.
    pub interfaces: Vec<String>,
    /// In the order the manifest lists them.
    pub programs: Vec<Program>,
    pub example: Option<Example>,
    pub watch: Watch,
}

/// A few records that go in, each with what comes out for it, so a person
/// sees what the entry does before starting it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Example {
    /// One sentence on what the records are and what happens to them.
    pub say: String,
    /// The settings it is with, each by its id.
    pub set: Vec<(String, String)>,
    pub steps: Vec<ExampleStep>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExampleStep {
    /// The name it comes in under.
    pub to: String,
    /// The record, as JSON.
    pub record: String,
    /// What is written for it, as JSON: nothing, or a record or more.
    pub out: Vec<String>,
    /// Why it is rejected instead, when it is.
    pub rejected: Option<String>,
}

/// `publisher/name`, each 1 to 63 of `a-z`, `0-9` and `-`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Id {
    pub publisher: String,
    pub name: String,
}

impl Id {
    /// `index` is not a publisher: the view keeps each one's index under
    /// `index/`.
    pub(crate) fn new(publisher: &str, name: &str) -> Option<Id> {
        let named = is_id(publisher, 63) && is_id(name, 63) && publisher != "index";
        named.then(|| Id {
            publisher: publisher.to_owned(),
            name: name.to_owned(),
        })
    }
}

impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.publisher, self.name)
    }
}

/// `major.minor.patch`, ordered as numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    /// `1.2.3`, each part written the one way a number is, so two versions that
    /// are equal look the same.
    pub(crate) fn read(text: &str) -> Option<Version> {
        let mut parts = text.split('.').map(|part| {
            let n: u32 = part.parse().ok()?;
            (n.to_string() == part).then_some(n)
        });
        let version = Version(parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(version)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// Whom an entry is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audience {
    Home,
    Company,
}

impl Audience {
    pub fn as_str(self) -> &'static str {
        match self {
            Audience::Home => "home",
            Audience::Company => "company",
        }
    }
}

/// How a program runs: a deterministic Wasm stream workload in felixd, or a
/// container-in-VM application via `nl-runner` (docs/components/app-runner.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramKind {
    Stream,
    Container,
}

impl ProgramKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ProgramKind::Stream => "stream",
            ProgramKind::Container => "container",
        }
    }
}

/// Container-in-VM specification for a `kind = "container"` program
/// (docs/components/app-runner.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerProgram {
    pub vcpus: u16,
    pub memory_mib: u32,
    pub containers: Vec<ContainerSpec>,
    pub volumes: Vec<VolumeSpec>,
    pub generate: Vec<GenerateSpec>,
    /// Default NineLives network to attach, if any.
    pub network: Option<String>,
}

/// One container inside a `kind = "container"` VM (1 to 4 per VM).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerSpec {
    pub name: String,
    /// OCI image reference pinned by digest (`<registry>/<repo>@sha256:<64 hex>`).
    pub image: String,
    /// Optional flattened EROFS image digest for x86_64 (`64 hex`).
    pub disk_x86_64: Option<String>,
    /// Optional flattened EROFS image digest for aarch64 (`64 hex`).
    pub disk_aarch64: Option<String>,
    pub args: Vec<String>,
    pub user: Option<String>,
    pub dir: Option<String>,
    pub env: std::collections::BTreeMap<String, String>,
    pub volumes: std::collections::BTreeMap<String, String>,
    pub check: Option<HealthCheck>,
}

/// HTTP readiness/liveness probe inside the guest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthCheck {
    pub http: u16,
    pub path: String,
    pub every_s: u32,
}

/// A persistent volume attached to a container-in-VM program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeSpec {
    pub name: String,
    pub size_gib: u32,
}

/// A secret generated inside the guest on first boot and kept on the first volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerateSpec {
    pub name: String,
    pub bytes: u32,
    pub file: String,
    pub for_containers: Vec<String>,
}

/// One program of an entry: either a Wasm stream workload in felixd or a
/// container-in-VM application.
#[derive(Clone, Debug, PartialEq)]
pub struct Program {
    pub name: String,
    pub kind: ProgramKind,
    /// The module's sha256, 64 hex digits (empty for container programs).
    pub module: String,
    /// Container-in-VM definition when `kind == ProgramKind::Container`.
    pub container: Option<ContainerProgram>,
    /// Whether the module goes by its own names, as one on workload contract
    /// 0.6 does. Then the spec holds the names, each with what is behind it.
    pub by_name: bool,
    /// The outputs felixd keeps for the run's page (a felixd view).
    pub view: Option<String>,
    /// All it can see, in the order of the names.
    pub names: Vec<Name>,
    /// In the order the manifest lists them, which is the form's.
    pub settings: Vec<Setting>,
    /// Sets of settings of which at least one is given.
    pub one_of: Vec<Vec<String>>,
    /// Pairs of number settings of which the first is not over the second,
    /// when both are given.
    pub ordered: Vec<[String; 2]>,
    /// Pairs of settings: with the first given, the second is needed.
    pub then_needs: Vec<[String; 2]>,
}

impl Program {
    pub fn is_container(&self) -> bool {
        self.kind == ProgramKind::Container
    }
}

impl Entry {
    pub fn has_containers(&self) -> bool {
        self.programs.iter().any(Program::is_container)
    }

    pub fn is_container_only(&self) -> bool {
        !self.programs.is_empty() && self.programs.iter().all(Program::is_container)
    }
}

/// A name a program sees, and what is behind it. So far each is a stream the
/// program reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub name: String,
    pub label: String,
    pub read: Source,
}

/// Where a stream a program reads comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The person picks it at the start (`?`).
    Asked,
    /// Another program of the same entry writes it (`./name`).
    Program(String),
}

/// A setting a person fills in. Its id is the module's own name for it.
#[derive(Clone, Debug, PartialEq)]
pub struct Setting {
    pub id: String,
    pub label: String,
    pub help: Option<String>,
    pub kind: Kind,
    pub required: bool,
    /// What the module does when the setting is left out, for the form to show.
    pub default: Option<String>,
    /// Of a text, the fewest characters.
    pub least: Option<u32>,
    /// Of a text, all that it can be, when it isn't any text. Two at least.
    pub choices: Vec<String>,
}

/// What a setting holds, and so which control the form shows.
#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Text,
    Number {
        min: Option<f64>,
        max: Option<f64>,
        whole: bool,
    },
    /// Whole seconds, minutes, hours or days: `90s`, `5m`, `2h`, `1d`.
    Duration {
        min: Option<String>,
    },
    /// Where a field is in a JSON record, as a JSON pointer.
    Field,
    /// Places of fields, separated by commas. `*` in one is every element of
    /// a list or every field of an object.
    Fields,
    /// `value=output` pairs, separated by commas.
    Pairs,
    /// The name of one output: 1 to 64 of `a-z`, `0-9` and `-`.
    Output,
    /// A JSON object, such as a schema.
    Json,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Text => "text",
            Kind::Number { .. } => "number",
            Kind::Duration { .. } => "duration",
            Kind::Field => "field",
            Kind::Fields => "fields",
            Kind::Pairs => "pairs",
            Kind::Output => "output",
            Kind::Json => "json",
        }
    }
}

/// What the page of a run shows of its own, beside the frame every run has.
#[derive(Clone, Debug, PartialEq)]
pub struct Watch {
    pub healthy: Healthy,
    pub figures: Vec<Figure>,
    pub charts: Vec<Chart>,
    pub table: Option<Table>,
    pub alerts: Vec<Alert>,
}

/// A figure, computed over the entries of a program's view.
#[derive(Clone, Debug, PartialEq)]
pub struct Figure {
    pub id: String,
    pub label: String,
    /// The program whose view it reads.
    pub program: String,
    pub show: Show,
    /// The field of each entry it reads.
    pub of: Option<String>,
    /// Only the entries whose `of` is this.
    pub is: Option<String>,
    /// What stands before the number, such as `$`.
    pub before: Option<String>,
    /// When the figure is a bad sign.
    pub bad: Option<(Op, f64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Show {
    Count,
    Sum,
    Min,
    Max,
}

impl Show {
    pub fn as_str(self) -> &'static str {
        match self {
            Show::Count => "count",
            Show::Sum => "sum",
            Show::Min => "min",
            Show::Max => "max",
        }
    }
}

/// Lines over time, a point for each entry of a program's view that has the
/// field `by`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chart {
    pub label: String,
    pub program: String,
    /// The field with a point's time.
    pub by: String,
    pub lines: Vec<Line>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub field: String,
    pub label: String,
}

/// The entries of a program's view, one a row. One without the first column's
/// field has no row, so a view can hold totals beside them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    pub program: String,
    pub columns: Vec<Column>,
    /// The field and value whose rows come first.
    pub first: Option<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Column {
    pub field: String,
    pub label: String,
    pub show: Cell,
    /// What stands before a number, such as `$`.
    pub before: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cell {
    Text,
    Number,
    Time,
    State,
}

impl Cell {
    pub fn as_str(self) -> &'static str {
        match self {
            Cell::Text => "text",
            Cell::Number => "number",
            Cell::Time => "time",
            Cell::State => "state",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Alert {
    pub when: When,
    /// How long it has to hold first.
    pub lasts: Option<String>,
    /// One sentence. `{key}` is the entry's key.
    pub say: String,
}
