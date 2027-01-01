//! A log in memory and the records to put on it, for tests of this crate and
//! of the programs that use it.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::cluster::Caches;
use crate::copies::Machines;
use crate::path::StreamRef;
use crate::walk::{Log, Page, ReadError, Rec};

pub mod drivers;
pub mod names;

/// The bytes each felixd release wrote, one `name hex` pair a line.
pub const FIXTURES: [(&str, &str); 9] = [
    ("0.1.0", include_str!("../tests/fixtures/felixd-0.1.0.txt")),
    (
        "0.2.0-preview.1",
        include_str!("../tests/fixtures/felixd-0.2.0-preview.1.txt"),
    ),
    (
        "0.2.0-preview.2",
        include_str!("../tests/fixtures/felixd-0.2.0-preview.2.txt"),
    ),
    (
        "0.2.0-preview.3",
        include_str!("../tests/fixtures/felixd-0.2.0-preview.3.txt"),
    ),
    (
        "0.2.0-preview.4",
        include_str!("../tests/fixtures/felixd-0.2.0-preview.4.txt"),
    ),
    (
        "0.2.0-preview.5",
        include_str!("../tests/fixtures/felixd-0.2.0-preview.5.txt"),
    ),
    (
        "0.2.0-preview.6",
        include_str!("../tests/fixtures/felixd-0.2.0-preview.6.txt"),
    ),
    (
        "0.2.0-preview.7",
        include_str!("../tests/fixtures/felixd-0.2.0-preview.7.txt"),
    ),
    (
        "0.2.0-preview.8",
        include_str!("../tests/fixtures/felixd-0.2.0-preview.8.txt"),
    ),
];

/// The names and records in one of [`FIXTURES`]' texts.
pub fn records(text: &str) -> Vec<(String, Vec<u8>)> {
    let unhex = |hex: &str| {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    };
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split_once(' ').unwrap())
        .map(|(name, hex)| (name.to_owned(), unhex(hex)))
        .collect()
}

/// The record `name` as the newest release wrote it.
pub fn fixture(name: &str) -> Vec<u8> {
    let (_, newest) = FIXTURES[FIXTURES.len() - 1];
    let found = records(newest).into_iter().find(|(n, _)| n == name);
    found.unwrap_or_else(|| panic!("no fixture {name}")).1
}

/// The felixd version a components manifest pins.
pub fn pinned_felixd(components: &str) -> Option<String> {
    let mut lines = components.lines().map(str::trim);
    while let Some(line) = lines.next() {
        if line == r#"name = "felixd""# {
            return lines
                .find_map(|l| l.strip_prefix("version = "))
                .map(|v| v.trim_matches('"').to_owned());
        }
    }
    None
}

/// A log in memory: streams by name, a trim floor each, and the cache.
#[derive(Default)]
pub struct MemLog {
    pub streams: HashMap<String, Vec<Rec>>,
    pub floors: HashMap<String, u64>,
    pub cache: HashMap<String, Vec<u8>>,
    /// Other caches than `workloads`, by cache and key.
    pub caches: HashMap<(String, String), Vec<u8>>,
    /// The versions of cache values, by cache and key.
    pub versions: HashMap<(String, String), u64>,
    /// How long listing a cache takes.
    pub delay: std::time::Duration,
    /// How long each question about a stream takes.
    pub answer: std::time::Duration,
    /// How long a page of a stream takes, on top of that.
    pub slow: HashMap<String, std::time::Duration>,
    /// What listing a cache fails with.
    pub broken: Option<ReadError>,
    /// The caches the reader has no grant to read.
    pub refused: Vec<String>,
    pub reads: std::cell::Cell<u64>,
    /// The most offsets each next page of a stream covers: 0 for a page
    /// with no progress. Whole pages once used up.
    pub cuts: RefCell<HashMap<String, VecDeque<u64>>>,
    /// Offsets at or past this are in the stream's tail and never served.
    pub commits: HashMap<String, u64>,
    /// How many more times Felix says no broker was given the stream.
    pub unserved: RefCell<HashMap<String, u32>>,
    /// Streams Felix keeps closed, as ones with too many copies.
    pub closed: Vec<String>,
    /// The storage machines there are.
    pub machines: Option<Machines>,
    /// What `offset_for_time` answers, in place of the first such offset.
    pub time_answer: Option<Option<u64>>,
}

impl MemLog {
    fn granted(&self, cache: &str) -> Result<(), ReadError> {
        if self.refused.iter().any(|refused| refused == cache) {
            return Err(ReadError::Refused(format!("no cache.read on {cache}")));
        }
        Ok(())
    }

    pub fn put(&mut self, stream: &str, offset: u64, payload: Vec<u8>) {
        self.streams
            .entry(stream.to_owned())
            .or_default()
            .push(Rec {
                offset,
                payload,
                publisher: Some(format!("{stream}-writer")),
                timestamp_micros: 1_700_000_000_000_000 + offset,
            });
    }

    /// The stream's records, or why Felix does not serve them.
    fn served(&self, stream: &StreamRef) -> Result<&Vec<Rec>, ReadError> {
        if let Some(left) = self.unserved.borrow_mut().get_mut(&stream.name)
            && *left > 0
        {
            *left -= 1;
            return Err(ReadError::Unassigned);
        }
        if self.closed.contains(&stream.name) {
            let why = "read refused: this broker is still opening the shard";
            return Err(ReadError::NotReady(why.to_owned()));
        }
        // As Felix 0.8.1 answers for a stream that does not exist.
        let records = self.streams.get(&stream.name);
        records.ok_or(ReadError::Unassigned)
    }
}

impl Log for MemLog {
    /// As Felix answers: a page to the committed mark, empty at the tail,
    /// refused past it or below the oldest offset held.
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        assert!(end - from <= 256);
        if !self.answer.is_zero() {
            tokio::time::sleep(self.answer).await;
        }
        if let Some(slow) = self.slow.get(&stream.name) {
            tokio::time::sleep(*slow).await;
        }
        let records = self.served(stream)?;
        if let Some(&oldest) = self.floors.get(&stream.name)
            && from < oldest
        {
            return Err(ReadError::Trimmed { oldest });
        }
        let tail = records.iter().map(|r| r.offset + 1).max().unwrap_or(0);
        if from > tail {
            return Err(ReadError::NotWritten);
        }
        let mut stop = end.min(tail);
        if let Some(&commit) = self.commits.get(&stream.name) {
            stop = stop.min(commit.max(from));
        }
        if let Some(cut) = self
            .cuts
            .borrow_mut()
            .get_mut(&stream.name)
            .and_then(VecDeque::pop_front)
        {
            stop = stop.min(from + cut);
        }
        self.reads.set(self.reads.get() + stop - from);
        Ok(Page {
            records: records
                .iter()
                .filter(|r| (from..stop).contains(&r.offset))
                .cloned()
                .collect(),
            next: stop,
        })
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        self.granted(cache)?;
        if cache == "workloads" {
            return Ok(self.cache.get(key).cloned());
        }
        Ok(self
            .caches
            .get(&(cache.to_owned(), key.to_owned()))
            .cloned())
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        if !self.answer.is_zero() {
            tokio::time::sleep(self.answer).await;
        }
        let records = self.served(stream)?;
        Ok(records.iter().map(|r| r.offset + 1).max().unwrap_or(0))
    }

    async fn offset_for_time(
        &self,
        stream: &StreamRef,
        micros: u64,
    ) -> Result<Option<u64>, ReadError> {
        let records = self.served(stream)?;
        if let Some(answer) = self.time_answer {
            return Ok(answer);
        }
        Ok(records
            .iter()
            .filter(|r| r.timestamp_micros >= micros)
            .map(|r| r.offset)
            .min())
    }
}

impl Caches for MemLog {
    async fn entries(&self, cache: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
        tokio::time::sleep(self.delay).await;
        if let Some(error) = &self.broken {
            return Err(error.clone());
        }
        self.granted(cache)?;
        if cache == "workloads" {
            return Ok(self.cache.clone().into_iter().collect());
        }
        let of = self.caches.iter().filter(|((c, _), _)| c == cache);
        Ok(of.map(|((_, k), v)| (k.clone(), v.clone())).collect())
    }

    async fn version(&self, cache: &str, key: &str) -> Result<Option<u64>, ReadError> {
        let at = (cache.to_owned(), key.to_owned());
        Ok(self.versions.get(&at).copied())
    }

    async fn storage_machines(&self) -> Result<Option<Machines>, ReadError> {
        Ok(self.machines)
    }
}

/// A cluster of `up` storage machines on which admission accepted workload
/// `id` with `copies`, and Felix keeps its streams closed.
pub fn held_closed(id: &str, copies: u32, up: u32) -> MemLog {
    let mut log = MemLog {
        machines: Some(Machines { up, named: up }),
        ..MemLog::default()
    };
    let spec = format!(
        r#""spec":{{"module":"{}","input":"wl.{id}.in","output":"wl.{id}.out","state":"running","record":2}}"#,
        module('a')
    );
    let decision = format!(
        r#"{{"format":1,"request":4,"id":"{id}","outcome":"accepted",{spec},"module_bytes":9,"replication_factor":{copies}}}"#
    );
    let record = format!(r#"{{"format":1,"id":"{id}",{spec},"admitted":5}}"#);
    log.put("wl.admission.out", 5, output(1, 4, decision.as_bytes()));
    log.put("sys.specs", 2, record.into_bytes());
    let spec = spec.trim_start_matches(r#""spec":"#);
    log.cache.insert(id.to_owned(), spec.as_bytes().to_vec());
    for of in ["in", "out", "snap"] {
        log.closed.push(format!("wl.{id}.{of}"));
    }
    log
}

/// Runs `f` on a clock that jumps over every wait.
pub fn run<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(f)
}

/// A module name made of one character.
pub fn module(c: char) -> String {
    c.to_string().repeat(64)
}

/// A claim record, under a spec record when `spec` names one.
pub fn claim(epoch: u64, spec: Option<u64>, node: &str) -> Vec<u8> {
    let mut r = vec![4];
    match spec {
        Some(s) => {
            r.push(4);
            r.extend(epoch.to_be_bytes());
            r.extend(s.to_be_bytes());
            r.extend(s.to_be_bytes());
        }
        None => {
            r.push(1);
            r.extend(epoch.to_be_bytes());
        }
    }
    r.extend(node.as_bytes());
    r
}

/// An output record named `out`, with no key.
pub fn output(epoch: u64, input_offset: u64, payload: &[u8]) -> Vec<u8> {
    let mut r = vec![4, 0];
    r.extend(epoch.to_be_bytes());
    r.extend(input_offset.to_be_bytes());
    r.extend(0u32.to_be_bytes());
    r.push(3);
    r.extend(b"out");
    r.push(0);
    r.extend(payload);
    r
}

/// A merge log entry.
pub fn entry(epoch: u64, input: u16, offset: u64) -> Vec<u8> {
    let mut r = vec![1, 0];
    r.extend(epoch.to_be_bytes());
    r.extend(input.to_be_bytes());
    r.extend(offset.to_be_bytes());
    r.extend(1_700_000_000_000_000u64.to_be_bytes());
    r.extend(0u16.to_be_bytes());
    r
}

/// A spec record for `id`, with an upgrade at step 5.
pub fn spec(id: &str, inputs: &[&str]) -> Vec<u8> {
    let input = match inputs {
        [one] => format!(r#""input":"{one}""#),
        many => format!(r#""inputs":{many:?}"#),
    };
    format!(
        r#"{{"format":1,"id":"{id}","spec":{{"module":"{}",{input},"output":"wl.{id}.out","state":"running","upgrades":[{{"at":5,"module":"{}"}}]}},"admitted":3}}"#,
        module('a'),
        module('b')
    )
    .into_bytes()
}

/// sensors.temp and sensors.humidity are sources; `stats` reads temp;
/// `alerts` reads stats and humidity through a merge log.
pub fn pipeline() -> MemLog {
    let mut log = MemLog::default();
    log.put("sensors.temp", 7, b"21.5".to_vec());
    log.put("sensors.humidity", 4, b"40".to_vec());
    log.put("sys.specs", 10, spec("stats", &["sensors.temp"]));
    log.put(
        "sys.specs",
        11,
        spec("alerts", &["wl.stats.out", "sensors.humidity"]),
    );
    log.put("wl.stats.out", 0, claim(1, Some(10), "node-a"));
    log.put("wl.stats.out", 1, output(1, 7, b"warm"));
    log.put("wl.alerts.out", 0, claim(2, Some(11), "node-b"));
    log.put("wl.alerts.out", 1, output(2, 6, b"\x1b[31mhot\x07"));
    log.put("wl.alerts.merge", 6, entry(2, 0, 1));
    log
}

/// `weather` reads sensors.temp and binds an effect, so its steps are
/// numbered on its merge log: input 0 is sensors.temp, input 1 its
/// response stream. Step 3 was the response to its request at step 30.
pub fn effects_pipeline() -> MemLog {
    let mut log = pipeline();
    let bound = format!(
        r#"{{"format":1,"id":"weather","spec":{{"module":"{}","input":"sensors.temp","output":"wl.weather.out","state":"running","effects":{{"kinds":["felixd:http/fetch@0.1.0"]}}}}}}"#,
        module('a')
    );
    log.put("sys.specs", 12, bound.into_bytes());
    log.put("wl.weather.out", 0, claim(6, Some(12), "node-c"));
    // The fixture's request: epoch 6, step 30, output 1.
    log.put("wl.weather.out", 1, fixture("effect-request"));
    log.put("wl.weather.out", 2, output(6, 3, b"21.5 at the station"));
    log.put("wl.weather.merge", 30, entry(6, 0, 7));
    log.put("wl.weather.merge", 3, entry(6, 1, 2));
    log.put("wl.weather.resp", 0, fixture("response-claim"));
    log.put("wl.weather.resp", 1, fixture("response-start"));
    log.put("wl.weather.resp", 2, fixture("response-ok"));
    log
}
