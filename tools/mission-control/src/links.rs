//! What feeds what (docs/components/connecting.md): what each program reads, as
//! its spec has it, and the drawing folded from that. No record says a
//! connection, so nothing else is asked.

use std::collections::{BTreeMap, BTreeSet};

use nl_library::Entry;
use nl_library::entry::Kind;
use nl_library::links::writer;
use nl_library::start::{Stream, USUAL_OUTPUT};

use crate::data::{Stand, Workload};

/// What a program's spec says of where its records come from.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Ties {
    /// In the order the spec has them.
    pub(crate) reads: Vec<Read>,
    /// The library's entry it was started from, as `publisher/name`.
    pub(crate) entry: Option<String>,
    pub(crate) settings: BTreeMap<String, String>,
}

/// One input.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Read {
    pub(crate) stream: String,
    /// The output it is given, of a program's.
    pub(crate) output: String,
}

impl Read {
    pub(crate) fn of(stream: &str, output: Option<&str>) -> Read {
        Read {
            stream: stream.to_string(),
            output: output.unwrap_or(USUAL_OUTPUT).to_string(),
        }
    }

    /// The program that writes it.
    pub(crate) fn writer(&self) -> Option<&str> {
        writer(&self.stream)
    }

    /// As `--in` takes it.
    #[cfg(test)]
    pub(crate) fn path(&self) -> String {
        match self.writer() {
            Some(id) => source(id, &self.output),
            None => self.stream.clone(),
        }
    }
}

/// What `id` writes under the name `output`, as [`Stream::of`] reads it.
pub(crate) fn source(id: &str, output: &str) -> String {
    let stream = Stream::Output {
        id: id.to_string(),
        output: output.to_string(),
    };
    stream.shown(id)
}

impl Ties {
    /// The entry it was started from, among `all`.
    pub(crate) fn entry<'a>(&self, all: &'a [Entry]) -> Option<&'a Entry> {
        let id = self.entry.as_ref()?;
        all.iter().find(|e| e.id.to_string() == *id)
    }

    /// The outputs its entry says it writes. Its records say it better, and
    /// there are none at first.
    pub(crate) fn outputs(&self, all: &[Entry]) -> Vec<String> {
        let Some(program) = self.entry(all).and_then(|e| e.programs.first()) else {
            return vec![USUAL_OUTPUT.to_string()];
        };
        let mut outputs: Vec<String> = program.view.iter().cloned().collect();
        for setting in &program.settings {
            let value = self.settings.get(&setting.id).map_or("", String::as_str);
            match setting.kind {
                Kind::Pairs => {
                    let pairs = value.split(',').filter_map(|pair| pair.split_once('='));
                    outputs.extend(pairs.map(|(_, output)| output.trim().to_string()));
                }
                Kind::Output => outputs.push(value.trim().to_string()),
                _ => {}
            }
        }
        let mut seen = BTreeSet::new();
        outputs.retain(|o| !o.is_empty() && seen.insert(o.clone()));
        if outputs.is_empty() {
            outputs.push(USUAL_OUTPUT.to_string());
        }
        outputs
    }
}

/// The word beside a program where it is one of many: how it stands, or how far
/// behind it is.
pub(crate) fn word(w: &Workload) -> (&'static str, String) {
    match w.stand {
        Stand::Runs if w.falls_behind() => ("warn", format!("{} behind", w.lag)),
        Stand::Runs => ("ok", "running".to_string()),
        Stand::Waits => ("warn", "starting".to_string()),
        Stand::Stopped => ("dim", "stopped".to_string()),
        Stand::NeedsYou => ("bad", "needs you".to_string()),
        Stand::Unknown => ("dim", "not known".to_string()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum What {
    /// The program at this place in the list the drawing was made from.
    Program(usize),
    /// A stream that no program writes.
    Stream,
    /// A program that is read and is not there any more.
    Gone,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Node {
    /// The program's id, or the stream's name.
    pub(crate) name: String,
    pub(crate) what: What,
    pub(crate) col: usize,
    pub(crate) row: usize,
}

/// An input, from the node at one place in [`Drawing::nodes`] to another.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Edge {
    pub(crate) from: usize,
    pub(crate) to: usize,
    /// Which output, when a program writes it and it isn't the usual one.
    pub(crate) output: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Drawing {
    pub(crate) nodes: Vec<Node>,
    pub(crate) edges: Vec<Edge>,
    pub(crate) cols: usize,
    pub(crate) rows: usize,
    /// The programs drawn, and those there are.
    pub(crate) drawn: usize,
    pub(crate) of: usize,
}

/// The most programs drawn at once.
const MOST: usize = 40;

impl Drawing {
    /// The programs whose name holds `words` with all they are connected to, or
    /// those connected to another first. felixd's own are left out.
    pub(crate) fn of(workloads: &[Workload], words: &str) -> Drawing {
        let words = words.trim().to_lowercase();
        let ours = || workloads.iter().enumerate().filter(|(_, w)| !w.system);
        let place: BTreeMap<&str, usize> = ours().map(|(i, w)| (w.name.as_str(), i)).collect();
        // The programs beside each, either way.
        let mut beside: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for (i, w) in ours() {
            let writers = w.ties.reads.iter().filter_map(Read::writer);
            for from in writers.filter_map(|id| place.get(id).copied()) {
                beside.entry(i).or_default().insert(from);
                beside.entry(from).or_default().insert(i);
            }
        }
        let mut first: Vec<usize> = ours()
            .filter(|(_, w)| w.name.to_lowercase().contains(&words))
            .map(|(i, _)| i)
            .collect();
        first.sort_by_key(|i| !beside.contains_key(i));
        let mut drawn = BTreeSet::new();
        for one in first {
            let mut next = vec![one];
            while let Some(i) = next.pop() {
                if drawn.len() < MOST && drawn.insert(i) {
                    next.extend(beside.get(&i).into_iter().flatten());
                }
            }
        }
        let mut drawing = Drawing {
            drawn: drawn.len(),
            of: place.len(),
            ..Drawing::default()
        };
        drawing.fold(workloads, &drawn);
        drawing.lay();
        drawing
    }

    fn fold(&mut self, workloads: &[Workload], drawn: &BTreeSet<usize>) {
        let chosen = || drawn.iter().filter_map(|i| Some((*i, workloads.get(*i)?)));
        let ids: BTreeSet<&str> = workloads.iter().map(|w| w.name.as_str()).collect();
        let mut places: BTreeMap<String, usize> = BTreeMap::new();
        for (i, w) in chosen() {
            self.node(&mut places, &w.name, What::Program(i));
        }
        for (_, w) in chosen() {
            let Some(to) = places.get(&key(&w.name, What::Program(0))).copied() else {
                continue;
            };
            for read in &w.ties.reads {
                let from = match read.writer() {
                    Some(id) if ids.contains(id) => {
                        // One past the bound, or felixd's own, isn't drawn.
                        match places.get(&key(id, What::Program(0))) {
                            Some(from) => *from,
                            None => continue,
                        }
                    }
                    Some(id) => self.node(&mut places, id, What::Gone),
                    None => self.node(&mut places, &read.stream, What::Stream),
                };
                let named = read.writer().is_some() && read.output != USUAL_OUTPUT;
                self.edges.push(Edge {
                    from,
                    to,
                    output: named.then(|| read.output.clone()),
                });
            }
        }
    }

    /// The place of `name`, which is added when it is new.
    fn node(&mut self, places: &mut BTreeMap<String, usize>, name: &str, what: What) -> usize {
        let next = self.nodes.len();
        let at = *places.entry(key(name, what)).or_insert(next);
        if at == next {
            self.nodes.push(Node {
                name: name.to_string(),
                what,
                col: 0,
                row: 0,
            });
        }
        at
    }

    /// Gives each node its place: a column after all it reads, and a row beside
    /// what it reads first. What isn't connected comes under what is.
    fn lay(&mut self) {
        let mut cols = BTreeMap::new();
        for at in 0..self.nodes.len() {
            self.depth(at, &mut Vec::new(), &mut cols);
        }
        for (at, node) in self.nodes.iter_mut().enumerate() {
            node.col = cols.get(&at).copied().unwrap_or(0);
        }
        self.cols = cols.values().max().map_or(0, |c| c.saturating_add(1));
        let mut starts: Vec<usize> = (0..self.nodes.len()).collect();
        let long = |at: &usize| {
            let mut met = BTreeSet::new();
            self.after(*at, &mut met);
            std::cmp::Reverse(met.len())
        };
        starts.sort_by_cached_key(|at| (cols.get(at).copied(), long(at)));
        let mut rows: BTreeMap<usize, usize> = BTreeMap::new();
        // The first free row of each column.
        let mut free: BTreeMap<usize, usize> = BTreeMap::new();
        for start in starts {
            if rows.contains_key(&start) {
                continue;
            }
            let mut met = BTreeSet::new();
            self.after(start, &mut met);
            // One of its own is there already, so it goes beside that.
            let joins = met.iter().any(|at| rows.contains_key(at));
            let col = cols.get(&start).copied().unwrap_or(0);
            let row = if joins {
                free.get(&col).copied().unwrap_or(0)
            } else {
                free.values().max().copied().unwrap_or(0)
            };
            self.set(start, row, &cols, &mut rows, &mut free);
        }
        for (at, node) in self.nodes.iter_mut().enumerate() {
            node.row = rows.get(&at).copied().unwrap_or(0);
        }
        self.rows = free.values().max().copied().unwrap_or(0);
    }

    /// How many are before `at`, at most. A loop is cut where it is met, so
    /// this ends whatever the specs say.
    fn depth(&self, at: usize, way: &mut Vec<usize>, cols: &mut BTreeMap<usize, usize>) -> usize {
        if let Some(col) = cols.get(&at) {
            return *col;
        }
        way.push(at);
        let mut col = 0;
        for edge in self.edges.iter().filter(|e| e.to == at) {
            if !way.contains(&edge.from) {
                col = col.max(self.depth(edge.from, way, cols).saturating_add(1));
            }
        }
        way.pop();
        cols.insert(at, col);
        col
    }

    /// `at` and all that comes after it.
    fn after(&self, at: usize, met: &mut BTreeSet<usize>) {
        let mut next = vec![at];
        while let Some(at) = next.pop() {
            if met.insert(at) {
                next.extend(self.edges.iter().filter(|e| e.from == at).map(|e| e.to));
            }
        }
    }

    fn set(
        &self,
        at: usize,
        least: usize,
        cols: &BTreeMap<usize, usize>,
        rows: &mut BTreeMap<usize, usize>,
        free: &mut BTreeMap<usize, usize>,
    ) {
        if rows.contains_key(&at) {
            return;
        }
        let col = cols.get(&at).copied().unwrap_or(0);
        let row = free.get(&col).copied().unwrap_or(0).max(least);
        rows.insert(at, row);
        free.insert(col, row.saturating_add(1));
        for edge in self.edges.iter().filter(|e| e.from == at) {
            self.set(edge.to, row, cols, rows, free);
        }
    }
}

/// A program and a stream can have one name.
fn key(name: &str, what: What) -> String {
    match what {
        What::Stream => format!("stream {name}"),
        What::Program(_) | What::Gone => format!("program {name}"),
    }
}

/// The programs that read what `id` writes.
pub(crate) fn readers<'a>(workloads: &'a [Workload], id: &str) -> Vec<&'a Workload> {
    let reads = |w: &&Workload| w.ties.reads.iter().any(|r| r.writer() == Some(id));
    workloads.iter().filter(reads).collect()
}

#[cfg(test)]
mod tests;
