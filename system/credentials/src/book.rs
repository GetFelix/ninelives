//! A core machine's book: which versions of which credentials it took in, and
//! which were ended. And what the books of all core machines say together.
//!
//! A version is used when more than half of the core machines have it in their
//! books with the same hash (C7). Each book has one hash for a version and
//! never another, so two values can't both be in use (C8).
//!
//! A machine that loses its book is the hard case: it could take a second value
//! in under a version that it had said yes to. So each book has a number of its
//! own. The machine starts a new one, learns from more than half of the others
//! what they have, and burns the versions that it can't be sure of. Whoever
//! answers it forgets what it said from its old book, and so does everybody who
//! hears from them.

use std::collections::{BTreeMap, BTreeSet};

use crate::cert::{Names, Root, SKEW_S, Signature, Signer, Untrusted};
use crate::codec::{In, Out, Unreadable};
use crate::name::Name;
use crate::request::{Checked, Does};
use crate::sealed::Hash;
use crate::target::Targets;

/// Maximum entries in one operator-signed initial book.
const MAX_INITIAL_LINES: u32 = 4096;

/// How far a version may be past the newest one in the book. A machine that was
/// off has missed some. Without a bound, one request could use up all numbers.
const MAX_AHEAD: u32 = 1000;

/// A version that was taken in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The sealed value's.
    pub hash: Hash,
    pub targets: Targets,
    /// The principal that set it, or had it made.
    pub by: String,
}

/// One version in a book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// `None` for a version that was ended before this machine heard of it, and
    /// for one that it can't be sure of after it lost its book. No value is
    /// taken in under its number any more.
    pub taken: Option<Taken>,
    pub ended: bool,
}

impl Entry {
    const BURNT: Entry = Entry {
        taken: None,
        ended: true,
    };

    fn write(&self, out: &mut Out) {
        out.u8(self.ended.into()).u8(self.taken.is_some().into());
        if let Some(taken) = &self.taken {
            out.fixed(&taken.hash);
            taken.targets.write(out);
            out.text(&taken.by);
        }
    }

    fn read(from: &mut In<'_>) -> Result<Entry, Unreadable> {
        let ended = from.flag()?;
        let taken = match from.flag()? {
            true => Some(Taken {
                hash: from.fixed()?,
                targets: Targets::read(from)?,
                by: from.text()?.to_owned(),
            }),
            false => None,
        };
        Some(Entry { taken, ended })
            .filter(|e| e.ended || e.taken.is_some())
            .ok_or(Unreadable)
    }
}

/// A version and what a book says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub name: Name,
    pub version: u32,
    pub entry: Entry,
}

impl Line {
    pub(crate) fn write(&self, out: &mut Out) {
        self.name.write(out);
        out.u32(self.version);
        self.entry.write(out);
    }

    pub(crate) fn read(from: &mut In<'_>) -> Result<Line, Unreadable> {
        Ok(Line {
            name: Name::read_credential(from)?,
            version: from.u32()?,
            entry: Entry::read(from)?,
        })
    }
}

/// A value that a core machine has to draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Make {
    pub targets: Targets,
    pub bytes: u8,
    pub by: String,
}

/// What the principal may do, by the control plane on this machine. That comes
/// from the store that only core machines have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rights {
    /// `credential.set` on this credential.
    pub set: bool,
    /// `credential.delete` on it.
    pub delete: bool,
    /// It is an operator of this cluster.
    pub operator: bool,
}

/// Why a request isn't written in the book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Without the grant.
    Grant,
    /// A key of the cluster's own is an operator's to make.
    Operator,
    /// Nobody gives the value of a key of the cluster's own.
    OnlyMade,
    /// The book has this version or a later one, which this is the newest of.
    Version(u32),
    /// The version is too far ahead of the newest.
    Ahead(u32),
    /// Without it there would be no version left to use. The whole credential
    /// can be deleted.
    Last,
    /// Something still needs it. The list says what.
    Used(Vec<String>),
    /// The book has no such credential.
    Unknown,
}

/// What writing a request changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wrote {
    /// These lines are new or changed: none if it was all there already.
    Lines(Vec<Line>),
    /// A value is to be drawn.
    ToDraw(Make),
}

/// A core machine's book.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Book {
    names: BTreeMap<Name, BTreeMap<u32, Entry>>,
    /// Versions that were asked for with `make` and have no value yet.
    makes: BTreeMap<(Name, u32), Make>,
}

impl Book {
    pub fn get(&self, name: &Name, version: u32) -> Option<&Entry> {
        self.names.get(name)?.get(&version)
    }

    /// Everything in it, in order.
    pub fn lines(&self) -> impl Iterator<Item = Line> + '_ {
        self.names.iter().flat_map(|(name, versions)| {
            versions.iter().map(|(version, entry)| Line {
                name: name.clone(),
                version: *version,
                entry: entry.clone(),
            })
        })
    }

    /// The newest version of `name` that may be given: in use, and not ended by
    /// this book.
    pub fn newest(&self, name: &Name, books: &Books) -> Option<(u32, &Taken)> {
        let versions = self.names.get(name)?;
        versions
            .iter()
            .rev()
            .find_map(|(version, _)| Some((*version, self.usable(name, *version, books).ok()?)))
    }

    /// The version, if it may be given.
    pub fn usable(&self, name: &Name, version: u32, books: &Books) -> Result<&Taken, NotUsable> {
        let entry = self.get(name, version).ok_or(NotUsable::Unknown)?;
        match &entry.taken {
            _ if entry.ended => Err(NotUsable::Ended),
            Some(taken) if books.in_use(name, version) == Some(taken.hash) => Ok(taken),
            _ => Err(NotUsable::TooFew),
        }
    }

    /// Writes a request whose signature was checked, by the design's rules.
    ///
    /// `used` is what needs the credential or, for `End`, what is still
    /// encrypted with that version, by the accepted records.
    pub fn write(
        &mut self,
        checked: &Checked,
        rights: Rights,
        used: &[String],
        books: &Books,
    ) -> Result<Wrote, Refused> {
        let request = &checked.request;
        let (name, version) = (&request.name, request.version);
        let may = match request.does {
            Does::Delete => rights.delete,
            _ => rights.set,
        };
        if !may {
            return Err(Refused::Grant);
        }
        let newest = self
            .names
            .get(name)
            .and_then(|versions| versions.keys().next_back().copied())
            .unwrap_or(0);
        if version > newest.saturating_add(MAX_AHEAD) {
            return Err(Refused::Ahead(newest));
        }
        let free = match version > newest {
            true => Ok(()),
            false => Err(Refused::Version(newest)),
        };
        let taken = self.get(name, version).and_then(|e| e.taken.as_ref());
        let line = |entry: Entry| Line {
            name: name.clone(),
            version,
            entry,
        };
        match &request.does {
            Does::Set {
                targets, sealed, ..
            } => {
                if targets.is_cluster() {
                    return Err(Refused::OnlyMade);
                }
                // Told again of what it has.
                if taken.is_some_and(|t| t.hash == *sealed) {
                    return Ok(Wrote::Lines(Vec::new()));
                }
                free?;
                let taken = Some(Taken {
                    hash: *sealed,
                    targets: targets.clone(),
                    by: checked.by.clone(),
                });
                let new = line(Entry {
                    taken,
                    ended: false,
                });
                self.put(&new);
                Ok(Wrote::Lines(vec![new]))
            }
            Does::Make { targets, bytes } => {
                if targets.is_cluster() && !rights.operator {
                    return Err(Refused::Operator);
                }
                free?;
                let make = Make {
                    targets: targets.clone(),
                    bytes: *bytes,
                    by: checked.by.clone(),
                };
                // The first of two is the one that is drawn for.
                let make = self.makes.entry((name.clone(), version)).or_insert(make);
                Ok(Wrote::ToDraw(make.clone()))
            }
            Does::End => {
                let ours = taken.is_some_and(|t| t.targets.is_cluster());
                if ours && !rights.operator {
                    return Err(Refused::Operator);
                }
                if ours && !used.is_empty() {
                    return Err(Refused::Used(used.to_vec()));
                }
                if self.usable(name, version, books).is_ok() {
                    let mut others = self.names.get(name).into_iter().flat_map(BTreeMap::keys);
                    if !others.any(|v| *v != version && self.usable(name, *v, books).is_ok()) {
                        return Err(Refused::Last);
                    }
                }
                Ok(Wrote::Lines(self.end(name, version).into_iter().collect()))
            }
            Does::Delete => {
                let versions = self.names.get(name).ok_or(Refused::Unknown)?;
                let ours = |e: &Entry| e.taken.as_ref().is_some_and(|t| t.targets.is_cluster());
                if versions.values().any(ours) && !rights.operator {
                    return Err(Refused::Operator);
                }
                if !used.is_empty() {
                    return Err(Refused::Used(used.to_vec()));
                }
                let mut versions: BTreeSet<u32> =
                    versions.range(..=version).map(|(v, _)| *v).collect();
                versions.insert(version);
                let ended = versions.into_iter().filter_map(|v| self.end(name, v));
                Ok(Wrote::Lines(ended.collect()))
            }
        }
    }

    /// Books the value that a core machine drew for a `make`. The first offer
    /// that this machine sees counts and no other.
    pub fn drawn(&mut self, name: &Name, version: u32, hash: Hash) -> Option<Line> {
        // Off the list also when the version was ended meanwhile.
        let make = self.makes.remove(&(name.clone(), version))?;
        let versions = self.names.get(name);
        if versions.is_some_and(|v| v.keys().next_back() >= Some(&version)) {
            return None;
        }
        let line = Line {
            name: name.clone(),
            version,
            entry: Entry {
                taken: Some(Taken {
                    hash,
                    targets: make.targets,
                    by: make.by,
                }),
                ended: false,
            },
        };
        self.put(&line);
        Some(line)
    }

    /// Takes over what another core machine wrote, for a request that this one
    /// missed: a value that more than half of the books have, and an end of a
    /// version that it has itself. A request older than its signer's
    /// certificate can't be checked any more, and needn't be.
    ///
    /// A machine that burnt a version calls it ended too, and has no value
    /// beside that. It ends nothing here.
    pub(crate) fn follow(&mut self, line: &Line, books: &Books) -> Option<Line> {
        let taken = line.entry.taken.as_ref()?;
        let entry = match self.get(&line.name, line.version) {
            None if books.in_use(&line.name, line.version) == Some(taken.hash) => {
                line.entry.clone()
            }
            Some(mine) if line.entry.ended && !mine.ended => {
                let mine = mine.clone();
                let same = mine.taken.as_ref().is_some_and(|t| t.hash == taken.hash);
                same.then_some(Entry {
                    ended: true,
                    ..mine
                })?
            }
            _ => return None,
        };
        self.makes.remove(&(line.name.clone(), line.version));
        let new = Line {
            entry,
            ..line.clone()
        };
        self.put(&new);
        Some(new)
    }

    /// The versions that wait for a value, and of what kind.
    pub fn to_draw(&self) -> impl Iterator<Item = (&Name, u32, &Make)> {
        let wait = self.makes.iter();
        wait.map(|((name, version), make)| (name, *version, make))
    }

    fn put(&mut self, line: &Line) {
        let versions = self.names.entry(line.name.clone()).or_default();
        versions.insert(line.version, line.entry.clone());
    }

    /// Ends a version, one that was never heard of too. `None` if it was.
    fn end(&mut self, name: &Name, version: u32) -> Option<Line> {
        let versions = self.names.entry(name.clone()).or_default();
        let entry = versions.entry(version).or_insert(Entry {
            ended: false,
            ..Entry::BURNT
        });
        if std::mem::replace(&mut entry.ended, true) {
            return None;
        }
        Some(Line {
            name: name.clone(),
            version,
            entry: entry.clone(),
        })
    }

    /// The book of a core machine that is new or lost its own, from what the
    /// others state of theirs in answer to it.
    ///
    /// Until more than half of all core machines have answered, itself left
    /// out, there is none. A version that more than half of them state is taken
    /// over, ended if any of them says so. For what fewer state, the number is
    /// burnt: this machine may have had another value under it before.
    pub fn from_others(books: &mut Books, stated: &BTreeMap<String, Whole>) -> Option<Book> {
        let me = books.me.clone();
        let others: Vec<_> = stated
            .iter()
            .filter(|(node, _)| **node != me && books.cores.contains(*node))
            .collect();
        if !is_most(others.len(), books.cores.len()) {
            return None;
        }
        let mut entries: BTreeMap<(&Name, u32), Vec<&Entry>> = BTreeMap::new();
        for (node, whole) in others {
            books.hear(node, &whole.speaks, &whole.lines);
            for line in &whole.lines {
                let said = entries.entry((&line.name, line.version)).or_default();
                said.push(&line.entry);
            }
        }
        let mut book = Book::default();
        for ((name, version), said) in entries {
            let mut counts: BTreeMap<Hash, (usize, &Taken)> = BTreeMap::new();
            for taken in said.iter().filter_map(|entry| entry.taken.as_ref()) {
                let (n, _) = counts.entry(taken.hash).or_insert((0, taken));
                *n = n.saturating_add(1);
            }
            let mut counts = counts.into_values();
            let taken = counts.find(|(n, _)| is_most(*n, books.cores.len()));
            let taken = taken.map(|(_, taken)| taken.clone());
            let ended = taken.is_none() || said.iter().any(|entry| entry.ended);
            book.put(&Line {
                name: name.clone(),
                version,
                entry: Entry { taken, ended },
            });
        }
        Some(book)
    }

    /// For the file that keeps it.
    pub fn encode(&self) -> Vec<Vec<u8>> {
        let lines = self.lines().map(|line| {
            let mut out = Out::new("line");
            line.write(&mut out);
            out.done()
        });
        let makes = self.makes.iter().map(|((name, version), make)| {
            let mut out = Out::new("make");
            name.write(&mut out);
            out.u32(*version);
            make.targets.write(&mut out);
            out.u8(make.bytes).text(&make.by).done()
        });
        lines.chain(makes).collect()
    }

    /// From the records that [`Book::encode`] gave. A later one about a version
    /// takes the place of an earlier one, so that the file can be added to.
    pub fn decode<'a>(records: impl IntoIterator<Item = &'a [u8]>) -> Result<Book, Unreadable> {
        let mut book = Book::default();
        for raw in records {
            if let Ok(mut from) = In::new(raw, "line") {
                let line = Line::read(&mut from)?;
                from.end()?;
                book.makes.remove(&(line.name.clone(), line.version));
                book.put(&line);
                continue;
            }
            let mut from = In::new(raw, "make")?;
            let key = (Name::read_credential(&mut from)?, from.u32()?);
            let make = Make {
                targets: Targets::read(&mut from)?,
                bytes: from.u8()?,
                by: from.text()?.to_owned(),
            };
            from.end()?;
            book.makes.insert(key, make);
        }
        Ok(book)
    }

    /// Builds a book directly from verified lines (used when installing an
    /// operator-signed initial book for a replaced sole core machine).
    pub(crate) fn from_lines(lines: &[Line]) -> Book {
        let mut book = Book::default();
        for line in lines {
            book.put(line);
        }
        book
    }
}

/// Why a version can't be given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotUsable {
    Unknown,
    Ended,
    /// Not more than half of the core machines have it.
    TooFew,
}

/// A book's number, drawn when it is begun.
pub type BookId = [u8; 16];

/// A core machine's book, by its number and when it was begun.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Begun {
    pub node: String,
    pub book: BookId,
    pub since_s: u64,
}

/// As whom a core machine speaks of its book: which book that is, and which
/// ones of the others it knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Speaks {
    pub book: BookId,
    pub since_s: u64,
    pub knows: Vec<Begun>,
}

/// A whole book, as a core machine states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Whole {
    pub speaks: Speaks,
    pub lines: Vec<Line>,
}

/// What a core machine said of one version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Said {
    /// `None` for one that has nothing under this number and takes nothing.
    hash: Option<Hash>,
    ended: bool,
}

/// What the core machines say of their books.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Books {
    me: String,
    cores: BTreeSet<String>,
    /// The newest book of each machine that this one knows of. It is kept on
    /// the disk: [`Books::begun`].
    begun: BTreeMap<String, (BookId, u64)>,
    /// The machines that spoke of their newest book, so they have it.
    open: BTreeSet<String>,
    said: BTreeMap<(Name, u32), BTreeMap<String, Said>>,
}

impl Books {
    /// For this machine, the book it has and the machines that are core now,
    /// itself too. `begun` is what [`Books::begun`] gave before a restart.
    pub fn new(me: Begun, cores: BTreeSet<String>, begun: Vec<Begun>) -> Books {
        let mut books = Books {
            me: me.node.clone(),
            cores,
            begun: BTreeMap::new(),
            open: BTreeSet::new(),
            said: BTreeMap::new(),
        };
        books.learn(&me);
        begun.iter().for_each(|begun| books.learn(begun));
        books
    }

    /// The core machines have changed. What another one said counts no more.
    pub fn set_cores(&mut self, cores: BTreeSet<String>) {
        for said in self.said.values_mut() {
            said.retain(|node, _| cores.contains(node));
        }
        self.cores = cores;
    }

    /// The newest book of each machine that this one knows of. It has to be on
    /// the disk before this machine says anything after it.
    pub fn begun(&self) -> Vec<Begun> {
        let begun = |(node, (book, since_s)): (&String, &(BookId, u64))| Begun {
            node: node.clone(),
            book: *book,
            since_s: *since_s,
        };
        self.begun.iter().map(begun).collect()
    }

    /// What this machine puts beside its lines.
    pub fn speaks(&self) -> Speaks {
        let (book, since_s) = self.begun.get(&self.me).copied().unwrap_or_default();
        let mut knows = self.begun();
        knows.retain(|begun| begun.node != self.me && self.cores.contains(&begun.node));
        Speaks {
            book,
            since_s,
            knows,
        }
    }

    /// A machine began a new book. What it said from the one before is
    /// forgotten. An older one, shown again, changes nothing.
    pub fn learn(&mut self, new: &Begun) {
        let known = self.begun.get(&new.node);
        if known.is_some_and(|(_, since_s)| *since_s >= new.since_s) {
            return;
        }
        let book = (new.book, new.since_s);
        self.begun.insert(new.node.clone(), book);
        self.open.remove(&new.node);
        for said in self.said.values_mut() {
            said.remove(&new.node);
        }
    }

    /// Whether `book` is the newest of `node` that this machine knows of.
    pub fn is_newest(&self, node: &str, book: &BookId) -> bool {
        self.begun
            .get(node)
            .is_some_and(|(newest, _)| newest == book)
    }

    /// Takes in what `node` stated of its book, after its signature was
    /// checked. This machine's own lines come in here too.
    pub fn hear(&mut self, node: &str, speaks: &Speaks, lines: &[Line]) {
        // First what the speaker knows: its lines may rest on it.
        for begun in &speaks.knows {
            // Nobody knows more of this machine than itself.
            if begun.node != self.me && self.cores.contains(&begun.node) {
                self.learn(begun);
            }
        }
        if node != self.me && self.cores.contains(node) {
            self.learn(&Begun {
                node: node.to_owned(),
                book: speaks.book,
                since_s: speaks.since_s,
            });
        }
        if !self.cores.contains(node) || !self.is_newest(node, &speaks.book) {
            return;
        }
        self.open.insert(node.to_owned());
        for line in lines {
            let version = self.said.entry((line.name.clone(), line.version));
            let said = version.or_default().entry(node.to_owned()).or_insert(Said {
                hash: line.entry.taken.as_ref().map(|t| t.hash),
                ended: false,
            });
            said.ended |= line.entry.ended;
        }
    }

    /// Whether more than half of the core machines have a book. Until then none
    /// takes anything in: one that still begins its own could learn it from too
    /// few.
    pub fn are_enough(&self) -> bool {
        let open = self.open.intersection(&self.cores).count();
        is_most(open, self.cores.len())
    }

    /// The core machines but this one.
    pub(crate) fn others(&self) -> impl Iterator<Item = &str> {
        let cores = self.cores.iter().map(String::as_str);
        cores.filter(|node| *node != self.me)
    }

    pub(crate) fn write(&self, out: &mut Out) {
        out.text(&self.me);
        crate::target::count(out, self.begun.len());
        for (node, (book, since_s)) in &self.begun {
            out.text(node).fixed(book).u64(*since_s);
            out.u8(self.open.contains(node).into());
        }
        crate::target::count(out, self.said.len());
        for ((name, version), said) in &self.said {
            name.write(out);
            crate::target::count(out.u32(*version), said.len());
            for (node, said) in said {
                out.text(node).u8(said.ended.into());
                match &said.hash {
                    Some(hash) => out.u8(1).fixed(hash),
                    None => out.u8(0),
                };
            }
        }
    }

    /// What [`Books::write`] wrote, with the machines that are core now.
    pub(crate) fn read(from: &mut In<'_>, cores: BTreeSet<String>) -> Result<Books, Unreadable> {
        let mut books = Books {
            me: from.text()?.to_owned(),
            cores: BTreeSet::new(),
            begun: BTreeMap::new(),
            open: BTreeSet::new(),
            said: BTreeMap::new(),
        };
        for _ in 0..from.u32()? {
            let node = from.text()?.to_owned();
            books
                .begun
                .insert(node.clone(), (from.fixed()?, from.u64()?));
            if from.flag()? {
                books.open.insert(node);
            }
        }
        for _ in 0..from.u32()? {
            let version = (Name::read_credential(from)?, from.u32()?);
            let mut all = BTreeMap::new();
            for _ in 0..from.u32()? {
                let node = from.text()?.to_owned();
                let ended = from.flag()?;
                let hash = match from.flag()? {
                    true => Some(from.fixed()?),
                    false => None,
                };
                all.insert(node, Said { hash, ended });
            }
            books.said.insert(version, all);
        }
        books.set_cores(cores);
        Ok(books)
    }

    /// The hash that more than half of the core machines have.
    pub fn in_use(&self, name: &Name, version: u32) -> Option<Hash> {
        let counts = self.counts(name, version);
        counts
            .into_iter()
            .find_map(|(hash, n)| is_most(n, self.cores.len()).then_some(hash))
    }

    /// The core machines that have this hash in their books.
    pub fn with(&self, name: &Name, version: u32, hash: &Hash) -> BTreeSet<&str> {
        let said = self.said.get(&(name.clone(), version));
        let said = said.into_iter().flatten();
        said.filter(|(_, said)| said.hash == Some(*hash))
            .map(|(node, _)| node.as_str())
            .collect()
    }

    /// Whether every core machine says that the version is ended (C9).
    /// Otherwise the ones that don't.
    pub fn not_ended(&self, name: &Name, version: u32) -> BTreeSet<&str> {
        let said = self.said.get(&(name.clone(), version));
        let ended = |node: &str| {
            said.and_then(|s| s.get(node))
                .is_some_and(|said| said.ended)
        };
        let cores = self.cores.iter().map(String::as_str);
        cores.filter(|node| !ended(node)).collect()
    }

    /// Whether no hash can get more than half any more, as when two machines
    /// drew a value and the books split. The version then stays empty.
    pub fn is_split(&self, name: &Name, version: u32) -> bool {
        let heard = self.said.get(&(name.clone(), version));
        let open = self
            .cores
            .len()
            .saturating_sub(heard.map_or(0, BTreeMap::len));
        let most = self.counts(name, version).into_values().max().unwrap_or(0);
        !is_most(most.saturating_add(open), self.cores.len())
    }

    fn counts(&self, name: &Name, version: u32) -> BTreeMap<Hash, usize> {
        let mut counts = BTreeMap::new();
        let said = self.said.get(&(name.clone(), version));
        for said in said.into_iter().flat_map(BTreeMap::values) {
            if let Some(hash) = said.hash {
                let n: &mut usize = counts.entry(hash).or_default();
                *n = n.saturating_add(1);
            }
        }
        counts
    }
}

/// More than half.
fn is_most(n: usize, of: usize) -> bool {
    n > of / 2
}

/// An initial book signed by an operator for a replaced sole core machine
/// (`credentials.md`, "The core machines' keys").
///
/// Bound to the replacement node id and its new [`BookId`] so it cannot be
/// replayed onto another machine or across a later restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBook {
    node: String,
    book: BookId,
    time_s: u64,
    lines: Vec<Line>,
    signature: Signature,
}

/// An operator-signed initial book whose People signature was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedBook {
    pub node: String,
    pub book: BookId,
    pub time_s: u64,
    pub lines: Vec<Line>,
    /// The operator's principal id, as Felix knows it.
    pub by: String,
}

impl SignedBook {
    /// Signs an initial book for `node` under `book` at `time_s`.
    ///
    /// Lines are sorted canonically by `(name, version)` before signing; fails
    /// if `node` is not a valid node id, if `lines` contains duplicate
    /// `(name, version)` entries, or if `lines.len()` exceeds
    /// [`MAX_INITIAL_LINES`].
    pub fn sign(
        by: &Signer,
        node: &str,
        book: BookId,
        time_s: u64,
        mut lines: Vec<Line>,
    ) -> Option<SignedBook> {
        if !valid_node(node) || lines.len() > usize::try_from(MAX_INITIAL_LINES).ok()? {
            return None;
        }
        lines.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));
        if !strictly_increasing(&lines) {
            return None;
        }
        let message = signed_book_message(node, &book, time_s, &lines);
        let signature = by.sign(&message)?;
        Some(SignedBook {
            node: node.to_owned(),
            book,
            time_s,
            lines,
            signature,
        })
    }

    /// Checks the operator's People certificate and signature at `now_s`.
    ///
    /// The caller still checks that `checked.by` holds operator rights
    /// (`credential.cluster`) in the cluster's control plane rules.
    pub fn check(self, people_root: &Root, now_s: u64) -> Result<CheckedBook, Untrusted> {
        let message = signed_book_message(&self.node, &self.book, self.time_s, &self.lines);
        let names = self.signature.check(people_root, &message, now_s)?;
        let by = Names::principal(&names).ok_or(Untrusted::Name)?.to_owned();
        if self.time_s > now_s.saturating_add(SKEW_S) {
            return Err(Untrusted::Time);
        }
        Ok(CheckedBook {
            node: self.node,
            book: self.book,
            time_s: self.time_s,
            lines: self.lines,
            by,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Out::new("operator book");
        out.bytes(&signed_book_message(
            &self.node,
            &self.book,
            self.time_s,
            &self.lines,
        ));
        self.signature.write(&mut out);
        out.done()
    }

    pub fn decode(raw: &[u8]) -> Result<SignedBook, Unreadable> {
        let mut from = In::long(raw, "operator book")?;
        let message = from.bytes()?;
        let signature = Signature::read(&mut from)?;
        from.end()?;
        let mut from = In::long(message, "signed book")?;
        let node = from.text()?.to_owned();
        if !valid_node(&node) {
            return Err(Unreadable);
        }
        let book = from.fixed()?;
        let time_s = from.u64()?;
        let lines = from.list((0, MAX_INITIAL_LINES), Line::read)?;
        from.end()?;
        if !strictly_increasing(&lines) {
            return Err(Unreadable);
        }
        Ok(SignedBook {
            node,
            book,
            time_s,
            lines,
            signature,
        })
    }
}

fn signed_book_message(node: &str, book: &BookId, time_s: u64, lines: &[Line]) -> Vec<u8> {
    let mut out = Out::new("signed book");
    out.text(node).fixed(book).u64(time_s);
    crate::target::count(&mut out, lines.len());
    for line in lines {
        line.write(&mut out);
    }
    out.done()
}

fn strictly_increasing(lines: &[Line]) -> bool {
    let mut prev: Option<(&Name, u32)> = None;
    for line in lines {
        let key = (&line.name, line.version);
        if prev.is_some_and(|p| p >= key) {
            return false;
        }
        prev = Some(key);
    }
    true
}

fn valid_node(node: &str) -> bool {
    (1..=63).contains(&node.len())
        && node
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
