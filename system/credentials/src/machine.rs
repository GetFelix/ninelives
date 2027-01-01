//! One core machine: its book, what it heard of the others', and what it says
//! to them.
//!
//! What comes in here was checked: a request's signature, and a statement's.
//! Whoever calls puts [`Machine::encode`] on the disk before it sends what a
//! call gave it to say. A machine that says something and forgets it could say
//! something else later.

use std::collections::{BTreeMap, BTreeSet};

use crate::book::{Begun, Book, BookId, Books, CheckedBook, Line, Refused, Rights, Wrote};
use crate::codec::{In, Out, Unreadable};
use crate::name::Name;
use crate::request::Checked;
use crate::says::{Parts, Says, Stated, answer, wrote};
use crate::sealed::Hash;

/// Offers of values that nobody asked this machine for yet. The request and the
/// offer come on two streams, and the offer may be here first.
const MAX_EARLY: usize = 1000;

#[derive(Debug, Clone)]
pub struct Machine {
    me: Begun,
    /// `None` while it begins one.
    book: Option<Book>,
    books: Books,
    parts: Parts,
    /// Whose offer it is, and the value's hash.
    early: BTreeMap<(Name, u32), (String, Hash)>,
}

/// Why a request changed nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTaken {
    Refused(Refused),
    /// This machine has no book yet, or too few of the core machines have one.
    /// It is to be asked again.
    NotYet,
}

/// Why an operator-signed initial book isn't accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialBookError {
    /// The signer does not hold operator rights (`credential.cluster`).
    NotOperator,
    /// More than one core machine is configured (or this node isn't the sole
    /// core); a multi-core cluster takes its book from the other core machines.
    NotSoleCore,
    /// The signed book names another node.
    WrongNode,
}

impl Machine {
    /// A machine without a book: a new one, or one that lost it. `book` is
    /// drawn for this, and `now_s` is later than its last beginning was.
    pub fn begin(node: &str, cores: BTreeSet<String>, book: BookId, now_s: u64) -> Machine {
        let me = Begun {
            node: node.to_owned(),
            book,
            since_s: now_s,
        };
        let mut machine = Machine {
            books: Books::new(me.clone(), cores, Vec::new()),
            me,
            book: None,
            parts: Parts::new(book),
            early: BTreeMap::new(),
        };
        machine.open();
        machine
    }

    /// Begins a replaced sole core machine's first book from an operator-signed
    /// book (`credentials.md`, "The core machines' keys").
    ///
    /// Returns the ready machine together with the `Says::Wrote` statements
    /// that record its initial book on the core machines' stream.
    pub fn begin_signed(
        node: &str,
        cores: BTreeSet<String>,
        checked: &CheckedBook,
        rights: Rights,
        now_s: u64,
    ) -> Result<(Machine, Vec<Says>), InitialBookError> {
        if !rights.operator {
            return Err(InitialBookError::NotOperator);
        }
        if cores.len() != 1 || !cores.contains(node) {
            return Err(InitialBookError::NotSoleCore);
        }
        if checked.node != node {
            return Err(InitialBookError::WrongNode);
        }
        let me = Begun {
            node: node.to_owned(),
            book: checked.book,
            since_s: now_s,
        };
        let book = Book::from_lines(&checked.lines);
        let lines: Vec<Line> = book.lines().collect();
        let mut machine = Machine {
            books: Books::new(me.clone(), cores, Vec::new()),
            me,
            book: Some(book),
            parts: Parts::new(checked.book),
            early: BTreeMap::new(),
        };
        let says = machine.say_all(lines);
        Ok((machine, says))
    }

    /// The book, once it has one.
    pub fn book(&self) -> Option<&Book> {
        self.book.as_ref()
    }

    pub fn books(&self) -> &Books {
        &self.books
    }

    pub fn set_cores(&mut self, cores: BTreeSet<String>) -> Vec<Says> {
        self.early.retain(|_, (node, _)| cores.contains(node));
        self.books.set_cores(cores);
        self.open()
    }

    /// What it says when it starts, once each day, and every minute while it
    /// has no book: all that is in its book, or that it needs one. A machine
    /// that was off for longer than a certificate lasts catches up by that.
    pub fn all(&self) -> Vec<Says> {
        match &self.book {
            Some(book) => wrote(book.lines().collect(), &self.books),
            None => vec![Says::Begins { book: self.me.book }],
        }
    }

    /// Writes a request in its book. See [`Book::write`].
    pub fn request(
        &mut self,
        checked: &Checked,
        rights: Rights,
        used: &[String],
    ) -> Result<Vec<Says>, NotTaken> {
        let enough = self.books.are_enough();
        let book = self.book.as_mut().filter(|_| enough);
        let book = book.ok_or(NotTaken::NotYet)?;
        let written = book.write(checked, rights, used, &self.books);
        let lines = match written.map_err(NotTaken::Refused)? {
            Wrote::Lines(lines) => lines,
            Wrote::ToDraw(_) => {
                let (name, version) = (&checked.request.name, checked.request.version);
                let offer = self.early.remove(&(name.clone(), version));
                let line = offer.and_then(|(_, hash)| book.drawn(name, version, hash));
                line.into_iter().collect()
            }
        };
        Ok(self.say(lines))
    }

    /// Takes in what a core machine stated, this one's own offers of a value
    /// too, and gives what there is to say to that.
    pub fn hear(&mut self, stated: Stated) -> Vec<Says> {
        let node = stated.node.clone();
        let mine = node == self.me.node;
        // The certificate of a machine that was taken out works for some hours
        // yet, and what it draws would be a value that it knows.
        if !mine && !self.books.others().any(|other| other == node) {
            return Vec::new();
        }
        if let Says::Drew {
            name,
            version,
            hash,
        } = stated.says
        {
            return self.drew(node, name, version, hash);
        }
        if mine {
            return Vec::new();
        }
        match stated.says {
            Says::Wrote { speaks, lines } => {
                self.books.hear(&node, &speaks, &lines);
                self.follow(&lines)
            }
            Says::Begins { book } => {
                let asks = Begun {
                    node,
                    book,
                    since_s: stated.time_s,
                };
                match &self.book {
                    Some(book) => answer(&asks, book, &mut self.books),
                    None => {
                        self.books.learn(&asks);
                        let newest = self.books.is_newest(&asks.node, &asks.book);
                        let none = Says::None {
                            speaks: self.books.speaks(),
                            to: asks.book,
                        };
                        newest.then_some(none).into_iter().collect()
                    }
                }
            }
            Says::None { ref speaks, to } if self.book.is_none() => {
                self.books.learn(&Begun {
                    node: node.clone(),
                    book: speaks.book,
                    since_s: speaks.since_s,
                });
                self.parts.has_none(&node, &to);
                self.open()
            }
            Says::Book { to, .. } if self.book.is_none() && to == self.parts.book() => {
                self.parts.hear(stated);
                self.open()
            }
            _ => Vec::new(),
        }
    }

    /// A core machine offers a value for a `make`. The first offer on the
    /// stream is the one that all of them take.
    fn drew(&mut self, node: String, name: Name, version: u32, hash: Hash) -> Vec<Says> {
        let Some(book) = &mut self.book else {
            return Vec::new();
        };
        let waits = book.to_draw().any(|(n, v, _)| (n, v) == (&name, version));
        if !waits {
            let key = (name, version);
            if book.get(&key.0, version).is_none() && self.early.len() < MAX_EARLY {
                self.early.entry(key).or_insert((node, hash));
            }
            return Vec::new();
        }
        let line = book.drawn(&name, version, hash);
        self.say(line.into_iter().collect())
    }

    /// Begins its book, if it has heard enough for that.
    fn open(&mut self) -> Vec<Says> {
        if self.book.is_some() {
            return Vec::new();
        }
        let whole = self.parts.whole();
        let book = Book::from_others(&mut self.books, &whole);
        let new = self.parts.are_empty(self.books.others());
        self.book = book.or(new.then(Book::default));
        let Some(book) = &self.book else {
            return Vec::new();
        };
        let lines = book.lines().collect();
        self.parts = Parts::new(self.me.book);
        self.say_all(lines)
    }

    fn follow(&mut self, lines: &[Line]) -> Vec<Says> {
        let Some(book) = &mut self.book else {
            return Vec::new();
        };
        let lines = lines.iter();
        let new = lines.filter_map(|line| book.follow(line, &self.books));
        let new = new.collect();
        self.say(new)
    }

    /// Says what it wrote, to itself first.
    fn say(&mut self, lines: Vec<Line>) -> Vec<Says> {
        match lines.is_empty() {
            true => Vec::new(),
            false => self.say_all(lines),
        }
    }

    fn say_all(&mut self, lines: Vec<Line>) -> Vec<Says> {
        let speaks = self.books.speaks();
        self.books.hear(&self.me.node, &speaks, &lines);
        wrote(lines, &self.books)
    }

    /// For the file that keeps it. While it has no book there is nothing to
    /// keep but its number.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Out::new("machine");
        let me = &self.me;
        out.text(&me.node).fixed(&me.book).u64(me.since_s);
        self.books.write(&mut out);
        out.u8(self.book.is_some().into());
        let records = self.book.iter().flat_map(Book::encode);
        records.for_each(|record| {
            out.bytes(&record);
        });
        out.done()
    }

    /// What [`Machine::encode`] gave, with the machines that are core now.
    pub fn decode(raw: &[u8], cores: BTreeSet<String>) -> Result<Machine, Unreadable> {
        let mut from = In::long(raw, "machine")?;
        let me = Begun {
            node: from.text()?.to_owned(),
            book: from.fixed()?,
            since_s: from.u64()?,
        };
        let books = Books::read(&mut from, cores)?;
        let has = from.flag()?;
        let mut records = Vec::new();
        while !from.is_empty() {
            records.push(from.bytes()?);
        }
        if !has && !records.is_empty() {
            return Err(Unreadable);
        }
        let book = has.then(|| Book::decode(records)).transpose()?;
        Ok(Machine {
            parts: Parts::new(me.book),
            me,
            book,
            books,
            early: BTreeMap::new(),
        })
    }
}
