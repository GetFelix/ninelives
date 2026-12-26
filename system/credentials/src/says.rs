//! What a core machine states, signed with its `credentials` certificate.

use std::collections::{BTreeMap, BTreeSet};

use crate::book::{Begun, Book, BookId, Books, Line, Speaks, Whole};
use crate::cert::{Names, Root, SKEW_S, Signature, Signer, Untrusted};
use crate::codec::{self, In, Out, Unreadable};
use crate::name::Name;
use crate::sealed::{Hash, PublicKey};

/// How long a statement of a sealing key holds, in seconds (C6).
pub const KEY_HOLDS_S: u64 = 24 * 60 * 60;
/// Lines in one statement.
pub const MAX_LINES: u32 = 32;
/// Core machines in one.
const MAX_CORES: u32 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Says {
    /// The key that things are to be sealed to for it.
    Key {
        incarnation: [u8; 16],
        key: PublicKey,
    },
    /// Lines that it wrote in its book.
    Wrote { speaks: Speaks, lines: Vec<Line> },
    /// It begins a new book, and asks the others for what they have in theirs.
    Begins { book: BookId },
    /// It begins a new book itself, so it has none to state for `to`.
    None { speaks: Speaks, to: BookId },
    /// It drew a value for a `make`, and this is the sealed form's hash.
    Drew {
        name: Name,
        version: u32,
        hash: Hash,
    },
    /// Part of its whole book, for a machine that begins one. It names the new
    /// book, so that nobody can show that machine an older answer.
    Book {
        speaks: Speaks,
        to: BookId,
        part: u32,
        /// How many parts there are.
        of: u32,
        lines: Vec<Line>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    node: String,
    time_s: u64,
    says: Says,
    signature: Signature,
}

/// A statement whose signature was checked, with the machine that made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated {
    pub node: String,
    pub time_s: u64,
    pub says: Says,
}

impl Statement {
    /// States it for `node`, which the signer's certificate names.
    pub fn sign(by: &Signer, node: &str, time_s: u64, says: Says) -> Option<Statement> {
        Some(Statement {
            node: node.to_owned(),
            time_s,
            signature: by.sign(&message(node, time_s, &says))?,
            says,
        })
    }

    /// Checks it with the credentials root. A key's statement holds for a day,
    /// the others while the certificate does.
    pub fn check(self, root: &Root, now_s: u64) -> Result<Stated, Untrusted> {
        let message = message(&self.node, self.time_s, &self.says);
        let names = self.signature.check(root, &message, now_s)?;
        if Names::node(&names) != Some(&self.node) {
            return Err(Untrusted::Name);
        }
        let old = matches!(self.says, Says::Key { .. })
            && now_s >= self.time_s.saturating_add(KEY_HOLDS_S);
        if old || self.time_s > now_s.saturating_add(SKEW_S) {
            return Err(Untrusted::Time);
        }
        Ok(Stated {
            node: self.node,
            time_s: self.time_s,
            says: self.says,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Out::new("statement");
        out.bytes(&message(&self.node, self.time_s, &self.says));
        self.signature.write(&mut out);
        out.done()
    }

    pub fn decode(raw: &[u8]) -> Result<Statement, Unreadable> {
        let mut from = In::new(raw, "statement")?;
        let message = from.bytes()?;
        let signature = Signature::read(&mut from)?;
        from.end()?;
        let mut from = In::new(message, "says")?;
        let statement = Statement {
            node: from.text()?.to_owned(),
            time_s: from.u64()?,
            says: read(&mut from)?,
            signature,
        };
        from.end()?;
        Ok(statement)
    }
}

fn message(node: &str, time_s: u64, says: &Says) -> Vec<u8> {
    let mut out = Out::new("says");
    out.text(node).u64(time_s);
    let write = |out: &mut Out, lines: &[Line]| {
        crate::target::count(out, lines.len());
        for line in lines {
            line.write(out);
        }
    };
    match says {
        Says::Key { incarnation, key } => {
            out.u8(1).fixed(incarnation).fixed(key.as_bytes());
        }
        Says::Wrote { speaks, lines } => {
            write_speaks(out.u8(2), speaks);
            write(&mut out, lines);
        }
        Says::Begins { book } => {
            out.u8(5).fixed(book);
        }
        Says::None { speaks, to } => {
            write_speaks(out.u8(6), speaks);
            out.fixed(to);
        }
        Says::Drew {
            name,
            version,
            hash,
        } => {
            name.write(out.u8(3));
            out.u32(*version).fixed(hash);
        }
        Says::Book {
            speaks,
            to,
            part,
            of,
            lines,
        } => {
            write_speaks(out.u8(4), speaks);
            write(out.fixed(to).u32(*part).u32(*of), lines);
        }
    }
    out.done()
}

fn write_speaks(out: &mut Out, speaks: &Speaks) {
    out.fixed(&speaks.book).u64(speaks.since_s);
    crate::target::count(out, speaks.knows.len());
    for begun in &speaks.knows {
        out.text(&begun.node).fixed(&begun.book).u64(begun.since_s);
    }
}

fn read_speaks(from: &mut In<'_>) -> Result<Speaks, Unreadable> {
    let begun = |from: &mut In<'_>| {
        Ok(Begun {
            node: from.text()?.to_owned(),
            book: from.fixed()?,
            since_s: from.u64()?,
        })
    };
    Ok(Speaks {
        book: from.fixed()?,
        since_s: from.u64()?,
        knows: from.list((0, MAX_CORES), begun)?,
    })
}

fn read(from: &mut In<'_>) -> Result<Says, Unreadable> {
    Ok(match from.u8()? {
        1 => Says::Key {
            incarnation: from.fixed()?,
            key: PublicKey::new(&from.fixed::<65>()?).ok_or(Unreadable)?,
        },
        2 => Says::Wrote {
            speaks: read_speaks(from)?,
            lines: from.list((0, MAX_LINES), Line::read)?,
        },
        3 => Says::Drew {
            name: Name::read_credential(from)?,
            version: from.u32()?,
            hash: from.fixed()?,
        },
        4 => Says::Book {
            speaks: read_speaks(from)?,
            to: from.fixed()?,
            part: from.u32()?,
            of: from.u32()?,
            lines: from.list((0, MAX_LINES), Line::read)?,
        },
        5 => Says::Begins {
            book: from.fixed()?,
        },
        6 => Says::None {
            speaks: read_speaks(from)?,
            to: from.fixed()?,
        },
        _ => return Err(Unreadable),
    })
}

/// Lines that were written, in as many statements as they need, and one with
/// nothing in it for a book that has just begun and is empty.
pub fn wrote(lines: Vec<Line>, books: &Books) -> Vec<Says> {
    let speaks = books.speaks();
    let wrote = |lines| Says::Wrote {
        speaks: speaks.clone(),
        lines,
    };
    in_parts(lines).into_iter().map(wrote).collect()
}

/// This machine's whole book, for one that said that it begins a new one: in
/// as many statements as it needs, and one with nothing in it for an empty
/// book.
///
/// From here on what that machine said before counts no more, and
/// [`Books::begun`] has to be on the disk before the answer goes out. There is
/// none for an old beginning that is shown again.
pub fn answer(asks: &Begun, book: &Book, books: &mut Books) -> Vec<Says> {
    books.learn(asks);
    if !books.is_newest(&asks.node, &asks.book) {
        return Vec::new();
    }
    let parts = in_parts(book.lines().collect());
    let of = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    let speaks = books.speaks();
    let part = |(part, lines)| Says::Book {
        speaks: speaks.clone(),
        to: asks.book,
        part,
        of,
        lines,
    };
    (0..).zip(parts).map(part).collect()
}

fn in_parts(lines: Vec<Line>) -> Vec<Vec<Line>> {
    let most = usize::try_from(MAX_LINES).unwrap_or(1);
    let (mut parts, mut long): (Vec<Vec<Line>>, usize) = (Vec::new(), 0);
    for line in lines {
        let mut out = Out::default();
        line.write(&mut out);
        long = long.saturating_add(out.done().len());
        match parts.last_mut() {
            Some(part) if part.len() < most && long <= codec::MAX / 2 => part.push(line),
            _ => {
                long = 0;
                parts.push(vec![line]);
            }
        }
    }
    if parts.is_empty() {
        parts.push(Vec::new());
    }
    parts
}

/// Puts the parts of the books together that others state for the book that
/// this machine begins.
#[derive(Debug, Clone)]
pub struct Parts {
    book: BookId,
    nodes: BTreeMap<String, Heard>,
    /// The machines that had no book either when they were asked.
    none: BTreeSet<String>,
}

/// What one machine has answered so far.
#[derive(Debug, Clone)]
struct Heard {
    speaks: Speaks,
    of: u32,
    parts: BTreeMap<u32, Vec<Line>>,
}

impl Parts {
    pub fn new(book: BookId) -> Parts {
        Parts {
            book,
            nodes: BTreeMap::new(),
            none: BTreeSet::new(),
        }
    }

    pub(crate) fn book(&self) -> BookId {
        self.book
    }

    /// `node` has no book, so it can't hold this machine to what it said from
    /// an earlier one.
    pub(crate) fn has_none(&mut self, node: &str, to: &BookId) {
        if *to == self.book {
            self.none.insert(node.to_owned());
        }
    }

    /// Whether each of `others` has answered, and none has anything in a book:
    /// the cluster is new.
    pub(crate) fn are_empty<'a>(&self, mut others: impl Iterator<Item = &'a str>) -> bool {
        let whole = self.whole();
        others.all(|node| match whole.get(node) {
            Some(whole) => whole.lines.is_empty(),
            None => self.none.contains(node) && !self.nodes.contains_key(node),
        })
    }

    pub fn hear(&mut self, stated: Stated) {
        let Says::Book {
            speaks,
            to,
            part,
            of,
            lines,
        } = stated.says
        else {
            return;
        };
        if to != self.book || part >= of {
            return;
        }
        let new = || Heard {
            speaks: speaks.clone(),
            of,
            parts: BTreeMap::new(),
        };
        let heard = self.nodes.entry(stated.node).or_insert_with(new);
        if (&heard.speaks, heard.of) != (&speaks, of) {
            // It answered again, and its book has changed.
            *heard = new();
        }
        heard.parts.insert(part, lines);
    }

    /// The books that are whole, by machine.
    pub fn whole(&self) -> BTreeMap<String, Whole> {
        let whole = |heard: &&Heard| u32::try_from(heard.parts.len()) == Ok(heard.of);
        let nodes = self.nodes.iter().filter(|(_, heard)| whole(heard));
        let book = |heard: &Heard| Whole {
            speaks: heard.speaks.clone(),
            lines: heard.parts.values().flatten().cloned().collect(),
        };
        nodes
            .map(|(node, heard)| (node.clone(), book(heard)))
            .collect()
    }
}
