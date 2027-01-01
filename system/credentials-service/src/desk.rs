//! What this machine does with each record that comes in. Nothing here waits,
//! reads a file or a clock: the caller says what time it is, puts
//! [`Desk::state`] on the disk after each call that gives it something to do,
//! and only then does that.

use std::collections::BTreeMap;

use felixd_core::output;
use nl_credentials::ask::{Answer, Ask, Given, Use, Why, may_have};
use nl_credentials::book::{BookId, Entry, Make, Refused, Rights, SignedBook};
use nl_credentials::cert::{Root, Signer, Untrusted};
use nl_credentials::machine::{Machine, NotTaken};
use nl_credentials::name::Name;
use nl_credentials::request::Signed;
use nl_credentials::says::{Says, Statement};
use nl_credentials::sealed::{Hash, KeyEntry, PublicKey, Sealed, SealingKey, Secret};
use nl_credentials::target::Service;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::rules::Rules;

/// The types of the requests that are for this service.
const REQUESTS: &str = "ninelives:credential/";
/// A refusal is said for a request that somebody may still wait for. A machine
/// that was off for a day finds many that nobody does.
const RECENT_S: u64 = 60 * 60;
/// Each core machine but the first waits this much longer before it draws a
/// value for a `make`. Mostly the first one's offer is there by then.
const TURN_S: u64 = 3;
/// What is encrypted with a key of the cluster's own is not on record yet, so
/// none can be ended.
const UNKNOWN_USE: &str = "whatever is still encrypted with it";

/// The roots that the three kinds of signature chain to.
#[derive(Debug, Clone)]
pub struct Roots {
    pub people: Root,
    pub credentials: Root,
    /// The one of the certificates by which services reach Felix.
    pub machines: Root,
}

/// Who this machine is, and what it works for.
#[derive(Debug, Clone)]
pub struct Place {
    pub node: String,
    pub incarnation: [u8; 16],
    /// The issuer's name, which every principal's hash has in it.
    pub issuer: String,
    pub tenant: String,
    /// The credentials' namespace.
    pub namespace: String,
}

/// Something to do. In order: a value is in the cache before its hash is said.
#[derive(Debug, Clone, PartialEq)]
pub enum Do {
    /// To the other core machines.
    Say(Vec<u8>),
    /// To whoever wants to know.
    Tell(Value),
    /// Into the cache, for good.
    Keep { key: String, value: Vec<u8> },
    /// Out of it.
    Forget(String),
}

/// How far each stream was read: the next offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Read {
    pub decisions: u64,
    pub says: u64,
}

/// What an ask comes to.
#[derive(Debug, Clone, PartialEq)]
pub enum Asked {
    Refused(Box<Ask>, Why),
    /// It is to be given, once the value is there: [`Desk::give`].
    Give(Box<(Ask, Given)>),
}

pub struct Desk {
    place: Place,
    roots: Roots,
    signer: Signer,
    sealing: SealingKey,
    /// The operator's, off the cluster. Every value is sealed to each too.
    recovery: Vec<PublicKey>,
    machine: Machine,
    read: Read,
    /// The other core machines' sealing keys, and when each was stated.
    keys: BTreeMap<String, (PublicKey, u64)>,
    /// One of the others may have a new one.
    keys_are_new: bool,
    /// The state of each version that is in the cache.
    told: BTreeMap<(Name, u32), Value>,
    /// Since when a value is to be drawn.
    draws: BTreeMap<(Name, u32), Option<u64>>,
}

/// A decision of admission's, as every controller reads it.
#[derive(Deserialize)]
struct Decision {
    format: u32,
    request: u64,
    outcome: String,
    #[serde(rename = "type")]
    kind: Option<String>,
    key: Option<String>,
    #[serde(default)]
    body: Value,
}

const STATE: &[u8] = b"nl-credentials 1\n";

impl Desk {
    /// With what [`Desk::state`] gave before, or for a machine without a book.
    pub fn new(
        place: Place,
        roots: Roots,
        signer: Signer,
        sealing: SealingKey,
        begin: Begin,
        rules: &Rules,
    ) -> Option<Desk> {
        let cores = rules.cores();
        let (machine, read) = match begin {
            Begin::Anew { book, now_s } => {
                let machine = Machine::begin(&place.node, cores, book, now_s);
                (machine, Read::default())
            }
            Begin::With(raw) => {
                let rest = raw.strip_prefix(STATE)?;
                let (decisions, rest) = rest.split_first_chunk()?;
                let (says, machine) = rest.split_first_chunk()?;
                let read = Read {
                    decisions: u64::from_be_bytes(*decisions),
                    says: u64::from_be_bytes(*says),
                };
                (Machine::decode(machine, cores).ok()?, read)
            }
            Begin::Signed { book, now_s } => {
                let signed = SignedBook::decode(&book).ok()?;
                let checked = signed.check(&roots.people, now_s).ok()?;
                let operator = rules.is_operator(&checked.by)
                    && checked
                        .lines
                        .iter()
                        .all(|line| rules.rights(&checked.by, &line.name).operator);
                let rights = Rights {
                    operator,
                    ..Rights::default()
                };
                let (machine, _) =
                    Machine::begin_signed(&place.node, cores, &checked, rights, now_s).ok()?;
                (machine, Read::default())
            }
        };
        let mut desk = Desk {
            place,
            roots,
            signer,
            sealing,
            recovery: rules.recovery(),
            machine,
            read,
            keys: BTreeMap::new(),
            keys_are_new: true,
            told: BTreeMap::new(),
            draws: BTreeMap::new(),
        };
        // It was told before.
        desk.tell();
        Some(desk)
    }

    /// For the file that keeps it.
    pub fn state(&self) -> Vec<u8> {
        let Read { decisions, says } = self.read;
        let places = [decisions.to_be_bytes(), says.to_be_bytes()].concat();
        [STATE, &places, &self.machine.encode()].concat()
    }

    pub fn read(&self) -> Read {
        self.read
    }

    /// Whether it can give anything.
    pub fn is_ready(&self) -> bool {
        self.machine.book().is_some() && self.machine.books().are_enough()
    }

    /// The certificate was renewed, or a root.
    pub fn set_identity(&mut self, signer: Signer, roots: Roots) {
        (self.signer, self.roots) = (signer, roots);
    }

    /// What it says when it starts and with each new certificate: its sealing
    /// key, all of its book, and what people see of that.
    pub fn all(&self, now_s: u64) -> Vec<Do> {
        let key = Says::Key {
            incarnation: self.place.incarnation,
            key: self.sealing.public(),
        };
        let mut out = Vec::new();
        if let Some(raw) = self.sign(key, now_s) {
            out.push(Do::Keep {
                key: sealing_key(&self.place.node),
                value: raw,
            });
        }
        out.extend(self.says(self.machine.all(), now_s));
        let told = self.told.iter();
        out.extend(told.map(|((name, version), record)| self.state_of(name, *version, record)));
        out
    }

    /// Where the cache has the newest state of a version, as this machine sees
    /// it.
    fn state_of(&self, name: &Name, version: u32, record: &Value) -> Do {
        Do::Keep {
            key: format!("state/{name}/{version}/{}", self.place.node),
            value: record.to_string().into_bytes(),
        }
    }

    /// Says again that it needs a book, while it has none.
    pub fn begins(&self, now_s: u64) -> Vec<Do> {
        match self.machine.book() {
            Some(_) => Vec::new(),
            None => self.says(self.machine.all(), now_s),
        }
    }

    /// The rules as they are now: which machines are core, and the recovery key.
    pub fn set_rules(&mut self, rules: &Rules, now_s: u64) -> Vec<Do> {
        let cores = rules.cores();
        self.recovery = rules.recovery();
        self.keys.retain(|node, _| cores.contains(node));
        let says = self.machine.set_cores(cores);
        self.said(says, now_s)
    }

    /// A record of admission's output. `None` is that it has to wait, for this
    /// machine's book or for the others'.
    pub fn decision(
        &mut self,
        offset: u64,
        payload: &[u8],
        rules: &Rules,
        now_s: u64,
    ) -> Option<Vec<Do>> {
        let out = match self.request(payload, rules, now_s) {
            Request::Other => Vec::new(),
            Request::Later => return None,
            Request::Taken(says) => self.said(says, now_s),
            Request::Refused(request, word, reason) => vec![Do::Tell(json!({
                "format": 1, "type": "credential.refused", "request": request,
                "machine": self.place.node, "word": word, "reason": reason,
            }))],
        };
        self.read.decisions = offset.saturating_add(1);
        Some(out)
    }

    fn request(&mut self, payload: &[u8], rules: &Rules, now_s: u64) -> Request {
        let Some((kind, decision)) = granted(payload) else {
            return Request::Other;
        };
        let refuse =
            |word: &'static str, reason: String| Request::Refused(decision.request, word, reason);
        let Place {
            tenant, namespace, ..
        } = &self.place;
        let name = decision.key.as_deref().unwrap_or_default();
        let signed = Name::new(tenant, namespace, name)
            .and_then(|name| Signed::from_body(&kind, name, &decision.body));
        let Some(signed) = signed else {
            return refuse("body", "it doesn't read".to_owned());
        };
        let recent = signed.time_s().saturating_add(RECENT_S) > now_s;
        let checked = match signed.check(&self.roots.people, now_s) {
            Ok(checked) => checked,
            // The others have it, if it was good when it came.
            Err(_) if !recent => return Request::Other,
            Err(why) => return refuse("signature", untrusted(why).to_owned()),
        };
        let rights = rules.rights(checked.by(), &checked.request().name);
        let used = match self.is_cluster(&checked.request().name) {
            true => vec![UNKNOWN_USE.to_owned()],
            // Nothing that can use a credential says so on the log yet.
            false => Vec::new(),
        };
        match self.machine.request(&checked, rights, &used) {
            Ok(says) => Request::Taken(says),
            Err(NotTaken::NotYet) => Request::Later,
            Err(NotTaken::Refused(why)) => {
                let (word, reason) = refused(&why);
                refuse(word, reason)
            }
        }
    }

    /// Whether some version of it is a key of the cluster's own.
    fn is_cluster(&self, name: &Name) -> bool {
        let lines = self.machine.book().into_iter().flat_map(|b| b.lines());
        lines
            .filter(|line| line.name == *name)
            .filter_map(|line| line.entry.taken)
            .any(|taken| taken.targets.is_cluster())
    }

    /// A record of the core machines' stream.
    pub fn statement(&mut self, offset: u64, payload: &[u8], now_s: u64) -> Vec<Do> {
        self.read.says = offset.saturating_add(1);
        let statement = Statement::decode(payload).ok();
        // One whose certificate has run out was said again since.
        let stated = statement.and_then(|s| s.check(&self.roots.credentials, now_s).ok());
        let Some(stated) = stated else {
            return Vec::new();
        };
        // It was wiped, or is a new machine: it can open nothing until the
        // others have sealed the values to its key.
        self.keys_are_new |= matches!(stated.says, Says::Begins { .. });
        let says = self.machine.hear(stated);
        self.said(says, now_s)
    }

    /// Whether to look at the others' sealing keys now. Once for each time.
    pub fn wants_keys(&mut self) -> bool {
        std::mem::take(&mut self.keys_are_new)
    }

    /// Another core machine's sealing key, as the cache has it. Whether it is
    /// new here.
    pub fn sealing_key(&mut self, node: &str, raw: &[u8], now_s: u64) -> bool {
        let statement = Statement::decode(raw).ok();
        let stated = statement.and_then(|s| s.check(&self.roots.credentials, now_s).ok());
        let Some(stated) = stated.filter(|s| s.node == node) else {
            return false;
        };
        let Says::Key { key, .. } = stated.says else {
            return false;
        };
        let known = self.keys.get(node);
        if known.is_some_and(|(old, at)| *old == key || *at > stated.time_s) {
            return false;
        }
        self.keys.insert(node.to_owned(), (key, stated.time_s));
        true
    }

    /// Everybody that a value is sealed to: the core machines whose key is
    /// known, this one too, and the recovery key.
    fn seals_to(&self) -> impl Iterator<Item = PublicKey> {
        let others = self.keys.values().map(|(key, _)| *key);
        let mine = [self.sealing.public()];
        others.chain(mine).chain(self.recovery.iter().copied())
    }

    /// Draws the values that a `make` asked for, when it is this machine's turn
    /// and nobody else has offered one.
    pub fn draw(&mut self, now_s: u64) -> Vec<Do> {
        let Some(book) = self.machine.book() else {
            return Vec::new();
        };
        let mut before = std::mem::take(&mut self.draws);
        let (mut due, turn) = (Vec::new(), self.turn());
        for (name, version, make) in book.to_draw() {
            let key = (name.clone(), version);
            // `None` is that it was drawn already, and is on its way.
            let since = before.remove(&key).unwrap_or(Some(now_s));
            let is_due = since.is_some_and(|since| since.saturating_add(turn) <= now_s);
            self.draws.insert(key, since.filter(|_| !is_due));
            if is_due {
                due.push((name.clone(), version, make.clone()));
            }
        }
        let offers = due.into_iter();
        offers
            .filter_map(|(name, version, make)| self.offer(name, version, &make, now_s))
            .flatten()
            .collect()
    }

    fn turn(&self) -> u64 {
        let others = self.keys.keys().filter(|node| **node < self.place.node);
        let before = u64::try_from(others.count()).unwrap_or(u64::MAX);
        before.saturating_mul(TURN_S)
    }

    fn offer(&self, name: Name, version: u32, make: &Make, now_s: u64) -> Option<Vec<Do>> {
        let value = Secret::draw(make.bytes)?;
        let sealed = Sealed::new(name.clone(), version, make.targets.clone(), &value);
        let (sealed, key) = sealed.ok()?;
        let hash = sealed.hash();
        let mut out = vec![Do::Keep {
            key: value_key(&hash),
            value: sealed.encode(),
        }];
        for to in self.seals_to() {
            let entry = key.seal_to(&to, &sealed).ok()?;
            out.push(keep_entry(&entry));
        }
        let drew = Says::Drew {
            name,
            version,
            hash,
        };
        out.push(Do::Say(self.sign(drew, now_s)?));
        Some(out)
    }

    /// Who asks for what. `None` if none of the machines' services does.
    pub fn who_asks(&self, payload: &[u8], now_s: u64) -> Option<Box<Ask>> {
        let ask = Ask::decode(payload).ok()?;
        let is = ask.check(&self.roots.machines, &self.place.issuer, now_s);
        is.is_ok().then(|| Box::new(ask))
    }

    /// Whether they may have it. `rules` are not older than a minute, and `work`
    /// is what the ask's work uses and where it is, by the records there are.
    pub fn ask(&self, ask: Box<Ask>, work: Option<Use>, rules: &Rules) -> Asked {
        let Some(book) = self.machine.book() else {
            return Asked::Refused(ask, Why::Version);
        };
        if rules.has_left(&ask.asker.node) {
            return Asked::Refused(ask, Why::Machine);
        }
        // `nl-links` runs on storage machines, by the kind of its certificate,
        // and may always have what is for it: a bucket's key and the cluster's
        // own.
        let always = Use {
            node: ask.asker.node.clone(),
            credential: ask.credential.clone(),
            targets: vec![ask.target.clone()],
            on: None,
        };
        let uses = |of: Option<&_>, asker: &nl_credentials::ask::Asker| match of {
            None => (asker.service == Service::Links).then_some(always),
            Some(_) => work,
        };
        match may_have(&ask, uses, book, self.machine.books()) {
            Ok(given) => Asked::Give(Box::new((*ask, given))),
            Err(why) => Asked::Refused(ask, why),
        }
    }

    /// The answer with the value, and the record that is written before it goes
    /// out (C5). `value` and `entry` are what the cache has under
    /// [`value_key`] and [`Desk::my_entry`].
    pub fn give(
        &self,
        ask: &Ask,
        given: &Given,
        value: &[u8],
        entry: &[u8],
        now_s: u64,
    ) -> Option<(Do, Vec<u8>)> {
        let sealed = self.sealed(&given.hash, value)?;
        let key = KeyEntry::decode(entry).ok()?.open(&self.sealing).ok()?;
        let value = sealed.open(&key).ok()?;
        let answer = Answer::give(ask, given, &value, &self.place.node, &self.signer)?;
        let mut record = given.to_json();
        let fields = record.as_object_mut()?;
        fields.insert("format".to_owned(), 1.into());
        fields.insert("type".to_owned(), "credential.given".into());
        fields.insert("by".to_owned(), self.place.node.as_str().into());
        fields.insert("time_s".to_owned(), now_s.into());
        Some((Do::Tell(record), answer.encode()))
    }

    pub fn refuse(&self, ask: &Ask, why: Why) -> Option<Vec<u8>> {
        let answer = Answer::refuse(ask, why, &self.place.node, &self.signer)?;
        Some(answer.encode())
    }

    /// The key of this machine's own entry for a value.
    pub fn my_entry(&self, hash: &Hash) -> String {
        entry_key(hash, &self.sealing.public())
    }

    /// A value that is what the book says, whatever the cache has.
    fn sealed(&self, hash: &Hash, raw: &[u8]) -> Option<Sealed> {
        let sealed = Sealed::decode(raw).ok()?;
        (sealed.hash() == *hash).then_some(sealed)
    }

    /// The values that this machine's book has and nobody ended, and the ones
    /// that every book calls ended.
    pub fn values(&self) -> (Vec<Hash>, Vec<Hash>) {
        let (mut live, mut dead) = (Vec::new(), Vec::new());
        for line in self.machine.book().into_iter().flat_map(|b| b.lines()) {
            let Some(taken) = &line.entry.taken else {
                continue;
            };
            let books = self.machine.books();
            if !line.entry.ended {
                live.push(taken.hash);
            } else if books.not_ended(&line.name, line.version).is_empty() {
                dead.push(taken.hash);
            }
        }
        (live, dead)
    }

    /// The keys that a value has to be sealed to, and those of each entry in
    /// the cache.
    pub fn entries(&self, hash: &Hash) -> Vec<(PublicKey, String)> {
        let to = self.seals_to();
        to.map(|key| (key, entry_key(hash, &key))).collect()
    }

    /// Everything of a value again, from the value and this machine's own entry:
    /// for the machines in `missing`, and so that nothing of it runs out in the
    /// cache, where whoever set it left it for a day.
    pub fn reseal(
        &self,
        hash: &Hash,
        value: &[u8],
        entry: &[u8],
        missing: &[PublicKey],
    ) -> Option<Vec<Do>> {
        let sealed = self.sealed(hash, value)?;
        let mine = KeyEntry::decode(entry).ok()?;
        let key = mine.open(&self.sealing).ok()?;
        // The data key is the value's, or the new entries would open nothing.
        sealed.open(&key).ok()?;
        let mut out = vec![
            Do::Keep {
                key: value_key(hash),
                value: value.to_vec(),
            },
            keep_entry(&mine),
        ];
        for to in missing {
            out.push(keep_entry(&key.seal_to(to, &sealed).ok()?));
        }
        Some(out)
    }

    fn sign(&self, says: Says, now_s: u64) -> Option<Vec<u8>> {
        let statement = Statement::sign(&self.signer, &self.place.node, now_s, says)?;
        Some(statement.encode())
    }

    fn says(&self, says: Vec<Says>, now_s: u64) -> Vec<Do> {
        let signed = says.into_iter().filter_map(|says| self.sign(says, now_s));
        signed.map(Do::Say).collect()
    }

    /// What there is to say, and then what has changed for people by it.
    fn said(&mut self, says: Vec<Says>, now_s: u64) -> Vec<Do> {
        let mut out = self.says(says, now_s);
        out.extend(self.tell());
        out
    }

    /// Every version whose state, as this machine sees it, isn't what it told
    /// last. Which machines have it goes into the cache alone.
    fn tell(&mut self) -> Vec<Do> {
        let mut out = Vec::new();
        for line in self.machine.book().into_iter().flat_map(|b| b.lines()) {
            let record = self.version(&line.name, line.version, &line.entry);
            let key = (line.name, line.version);
            let before = self.told.get(&key);
            if before == Some(&record) {
                continue;
            }
            out.push(self.state_of(&key.0, key.1, &record));
            if before.is_none_or(|before| news(before) != news(&record)) {
                out.push(Do::Tell(record.clone()));
            }
            self.told.insert(key, record);
        }
        out
    }

    fn version(&self, name: &Name, version: u32, entry: &Entry) -> Value {
        let books = self.machine.books();
        let mut record = json!({
            "format": 1, "type": "credential.version", "machine": self.place.node,
            "credential": name.to_string(), "version": version,
        });
        let state = match (&entry.taken, entry.ended) {
            (None, _) => json!({"state": "burnt"}),
            (Some(_), true) => {
                json!({"state": "ended", "missing": books.not_ended(name, version)})
            }
            (Some(taken), false) => json!({
                "state": match books.in_use(name, version) {
                    Some(hash) if hash == taken.hash => "in_use",
                    Some(_) => "another",
                    None if books.is_split(name, version) => "split",
                    None => "waits",
                },
                "in": books.with(name, version, &taken.hash),
                "for": taken.targets.to_json(),
                "set_by": taken.by,
                // Whoever set one sees by it whether theirs is the one.
                "sealed": hex(&taken.hash),
            }),
        };
        if let (Value::Object(record), Value::Object(state)) = (&mut record, state) {
            record.extend(state);
        }
        record
    }
}

/// What people are told of a version: its state, and when nobody is missing.
fn news(record: &Value) -> (Option<&Value>, bool) {
    let missing = record.get("missing").and_then(Value::as_array);
    (record.get("state"), missing.is_some_and(Vec::is_empty))
}

/// A granted request for this service, with its type.
fn granted(payload: &[u8]) -> Option<(String, Decision)> {
    let (_, output) = output::decode(payload).ok()?.output()?;
    if output.name != output::DEFAULT_NAME {
        return None;
    }
    let mut decision: Decision = serde_json::from_slice(output.payload).ok()?;
    let kind = decision.kind.take()?;
    let ours = decision.format == 1 && decision.outcome == "granted";
    (ours && kind.starts_with(REQUESTS)).then_some((kind, decision))
}

/// Whether a record of admission's output is for this service. The rules are
/// read again for each that is.
pub fn is_request(payload: &[u8]) -> bool {
    granted(payload).is_some()
}

/// How a desk begins.
pub enum Begin {
    /// Without a book: its number is drawn for this.
    Anew { book: BookId, now_s: u64 },
    /// With what [`Desk::state`] gave.
    With(Vec<u8>),
    /// For a replaced sole core machine, with an operator-signed book
    /// (`SignedBook::encode`). Checked against the People root and the
    /// control plane's operator rights before taking effect.
    Signed { book: Vec<u8>, now_s: u64 },
}

enum Request {
    /// Nothing for this service.
    Other,
    Later,
    Taken(Vec<Says>),
    Refused(u64, &'static str, String),
}

/// Where the cache has a core machine's sealing key.
pub fn sealing_key(node: &str) -> String {
    format!("key/{node}")
}

/// Where it has a sealed value.
pub fn value_key(hash: &Hash) -> String {
    format!("value/{}", hex(hash))
}

/// Where it has a value's data key, sealed to `to`.
pub fn entry_key(hash: &Hash, to: &PublicKey) -> String {
    format!("entry/{}/{}", hex(hash), hex(&to.id()))
}

fn keep_entry(entry: &KeyEntry) -> Do {
    Do::Keep {
        key: format!("entry/{}/{}", hex(&entry.value), hex(&entry.to)),
        value: entry.encode(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn untrusted(why: Untrusted) -> &'static str {
    match why {
        Untrusted::Certificate => "the certificate it is signed with isn't one of a person's now",
        Untrusted::Signature => "the signature is of something else",
        Untrusted::Name => "the certificate names no person",
        Untrusted::Time => "it is signed in the future",
    }
}

fn refused(why: &Refused) -> (&'static str, String) {
    match why {
        Refused::Grant => (
            "no_grant",
            "whoever signed it has no grant for that".to_owned(),
        ),
        Refused::Operator => (
            "not_operator",
            "a key of the cluster's own takes the grant credential.cluster".to_owned(),
        ),
        Refused::OnlyMade => (
            "only_made",
            "nobody gives the value of a key of the cluster's own, it is made".to_owned(),
        ),
        Refused::Version(newest) => ("version", format!("version {newest} is there already")),
        Refused::Ahead(newest) => (
            "version",
            format!("the newest version is {newest}, and this one is too far after it"),
        ),
        Refused::Last => (
            "last",
            "it is the only version in use; the whole credential can be deleted".to_owned(),
        ),
        Refused::Used(by) => ("used", format!("it is used by {}", by.join(", "))),
        Refused::Unknown => ("no_such", "there is no such credential".to_owned()),
    }
}

#[cfg(test)]
mod tests;
