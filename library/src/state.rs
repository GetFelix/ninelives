//! The library's state, folded from `inputs.library` and from the offers
//! admission accepted (library.md): what is offered, by whom, and the entries
//! clients read.
//!
//! [`State::step`] takes one record and returns what changed, for the
//! `library` program to write as its outputs. It is a function of the state,
//! the record and the record's append time, so a replay ends where the program
//! did.
//!
//! A record on `inputs.library` is one of two, and says which in its first line,
//! since a program does not see a record's key:
//!
//! ```text
//! manifest
//! <a manifest, as TOML>
//! ```
//!
//! ```text
//! index ed25519:<the signature of all after this line, 128 hex digits>
//! {"format":1,"publisher":"getfelix","number":12,"signed":…,"expires":…,"entries":[…]}
//! ```

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::entry::{Entry, Id, Version};
use crate::manifest;
use crate::request::{self, Offer};
use crate::text::{hex, is_id, line_problem};
use crate::time;
use crate::view;

/// The index format this build reads.
pub const INDEX: u64 = 1;
/// The most versions one index lists, over all its entries.
pub const MAX_LISTED: usize = 1024;
/// The most manifests kept that no index and no offer names yet. A sync sends
/// them before its index. Past it, the oldest goes.
pub const MAX_UNNAMED: usize = 1024;

/// Checks a signature: the key as the publisher list has it, the signed bytes
/// and the signature. The program brings it, so this crate holds no
/// cryptography of its own.
pub trait Verify {
    fn verify(&self, key: &[u8; 32], signed: &[u8], signature: &[u8; 64]) -> bool;
}

/// Each publisher and its Ed25519 public keys. It is the program's settings, so
/// it is fixed for an input. A publisher with two is changing keys.
pub type Publishers = BTreeMap<String, Vec<[u8; 32]>>;

/// What a step changed: values of the view, by key.
pub type Changes = Vec<(String, Value)>;

/// Why a record was passed over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejected {
    pub code: u32,
    pub why: String,
    /// What the view says of it, when it was a publisher's newest index.
    pub changes: Changes,
}

/// The codes of [`Rejected`].
pub mod code {
    /// Neither a manifest nor an index.
    pub const UNKNOWN: u32 = 1;
    /// A manifest with something wrong in it.
    pub const MANIFEST: u32 = 2;
    /// An index that does not read, or that a rule of the library refuses.
    pub const INDEX: u32 = 3;
    /// An index no listed key signed.
    pub const UNSIGNED: u32 = 4;
    /// An accepted offer that the library does not take.
    pub const OFFER: u32 = 5;
    /// A decision of admission's that does not read.
    pub const DECISION: u32 = 6;
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    /// The last index taken from each publisher.
    indexes: BTreeMap<String, Index>,
    /// Every version ever offered. None leaves (L5).
    entries: BTreeMap<Id, BTreeMap<Version, Listed>>,
    /// Manifests that read, by their hash.
    manifests: BTreeMap<String, Kept>,
    /// Counts manifests, to tell which of the unnamed is oldest.
    seen: u64,
    /// The hash of the shipped entries that were last taken in.
    shipped: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct Index {
    number: u64,
    signed: String,
    expires: String,
    /// Why the newest one was not taken, since this one was.
    refused: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct Listed {
    manifest: String,
    state: view::State,
    /// When it was first offered here, in microseconds.
    since: u64,
}

#[derive(Clone, Debug, PartialEq)]
struct Kept {
    text: String,
    entry: Entry,
    seen: u64,
}

impl State {
    /// Takes `record` of `inputs.library`, appended at `at` microseconds.
    pub fn step(
        &mut self,
        record: &[u8],
        at: u64,
        publishers: &Publishers,
        verify: &impl Verify,
    ) -> Result<Changes, Rejected> {
        let end = record.iter().position(|b| *b == b'\n');
        let (first, rest) = match end.and_then(|end| record.split_at_checked(end)) {
            Some((first, rest)) => (first, rest.get(1..).unwrap_or_default()),
            None => (record, &[][..]),
        };
        if first == b"manifest" {
            return self.manifest(rest);
        }
        match first.strip_prefix(b"index ed25519:") {
            Some(signature) => self.index(signature, rest, at, publishers, verify),
            None => Err(rejected(
                code::UNKNOWN,
                "the first line is neither manifest nor index ed25519:…",
            )),
        }
    }

    /// Offers the entries that came with this build, unless it has already:
    /// `manifests`, each under its publisher's name. Every entry of an image
    /// that a cluster moves to is offered this way at the next record, with no
    /// signing key in it.
    ///
    /// A publisher whose signed index was taken has the last word on its own
    /// entries, so nothing of it is taken from here. A manifest that changed
    /// without a new version is passed over: a version means one manifest for
    /// good (L4). One that is no longer shipped stays (L5).
    pub fn ship(&mut self, manifests: &[&str], at: u64) -> Changes {
        let hashes: Vec<_> = manifests.iter().map(Sha256::digest).collect();
        let mut all = Sha256::new();
        for hash in &hashes {
            all.update(hash);
        }
        let all = hex(&all.finalize());
        if self.shipped.as_deref() == Some(all.as_str()) {
            return Vec::new();
        }
        let hexes: Vec<String> = hashes.iter().map(|h| hex(h)).collect();
        let refs: Vec<&str> = hexes.iter().map(String::as_str).collect();
        self.ship_hashed(manifests, &refs, &all, at)
    }

    /// As [`State::ship`], using precomputed SHA-256 hex digests for each
    /// manifest (`hashes`, same order as `manifests`) and their combined digest
    /// (`all`) so repeated steps do not re-hash static shipped manifests.
    pub fn ship_hashed(
        &mut self,
        manifests: &[&str],
        hashes: &[&str],
        all: &str,
        at: u64,
    ) -> Changes {
        if self.shipped.as_deref() == Some(all) {
            return Vec::new();
        }
        self.shipped = Some(all.to_owned());
        let mut lines = Vec::new();
        for (text, hash) in manifests.iter().zip(hashes) {
            let entry = match crate::shipped::prebuilt_for(text) {
                Some((entry, _)) => entry,
                None => match manifest::read(text.as_bytes()) {
                    Ok(entry) => entry,
                    Err(_) => continue,
                },
            };
            let hash = (*hash).to_owned();
            let line = Line {
                id: entry.id.clone(),
                version: entry.version,
                manifest: hash.clone(),
                state: view::State::Offered,
            };
            let known = self.manifest_of(&line.id, line.version).is_some();
            if self.indexes.contains_key(&line.id.publisher) || known {
                continue;
            }
            self.seen = self.seen.saturating_add(1);
            let kept = Kept {
                text: (*text).to_owned(),
                entry,
                seen: self.seen,
            };
            self.manifests.entry(hash).or_insert(kept);
            lines.push(line);
        }
        self.list(lines, at)
    }

    /// As [`State::ship_hashed`], returning pre-serialized JSON bytes for each
    /// view change using compile-time view templates when available so the Wasm
    /// `library` workload stays far below per-step fuel limits on step 0 even
    /// with dozens of shipped entries.
    pub fn ship_hashed_bytes(
        &mut self,
        manifests: &[&str],
        hashes: &[&str],
        all: &str,
        at: u64,
    ) -> Vec<(String, Vec<u8>)> {
        if self.shipped.as_deref() == Some(all) {
            return Vec::new();
        }
        self.shipped = Some(all.to_owned());
        let mut changed = BTreeSet::new();
        for (text, hash) in manifests.iter().zip(hashes) {
            let entry = match crate::shipped::prebuilt_for(text) {
                Some((entry, _)) => entry,
                None => match manifest::read(text.as_bytes()) {
                    Ok(entry) => entry,
                    Err(_) => continue,
                },
            };
            let id = entry.id.clone();
            let version = entry.version;
            let hash_owned = (*hash).to_owned();
            let known = self.manifest_of(&id, version).is_some();
            if self.indexes.contains_key(&id.publisher) || known {
                continue;
            }
            self.seen = self.seen.saturating_add(1);
            let kept = Kept {
                text: (*text).to_owned(),
                entry,
                seen: self.seen,
            };
            self.manifests.entry(hash_owned.clone()).or_insert(kept);
            let versions = self.entries.entry(id.clone()).or_default();
            let since = versions.get(&version).map_or(at, |was| was.since);
            let now = Listed {
                manifest: hash_owned,
                state: view::State::Offered,
                since,
            };
            if versions.get(&version) != Some(&now) {
                versions.insert(version, now);
                changed.insert(id);
            }
        }
        let mut out = Vec::with_capacity(changed.len().saturating_mul(2));
        for id in &changed {
            if let Some(versions) = self.entries.get(id)
                && versions.len() == 1
                && let Some((version, listed)) = versions.iter().next()
                && listed.state == view::State::Offered
                && self.showable(id, *version, listed).is_some()
                && let Some((p0, p1, p2)) = crate::shipped::prebuilt_view_for(&listed.manifest)
            {
                let since = time::text(listed.since);
                let cap = p0
                    .len()
                    .saturating_add(listed.manifest.len())
                    .saturating_add(p1.len())
                    .saturating_add(since.len())
                    .saturating_add(p2.len());
                let mut bytes = Vec::with_capacity(cap);
                bytes.extend_from_slice(p0.as_bytes());
                bytes.extend_from_slice(listed.manifest.as_bytes());
                bytes.extend_from_slice(p1.as_bytes());
                bytes.extend_from_slice(since.as_bytes());
                bytes.extend_from_slice(p2.as_bytes());
                out.push((id.to_string(), bytes.clone()));
                out.push((format!("{id}@{version}"), bytes));
                continue;
            }
            for (key, value) in self.shown(id) {
                out.push((key, value.to_string().into_bytes()));
            }
        }
        out
    }

    /// Takes a record of admission's output, appended at `at`: a decision on
    /// any request there is, of which only accepted offers and withdrawals
    /// concern the library.
    pub fn decided(
        &mut self,
        decision: &[u8],
        at: u64,
        publishers: &Publishers,
    ) -> Result<Changes, Rejected> {
        let unread = |why: &str| rejected(code::DECISION, why);
        let decision: Value =
            serde_json::from_slice(decision).map_err(|_| unread("it is not a decision"))?;
        let text = |key: &str| decision.get(key).and_then(Value::as_str);
        if text("outcome") != Some("granted") {
            return Ok(Vec::new());
        }
        let withdraw = match text("type") {
            Some("ninelives:library/offer@1") => false,
            Some("ninelives:library/withdraw@1") => true,
            _ => return Ok(Vec::new()),
        };
        if decision.get("format").and_then(Value::as_u64) != Some(1) {
            return Err(unread(
                "the decision is of a format this build doesn't know",
            ));
        }
        let key = text("key").unwrap_or_default();
        let body = decision.get("body").unwrap_or(&Value::Null);
        // Admission checked it by its own list. Both are asked again here, by
        // this one's.
        let stands = |offer: &Offer| {
            let manifest = self.manifest_of(&offer.entry, offer.version);
            manifest.map(str::to_owned)
        };
        let signed = BTreeSet::new();
        let offer = request::offer(key, body, withdraw, &signed, stands)
            .map_err(|refused| rejected(code::OFFER, refused.detail))?;
        self.offered(&offer, withdraw, at, publishers)
    }

    /// Takes an offer, or its withdrawal, that admission accepted at `at`.
    pub fn offered(
        &mut self,
        offer: &Offer,
        withdraw: bool,
        at: u64,
        publishers: &Publishers,
    ) -> Result<Changes, Rejected> {
        // Admission refuses it too. Its list of publishers may be another.
        if publishers.contains_key(&offer.entry.publisher) {
            return Err(rejected(
                code::OFFER,
                format!(
                    "entries of {} come from the index it signs",
                    offer.entry.publisher
                ),
            ));
        }
        let line = Line {
            id: offer.entry.clone(),
            version: offer.version,
            manifest: offer.manifest.clone(),
            state: match withdraw {
                false => view::State::Offered,
                true => view::State::Withdrawn {
                    why: "The people who offered it withdrew it".to_owned(),
                    instead: None,
                },
            },
        };
        self.fits(&line).map_err(|why| rejected(code::OFFER, why))?;
        Ok(self.list([line], at))
    }

    /// How many entries it lists, how many versions of them, and how many
    /// manifests it holds.
    pub fn counts(&self) -> (usize, usize, usize) {
        let versions = self.entries.values().map(BTreeMap::len).sum();
        (self.entries.len(), versions, self.manifests.len())
    }

    /// Whether `version` of `id` was offered here, and the manifest it stands
    /// for.
    pub fn manifest_of(&self, id: &Id, version: Version) -> Option<&str> {
        let listed = self.entries.get(id)?.get(&version)?;
        Some(&listed.manifest)
    }

    fn manifest(&mut self, bytes: &[u8]) -> Result<Changes, Rejected> {
        let hash = hex(&Sha256::digest(bytes));
        if self.manifests.contains_key(&hash) {
            return Ok(Vec::new());
        }
        let entry = manifest::read(bytes).map_err(|problems| {
            let first = problems.first().map_or(String::new(), ToString::to_string);
            let more = match problems.len() {
                0 | 1 => String::new(),
                n => format!(", and {} more", n.saturating_sub(1)),
            };
            rejected(code::MANIFEST, format!("sha256:{hash}: {first}{more}"))
        })?;
        self.seen = self.seen.saturating_add(1);
        let kept = Kept {
            text: String::from_utf8_lossy(bytes).into_owned(),
            entry,
            seen: self.seen,
        };
        self.manifests.insert(hash.clone(), kept);
        // An index may have named it before it came.
        let waiting: Vec<Id> = self
            .entries
            .iter()
            .filter(|(_, versions)| versions.values().any(|listed| listed.manifest == hash))
            .map(|(id, _)| id.clone())
            .collect();
        if waiting.is_empty() {
            self.drop_unnamed();
            return Ok(Vec::new());
        }
        let mut changes = Vec::new();
        for id in waiting {
            changes.extend(self.shown(&id));
            changes.extend(self.shown_index(&id.publisher));
        }
        Ok(changes)
    }

    /// Lets the oldest manifests that nothing names go, down to
    /// [`MAX_UNNAMED`], so what is sent and never offered does not pile up.
    fn drop_unnamed(&mut self) {
        let named: BTreeSet<&str> = self
            .entries
            .values()
            .flat_map(BTreeMap::values)
            .map(|listed| listed.manifest.as_str())
            .collect();
        let mut unnamed: Vec<(u64, String)> = self
            .manifests
            .iter()
            .filter(|(hash, _)| !named.contains(hash.as_str()))
            .map(|(hash, kept)| (kept.seen, hash.clone()))
            .collect();
        unnamed.sort_unstable();
        let over = unnamed.len().saturating_sub(MAX_UNNAMED);
        for (_, hash) in unnamed.into_iter().take(over) {
            self.manifests.remove(&hash);
        }
    }

    fn index(
        &mut self,
        signature: &[u8],
        body: &[u8],
        at: u64,
        publishers: &Publishers,
        verify: &impl Verify,
    ) -> Result<Changes, Rejected> {
        // Nothing of it is believed, its publisher's name included, until a key
        // listed for that name has signed it.
        let publisher = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|body| Some(body.get("publisher")?.as_str()?.to_owned()))
            .filter(|publisher| is_id(publisher, 63));
        let signature: Option<[u8; 64]> = unhex(signature);
        let signed = match (&publisher, &signature) {
            (Some(publisher), Some(signature)) => publishers
                .get(publisher)
                .is_some_and(|keys| keys.iter().any(|key| verify.verify(key, body, signature))),
            _ => false,
        };
        let (Some(publisher), true) = (publisher, signed) else {
            return Err(rejected(
                code::UNSIGNED,
                "no key listed for the publisher it names signed this index",
            ));
        };
        let taken = read_index(body, &publisher).and_then(|(index, lines)| {
            self.follows(&publisher, &index, &lines, at)?;
            Ok((index, lines))
        });
        match taken {
            Ok((index, lines)) => {
                self.indexes.insert(publisher.clone(), index);
                let mut changes = self.list(lines, at);
                changes.extend(self.shown_index(&publisher));
                Ok(changes)
            }
            Err(why) => {
                let mut changes = Vec::new();
                if let Some(index) = self.indexes.get_mut(&publisher)
                    && index.refused.as_ref() != Some(&why)
                {
                    index.refused = Some(why.clone());
                    changes.extend(self.shown_index(&publisher));
                }
                Err(Rejected {
                    changes,
                    ..rejected(code::INDEX, why)
                })
            }
        }
    }

    /// Why an index a publisher signed is not taken after what it signed before.
    fn follows(
        &self,
        publisher: &str,
        index: &Index,
        lines: &[Line],
        at: u64,
    ) -> Result<(), String> {
        if let Some(last) = self.indexes.get(publisher)
            && index.number <= last.number
        {
            return Err(format!(
                "index {} is not above {}, the last one taken",
                index.number, last.number
            ));
        }
        // Text in one form, so its order is the order of the times.
        if index.expires <= time::text(at) {
            return Err(format!(
                "index {} expired at {}",
                index.number, index.expires
            ));
        }
        for line in lines {
            self.fits(line)?;
        }
        let listed: BTreeSet<(&Id, Version)> = lines.iter().map(|l| (&l.id, l.version)).collect();
        let gone = self
            .entries
            .iter()
            .filter(|(id, _)| id.publisher == publisher)
            .flat_map(|(id, versions)| versions.keys().map(move |version| (id, *version)))
            .find(|listing| !listed.contains(listing));
        if let Some((id, version)) = gone {
            return Err(format!(
                "index {} leaves out {id} {version}, which was offered; it can be withdrawn",
                index.number
            ));
        }
        Ok(())
    }

    /// Why `line` does not go with what is here: a version means one manifest
    /// for good (L4), and a manifest is offered as what it says it is.
    fn fits(&self, line: &Line) -> Result<(), String> {
        let name = format!("{} {}", line.id, line.version);
        if let Some(manifest) = self.manifest_of(&line.id, line.version)
            && manifest != line.manifest
        {
            return Err(format!("{name} already stands for sha256:{manifest}"));
        }
        if let Some(Kept { entry, .. }) = self.manifests.get(&line.manifest)
            && (entry.id != line.id || entry.version != line.version)
        {
            return Err(format!(
                "sha256:{} is {} {}, not {name}",
                line.manifest, entry.id, entry.version
            ));
        }
        Ok(())
    }

    /// Lists `lines`, and says what that changes.
    fn list(&mut self, lines: impl IntoIterator<Item = Line>, at: u64) -> Changes {
        let mut changed = BTreeSet::new();
        for line in lines {
            let versions = self.entries.entry(line.id.clone()).or_default();
            let since = versions.get(&line.version).map_or(at, |was| was.since);
            let now = Listed {
                manifest: line.manifest,
                state: line.state,
                since,
            };
            if versions.get(&line.version) != Some(&now) {
                versions.insert(line.version, now);
                changed.insert(line.id);
            }
        }
        changed.iter().flat_map(|id| self.shown(id)).collect()
    }

    /// The entry a listed version stands for, if its manifest is here and is
    /// that entry's. The value of its index says which are not.
    fn showable(&self, id: &Id, version: Version, listed: &Listed) -> Option<&Entry> {
        let entry = &self.manifests.get(&listed.manifest)?.entry;
        (entry.id == *id && entry.version == version).then_some(entry)
    }

    /// The entry `id` as clients read it: its newest version under its own key,
    /// and each one under a key that names it.
    fn shown(&self, id: &Id) -> Changes {
        let Some(versions) = self.entries.get(id) else {
            return Vec::new();
        };
        let shown: Vec<(Version, Value)> = versions
            .iter()
            .filter_map(|(version, listed)| {
                let entry = self.showable(id, *version, listed)?;
                let since = time::text(listed.since);
                let mut value = view::json(entry, &listed.state, &since);
                // A client starts it from the manifest itself, whose hash the
                // request names.
                let text = &self.manifests.get(&listed.manifest)?.text;
                if let Some(fields) = value.as_object_mut() {
                    let manifest = json!({"sha256": listed.manifest, "text": text});
                    fields.insert("manifest".to_owned(), manifest);
                }
                Some((*version, value))
            })
            .collect();
        // The newest that can be started. With none, the newest there is, so
        // the page can say why.
        let offered = |version: &Version| {
            versions
                .get(version)
                .is_some_and(|listed| listed.state == view::State::Offered)
        };
        let newest = shown.iter().rev().find(|(version, _)| offered(version));
        let newest = newest.or(shown.last()).map(|(version, _)| *version);
        shown
            .into_iter()
            .flat_map(|(version, value)| {
                let own = Some(version) == newest;
                let named = (format!("{id}@{version}"), value.clone());
                own.then(|| (id.to_string(), value))
                    .into_iter()
                    .chain([named])
            })
            .collect()
    }

    fn shown_index(&self, publisher: &str) -> Option<(String, Value)> {
        let index = self.indexes.get(publisher)?;
        let missing: Vec<String> = self
            .entries
            .iter()
            .filter(|(id, _)| id.publisher == publisher)
            .flat_map(|(id, versions)| versions.iter().map(move |(v, listed)| (id, v, listed)))
            .filter(|(id, version, listed)| self.showable(id, **version, listed).is_none())
            .map(|(id, version, _)| format!("{id}@{version}"))
            .collect();
        Some((
            format!("index/{publisher}"),
            json!({
                "number": index.number,
                "signed": index.signed,
                "expires": index.expires,
                "refused": index.refused,
                "missing": missing,
            }),
        ))
    }
}

fn rejected(code: u32, why: impl Into<String>) -> Rejected {
    Rejected {
        code,
        why: why.into(),
        changes: Vec::new(),
    }
}

/// One version of one entry, as an index or an offer lists it.
struct Line {
    id: Id,
    version: Version,
    manifest: String,
    state: view::State,
}

/// The index in `body`, which `publisher` signed, and what it lists. It is
/// signed, so what is wrong in it is the publisher's mistake, and the first is
/// enough to find it.
fn read_index(body: &[u8], publisher: &str) -> Result<(Index, Vec<Line>), String> {
    let Ok(Value::Object(mut fields)) = serde_json::from_slice(body) else {
        return Err("the index is not a JSON object".to_owned());
    };
    // Another format may mean anything by the same words.
    if fields.remove("format").and_then(|v| v.as_u64()) != Some(INDEX) {
        return Err(format!(
            "the index is not of format {INDEX}, the one this build reads"
        ));
    }
    fields.remove("publisher");
    let number = fields.remove("number").and_then(|v| v.as_u64());
    let index = Index {
        number: number.ok_or("number is not a whole number")?,
        signed: moment(&mut fields, "signed")?,
        expires: moment(&mut fields, "expires")?,
        refused: None,
    };
    let Some(Value::Array(entries)) = fields.remove("entries") else {
        return Err("entries is not a list".to_owned());
    };
    end(&fields, "the index")?;
    if entries.len() > MAX_LISTED {
        return Err(format!(
            "it lists {} versions, over {MAX_LISTED}",
            entries.len()
        ));
    }
    let mut lines = Vec::with_capacity(entries.len());
    let mut seen = BTreeSet::new();
    for (n, value) in entries.into_iter().enumerate() {
        let line = line(value, publisher).map_err(|why| format!("entries[{n}]: {why}"))?;
        if !seen.insert((line.id.clone(), line.version)) {
            return Err(format!(
                "entries[{n}]: {} {} is listed twice",
                line.id, line.version
            ));
        }
        lines.push(line);
    }
    Ok((index, lines))
}

fn line(value: Value, publisher: &str) -> Result<Line, String> {
    let Value::Object(mut fields) = value else {
        return Err("is not an object".to_owned());
    };
    let id = text(&mut fields, "id")?;
    let id = id
        .split_once('/')
        .and_then(|(publisher, name)| Id::new(publisher, name))
        .ok_or("id is not publisher/name")?;
    if id.publisher != publisher {
        return Err(format!("{id} is not under {publisher}, who signed this"));
    }
    let version = Version::read(&text(&mut fields, "version")?).ok_or("version is not one")?;
    let named = text(&mut fields, "manifest")?;
    let manifest = manifest::hash(&named)
        .ok_or("manifest is not sha256: and 64 hex digits")?
        .to_owned();
    let word = text(&mut fields, "state")?;
    let state = if word == "offered" {
        view::State::Offered
    } else {
        let why = text(&mut fields, "why")?;
        if let Some(problem) = line_problem(&why, 160) {
            return Err(format!("why {problem}"));
        }
        let instead = match fields.remove("replaced-by") {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) => Some(
                id.split_once('/')
                    .and_then(|(publisher, name)| Id::new(publisher, name))
                    .ok_or("replaced-by is not publisher/name")?
                    .to_string(),
            ),
            Some(_) => return Err("replaced-by is not text".to_owned()),
        };
        match word.as_str() {
            "withdrawn" => view::State::Withdrawn { why, instead },
            "blocked" => view::State::Blocked { why, instead },
            _ => return Err("state is not offered, withdrawn or blocked".to_owned()),
        }
    };
    end(&fields, "it")?;
    Ok(Line {
        id,
        version,
        manifest,
        state,
    })
}

fn text(fields: &mut Map<String, Value>, key: &str) -> Result<String, String> {
    match fields.remove(key) {
        Some(Value::String(text)) => Ok(text),
        Some(_) => Err(format!("{key} is not text")),
        None => Err(format!("{key} is missing")),
    }
}

/// A time in the one form this crate writes, so that two compare as text.
fn moment(fields: &mut Map<String, Value>, key: &str) -> Result<String, String> {
    let text = text(fields, key)?;
    match time::is_text(&text) {
        true => Ok(text),
        false => Err(format!("{key} is not a time such as 2026-12-25T00:00:00Z")),
    }
}

fn end(fields: &Map<String, Value>, of: &str) -> Result<(), String> {
    match fields.keys().next() {
        None => Ok(()),
        Some(key) => Err(format!("{of} has a field {key:?} this build does not know")),
    }
}

fn unhex<const N: usize>(digits: &[u8]) -> Option<[u8; N]> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    };
    let bytes: Option<Vec<u8>> = digits
        .chunks(2)
        .map(|pair| match pair {
            [high, low] => Some((digit(*high)? << 4) | digit(*low)?),
            _ => None,
        })
        .collect();
    bytes?.try_into().ok()
}

// The snapshot: the state as the records that rebuild it, plus what they do not
// hold.
impl State {
    /// The state as chunks: one for the lists, then one for each manifest, so a
    /// snapshot rewrites only what changed.
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        let indexes: Map<String, Value> = self
            .indexes
            .iter()
            .map(|(publisher, i)| {
                let value = json!([i.number, i.signed, i.expires, i.refused]);
                (publisher.clone(), value)
            })
            .collect();
        let entries: Vec<Value> = self
            .entries
            .iter()
            .flat_map(|(id, versions)| versions.iter().map(move |(v, listed)| (id, v, listed)))
            .map(|(id, version, listed)| {
                let (word, why, instead) = match &listed.state {
                    view::State::Offered => ("offered", None, None),
                    view::State::Withdrawn { why, instead } => {
                        ("withdrawn", Some(why), instead.as_ref())
                    }
                    view::State::Blocked { why, instead } => {
                        ("blocked", Some(why), instead.as_ref())
                    }
                };
                json!([
                    {"id": id.to_string(), "version": version.to_string(),
                     "manifest": format!("sha256:{}", listed.manifest),
                     "state": word, "why": why, "replaced-by": instead},
                    listed.since
                ])
            })
            .collect();
        let lists = json!({
            "seen": self.seen, "shipped": self.shipped, "indexes": indexes, "entries": entries,
        });
        let mut chunks = vec![lists.to_string().into_bytes()];
        chunks.extend(self.manifests.values().map(|kept| {
            let mut chunk = format!("{}\n", kept.seen).into_bytes();
            chunk.extend(kept.text.as_bytes());
            chunk
        }));
        chunks
    }

    /// The state [`State::chunks`] wrote, or why these are not its chunks.
    pub fn restored(chunks: &[Vec<u8>]) -> Result<State, String> {
        let (lists, manifests) = chunks.split_first().ok_or("no chunks")?;
        let lists: Value = serde_json::from_slice(lists).map_err(|e| e.to_string())?;
        let mut state = State {
            seen: lists.get("seen").and_then(Value::as_u64).ok_or("seen")?,
            shipped: lists
                .get("shipped")
                .and_then(Value::as_str)
                .map(str::to_owned),
            ..State::default()
        };
        let indexes = lists.get("indexes").and_then(Value::as_object);
        for (publisher, value) in indexes.ok_or("indexes")? {
            let field = |n: usize| value.get(n).and_then(Value::as_str).map(str::to_owned);
            let index = Index {
                number: value.get(0).and_then(Value::as_u64).ok_or("number")?,
                signed: field(1).ok_or("signed")?,
                expires: field(2).ok_or("expires")?,
                refused: field(3),
            };
            state.indexes.insert(publisher.clone(), index);
        }
        for value in lists
            .get("entries")
            .and_then(Value::as_array)
            .ok_or("entries")?
        {
            let mut listed = value.get(0).cloned().ok_or("an entry")?;
            let since = value.get(1).and_then(Value::as_u64).ok_or("since")?;
            // An offered one has neither, and `line` knows no empty ones.
            if let Some(fields) = listed.as_object_mut()
                && fields.get("why").is_some_and(Value::is_null)
            {
                fields.remove("why");
                fields.remove("replaced-by");
            }
            let id = listed.get("id").and_then(Value::as_str).unwrap_or_default();
            let publisher = id.split('/').next().unwrap_or_default().to_owned();
            let line = line(listed, &publisher)?;
            let versions = state.entries.entry(line.id).or_default();
            let listed = Listed {
                manifest: line.manifest,
                state: line.state,
                since,
            };
            versions.insert(line.version, listed);
        }
        for chunk in manifests {
            let chunk = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
            let (seen, text) = chunk.split_once('\n').ok_or("a manifest")?;
            let (entry, hash) = match crate::shipped::prebuilt_for(text) {
                Some((entry, hash)) => (entry, hash.to_owned()),
                None => {
                    let entry = manifest::read(text.as_bytes())
                        .map_err(|p| p.first().map_or(String::new(), ToString::to_string))?;
                    let hash = hex(&Sha256::digest(text.as_bytes()));
                    (entry, hash)
                }
            };
            let kept = Kept {
                text: text.to_owned(),
                entry,
                seen: seen.parse().map_err(|_| "seen")?,
            };
            state.manifests.insert(hash, kept);
        }
        Ok(state)
    }
}
