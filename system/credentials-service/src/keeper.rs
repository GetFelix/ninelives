//! The service: one desk, and everything that comes to it, one after the other.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use nl_credentials::ask::{Ask, Why};
use nl_credentials::sealed::Hash;
use nl_machine_felix::log::Trouble;
use tokio::sync::{mpsc, watch};
use tokio::time::MissedTickBehavior;

use crate::LOG;
use crate::config::Config;
use crate::control::Control;
use crate::desk::{Asked, Begin, Desk, Do, Place, is_request, sealing_key, value_key};
use crate::felix::{ANSWER, Record, SAYS, Shared, Taken, decisions};
use crate::files::{Files, Identity};
use crate::rules::Rules;

/// How old the rules may be for an ask. A machine that was taken out gets
/// nothing after that.
const FRESH: Duration = Duration::from_secs(60);
/// How often the values in the cache are looked over.
const LOOK_OVER: Duration = Duration::from_secs(600);
/// Values that are looked over in one second.
const AT_ONCE: usize = 10;
/// Another core machine may know a version, or have an entry, that this one
/// hasn't yet. An ask goes round this often before it is refused for that.
const ROUNDS: u32 = 5;
const NEXT_ROUND: Duration = Duration::from_millis(500);

pub struct Keeper<'a> {
    config: &'a Config,
    control: Control,
    files: Files,
    /// The certificates and roots in use.
    raw: Vec<Vec<u8>>,
    desk: Desk,
    rules: Rules,
    read_at: Instant,
    /// What was decided and isn't done yet, in order. The book on the disk has
    /// it already.
    to_do: VecDeque<Do>,
    /// The values to look over, and since when none was left.
    over: VecDeque<Hash>,
    looked: Option<Instant>,
    /// Values that this process has put in the cache for good.
    kept: BTreeSet<Hash>,
    /// Those that are ended everywhere, and were taken out.
    gone: BTreeSet<Hash>,
    no_rules: Trouble,
}

fn now_s() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default().as_secs()
}

impl<'a> Keeper<'a> {
    pub async fn start(config: &'a Config) -> Result<Keeper<'a>> {
        let (control, files) = (Control::new(config), Files::new(config));
        let rules = control.rules().await?;
        let Identity { signer, roots, raw } = files.identity()?;
        let place = Place {
            node: config.node.clone(),
            incarnation: config.incarnation,
            issuer: config.issuer.clone(),
            tenant: config.felix.tenant.clone(),
            namespace: config.felix.namespace.clone(),
        };
        let mut book = [0; 16];
        rustix::rand::getrandom(&mut book, rustix::rand::GetRandomFlags::empty())?;
        let begin = match files.book()? {
            Some(raw) => Begin::With(raw),
            None => match files.initial_book()? {
                Some(book) => {
                    LOG.say("begins from an operator-signed initial book");
                    Begin::Signed {
                        book,
                        now_s: now_s(),
                    }
                }
                None => {
                    LOG.say("begins a new book");
                    Begin::Anew {
                        book,
                        now_s: now_s(),
                    }
                }
            },
        };
        // A book that can't be read is for a person to look at: a new one in
        // its place would forget what this machine said yes to.
        let sealing = files.sealing_key()?;
        let desk = Desk::new(place, roots, signer, sealing, begin, &rules);
        let mut keeper = Keeper {
            desk: desk.context("the book can't be read")?,
            config,
            control,
            files,
            raw,
            rules,
            read_at: Instant::now(),
            to_do: VecDeque::new(),
            over: VecDeque::new(),
            looked: None,
            kept: BTreeSet::new(),
            gone: BTreeSet::new(),
            no_rules: LOG.trouble("the rules stay as they are"),
        };
        keeper.save()?;
        Ok(keeper)
    }

    /// One connection's work. It ends with whatever fails, and with a new
    /// certificate, which a new connection reads.
    pub async fn work(&mut self, trouble: &mut Trouble) -> Result<()> {
        let felix = self.config.felix.clone();
        let shared = Shared {
            client: Arc::new(felix.connect().await?),
            felix: &felix,
        };
        let all = self.desk.all(now_s());
        self.take(all)?;
        self.catch_up(&shared).await?;
        trouble.over();
        let read = self.desk.read();
        let (decision, mut decisions_in) = mpsc::channel(16);
        let (says, mut says_in) = mpsc::channel::<Record>(16);
        let (ask, mut asks_in) = mpsc::channel(8);
        let (ready, mut is_ready) = watch::channel(false);
        let decisions = decisions();
        let asks = async {
            // One that can't give leaves them to the others.
            is_ready.wait_for(|ready| *ready).await?;
            shared.asks(ask).await
        };
        let one_by_one = async {
            let mut every = tokio::time::interval(Duration::from_secs(1));
            every.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut waits: Option<Record> = None;
            let mut minute = 0_u32;
            loop {
                ready.send_if_modified(|ready| {
                    std::mem::replace(ready, self.desk.is_ready()) != self.desk.is_ready()
                });
                tokio::select! {
                    Some(record) = says_in.recv() => {
                        let out = self.desk.statement(record.0, &record.1, now_s());
                        self.take(out)?;
                    }
                    Some(record) = decisions_in.recv(), if waits.is_none() => {
                        waits = self.decision(record).await?;
                    }
                    Some(ask) = asks_in.recv() => self.ask(&shared, &ask).await?,
                    _ = every.tick() => {
                        if let Some(record) = waits.take() {
                            waits = self.decision(record).await?;
                        }
                        if self.desk.wants_keys() {
                            self.read_keys(&shared).await?;
                        }
                        let draws = self.desk.draw(now_s());
                        self.take(draws)?;
                        self.look_over(&shared).await?;
                        minute = minute.checked_sub(1).unwrap_or(59);
                        if minute == 59 && self.each_minute(&shared).await? {
                            return Ok(());
                        }
                    }
                }
                self.perform(&shared).await?;
            }
        };
        tokio::select! {
            ended = shared.follow(&decisions, read.decisions, decision) => ended,
            ended = shared.follow(SAYS, read.says, says) => ended,
            ended = asks => ended,
            ended = one_by_one => ended,
        }
    }

    /// What a new connection begins with.
    async fn catch_up(&mut self, shared: &Shared<'_>) -> Result<()> {
        self.each_minute(shared).await?;
        self.perform(shared).await
    }

    /// Whether the certificate or a root is a new one.
    async fn each_minute(&mut self, shared: &Shared<'_>) -> Result<bool> {
        self.read_rules().await?;
        self.read_keys(shared).await?;
        let begins = self.desk.begins(now_s());
        self.take(begins)?;
        self.save()?;
        let Identity { signer, roots, raw } = self.files.identity()?;
        let is_new = raw != self.raw;
        if is_new {
            self.desk.set_identity(signer, roots);
            self.raw = raw;
        }
        Ok(is_new)
    }

    /// The others' sealing keys.
    async fn read_keys(&mut self, shared: &Shared<'_>) -> Result<()> {
        for node in self.rules.cores() {
            if node == self.config.node {
                continue;
            }
            let raw = shared.get(&sealing_key(&node)).await?;
            let is_new = raw.is_some_and(|raw| self.desk.sealing_key(&node, &raw, now_s()));
            if is_new {
                self.looked = None;
            }
        }
        Ok(())
    }

    /// Whether the rules are new now.
    async fn read_rules(&mut self) -> Result<bool> {
        match self.control.rules().await {
            Ok(rules) => {
                self.no_rules.over();
                self.read_at = Instant::now();
                if rules.recovery() != self.rules.recovery() {
                    // Everything there is has to be sealed to the new one.
                    self.looked = None;
                }
                self.rules = rules;
                let out = self.desk.set_rules(&self.rules, now_s());
                self.take(out)?;
                Ok(true)
            }
            Err(why) => {
                self.no_rules.wait(&why);
                Ok(false)
            }
        }
    }

    /// Gives the record back if it has to wait.
    async fn decision(&mut self, record: Record) -> Result<Option<Record>> {
        let (offset, payload) = &record;
        // By the rules as they are now: a grant may be a second old.
        if is_request(payload) && !self.read_rules().await? {
            return Ok(Some(record));
        }
        let out = self.desk.decision(*offset, payload, &self.rules, now_s());
        match out {
            Some(out) => self.take(out)?,
            None => return Ok(Some(record)),
        }
        if is_request(payload) {
            // A new value is sealed to the core machines alone, by whoever set
            // it, and is in the cache for a day: not at the next look, but now.
            let (live, _) = self.desk.values();
            let new = live.into_iter().filter(|hash| !self.kept.contains(hash));
            let new: Vec<_> = new.filter(|hash| !self.over.contains(hash)).collect();
            self.over.extend(new);
        }
        Ok(None)
    }

    /// Puts the book on the disk, and only then lets anything out that rests
    /// on it.
    fn take(&mut self, out: Vec<Do>) -> Result<()> {
        if !out.is_empty() {
            self.save()?;
            self.to_do.extend(out);
        }
        Ok(())
    }

    fn save(&mut self) -> Result<()> {
        self.files.keep_book(&self.desk.state())
    }

    async fn perform(&mut self, shared: &Shared<'_>) -> Result<()> {
        while let Some(what) = self.to_do.front() {
            shared.perform(what).await?;
            self.to_do.pop_front();
        }
        Ok(())
    }

    async fn ask(&mut self, shared: &Shared<'_>, taken: &Taken) -> Result<()> {
        let is_old = self.read_at.elapsed() > FRESH;
        if is_old && !self.read_rules().await? {
            shared.hand_back(taken, NEXT_ROUND).await;
            return Ok(());
        }
        let Some(ask) = self.desk.who_asks(&taken.payload, now_s()) else {
            shared.done(taken).await;
            return Ok(());
        };
        // Not knowing it is this ask's trouble alone. Another core machine may.
        let work = match shared.work(&ask).await {
            Ok(work) => work,
            Err(_) if taken.attempts < ROUNDS => {
                shared.hand_back(taken, NEXT_ROUND).await;
                return Ok(());
            }
            Err(why) => {
                LOG.say(&format!(
                    "an ask is refused, since its work isn't known: {why:#}"
                ));
                None
            }
        };
        let (ask, why) = match self.desk.ask(ask, work, &self.rules) {
            Asked::Refused(ask, why) => (ask, why),
            Asked::Give(both) => {
                let (ask, given) = *both;
                let value = shared.get(&value_key(&given.hash)).await?;
                let entry = shared.get(&self.desk.my_entry(&given.hash)).await?;
                let there = value.zip(entry);
                let given = there.and_then(|(value, entry)| {
                    self.desk.give(&ask, &given, &value, &entry, now_s())
                });
                if let Some((told, answer)) = given {
                    // C5: the record is there before the value goes out.
                    shared.perform(&told).await?;
                    shared.publish(ANSWER, answer).await?;
                    shared.done(taken).await;
                    return Ok(());
                }
                (Box::new(ask), Why::Lost)
            }
        };
        self.refuse(shared, taken, &ask, why).await
    }

    async fn refuse(&self, shared: &Shared<'_>, taken: &Taken, ask: &Ask, why: Why) -> Result<()> {
        let may_pass = matches!(why, Why::Version | Why::Ended | Why::Lost);
        if may_pass && taken.attempts < ROUNDS {
            shared.hand_back(taken, NEXT_ROUND).await;
            return Ok(());
        }
        if let Some(answer) = self.desk.refuse(ask, why) {
            shared.publish(ANSWER, answer).await?;
        }
        shared.done(taken).await;
        Ok(())
    }

    /// Sees to it that every value in use is in the cache for good, sealed to
    /// every core machine, and that none is there that is ended everywhere.
    async fn look_over(&mut self, shared: &Shared<'_>) -> Result<()> {
        let is_time = self.looked.is_none_or(|at| at.elapsed() > LOOK_OVER);
        if self.over.is_empty() && is_time {
            let (live, dead) = self.desk.values();
            self.over = live.into();
            for hash in dead {
                if self.gone.insert(hash) {
                    let entries = self.desk.entries(&hash).into_iter();
                    let keys = entries.map(|(_, key)| key);
                    let keys = std::iter::once(value_key(&hash)).chain(keys);
                    self.to_do.extend(keys.map(Do::Forget));
                }
            }
            self.looked = Some(Instant::now());
        }
        for _ in 0..AT_ONCE {
            let Some(hash) = self.over.pop_front() else {
                break;
            };
            self.look_at(shared, &hash).await?;
        }
        Ok(())
    }

    async fn look_at(&mut self, shared: &Shared<'_>, hash: &Hash) -> Result<()> {
        let mut missing = Vec::new();
        for (key, entry) in self.desk.entries(hash) {
            if shared.get(&entry).await?.is_none() {
                missing.push(key);
            }
        }
        if missing.is_empty() && self.kept.contains(hash) {
            return Ok(());
        }
        let value = shared.get(&value_key(hash)).await?;
        let entry = shared.get(&self.desk.my_entry(hash)).await?;
        // Without its own entry it can't do that. Another one gives it one.
        let Some((value, entry)) = value.zip(entry) else {
            return Ok(());
        };
        if let Some(out) = self.desk.reseal(hash, &value, &entry, &missing) {
            self.to_do.extend(out);
            self.kept.insert(*hash);
        }
        Ok(())
    }
}
