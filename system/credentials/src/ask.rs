//! A service asks for a value, and a core machine gives it.

use serde_json::{Value, json};

use crate::book::{Book, Books, NotUsable};
use crate::cert::{Names, Root, SKEW_S, Signature, Signer, Untrusted};
use crate::codec::{In, Out, Unreadable, hex};
use crate::name::Name;
use crate::sealed::{Boxed, Hash, MAX_VALUE, PublicKey, SealingKey, Secret, sha256};
use crate::target::{Service, Target};

/// What needs a value, by its full name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Work {
    Volume(Name),
    Workload(Name),
    Vm(Name),
}

impl Work {
    fn name(&self) -> &Name {
        match self {
            Work::Volume(name) | Work::Workload(name) | Work::Vm(name) => name,
        }
    }
}

impl std::fmt::Display for Work {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Work::Volume(name) => write!(f, "volume:{name}"),
            Work::Workload(name) => write!(f, "workload:{name}"),
            Work::Vm(name) => write!(f, "vm:{name}"),
        }
    }
}

/// A service on a machine, by its subject at the issuer,
/// `nl/<machine>/<incarnation>/<service>` (0009). Its certificate has the hash
/// of that alone, so the ask says the subject itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asker {
    subject: String,
    pub node: String,
    pub service: Service,
}

impl Asker {
    pub fn new(node: &str, incarnation: &str, service: Service) -> Option<Asker> {
        Asker::read(&format!("nl/{node}/{incarnation}/{}", service.name()))
    }

    pub fn read(subject: &str) -> Option<Asker> {
        let mut parts = subject.split('/');
        let ours = parts.next() == Some("nl");
        let (node, incarnation) = (parts.next()?, parts.next()?);
        let service = Service::named(parts.next()?)?;
        let fits = |part: &str, max| (1..=max).contains(&part.len()) && part.is_ascii();
        let whole = ours && parts.next().is_none() && fits(node, 63) && fits(incarnation, 32);
        whole.then(|| Asker {
            subject: subject.to_owned(),
            node: node.to_owned(),
            service,
        })
    }

    /// Felix's name for it, which its certificate has.
    pub fn principal(&self, issuer: &str) -> String {
        hex(&sha256(format!("{issuer}|{}", self.subject).as_bytes()))
    }
}

/// A question for a value, with a key that is made for it alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub id: [u8; 16],
    pub asker: Asker,
    pub credential: Name,
    /// `None` is the newest that may be given.
    pub version: Option<u32>,
    /// What the service is about to connect to.
    pub target: Target,
    /// `None` for a service that may always ask.
    pub work: Option<Work>,
    key: PublicKey,
    time_s: u64,
    signature: Signature,
}

/// What the asker keeps until the answer comes.
pub struct Waiting {
    ask: Ask,
    key: SealingKey,
}

impl Waiting {
    /// Makes an ask and signs it as the machine's service.
    pub fn new(
        asker: Asker,
        credential: Name,
        version: Option<u32>,
        target: Target,
        work: Option<Work>,
        by: &Signer,
        time_s: u64,
    ) -> Option<Waiting> {
        let key = SealingKey::generate()?;
        let mut id = [0; 16];
        aws_lc_rs::rand::fill(&mut id).ok()?;
        let (public, fields) = (key.public(), (asker, credential, version, target, work));
        let signature = by.sign(&message(&id, &fields, &public, time_s))?;
        let (asker, credential, version, target, work) = fields;
        let ask = Ask {
            id,
            asker,
            credential,
            version,
            target,
            work,
            key: public,
            time_s,
            signature,
        };
        Some(Waiting { ask, key })
    }

    pub fn ask(&self) -> &Ask {
        &self.ask
    }

    /// The value from an answer to this ask that a core machine signed (C10),
    /// with its version. `cores` are the machines that are core now.
    pub fn open(
        &self,
        answer: &Answer,
        root: &Root,
        cores: impl Fn(&str) -> bool,
        now_s: u64,
    ) -> Result<(u32, Secret), NoValue> {
        let names = answer
            .signature
            .check(root, &answer.message(), now_s)
            .map_err(NoValue::Untrusted)?;
        let named = names.node() == Some(&answer.node) && cores(&answer.node);
        if !named || answer.ask != self.ask.id {
            return Err(NoValue::Untrusted(Untrusted::Name));
        }
        match &answer.gives {
            Gives::Nothing(why) => Err(NoValue::Refused(*why)),
            Gives::Value { version, sealed } => {
                if self.ask.version.is_some_and(|asked| asked != *version) {
                    return Err(NoValue::Closed);
                }
                let info = info(&self.ask, *version);
                let value = self.key.open(&info, sealed).map_err(|_| NoValue::Closed)?;
                let value = Secret::new(value.to_vec()).ok_or(NoValue::Closed)?;
                Ok((*version, value))
            }
        }
    }
}

/// Why an answer has no value for the asker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoValue {
    /// Not an answer of a core machine to this ask. The asker waits on.
    Untrusted(Untrusted),
    Refused(Why),
    /// It is sealed to something else.
    Closed,
}

type Fields = (Asker, Name, Option<u32>, Target, Option<Work>);

fn message(id: &[u8; 16], fields: &Fields, key: &PublicKey, time_s: u64) -> Vec<u8> {
    let (asker, credential, version, target, work) = fields;
    let mut out = Out::new("ask");
    credential.write(out.fixed(id).text(&asker.subject));
    out.u32(version.unwrap_or(0));
    target.write(&mut out);
    match work {
        None => {
            out.u8(0);
        }
        Some(Work::Volume(name)) => name.write(out.u8(1)),
        Some(Work::Workload(name)) => name.write(out.u8(2)),
        Some(Work::Vm(name)) => name.write(out.u8(3)),
    }
    out.fixed(key.as_bytes()).u64(time_s).done()
}

impl Ask {
    fn message(&self) -> Vec<u8> {
        let fields = (
            self.asker.clone(),
            self.credential.clone(),
            self.version,
            self.target.clone(),
            self.work.clone(),
        );
        message(&self.id, &fields, &self.key, self.time_s)
    }

    /// Whether the asker signed it, with the certificate by which it reaches
    /// Felix. `root` is the one those chain to, and `issuer` the name of the
    /// cluster's. An old ask is somebody else showing it again.
    pub fn check(&self, root: &Root, issuer: &str, now_s: u64) -> Result<(), Untrusted> {
        let names = self.signature.check(root, &self.message(), now_s)?;
        if Names::principal(&names) != Some(&self.asker.principal(issuer)) {
            return Err(Untrusted::Name);
        }
        match self.time_s.abs_diff(now_s) > SKEW_S {
            true => Err(Untrusted::Time),
            false => Ok(()),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Out::new("signed ask");
        out.bytes(&self.message());
        self.signature.write(&mut out);
        out.done()
    }

    pub fn decode(raw: &[u8]) -> Result<Ask, Unreadable> {
        let mut from = In::new(raw, "signed ask")?;
        let message = from.bytes()?;
        let signature = Signature::read(&mut from)?;
        from.end()?;
        let mut from = In::new(message, "ask")?;
        let ask = Ask {
            id: from.fixed()?,
            asker: Asker::read(from.text()?).ok_or(Unreadable)?,
            credential: Name::read_credential(&mut from)?,
            version: Some(from.u32()?).filter(|v| *v > 0),
            target: Target::read(&mut from)?,
            work: match from.u8()? {
                0 => None,
                1 => Some(Work::Volume(Name::read(&mut from)?)),
                2 => Some(Work::Workload(Name::read(&mut from)?)),
                3 => Some(Work::Vm(Name::read(&mut from)?)),
                _ => return Err(Unreadable),
            },
            key: PublicKey::new(&from.fixed::<65>()?).ok_or(Unreadable)?,
            time_s: from.u64()?,
            signature,
        };
        from.end()?;
        Ok(ask)
    }
}

/// Where a piece of work is and what it uses, by the accepted records at the
/// moment of the ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Use {
    pub node: String,
    pub credential: Name,
    /// What it connects to: for a volume its box, for a workload each web
    /// address that its spec binds the credential for.
    pub targets: Vec<Target>,
    /// The storage box that a volume is on.
    pub on: Option<Name>,
}

/// Why nothing is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The machine was taken out of the cluster.
    Machine,
    /// The target is for another service.
    Service,
    /// The machine doesn't have the work.
    Work,
    /// The work uses something else, or somewhere else.
    Use,
    /// The work and the credential aren't in the same namespace (C11).
    Namespace,
    /// The version isn't in use: too few core machines have it, or none.
    Version,
    Ended,
    /// The credential isn't for this target.
    Target,
    /// The value can't be opened here. It has to be set again.
    Lost,
}

impl Why {
    const ALL: [Why; 9] = [
        Why::Machine,
        Why::Service,
        Why::Work,
        Why::Use,
        Why::Namespace,
        Why::Version,
        Why::Ended,
        Why::Target,
        Why::Lost,
    ];
}

/// That a value may be given. The record of it is written before the answer
/// (C5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    pub credential: Name,
    pub version: u32,
    /// The sealed value's hash.
    pub hash: Hash,
    pub node: String,
    pub work: Option<Work>,
}

impl Given {
    /// The record `credential.given`.
    pub fn to_json(&self) -> Value {
        json!({
            "credential": self.credential.to_string(),
            "version": self.version,
            "machine": self.node,
            "work": self.work.as_ref().map(ToString::to_string),
        })
    }
}

/// The rules of an ask whose signature was checked.
///
/// `uses` says where the work is and what it uses, or for no work what the
/// service on that machine may always have. `None` is that there is none.
pub fn may_have(
    ask: &Ask,
    uses: impl FnOnce(Option<&Work>, &Asker) -> Option<Use>,
    book: &Book,
    books: &Books,
) -> Result<Given, Why> {
    let signed = &ask.asker;
    if ask.target.service() != signed.service {
        return Err(Why::Service);
    }
    // Only `nl-links` may ask for no work in particular.
    if ask.work.is_none() && signed.service != Service::Links {
        return Err(Why::Work);
    }
    let of = uses(ask.work.as_ref(), signed).filter(|of| of.node == signed.node);
    let of = of.ok_or(Why::Work)?;
    if of.credential != ask.credential || !of.targets.contains(&ask.target) {
        return Err(Why::Use);
    }
    let near = |name: &Name| name.beside(&ask.credential);
    if !ask.work.as_ref().is_none_or(|work| near(work.name())) || !of.on.iter().all(near) {
        return Err(Why::Namespace);
    }
    let (version, taken) = match ask.version {
        None => book.newest(&ask.credential, books).ok_or(Why::Version)?,
        Some(version) => match book.usable(&ask.credential, version, books) {
            Ok(taken) => (version, taken),
            Err(NotUsable::Ended) => return Err(Why::Ended),
            Err(NotUsable::Unknown | NotUsable::TooFew) => return Err(Why::Version),
        },
    };
    if !taken.targets.has(&ask.target) {
        return Err(Why::Target);
    }
    Ok(Given {
        credential: ask.credential.clone(),
        version,
        hash: taken.hash,
        node: signed.node.clone(),
        work: ask.work.clone(),
    })
}

/// A core machine's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The ask's id.
    pub ask: [u8; 16],
    node: String,
    gives: Gives,
    signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Gives {
    Value { version: u32, sealed: Boxed },
    Nothing(Why),
}

/// What an answer's value is bound to.
fn info(ask: &Ask, version: u32) -> Vec<u8> {
    let mut out = Out::new("answer to");
    ask.credential.write(out.fixed(&ask.id));
    out.u32(version);
    ask.target.write(&mut out);
    out.done()
}

impl Answer {
    /// Seals the value to the ask's key. `node` is the core machine that the
    /// signer's certificate names.
    pub fn give(
        ask: &Ask,
        given: &Given,
        value: &Secret,
        node: &str,
        by: &Signer,
    ) -> Option<Answer> {
        let info = info(ask, given.version);
        let sealed = ask.key.seal(&info, value.as_bytes()).ok()?;
        let version = given.version;
        Answer::sign(ask.id, node, Gives::Value { version, sealed }, by)
    }

    pub fn refuse(ask: &Ask, why: Why, node: &str, by: &Signer) -> Option<Answer> {
        Answer::sign(ask.id, node, Gives::Nothing(why), by)
    }

    fn sign(ask: [u8; 16], node: &str, gives: Gives, by: &Signer) -> Option<Answer> {
        let node = node.to_owned();
        let signature = by.sign(&answer_message(&ask, &node, &gives))?;
        Some(Answer {
            ask,
            node,
            gives,
            signature,
        })
    }

    fn message(&self) -> Vec<u8> {
        answer_message(&self.ask, &self.node, &self.gives)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Out::new("signed answer");
        out.bytes(&self.message());
        self.signature.write(&mut out);
        out.done()
    }

    pub fn decode(raw: &[u8]) -> Result<Answer, Unreadable> {
        let mut from = In::new(raw, "signed answer")?;
        let message = from.bytes()?;
        let signature = Signature::read(&mut from)?;
        from.end()?;
        let mut from = In::new(message, "answer")?;
        let answer = Answer {
            ask: from.fixed()?,
            node: from.text()?.to_owned(),
            gives: match from.u8()? {
                0 => {
                    let why = usize::from(from.u8()?);
                    Gives::Nothing(*Why::ALL.get(why).ok_or(Unreadable)?)
                }
                1 => Gives::Value {
                    version: from.u32()?,
                    sealed: Boxed::read(&mut from, MAX_VALUE)?,
                },
                _ => return Err(Unreadable),
            },
            signature,
        };
        from.end()?;
        Ok(answer)
    }
}

fn answer_message(ask: &[u8; 16], node: &str, gives: &Gives) -> Vec<u8> {
    let mut out = Out::new("answer");
    out.fixed(ask).text(node);
    match gives {
        Gives::Nothing(why) => {
            out.u8(0).u8(*why as u8);
        }
        Gives::Value { version, sealed } => sealed.write(out.u8(1).u32(*version)),
    }
    out.done()
}
