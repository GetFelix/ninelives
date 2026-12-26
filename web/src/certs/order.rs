//! From a host name to a certificate, by RFC 8555 with HTTP-01, or DNS-01 for
//! a host the internet can't reach.

use std::time::Duration;

use serde_json::{Value, json};

use super::authority::{Answer, is_base64url};
use super::key::{Key, base64url};
use super::{Error, chain, dns, shown};
use crate::host;

/// What an order does to the world outside this module.
pub trait World {
    /// Sends one request to the authority: [`super::authority::Authority::send`].
    fn send(&mut self, method: &str, url: &str, body: Option<&str>) -> Result<Answer, Error>;
    /// Makes port 80 of every edge machine answer `token` with `answer`, and
    /// comes back when it does. The authority may ask any of them.
    fn publish(&mut self, token: &str, answer: &str) -> Result<(), Error>;
    /// Takes it back. It isn't secret, so failing to costs nothing.
    fn withdraw(&mut self, token: &str);
    /// Has the TXT record `name` hold `value` ([`super::dns`]), and comes back
    /// once resolvers find it. A machine that can't has no DNS-01.
    fn publish_record(&mut self, name: &str, value: &str) -> Result<(), Error> {
        let _ = (name, value);
        Err(Error::Machine(
            "this machine sets no DNS records".to_owned(),
        ))
    }
    /// Takes the record back. It isn't secret either.
    fn withdraw_record(&mut self, name: &str) {
        let _ = name;
    }
    fn wait(&mut self, time: Duration);
    /// Seconds since the Unix epoch.
    fn now(&self) -> u64;
}

/// Which authority, and what a person agreed to with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub directory: String,
    /// The address of the terms that a person agreed to. If the authority names
    /// others, nothing is asked of it until someone has.
    pub terms: Option<String>,
}

/// How a name is shown to be ours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Proof {
    /// A file on port 80 of every edge machine (8.3).
    #[default]
    File,
    /// A TXT record, for a host the internet can't reach (8.4).
    Record,
}

impl Proof {
    fn challenge(self) -> &'static str {
        match self {
            Proof::File => "http-01",
            Proof::Record => "dns-01",
        }
    }
}

/// How long an order may wait for the authority in all.
const PATIENCE: u64 = 300;
/// How often a nonce that the authority finds too old is replaced (6.5).
const NONCES: usize = 5;

/// A certificate for `host` with `key`: its chain in DER, the leaf first,
/// checked. `account` is this machine's key with this authority.
///
/// Trying again is for the caller, which knows how often it may
/// ([`super::plan`]).
pub fn obtain<W: World>(
    world: &mut W,
    choice: &Choice,
    account: &Key,
    host: &str,
    key: &Key,
) -> Result<Vec<Vec<u8>>, Error> {
    obtain_by(world, choice, account, host, key, Proof::File)
}

/// [`obtain`], showing the name by `proof`.
pub fn obtain_by<W: World>(
    world: &mut W,
    choice: &Choice,
    account: &Key,
    host: &str,
    key: &Key,
    proof: Proof,
) -> Result<Vec<Vec<u8>>, Error> {
    if !host::valid(host) {
        return Err(Error::Answer("no certificate can be for this name"));
    }
    let directory = json(&world.send("GET", &choice.directory, None)?)?;
    let terms = directory
        .get("meta")
        .and_then(|meta| meta.get("termsOfService"))
        .and_then(Value::as_str);
    if let Some(terms) = terms
        && choice.terms.as_deref() != Some(terms)
    {
        return Err(Error::Terms(shown(terms)));
    }
    let mut talk = Talk {
        world,
        key: account,
        new_nonce: text(&directory, "newNonce")?,
        account: None,
        nonce: None,
        patience: PATIENCE,
        proof,
    };

    // The same request finds the account if there is one (7.3.1).
    let agreed = json!({"termsOfServiceAgreed": terms.is_some()});
    let made = talk.post(&text(&directory, "newAccount")?, Some(&agreed))?;
    talk.account = Some(made.location.ok_or(Error::Answer("no account"))?);

    let wanted = json!({"identifiers": [{"type": "dns", "value": host}]});
    let order = talk.post(&text(&directory, "newOrder")?, Some(&wanted))?;
    let order_url = order.location.clone();
    let order_url = order_url.ok_or(Error::Answer("no address for the order"))?;
    let mut order = json(&order)?;

    let authorizations = order.get("authorizations").and_then(Value::as_array);
    let authorizations = authorizations.cloned().unwrap_or_default();
    // One name, so one of them.
    if authorizations.len() > 4 {
        return Err(Error::Answer("too many questions for one name"));
    }
    for url in &authorizations {
        let url = url.as_str().ok_or(Error::Answer("an address isn't text"))?;
        talk.authorize(url, host)?;
    }

    if status(&order) == "pending" {
        order = talk.settled(&order_url, &["pending"])?;
    }
    if status(&order) == "ready" {
        let request = base64url(&key.certificate_request(host)?);
        let answer = talk.post(&text(&order, "finalize")?, Some(&json!({"csr": request})))?;
        order = json(&answer)?;
        if status(&order) != "valid" {
            talk.pause(answer.retry_after)?;
            order = talk.settled(&order_url, &["ready", "processing"])?;
        }
    }
    if status(&order) != "valid" {
        return Err(refusal(&order, "the order was turned down"));
    }
    let pem = talk.post(&text(&order, "certificate")?, None)?;
    let certificates = chain::read(&pem.body)?;
    chain::check(&certificates, host, &key.spki(), world.now())?;
    Ok(certificates)
}

struct Talk<'a, W> {
    world: &'a mut W,
    key: &'a Key,
    new_nonce: String,
    /// The account's address, once there is one.
    account: Option<String>,
    /// From the last answer. Each is good for one request.
    nonce: Option<String>,
    /// Seconds left to wait.
    patience: u64,
    proof: Proof,
}

impl<W: World> Talk<'_, W> {
    fn nonce(&mut self) -> Result<String, Error> {
        if let Some(nonce) = self.nonce.take() {
            return Ok(nonce);
        }
        let answer = self.world.send("HEAD", &self.new_nonce, None)?;
        answer.nonce.ok_or(Error::Answer("no nonce"))
    }

    fn post(&mut self, url: &str, payload: Option<&Value>) -> Result<Answer, Error> {
        let mut tries = NONCES;
        loop {
            let nonce = self.nonce()?;
            let account = self.account.as_deref();
            let body = self.key.request(url, &nonce, account, payload)?;
            let answer = self.world.send("POST", url, Some(&body))?;
            self.nonce.clone_from(&answer.nonce);
            if (200..300).contains(&answer.status) {
                return Ok(answer);
            }
            let problem = serde_json::from_slice(&answer.body).unwrap_or(Value::Null);
            let kind = kind(&problem);
            tries = tries.saturating_sub(1);
            if kind == "badNonce" && tries > 0 {
                continue;
            }
            return Err(match answer.status {
                _ if kind == "rateLimited" => Error::Later(answer.retry_after),
                429 | 503 => Error::Later(answer.retry_after),
                500.. => Error::Unreachable(format!("it answered {}", answer.status)),
                _ => refusal(&json!({"error": problem}), "it gave no reason"),
            });
        }
    }

    /// Shows the authority that this name is served here.
    fn authorize(&mut self, url: &str, host: &str) -> Result<(), Error> {
        let asked = json(&self.post(url, None)?)?;
        // It remembers an earlier answer for a while.
        if status(&asked) == "valid" {
            return Ok(());
        }
        let about = asked.get("identifier").and_then(|i| i.get("value"));
        if about.and_then(Value::as_str) != Some(host) {
            return Err(Error::Answer("a question about another name"));
        }
        let challenges = asked.get("challenges").and_then(Value::as_array);
        let wanted = self.proof.challenge();
        let challenge = challenges
            .and_then(|all| {
                all.iter()
                    .find(|c| c.get("type").and_then(Value::as_str) == Some(wanted))
            })
            .ok_or(Error::Answer(match self.proof {
                Proof::File => "this name can't be shown over port 80",
                Proof::Record => "this name can't be shown by a DNS record",
            }))?;
        let token = text(challenge, "token")?;
        // It becomes part of a path and of a record.
        if !(16..=256).contains(&token.len()) || !is_base64url(&token) {
            return Err(Error::Answer("a token isn't one"));
        }
        let challenge = text(challenge, "url")?;
        let authorization = self.key.authorization(&token);
        match self.proof {
            Proof::File => {
                self.world.publish(&token, &authorization)?;
                let done = self.answered(&challenge, url);
                self.world.withdraw(&token);
                done
            }
            Proof::Record => {
                let name = dns::name(host);
                self.world
                    .publish_record(&name, &dns::value(&authorization))?;
                let done = self.answered(&challenge, url);
                self.world.withdraw_record(&name);
                done
            }
        }
    }

    fn answered(&mut self, challenge: &str, authorization: &str) -> Result<(), Error> {
        let answer = self.post(challenge, Some(&json!({})))?;
        self.pause(answer.retry_after)?;
        let result = self.settled(authorization, &["pending"])?;
        if status(&result) == "valid" {
            return Ok(());
        }
        // The reason is with the challenge that failed.
        let failed = result.get("challenges").and_then(Value::as_array);
        let failed = failed.and_then(|all| all.iter().find(|c| c.get("error").is_some()));
        Err(refusal(
            failed.unwrap_or(&result),
            "it couldn't see this machine at that name",
        ))
    }

    /// Asks for `url` until its status is none of `waiting`.
    fn settled(&mut self, url: &str, waiting: &[&str]) -> Result<Value, Error> {
        loop {
            let answer = self.post(url, None)?;
            let value = json(&answer)?;
            if !waiting.contains(&status(&value)) {
                return Ok(value);
            }
            self.pause(answer.retry_after)?;
        }
    }

    fn pause(&mut self, asked: Option<u64>) -> Result<(), Error> {
        let seconds = asked.unwrap_or(2).max(1);
        self.patience = self
            .patience
            .checked_sub(seconds)
            .ok_or(Error::Later(asked))?;
        self.world.wait(Duration::from_secs(seconds));
        Ok(())
    }
}

fn json(answer: &Answer) -> Result<Value, Error> {
    match answer.status {
        200..300 => {}
        429 | 503 => return Err(Error::Later(answer.retry_after)),
        status => return Err(Error::Unreachable(format!("it answered {status}"))),
    }
    serde_json::from_slice(&answer.body).map_err(|_| Error::Answer("it isn't JSON"))
}

fn text(value: &Value, key: &'static str) -> Result<String, Error> {
    let text = value.get(key).and_then(Value::as_str);
    Ok(text.ok_or(Error::Answer(key))?.to_owned())
}

fn status(value: &Value) -> &str {
    value.get("status").and_then(Value::as_str).unwrap_or("")
}

/// A problem's type without the prefix that all of ACME's have.
fn kind(problem: &Value) -> String {
    let kind = problem.get("type").and_then(Value::as_str).unwrap_or("");
    shown(
        kind.strip_prefix("urn:ietf:params:acme:error:")
            .unwrap_or(kind),
    )
}

fn refusal(value: &Value, otherwise: &str) -> Error {
    let problem = value.get("error").unwrap_or(&Value::Null);
    let detail = problem.get("detail").and_then(Value::as_str);
    Error::Refused {
        kind: kind(problem),
        detail: shown(detail.unwrap_or(otherwise)),
    }
}
