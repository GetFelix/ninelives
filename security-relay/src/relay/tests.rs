use std::collections::VecDeque;

use ninelives_issuer::entry::Entry;
use ninelives_join::keys::SPKI_PREFIX;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

use super::*;

const NAME: &str = "issuer.example";

struct Key {
    pair: EcdsaKeyPair,
    spki: [u8; SPKI_LEN],
}

fn key() -> Key {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(pair.public_key().as_ref());
    Key {
        pair,
        spki: spki.try_into().unwrap(),
    }
}

/// A registry of `n` entries and its mirror records, signed by `key`.
fn registry(key: &Key, n: u64) -> (Vec<Vec<u8>>, Vec<Hash>) {
    let rng = SystemRandom::new();
    let mut previous = GENESIS;
    let mut records = Vec::new();
    let mut chains = Vec::new();
    for i in 0..n {
        let entry = Entry::Blocked {
            token: [u8::try_from(i % 256).unwrap(); 16],
            time: 1_000u64.saturating_add(i),
        };
        let (record, chain) = mirror::record(i, &entry, &previous, &key.pair, &rng).unwrap();
        records.push(record);
        chains.push(chain);
        previous = chain;
    }
    (records, chains)
}

fn head(key: &Key, name: &str, index: u64, chain: Hash) -> Vec<u8> {
    Head {
        issuer: name.to_owned(),
        index,
        chain,
        time: 5,
    }
    .sign(&key.pair, &SystemRandom::new())
    .unwrap()
}

/// An issuer that answers Log from a list of records, as the issuer's
/// log_page does, a few records a page.
struct FakeIssuer {
    records: Vec<Vec<u8>>,
    head: Vec<u8>,
    page: usize,
    asked: Vec<Option<u64>>,
    down: bool,
}

impl Issuer for FakeIssuer {
    fn log(&mut self, command: &Command) -> Result<LogAnswer, String> {
        let Command::Log { after, max } = command else {
            panic!("not a Log")
        };
        assert_eq!(*max, MAX_LOG_ENTRIES);
        self.asked.push(*after);
        if self.down {
            return Err("unreachable".to_owned());
        }
        let from = match after {
            None => 0,
            Some(a) if usize::try_from(*a).unwrap() >= self.records.len() => {
                return Ok(LogAnswer::Not(Outcome::NotFound));
            }
            Some(a) => usize::try_from(*a).unwrap().saturating_add(1),
        };
        Ok(LogAnswer::Page {
            head: self.head.clone(),
            records: self
                .records
                .iter()
                .skip(from)
                .take(self.page)
                .cloned()
                .collect(),
        })
    }
}

/// `security.registry` and `security.head`, with conditional publishes.
#[derive(Default)]
struct FakeStreams {
    registry: Vec<Vec<u8>>,
    heads: Vec<Vec<u8>>,
    /// Answers to lose: the publish lands, the answer does not come back.
    lose: VecDeque<bool>,
    /// Records another relay writes before each of this one's publishes.
    racer: VecDeque<Vec<u8>>,
}

impl Streams for FakeStreams {
    fn tail(&mut self) -> Result<u64, String> {
        Ok(u64::try_from(self.registry.len()).unwrap())
    }

    fn publish_record(&mut self, record: &[u8], expected: u64) -> Result<Published, String> {
        if let Some(r) = self.racer.pop_front() {
            self.registry.push(r);
        }
        let tail = u64::try_from(self.registry.len()).unwrap();
        if expected != tail {
            return Ok(Published::Refused { tail });
        }
        self.registry.push(record.to_vec());
        if self.lose.pop_front() == Some(true) {
            return Err("timed out".to_owned());
        }
        Ok(Published::Written)
    }

    fn publish_head(&mut self, head: &[u8]) -> Result<(), String> {
        self.heads.push(head.to_vec());
        Ok(())
    }
}

fn setup(n: u64, page: usize) -> (Key, FakeIssuer, Vec<Vec<u8>>) {
    let k = key();
    let (records, chains) = registry(&k, n);
    let h = head(&k, NAME, n.saturating_sub(1), *chains.last().unwrap());
    let issuer = FakeIssuer {
        records: records.clone(),
        head: h,
        page,
        asked: Vec::new(),
        down: false,
    };
    (k, issuer, records)
}

#[test]
fn records_land_at_their_index_page_by_page() {
    let (k, mut issuer, records) = setup(7, 3);
    let mut streams = FakeStreams::default();
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    let mut now = 0;
    for _ in 0..3 {
        let r = relay.round(&mut issuer, &mut streams, now);
        assert_eq!(r.problem, None);
        now += 1_000;
    }
    assert_eq!(streams.registry, records);
    // From the start, then after what it published.
    assert_eq!(issuer.asked, [None, Some(2), Some(5)]);
    // A quiet round publishes nothing new and asks after the last.
    let r = relay.round(&mut issuer, &mut streams, now);
    assert_eq!((r.published, r.problem), (0, None));
    assert_eq!(issuer.asked.last(), Some(&Some(6)));
}

#[test]
fn the_head_goes_out_once_a_minute() {
    let (k, mut issuer, _) = setup(2, 100);
    let mut streams = FakeStreams::default();
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    assert!(relay.round(&mut issuer, &mut streams, 0).head);
    assert!(!relay.round(&mut issuer, &mut streams, 59_999).head);
    assert!(relay.round(&mut issuer, &mut streams, 60_000).head);
    assert_eq!(streams.heads.len(), 2);
}

#[test]
fn a_restarted_relay_links_to_what_the_stream_holds() {
    let (k, mut issuer, records) = setup(6, 100);
    let mut streams = FakeStreams {
        registry: records.iter().take(4).cloned().collect(),
        ..FakeStreams::default()
    };
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    let r = relay.round(&mut issuer, &mut streams, 0);
    assert_eq!((r.published, r.problem), (2, None));
    // It read the record before the tail, index 3, only to link to.
    assert_eq!(issuer.asked, [Some(2)]);
    assert_eq!(streams.registry, records);
    // With one record on the stream, it reads from the start to link.
    let (k, mut issuer, records) = setup(3, 100);
    let mut streams = FakeStreams {
        registry: records.iter().take(1).cloned().collect(),
        ..FakeStreams::default()
    };
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    assert_eq!(relay.round(&mut issuer, &mut streams, 0).problem, None);
    assert_eq!(issuer.asked, [None]);
    assert_eq!(streams.registry, records);
}

#[test]
fn a_lost_answer_is_retried_safely_from_the_tail() {
    let (k, mut issuer, records) = setup(4, 100);
    let mut streams = FakeStreams {
        lose: VecDeque::from([false, true]),
        ..FakeStreams::default()
    };
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    let r = relay.round(&mut issuer, &mut streams, 0);
    assert!(matches!(r.problem, Some(Problem::Lost(_))));
    assert_eq!(r.published, 1);
    // Record 1 landed though its answer was lost; the next round finds the
    // tail, links to record 1 and writes 2 and 3 once each.
    let r = relay.round(&mut issuer, &mut streams, 1_000);
    assert_eq!((r.published, r.problem), (2, None));
    assert_eq!(streams.registry, records);
}

#[test]
fn a_second_relay_ahead_is_followed_not_duplicated() {
    let (k, mut issuer, records) = setup(4, 100);
    let mut streams = FakeStreams {
        racer: VecDeque::from([Vec::new(), records[1].clone()]),
        ..FakeStreams::default()
    };
    // The racer writes nothing before record 0, then record 1 before this
    // relay's publish of it.
    streams.racer[0] = records[0].clone();
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    let r = relay.round(&mut issuer, &mut streams, 0);
    assert_eq!((r.published, r.already, r.problem.clone()), (0, 1, None));
    // Record 1 is the racer's too; this relay follows it again.
    let r = relay.round(&mut issuer, &mut streams, 1_000);
    assert_eq!((r.published, r.already, r.problem.clone()), (0, 1, None));
    let r = relay.round(&mut issuer, &mut streams, 2_000);
    assert_eq!((r.published, r.already, r.problem), (2, 0, None));
    assert_eq!(streams.registry, records);
}

#[test]
fn a_record_that_does_not_verify_or_follow_is_not_published() {
    let (k, mut issuer, records) = setup(3, 100);
    // Another key's record in the middle.
    let other = key();
    let (forged, _) = registry(&other, 3);
    issuer.records[1] = forged[1].clone();
    let mut streams = FakeStreams::default();
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    let r = relay.round(&mut issuer, &mut streams, 0);
    assert_eq!(
        r.problem,
        Some(Problem::Invalid {
            at: 1,
            why: Invalid::Key
        })
    );
    assert_eq!(streams.registry, records[..1]);
    // The head still went out, so a reader sees how far behind it is.
    assert!(r.head);

    // Records out of order: a correctly signed record 2 where 1 belongs.
    let (k, mut issuer, records) = setup(3, 100);
    issuer.records.swap(1, 2);
    let mut streams = FakeStreams::default();
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    let r = relay.round(&mut issuer, &mut streams, 0);
    assert_eq!(r.problem, Some(Problem::Break { index: 2 }));
    assert_eq!(streams.registry, records[..1]);
}

#[test]
fn a_head_from_another_key_or_issuer_stops_the_round() {
    let (k, mut issuer, _) = setup(2, 100);
    let other = key();
    issuer.head = head(&other, NAME, 1, [0; 32]);
    let mut streams = FakeStreams::default();
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    let r = relay.round(&mut issuer, &mut streams, 0);
    assert_eq!(r.problem, Some(Problem::Head(Invalid::Key)));
    assert!(streams.heads.is_empty() && streams.registry.is_empty());
    issuer.head = head(&k, "other.example", 1, [0; 32]);
    let r = relay.round(&mut issuer, &mut streams, 0);
    assert_eq!(
        r.problem,
        Some(Problem::OtherIssuer("other.example".to_owned()))
    );
}

#[test]
fn a_stream_ahead_of_the_issuer_and_an_unreachable_issuer_are_problems() {
    let (k, mut issuer, records) = setup(2, 100);
    let mut streams = FakeStreams {
        registry: records
            .iter()
            .cloned()
            .chain(records.iter().cloned())
            .collect(),
        ..FakeStreams::default()
    };
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    assert_eq!(
        relay.round(&mut issuer, &mut streams, 0).problem,
        Some(Problem::StreamAhead { tail: 4 })
    );
    issuer.down = true;
    assert!(matches!(
        relay.round(&mut issuer, &mut streams, 0).problem,
        Some(Problem::Issuer(_))
    ));
}

#[test]
fn a_stream_one_record_ahead_is_a_problem_until_it_is_made_again() {
    let (k, mut issuer, records) = setup(3, 100);
    // Something else published one record where the registry's next goes.
    let mut streams = FakeStreams {
        registry: records.iter().take(2).cloned().collect(),
        ..FakeStreams::default()
    };
    streams.registry.push(b"junk".to_vec());
    issuer.records.truncate(2);
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    for now in [0, 1_000] {
        let r = relay.round(&mut issuer, &mut streams, now);
        assert_eq!(r.problem, Some(Problem::StreamAhead { tail: 3 }));
    }
}

#[test]
fn a_stream_made_again_is_filled_from_the_start() {
    let (k, mut issuer, records) = setup(4, 100);
    issuer.records.truncate(3);
    let mut streams = FakeStreams::default();
    let mut relay = Relay::new(k.spki, NAME.to_owned());
    assert_eq!(relay.round(&mut issuer, &mut streams, 0).published, 3);
    streams.registry.clear();
    issuer.records = records.clone();
    let r = relay.round(&mut issuer, &mut streams, 1_000);
    assert_eq!(r.problem, Some(Problem::StreamBack { tail: 0, seen: 3 }));
    let r = relay.round(&mut issuer, &mut streams, 2_000);
    assert_eq!((r.published, r.problem), (4, None));
    assert_eq!(streams.registry, records);
}
