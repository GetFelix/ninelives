#![allow(clippy::unwrap_used)]

use super::*;
use crate::state::Stop;
use crate::testissuer::Disk;

/// An issuer that gives one answer.
struct Issuer(Option<Message>);

impl Channel for Issuer {
    fn exporter(&self) -> Result<[u8; 32], Stop> {
        Ok([0; 32])
    }
    fn issuer_root(&self) -> Result<Vec<u8>, Stop> {
        Ok(Vec::new())
    }
    fn send(&mut self, message: &Message) -> Result<(), Stop> {
        assert!(matches!(message, Message::Fetch(Fetch::Brokers)));
        Ok(())
    }
    fn receive(&mut self) -> Result<Message, Stop> {
        self.0.take().ok_or(Stop::Retry)
    }
}

const PATH: &str = "credentials/felixd-system/brokers";

fn sends(disk: &Disk, answer: Message) -> Got {
    ask(disk, Service::FelixdSystem, &mut Issuer(Some(answer)))
}

fn list(list: &str) -> Message {
    Message::Fetched {
        value: list.as_bytes().to_vec(),
    }
}

#[test]
fn a_new_list_is_kept_and_the_same_one_is_not_written_again() {
    let disk = Disk::default();
    assert_eq!(sends(&disk, list("10.0.0.21:7000")), Got::Written);
    assert_eq!(disk.file(PATH).unwrap(), b"10.0.0.21:7000");
    assert_eq!(sends(&disk, list("10.0.0.21:7000")), Got::Same);
    let two = "10.0.0.22:7000,[fd00::1]:7000";
    assert_eq!(sends(&disk, list(two)), Got::Written);
    assert_eq!(disk.file(PATH).unwrap(), two.as_bytes());
    assert_eq!(Got::Written.wait(), EVERY);
}

#[test]
fn anything_else_leaves_the_list_that_is_there() {
    let disk = Disk::default();
    assert_eq!(sends(&disk, list("10.0.0.21:7000")), Got::Written);
    let wait = |secs| Message::Refused(Refusal::Retry(Duration::from_secs(secs)));
    for (answer, got) in [
        (list("not a list"), Got::Refused),
        (list("10.0.0.21:7000,"), Got::Refused),
        (Message::Refused(Refusal::BadRequest), Got::Refused),
        (Message::Refused(Refusal::TokenRefused), Got::Refused),
        (Message::Assert, Got::Refused),
        (wait(120), Got::NoneYet(Duration::from_secs(120))),
        // Never faster than the other checks, and never put off for good.
        (wait(0), Got::NoneYet(CHECK_EVERY)),
        (wait(3600), Got::NoneYet(RETRY_SLOW)),
    ] {
        assert_eq!(sends(&disk, answer), got);
        assert_eq!(disk.file(PATH).unwrap(), b"10.0.0.21:7000");
    }
    assert_eq!(
        ask(&disk, Service::FelixdSystem, &mut Issuer(None)),
        Got::Nothing
    );
    assert_eq!(disk.file(PATH).unwrap(), b"10.0.0.21:7000");
}

#[test]
fn a_list_is_addresses_with_ports() {
    for good in [
        "10.0.0.21:7000",
        "10.0.0.21:1,10.0.0.22:2",
        "[fd00::21]:7000",
    ] {
        assert!(is_list(good.as_bytes()), "{good}");
    }
    let long = vec!["10.0.0.21:7000"; 69].join(",");
    assert!(long.len() > MAX_ENV_VALUE);
    for bad in [
        "",
        ",",
        "10.0.0.21",
        "10.0.0.21:7000 ",
        "10.0.0.21:7000\n",
        "10.0.0.21:7000,,10.0.0.22:7000",
        "storage-1:7000",
        "10.0.0.21:70000",
        "\u{e9}",
        long.as_str(),
    ] {
        assert!(!is_list(bad.as_bytes()), "{bad:?}");
    }
}
