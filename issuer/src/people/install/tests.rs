//! Provisioning `nl-people` over a partition and a `$DATA` in memory, and
//! loading what it wrote.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use ring::rand::SystemRandom;

use super::*;
use crate::cert::tests::NOW;
use crate::install::PARTITION;
use crate::install::tests::{MemData, MemDevice};
use crate::people::provision::tests::People;

struct Machine {
    device: MemDevice,
    data: MemData,
}

impl Machine {
    fn with(partition: Vec<u8>) -> Self {
        Self {
            device: MemDevice::holding(partition),
            data: MemData::default(),
        }
    }

    fn step(&self) -> Result<Step, InstallError> {
        step(&self.device, &self.data, &SystemRandom::new(), NOW)
    }

    fn block(&self) -> Block {
        match self.step().unwrap() {
            Step::Waiting(b) => *b,
            other => panic!("not waiting: {other:?}"),
        }
    }
}

/// The ceremony's answer for the block the machine showed.
fn answer_for(p: &People, machine: &Machine) -> Vec<u8> {
    p.answer_for_block(&machine.block()).write().unwrap()
}

#[test]
fn a_request_then_its_answer_provision_nl_people() {
    let p = People::new();
    let machine = Machine::with(p.request.write().unwrap());
    let block = machine.block();
    assert_eq!(block.code, p.request.code);
    assert_eq!(
        *machine.data.read(BLOCK, 4096).unwrap(),
        block.text().into_bytes()
    );
    // Seen again: the same keys and block, nothing made twice.
    let files = machine.data.files().clone();
    assert_eq!(machine.block(), block);
    assert_eq!(*machine.data.files(), files);
    machine.device.put(vec![0; PARTITION]);
    assert_eq!(machine.block(), block);

    machine.device.put(answer_for(&p, &machine));
    assert!(matches!(machine.step().unwrap(), Step::Provisioned));
    assert!(machine.device.zeroed());
    assert!(!machine.data.exists("people/request").unwrap());
    assert!(!machine.data.exists(BLOCK).unwrap());
    // Every file is under people/, nothing of the issuer's.
    assert!(
        machine
            .data
            .files()
            .keys()
            .all(|k| k.starts_with("people/"))
    );

    let loaded = load(&machine.data).unwrap();
    assert_eq!(loaded.config.issuer, p.request.issuer);
    assert_eq!(loaded.server_chain.len(), 2);
    assert_eq!(loaded.roster.name(&p.operator.fingerprint()), Some("ana"));
    // Once provisioned, a later step does nothing but say so.
    assert!(matches!(machine.step().unwrap(), Step::Provisioned));
}

#[test]
fn another_request_or_an_answer_out_of_turn_is_refused() {
    let p = People::new();
    let machine = Machine::with(p.request.write().unwrap());
    machine.block();
    let mut other = p.request.clone();
    other.code = [1; 16];
    machine.device.put(other.write().unwrap());
    assert!(matches!(machine.step(), Err(InstallError::OtherRequest)));

    let fresh = Machine::with(vec![0; PARTITION]);
    assert!(matches!(fresh.step(), Err(InstallError::NoRequest)));
    let early = Machine::with(p.answer().write().unwrap());
    assert!(matches!(early.step(), Err(InstallError::NoPending)));
}

#[test]
fn an_answer_for_other_keys_writes_nothing() {
    let p = People::new();
    let machine = Machine::with(p.request.write().unwrap());
    machine.block();
    // The ceremony signed keys this machine did not make.
    machine.device.put(p.answer().write().unwrap());
    assert!(matches!(machine.step(), Err(InstallError::Provision(_))));
    assert!(!machine.data.exists(CONFIG).unwrap());
    assert!(load(&machine.data).is_err());
}

#[test]
fn the_roster_is_saved_whole() {
    let p = People::new();
    let machine = Machine::with(p.request.write().unwrap());
    machine.block();
    machine.device.put(answer_for(&p, &machine));
    machine.step().unwrap();
    let loaded = load(&machine.data).unwrap();
    let longer = loaded
        .roster
        .replaced(
            &p.request.cluster(),
            &p.issuer_root.list(
                2,
                crate::people::fixture::NOW_MS + 30 * crate::cert::tests::DAY * 1000,
                &[("ana", p.operator.fingerprint()), ("bo", [7; 32])],
            ),
            crate::people::fixture::NOW_MS,
        )
        .unwrap()
        .without("bo", "ana")
        .unwrap();
    save_roster(&machine.data, &longer).unwrap();
    assert_eq!(load(&machine.data).unwrap().roster, longer);
}
