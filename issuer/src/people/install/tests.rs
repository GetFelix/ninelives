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

#[test]
fn the_identity_provider_registry_is_empty_until_saved_and_refused_if_damaged() {
    use crate::people::idps::{Change, Idps};
    use ninelives_join::wire::admin::{TrustIdp, TwoFactorRule};
    let p = People::new();
    let machine = Machine::with(p.request.write().unwrap());
    machine.block();
    machine.device.put(answer_for(&p, &machine));
    machine.step().unwrap();
    assert_eq!(load(&machine.data).unwrap().idps, Idps::default());
    let idp = crate::people::fixture::TestIdp::new("https://idp.example", "k1");
    let idps = Idps::default()
        .apply(
            &Change::Trust(TrustIdp {
                tenant: "cluster".to_owned(),
                issuer: idp.issuer.clone(),
                client_id: "ninelives".to_owned(),
                jwks: idp.jwks(),
                max_lifetime: 3600,
                two_factor: TwoFactorRule::EnforcedByIdp,
            }),
            &p.request.issuer,
            "ana",
            crate::people::fixture::NOW_MS,
        )
        .unwrap()
        .unwrap();
    save_idps(&machine.data, &idps).unwrap();
    assert_eq!(load(&machine.data).unwrap().idps, idps);
    let mut damaged = idps.bytes().to_vec();
    damaged.truncate(damaged.len() - 1);
    machine.data.write(IDPS, &damaged, 0o600).unwrap();
    assert!(matches!(load(&machine.data), Err(InstallError::File)));
}

#[test]
fn the_issuer_s_partition_is_refused_by_name_and_left_alone() {
    for magic in [
        crate::provision::REQUEST_MAGIC,
        crate::provision::ANSWER_MAGIC,
    ] {
        let mut partition = vec![0u8; PARTITION];
        partition[..8].copy_from_slice(&magic);
        partition[8] = 0x5a;
        let machine = Machine::with(partition.clone());
        assert!(matches!(machine.step(), Err(InstallError::Swapped)));
        assert!(
            machine
                .step()
                .unwrap_err()
                .to_string()
                .contains("the issuer's provisioning")
        );
        assert!(machine.data.files().is_empty());
        let mut read = vec![0u8; PARTITION];
        ninelives_join::partition::Device::read_at(&machine.device, &mut read, 0).unwrap();
        assert_eq!(read, partition);
    }
    // Under way, a swapped answer is refused, not waited past.
    let p = People::new();
    let machine = Machine::with(p.request.write().unwrap());
    machine.block();
    let mut partition = vec![0u8; PARTITION];
    partition[..8].copy_from_slice(&crate::provision::ANSWER_MAGIC);
    machine.device.put(partition);
    assert!(matches!(machine.step(), Err(InstallError::Swapped)));
}

#[test]
fn only_the_block_is_for_the_inits_group_to_read() {
    assert_eq!(BLOCK_MODE, 0o640);
    assert_eq!(FILE_MODE & 0o077, 0);
    assert_eq!(DIR_MODE & 0o077, 0);
}

#[test]
fn the_inits_state_directory_keeps_its_mode() {
    // Under the init, `people/` is there before the first run, 2750 with
    // group init; provisioning leaves its mode alone and makes only the
    // keys' directory.
    let p = People::new();
    let machine = Machine::with(p.request.write().unwrap());
    machine.data.make_dir(PEOPLE, 0o2750).unwrap();
    machine.block();
    assert_eq!(machine.data.mode(PEOPLE), Some(0o2750));
    assert_eq!(machine.data.mode(KEYS), Some(DIR_MODE));
    // Without the init it makes `people/` itself, `nl-people`'s alone.
    let alone = Machine::with(p.request.write().unwrap());
    alone.block();
    assert_eq!(alone.data.mode(PEOPLE), Some(DIR_MODE));
}

/// The request scripts/boot_image.py --issuer writes onto the issuer
/// image's `ninelives-people` partition, so `nl-people provision` shows its
/// block in qemu: the test ceremony's, kept without its zero padding.
#[test]
fn the_boot_test_s_request_is_one_nl_people_waits_on() {
    let mut partition = include_bytes!("../../vectors/boot-people-request.bin").to_vec();
    partition.resize(PARTITION, 0);
    let request = Request::read(&partition).unwrap();
    assert_eq!(request.issuer, "issuer.boot.test");
    let machine = Machine::with(partition);
    assert_eq!(machine.block().code, request.code);
}
