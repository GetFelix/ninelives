use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn sample_staged_b() -> TrialState {
    TrialState {
        booted_slot: Slot::A,
        next_boot_slot: Slot::B,
        min_security_epoch: 1,
        boot_count: 1,
        slot_a_health: SlotHealth::Good,
        slot_a_epoch: 1,
        slot_b_health: SlotHealth::PendingTrial(DEFAULT_TRIAL_ATTEMPTS),
        slot_b_epoch: 2,
    }
}

#[test]
fn round_trip_encoding_and_checksum_detects_tampering() {
    let state = sample_staged_b();
    let encoded = state.encode();
    assert_eq!(TrialState::parse(&encoded), Ok(state));

    let tampered = encoded.replace("min_epoch=1", "min_epoch=0");
    assert_eq!(
        TrialState::parse(&tampered),
        Err("boot-trial state checksum mismatch")
    );
}

#[test]
fn trial_boot_confirm_marks_good_and_advances_s13_floor() {
    let mut state = sample_staged_b();
    let d1 = begin_boot_trial(&mut state).unwrap();
    assert_eq!(
        d1,
        BootTrialDecision::Trial {
            booted: Slot::B,
            remaining_attempts: 2,
            next_boot: Slot::B,
        }
    );
    assert_eq!(state.min_security_epoch, 1);

    let confirmed = confirm_boot_trial(
        &mut state,
        evaluate_health(MachineState::Up, &[("network", "running")]),
    )
    .unwrap();
    assert_eq!(confirmed.confirmed_slot, Slot::B);
    assert_eq!(confirmed.previous_min_epoch, 1);
    assert_eq!(confirmed.new_min_epoch, 2);
    assert_eq!(state.slot_b_health, SlotHealth::Good);
    assert_eq!(state.min_security_epoch, 2);
}

#[test]
fn unconfirmed_trial_boots_exhaust_counter_and_auto_rollback_to_slot_a() {
    let mut state = sample_staged_b();

    assert_eq!(
        begin_boot_trial(&mut state),
        Ok(BootTrialDecision::Trial {
            booted: Slot::B,
            remaining_attempts: 2,
            next_boot: Slot::B,
        })
    );
    assert_eq!(
        begin_boot_trial(&mut state),
        Ok(BootTrialDecision::Trial {
            booted: Slot::B,
            remaining_attempts: 1,
            next_boot: Slot::B,
        })
    );
    assert_eq!(
        begin_boot_trial(&mut state),
        Ok(BootTrialDecision::Trial {
            booted: Slot::B,
            remaining_attempts: 0,
            next_boot: Slot::A,
        })
    );
    // Next reboot enters Slot A Good and marks Slot B Bad.
    assert_eq!(
        begin_boot_trial(&mut state),
        Ok(BootTrialDecision::AutoRolledBack {
            failed: Slot::B,
            active: Slot::A,
        })
    );
    assert_eq!(state.booted_slot, Slot::A);
    assert_eq!(state.next_boot_slot, Slot::A);
    assert_eq!(state.slot_a_health, SlotHealth::Good);
    assert_eq!(state.slot_b_health, SlotHealth::Bad);
    assert_eq!(state.min_security_epoch, 1);
}

#[test]
fn refuses_confirmation_when_machine_degraded_or_service_unhealthy() {
    let mut state = sample_staged_b();
    let _ = begin_boot_trial(&mut state).unwrap();

    assert!(confirm_boot_trial(&mut state, evaluate_health(MachineState::Degraded, &[])).is_err());
    assert!(
        confirm_boot_trial(
            &mut state,
            evaluate_health(MachineState::Up, &[("felix-broker", "failed")])
        )
        .is_err()
    );
    assert_eq!(
        parse_init_state_health(br#"{"v":1,"machine":"up","services":{"network":"running"}}"#),
        HealthVerdict::Healthy
    );
    assert!(matches!(
        parse_init_state_health(br#"{"v":1,"machine":"degraded","services":{}}"#),
        HealthVerdict::Unhealthy(_)
    ));
    assert!(matches!(
        parse_init_state_health(
            br#"{"v":1,"machine":"up","services":{"felix-broker":"crash-looping"}}"#
        ),
        HealthVerdict::Unhealthy(_)
    ));
}

#[test]
fn atomic_disk_round_trip() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("nl-init-boot-slot-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("boot-trial.state");

    let state = sample_staged_b();
    write_state_file_atomic(&path, &state).unwrap();
    let loaded = read_state_file(&path).unwrap();
    assert_eq!(loaded, state);

    let _ = fs::remove_dir_all(&dir);
}
