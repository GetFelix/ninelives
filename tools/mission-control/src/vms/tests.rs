use super::*;

fn down() -> Vec<String> {
    vec!["worker-2".to_string()]
}

fn named(name: &str) -> Vm {
    let (placed, runs) = sample();
    let all = joined(Some(&placed), Some(&runs));
    all.into_iter().find(|v| v.name == name).unwrap()
}

/// A run that is wanted `on` at version 9, as its machine says it stands.
fn run(on: bool, state: &str) -> Run {
    let mut run = named("web").run.unwrap();
    run.at = 9;
    run.wants.as_mut().unwrap().on = on;
    let seen = run.seen.as_mut().unwrap().as_mut().unwrap();
    seen.state = state.to_string();
    seen.runs = (state == "running").then_some(9);
    run
}

#[test]
fn a_vm_stands_by_what_is_wanted_and_what_its_machine_says() {
    for (name, word, dot) in [
        ("batch", "stopped", "dim"),
        ("ci", "machine down", "bad"),
        ("db", "running", "ok"),
        ("files", "being made", "bad"),
        ("legacy", "not readable", "bad"),
        ("web", "running", "ok"),
    ] {
        let stand = named(name).stand(true, &down());
        assert_eq!((stand.word.as_str(), stand.dot), (word, dot), "{name}");
    }
    for (on, state, word) in [
        (true, "starting", "starting"),
        (true, "stopping", "stopping"),
        (true, "stopped", "waiting to start"),
        (true, "crashed", "crashed"),
        (true, "fenced", "fenced"),
        (true, "molten", "molten"),
        (false, "running", "stopping"),
        (false, "stopped", "stopped"),
        (false, "crashed", "stopped"),
    ] {
        assert_eq!(run(on, state).stand().word, word, "{on} {state}");
    }
    let mut unseen = run(true, "running");
    unseen.seen = None;
    assert_eq!(unseen.stand().word, "waiting to start");
}

#[test]
fn a_guest_that_is_held_still_or_went_off_by_itself_says_so() {
    let with = |change: &dyn Fn(&mut Seen)| {
        let mut run = run(true, "stopped");
        change(run.seen.as_mut().unwrap().as_mut().unwrap());
        run.stand()
    };
    let guest = with(&|s| s.by_guest = true);
    assert_eq!((guest.word.as_str(), guest.dot), ("stopped", "dim"));
    assert!(guest.means.contains("Its guest powered it off"));
    let full = with(&|s| s.paused = Some("disk-full".to_string()));
    assert_eq!((full.word.as_str(), full.rank), ("paused", 1));
    assert!(full.means.contains("disk is full"));
}

#[test]
fn a_vm_changed_after_it_started_says_so() {
    assert!(named("db").run.unwrap().changed());
    assert!(!named("web").run.unwrap().changed());
    assert!(!named("batch").run.unwrap().changed());
}

#[test]
fn what_was_not_read_is_not_made_up() {
    let (placed, runs) = sample();
    // Only where they are.
    let all = joined(Some(&placed), None);
    let web = all.iter().find(|v| v.name == "web").unwrap();
    assert_eq!(web.stand(false, &[]).word, "not known");
    assert_eq!(web.host(), Some("worker-3"));
    // Only how they run: the machine is the one that says so.
    let all = joined(None, Some(&runs));
    assert_eq!(all.len(), 4);
    let web = all.iter().find(|v| v.name == "web").unwrap();
    assert_eq!(web.host(), Some("worker-3"));
    assert_eq!(web.record(), None);
    assert!(joined(None, None).is_empty());
}

#[test]
fn what_was_left_out_is_said() {
    let (placed, runs) = sample();
    assert!(left_out(Some(&placed), Some(&runs)).is_empty());
    let part = Placed {
        from: Some(4_096),
        ..Placed::default()
    };
    let unnamed = Runs {
        unnamed: 2,
        ..Runs::default()
    };
    let said = left_out(Some(&part), Some(&unnamed));
    assert!(said[0].starts_with("Records before @4,096 were not read."));
    assert!(said[1].starts_with("2 virtual machines are left out"));
    assert!(!part.hollow() && !unnamed.hollow());
    let gap = Placed {
        from: Some(0),
        ..Placed::default()
    };
    assert!(!left_out(Some(&gap), None)[0].contains("@0"));
}

#[test]
fn it_has_no_name_of_the_whole_sample_and_its_disks_are_the_volumes() {
    let whole = crate::plugins::vms();
    let (placed, runs) = sample();
    let all = joined(Some(&placed), Some(&runs));
    for vm in &all {
        assert!(whole.iter().all(|w| w.id != vm.name), "{}", vm.name);
    }
    // Each VM that a volume of the same sample names is here.
    for volume in crate::volumes::kept::sample().volumes {
        let vm = volume.record.ok().and_then(|r| r.vm);
        assert!(vm.is_none_or(|vm| all.iter().any(|v| v.name == vm)));
    }
}
