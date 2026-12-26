use super::*;

fn down() -> Vec<String> {
    vec!["worker-2".to_string()]
}

fn named(name: &str) -> Volume {
    sample().into_iter().find(|v| v.name == name).unwrap()
}

#[test]
fn the_sample_has_a_volume_in_each_state_a_person_meets() {
    for (name, word) in [
        ("pgdata", "attached"),
        ("old-wiki", "free"),
        ("archive", "not placed"),
        ("scratch", "detaching"),
        ("ci-cache-disk1", "machine down"),
    ] {
        assert_eq!(named(name).state(&down()).word(), word, "{name}");
    }
}

#[test]
fn a_machine_that_is_down_goes_before_who_has_the_volume() {
    let v = named("ci-cache-disk1");
    assert_eq!(v.state(&[]), State::Attached("ci-cache".to_string()));
    let state = v.state(&down());
    assert_eq!(state, State::MachineDown("worker-2".to_string()));
    // Who has it is still said.
    assert_eq!(v.object(&down()).attached, [Ref::new(VM, "ci-cache")]);
    // One on no machine is not down with any.
    assert_eq!(named("archive").state(&down()), State::NotPlaced);
}

#[test]
fn a_delete_under_way_goes_before_the_rest() {
    let v = Volume {
        deleting: true,
        ..named("ci-cache-disk1")
    };
    assert_eq!(v.state(&down()).word(), "deleting");
}

#[test]
fn a_volume_that_was_detached_is_held_until_its_file_is_closed() {
    let open = named("scratch");
    assert_eq!(open.vm, None);
    assert_eq!(open.object(&[]).attached, [Ref::new(VM, "build-runner")]);
    let closed = Volume {
        open_in: None,
        ..open
    };
    assert_eq!(closed.state(&[]), State::Free("worker-1".to_string()));
    assert!(closed.object(&[]).attached.is_empty());
}

#[test]
fn every_state_is_told_in_one_sentence() {
    for v in sample() {
        let says = v.state(&down()).means();
        assert!(says.ends_with('.'), "{says}");
        assert_eq!(says.matches(". ").count(), 0, "{says}");
    }
}

#[test]
fn room_is_set_aside_for_the_volume_and_each_snapshot_in_full() {
    let v = named("pgdata");
    assert_eq!(v.set_aside(), Some(gib(600)));
    assert!(v.takes().unwrap() < v.length);
    let shown = v.object(&[]);
    assert_eq!(shown.field("size"), Some("200 GiB"));
    assert_eq!(shown.field("set_aside"), Some("600 GiB"));
    assert_eq!(shown.field("used"), Some("87 GiB"));
    // No machine keeps room for one that is on none.
    let shown = named("archive").object(&[]);
    assert_eq!(shown.field("size"), Some("250 GiB"));
    assert_eq!(shown.field("set_aside"), Some("nothing yet"));
    assert_eq!(shown.field("used"), Some("nothing yet"));
    assert_eq!(shown.field("machine"), Some("not placed"));
}

#[test]
fn a_figure_from_a_machine_that_is_down_is_an_old_one() {
    let shown = named("ci-cache-disk1").object(&down());
    assert_eq!(shown.field("used"), Some("3 GiB when last reported"));
}

#[test]
fn only_a_volume_made_with_a_vm_goes_with_it() {
    let with = named("win-test-disk1").object(&[]);
    assert_eq!(with.field("made_for"), Some("win-test"));
    assert!(with.notes.iter().any(|n| n.contains("deleting win-test")));
    let alone = named("build-cache").object(&[]);
    assert_eq!(alone.field("made_for"), Some("no VM"));
    assert!(alone.notes.is_empty());
}

#[test]
fn a_size_is_written_in_gib_or_mib() {
    assert_eq!(size(gib(200)), "200 GiB");
    assert_eq!(size(MIB.saturating_mul(610)), "610 MiB");
    assert_eq!(size(0), "0 MiB");
}
