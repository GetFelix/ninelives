use super::*;

fn run(events: &[Event]) -> State {
    events.iter().fold(State::Both, |s, e| s.after(*e))
}

#[test]
fn losing_the_peer_holds_until_the_record_drops_it() {
    use Event::*;
    assert_eq!(run(&[PeerFailed]).writes(), Writes::Wait);
    assert!(run(&[PeerFailed]).reads());
    // A peer that comes back before the drop changes nothing: only the
    // record's answer counts once the drop is asked.
    assert_eq!(run(&[PeerFailed, PeerBack]), State::Hold);
    assert_eq!(run(&[PeerFailed, Dropped]).writes(), Writes::Here);
}

#[test]
fn catching_up_then_adding_back() {
    use Event::*;
    let back = [PeerFailed, Dropped, PeerBack];
    assert_eq!(run(&back).writes(), Writes::HereAndCaughtUp);
    let adding = [PeerFailed, Dropped, PeerBack, NothingLeft];
    assert_eq!(run(&adding).writes(), Writes::Wait);
    assert_eq!(run(&[&adding[..], &[PeerFailed]].concat()), State::One);
    // Added means nothing until the add was asked.
    assert_eq!(run(&[&adding[..], &[Added]].concat()), State::Adding);
    let asked = [PeerFailed, Dropped, PeerBack, NothingLeft, AddAsked];
    assert_eq!(run(&asked).writes(), Writes::Wait);
    assert_eq!(run(&[&asked[..], &[Added]].concat()), State::Both);
    assert_eq!(run(&[&asked[..], &[AddRefused]].concat()), State::One);
    // After the ask the add may have been accepted: hold for the record.
    assert_eq!(run(&[&asked[..], &[PeerFailed]].concat()), State::Hold);
    assert_eq!(run(&[&back[..], &[PeerFailed]].concat()), State::One);
}

#[test]
fn replaced_or_a_failed_disk_is_over_for_good() {
    use Event::*;
    for path in [
        vec![Replaced],
        vec![PeerFailed, Replaced],
        vec![PeerFailed, Dropped, DiskFailed],
    ] {
        let s = run(&path);
        assert_eq!(s, State::Over);
        assert_eq!(s.writes(), Writes::Refused);
        assert!(!s.reads());
        assert_eq!(s.after(Added), State::Over);
        assert_eq!(s.after(PeerBack), State::Over);
    }
}
