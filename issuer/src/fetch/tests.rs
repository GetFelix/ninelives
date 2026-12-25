use super::*;

#[test]
fn every_fetch_is_refused_as_retired() {
    let (message, note) = fetch();
    assert!(matches!(message, Message::Refused(Refusal::BadRequest)));
    assert_eq!(note, Note::Refused(Why::Retired));
}
