use super::*;

#[test]
fn what_each_refusal_says() {
    assert_eq!(refusal(Why::Retired), Refusal::BadRequest);
    assert_eq!(refusal(Why::NoBrokers), Refusal::Retry(NONE_YET));
    for why in [
        assertion::Why::NotCurrent,
        assertion::Why::Kind,
        assertion::Why::Superseded,
    ] {
        assert_eq!(refusal(Why::Certificate(why)), Refusal::TokenRefused);
    }
}
