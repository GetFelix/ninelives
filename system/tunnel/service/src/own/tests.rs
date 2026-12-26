#![allow(clippy::unwrap_used)]

use super::*;

#[tokio::test]
async fn an_address_others_can_reach() {
    let seed = |s: &str| s.parse::<Seed>().unwrap();
    // Not this machine's own loopback, nor over IPv6.
    for none in [&[][..], &[seed("127.0.0.1:5000")], &[seed("[::1]:5000")]] {
        assert!(address(none).await.is_err());
    }
    // This machine's own address, if it has one: then a broker there is
    // reached from it, also when an earlier one says nothing.
    let Ok(own) = address(&[seed("192.0.2.1:5000")]).await else {
        return;
    };
    let brokers = [seed("no.such.host.invalid:1"), seed(&format!("{own}:5000"))];
    assert_eq!(address(&brokers).await.unwrap(), own);
}
