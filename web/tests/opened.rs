//! The open addresses from admission's decisions, as felixd writes them.
#![deny(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use nl_web::call::{BODY, Route};
use nl_web::opened::{Addresses, CLOSE, Change, Live, OPEN};
use serde_json::{Value, json};

fn decision(request: u64, outcome: &str, kind: &str, key: &str, body: Value) -> Vec<u8> {
    // felixd's Decision, its outcome flattened beside the rest.
    json!({"format": 1, "request": request, "id": "", "requester": "p:ana",
           "outcome": outcome, "type": kind, "key": key, "body": body})
    .to_string()
    .into_bytes()
}

fn shop() -> Value {
    json!({"app": "shop",
           "site": format!("sha256:{}", "b".repeat(64)),
           "calls": [{"path": "/api/", "to": "shop-desk", "what": "getfelix:shop/web@1"}],
           "live": [{"path": "/live/totals/", "program": "shop-desk", "view": "totals"}],
           "headers": ["x-shop-cart"],
           "who": "anyone",
           "limits": {"per_person_s": 20, "by_s": 10, "body_kib": 1024}})
}

#[test]
fn an_address_is_open_from_its_grant_until_its_close() {
    let mut addresses = Addresses::default();
    let opened = addresses.decided(&decision(4, "granted", OPEN, "shop.example", shop()));
    assert_eq!(opened, Some(Change::Opened("shop.example".into())));
    let shop = addresses.get("shop.example").unwrap();
    assert_eq!(shop.app, "shop");
    assert_eq!(
        shop.address.calls,
        [Route {
            path: "/api/".into(),
            to: "shop-desk".into(),
            what: "getfelix:shop/web@1".into()
        }]
    );
    assert_eq!(shop.address.headers, ["x-shop-cart"]);
    assert_eq!(
        (shop.address.per_s, shop.address.by_s, shop.address.body),
        (20, 10, 1 << 20)
    );
    assert_eq!(
        shop.live,
        [Live {
            path: "/live/totals/".into(),
            program: "shop-desk".into(),
            view: "totals".into()
        }]
    );
    assert_eq!(shop.site.as_deref().map(str::len), Some(71));
    assert_eq!(shop.request, 4);

    // A copy written again after a change of holder changes nothing.
    let closed = decision(9, "granted", CLOSE, "shop.example", json!({}));
    assert_eq!(
        addresses.decided(&closed),
        Some(Change::Closed("shop.example".into()))
    );
    let again = decision(4, "granted", OPEN, "shop.example", self::shop());
    assert_eq!(addresses.decided(&again), None);
    assert_eq!(addresses.hosts().count(), 0);
}

#[test]
fn only_granted_web_decisions_count() {
    let mut addresses = Addresses::default();
    let refused = decision(1, "rejected", OPEN, "shop.example", shop());
    let other = decision(
        2,
        "granted",
        "ninelives:vm/create@1",
        "shop.example",
        shop(),
    );
    for passed in [refused, other, b"not json".to_vec(), b"{}".to_vec()] {
        assert_eq!(addresses.decided(&passed), None);
    }
    // A later open replaces it whole, with the defaults for what it leaves out.
    let small = json!({"app": "shop", "calls": [{"path": "/", "to": "shop-desk", "what": "w"}],
                       "who": "anyone"});
    addresses.decided(&decision(3, "granted", OPEN, "shop.example", shop()));
    addresses.decided(&decision(5, "granted", OPEN, "shop.example", small));
    let shop = addresses.get("shop.example").unwrap();
    assert_eq!((shop.address.body, shop.address.by_s), (BODY, 30));
    assert!(shop.site.is_none() && shop.live.is_empty());
}

/// What the gateway can't read, or wouldn't have let open, is kept closed,
/// whatever wrote the record.
#[test]
fn a_body_that_does_not_read_keeps_the_address_closed() {
    let mut addresses = Addresses::default();
    addresses.decided(&decision(1, "granted", OPEN, "shop.example", shop()));
    let mut signed_in = shop();
    signed_in["who"] = json!({"groups": ["staff"]});
    let mut newer = shop();
    newer["pages"] = json!({"to": "cloud", "port": 80});
    let mut wide = shop();
    wide["limits"]["body_kib"] = json!(8192);
    let mut climbing = shop();
    climbing["calls"][0]["path"] = json!("/api/../");
    for (at, body) in [(2, signed_in), (3, newer), (4, wide), (5, climbing)] {
        let change = addresses.decided(&decision(at, "granted", OPEN, "shop.example", body));
        assert!(matches!(change, Some(Change::Unread { .. })), "{change:?}");
        assert!(addresses.get("shop.example").is_none());
    }
    let named = addresses.decided(&decision(6, "granted", OPEN, "10.0.0.1", self::shop()));
    assert!(matches!(named, Some(Change::Unread { .. })));
}
