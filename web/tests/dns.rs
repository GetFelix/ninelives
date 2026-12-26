//! DNS-01's records (web-gateway.md, "Certificates"): which observed records
//! the DNS provider's workload acts on, and what it sends Cloudflare.
#![deny(unsafe_code)]
#![allow(clippy::expect_used, clippy::indexing_slicing)]

use nl_web::certs::dns::{self, Asked, Refused, cloudflare};
use serde_json::{Value, json};

const VALUE: &str = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0";

fn open(host: &str) -> bool {
    host == "desk.nl.example"
}

#[test]
fn a_record_a_machine_asks_for_reads_back() {
    let asked = Asked {
        host: "desk.nl.example".into(),
        value: Some(VALUE.into()),
    };
    let (key, body) = dns::observed(&asked);
    assert_eq!(key, "dns/_acme-challenge.desk.nl.example");
    assert_eq!(dns::read(&key, &body, open), Ok(asked.clone()));
    // An empty body withdraws it.
    let gone = Asked {
        value: None,
        ..asked
    };
    let (key, body) = dns::observed(&gone);
    assert!(body.is_empty());
    assert_eq!(dns::read(&key, &body, open), Ok(gone));
}

/// Any machine may write observed records, so only a challenge record of an
/// open address, holding a challenge's value, is acted on.
#[test]
fn nothing_else_is_acted_on() {
    let value = VALUE.as_bytes();
    let cases: [(&str, &[u8], Refused); 8] = [
        ("dns/desk.nl.example", value, Refused::NotChallenge),
        (
            "web/_acme-challenge.desk.nl.example",
            value,
            Refused::NotChallenge,
        ),
        (
            "dns/_acme-challenge.other.nl.example",
            value,
            Refused::Closed,
        ),
        ("dns/_acme-challenge.Desk.nl.example", value, Refused::Name),
        ("dns/_acme-challenge.desk.nl.example.", value, Refused::Name),
        (
            "dns/_acme-challenge._acme-challenge.desk.nl.example",
            value,
            Refused::Name,
        ),
        (
            "dns/_acme-challenge.desk.nl.example",
            b"v=spf1 include:evil",
            Refused::Value,
        ),
        (
            "dns/_acme-challenge.desk.nl.example",
            &value[1..],
            Refused::Value,
        ),
    ];
    for (key, body, refused) in cases {
        assert_eq!(dns::read(key, body, open), Err(refused), "{key}");
    }
    let quoted = format!("\"{}\"", &VALUE[2..]);
    assert_eq!(
        dns::read(
            "dns/_acme-challenge.desk.nl.example",
            quoted.as_bytes(),
            open
        ),
        Err(Refused::Value)
    );
}

#[test]
fn the_value_is_the_answers_sha256() {
    // RFC 8555, 8.4: base64url(SHA-256(key authorization)), no padding.
    assert_eq!(dns::value("token.thumbprint").len(), 43);
    assert_ne!(dns::value("token.thumbprint"), dns::value("token.other"));
    assert_eq!(
        dns::name("desk.nl.example"),
        "_acme-challenge.desk.nl.example"
    );
}

#[test]
fn cloudflare_sets_a_txt_record_and_deletes_it_by_its_id() {
    let zone = "023e105f4ecef8ad9ca31a8372d0c353";
    assert!(cloudflare::is_zone(zone));
    assert!(!cloudflare::is_zone("../../user/tokens"));
    let asked = Asked {
        host: "desk.nl.example".into(),
        value: Some(VALUE.into()),
    };
    let call = cloudflare::create(zone, &asked).expect("a call");
    assert_eq!(call.method, "POST");
    assert_eq!(
        call.url,
        format!("{}/zones/{zone}/dns_records", cloudflare::API)
    );
    let body: Value = serde_json::from_str(call.body.as_deref().expect("a body")).expect("JSON");
    assert_eq!(
        body,
        json!({"type": "TXT", "name": "_acme-challenge.desk.nl.example",
               "content": format!("\"{VALUE}\""), "ttl": 60})
    );
    assert_eq!(
        cloudflare::create(
            zone,
            &Asked {
                value: None,
                ..asked
            }
        ),
        None
    );

    let made = json!({"success": true, "result": {"id": "372e67954025e0ba6aaa6d586b9e0b59"}});
    let id = cloudflare::created(200, made.to_string().as_bytes()).expect("an id");
    assert_eq!(id, "372e67954025e0ba6aaa6d586b9e0b59");
    let call = cloudflare::delete(zone, &id);
    assert_eq!(
        (call.method, call.url.as_str(), call.body),
        (
            "DELETE",
            &*format!("{}/zones/{zone}/dns_records/{id}", cloudflare::API),
            None
        )
    );
    assert!(cloudflare::deleted(200) && cloudflare::deleted(404));
    assert!(!cloudflare::deleted(403));

    // Its own words when it says no, and no id that would go into a path.
    let no =
        json!({"success": false, "errors": [{"code": 9109, "message": "Invalid\naccess token"}]});
    assert_eq!(
        cloudflare::created(403, no.to_string().as_bytes()),
        Err("Cloudflare answered 403: Invalid access token".into())
    );
    let odd = json!({"result": {"id": "../zones"}});
    assert!(cloudflare::created(200, odd.to_string().as_bytes()).is_err());
}
