//! Multi-provider pricing, USD/micro-dollar budgets, provider validation,
//! fair round-robin queueing, backpressure, 429/529 hold-offs, retries, and
//! deterministic replay for `nl-models` (#552 Pieces 3, 5 & 6).
#![deny(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;

use nl_models::calendar::Zone;
use nl_models::ledger::{Cost, Ledger, No, Reported};
use nl_models::limits::{self, Cap, MICRO_DOLLARS_PER_USD};
use nl_models::pricing::{ModelPrice, PriceTable, Provider};
use nl_models::provider::{AskRequest, RefusalCode, encode_use_view, extract_usage, validate_ask};
use nl_models::queue::{Action, AttemptOutcome, Engine, MAX_IN_FLIGHT, MAX_WAITING, TargetConfig};
use serde_json::json;

const SEC: u64 = 1_000_000;
const HOUR: u64 = 3_600 * SEC;
const NOON: u64 = 1_798_200_000_000_000;

fn utc() -> Zone {
    Zone::read("UTC").expect("UTC")
}

fn targets() -> BTreeMap<String, TargetConfig> {
    BTreeMap::from([
        (
            "anthropic".to_owned(),
            TargetConfig {
                provider: Provider::Anthropic,
                address: "https://api.anthropic.com/v1/".to_owned(),
            },
        ),
        (
            "openai".to_owned(),
            TargetConfig {
                provider: Provider::OpenAi,
                address: "https://api.openai.com/v1/".to_owned(),
            },
        ),
        (
            "gemini".to_owned(),
            TargetConfig {
                provider: Provider::Gemini,
                address: "https://generativelanguage.googleapis.com/v1beta/".to_owned(),
            },
        ),
        (
            "local".to_owned(),
            TargetConfig {
                provider: Provider::LocalVm,
                address: "/app/llm/server".to_owned(),
            },
        ),
    ])
}

fn anthropic_ask(most_out: u64) -> AskRequest {
    AskRequest {
        to: "anthropic".to_owned(),
        path: "messages".to_owned(),
        most_out,
        request: json!({
            "model": "claude-sonnet-4-20250514",
            "max_tokens": most_out,
            "messages": [{"role": "user", "content": "classify receipt"}]
        }),
    }
}

fn openai_ask(most_out: u64) -> AskRequest {
    AskRequest {
        to: "openai".to_owned(),
        path: "chat/completions".to_owned(),
        most_out,
        request: json!({
            "model": "gpt-4o",
            "max_completion_tokens": most_out,
            "messages": [{"role": "user", "content": "summarize"}]
        }),
    }
}

fn gemini_ask(most_out: u64) -> AskRequest {
    AskRequest {
        to: "gemini".to_owned(),
        path: "models/gemini-2.5-flash:generateContent".to_owned(),
        most_out,
        request: json!({
            "contents": [{"parts": [{"text": "hello"}]}],
            "generationConfig": {"maxOutputTokens": most_out}
        }),
    }
}

fn local_ask(most_out: u64) -> AskRequest {
    AskRequest {
        to: "local".to_owned(),
        path: "v1/chat/completions".to_owned(),
        most_out,
        request: json!({
            "model": "llama-3.3-70b-q4",
            "max_tokens": most_out,
            "messages": [{"role": "user", "content": "private cluster query"}]
        }),
    }
}

#[test]
fn multi_provider_pricing_math_never_rounds_down() {
    let prices = PriceTable::builtin();
    assert_eq!(prices.effective_date.as_deref(), Some("2026-12-25"));

    // Anthropic Sonnet 4: $3/M in, $15/M out, $0.30/M cache read.
    let sonnet = prices
        .lookup_for(Provider::Anthropic, "claude-sonnet-4-20250514")
        .expect("sonnet");
    assert_eq!(sonnet.cost_micro_dollars(1_000_000, 0, 0), 3_000_000);
    assert_eq!(sonnet.cost_micro_dollars(0, 1_000_000, 0), 15_000_000);
    // 1 token at $0.30/M = 0.3 micro-dollars -> ceiling rounds UP to 1 micro-dollar (M2).
    assert_eq!(sonnet.cost_micro_dollars(0, 0, 1), 1);

    // OpenAI GPT-4o-mini: $0.15/M in, $0.60/M out.
    let mini = prices
        .lookup_for(Provider::OpenAi, "gpt-4o-mini")
        .expect("gpt-4o-mini");
    assert_eq!(mini.cost_micro_dollars(1, 0, 0), 1);
    assert_eq!(mini.cost_micro_dollars(10_000, 5_000, 0), 4_500);

    // Gemini 2.5 Flash: $0.15/M in, $0.60/M out.
    let flash = prices
        .lookup_for(Provider::Gemini, "gemini-2.5-flash")
        .expect("gemini-2.5-flash");
    assert_eq!(flash.cost_micro_dollars(2_000_000, 1_000_000, 0), 900_000);

    // Local cluster VM `nl-runner`: $0 external USD cost for any local model name.
    let local = prices
        .lookup_for(Provider::LocalVm, "llama-3.3-70b-q4")
        .expect("local fallback");
    assert_eq!(local.cost_micro_dollars(500_000, 100_000, 0), 0);

    // Parsing custom price table setting.
    let custom = PriceTable::parse(
        "date 2027-01-02; anthropic claude-custom 4.50/22.50/0.45; nl-runner mistral 0/0",
    )
    .expect("parse");
    assert_eq!(custom.effective_date.as_deref(), Some("2027-01-02"));
    let p = custom
        .lookup_for(Provider::Anthropic, "claude-custom")
        .expect("custom");
    assert_eq!(
        *p,
        ModelPrice::new(Provider::Anthropic, "claude-custom", 4_500_000, 22_500_000)
            .with_cache_read(450_000)
    );
}

#[test]
fn provider_validation_enforces_allowlists_limits_and_unbounded_content() {
    let prices = PriceTable::builtin();

    // All 4 providers pass valid requests.
    for (prov, ask) in [
        (Provider::Anthropic, anthropic_ask(512)),
        (Provider::OpenAi, openai_ask(512)),
        (Provider::Gemini, gemini_ask(512)),
        (Provider::LocalVm, local_ask(512)),
    ] {
        let v = validate_ask(prov, &ask, &prices, true).expect("valid");
        assert!(v.cost.tokens > 512);
        assert!(v.cost.micro_dollars.is_some());
    }

    // Mismatched output limit -> limit_missing.
    let mut bad_limit = anthropic_ask(512);
    bad_limit.most_out = 256;
    assert_eq!(
        validate_ask(Provider::Anthropic, &bad_limit, &prices, false)
            .expect_err("mismatch")
            .0,
        RefusalCode::LimitMissing
    );

    // Image block -> cost_unknown.
    let mut with_image = anthropic_ask(256);
    with_image.request["messages"] = json!([{
        "role": "user",
        "content": [{"type": "image", "source": {"type": "base64", "data": "abc"}}]
    }]);
    assert_eq!(
        validate_ask(Provider::Anthropic, &with_image, &prices, false)
            .expect_err("image")
            .0,
        RefusalCode::CostUnknown
    );

    // Provider-run tool (web_search / googleSearch) -> cost_unknown.
    let mut web_tool = openai_ask(256);
    web_tool.request["tools"] = json!([{"type": "web_search"}]);
    assert_eq!(
        validate_ask(Provider::OpenAi, &web_tool, &prices, false)
            .expect_err("web_search")
            .0,
        RefusalCode::CostUnknown
    );
    let mut gemini_search = gemini_ask(256);
    gemini_search.request["tools"] = json!([{"googleSearch": {}}]);
    assert_eq!(
        validate_ask(Provider::Gemini, &gemini_search, &prices, false)
            .expect_err("googleSearch")
            .0,
        RefusalCode::CostUnknown
    );

    // n > 1 -> cost_unknown.
    let mut multi = openai_ask(256);
    multi.request["n"] = json!(2);
    assert_eq!(
        validate_ask(Provider::OpenAi, &multi, &prices, false)
            .expect_err("n>1")
            .0,
        RefusalCode::CostUnknown
    );

    // Unknown field (e.g. previous_response_id or store) -> cost_unknown.
    let mut stored = openai_ask(256);
    stored.request["previous_response_id"] = json!("resp_123");
    assert_eq!(
        validate_ask(Provider::OpenAi, &stored, &prices, false)
            .expect_err("previous_response_id")
            .0,
        RefusalCode::CostUnknown
    );

    // Unpriced model allowed under token-only limits, refused under money limits.
    let mut unknown_model = openai_ask(256);
    unknown_model.request["model"] = json!("gpt-future-unpriced");
    assert!(validate_ask(Provider::OpenAi, &unknown_model, &prices, false).is_ok());
    assert_eq!(
        validate_ask(Provider::OpenAi, &unknown_model, &prices, true)
            .expect_err("unpriced")
            .0,
        RefusalCode::CostUnknown
    );
}

#[test]
fn usage_extraction_works_across_all_four_providers() {
    let ant = extract_usage(
        Provider::Anthropic,
        &json!({"usage": {"input_tokens": 120, "cache_creation_input_tokens": 30, "cache_read_input_tokens": 50, "output_tokens": 80}}),
    )
    .expect("anthropic");
    assert_eq!(ant.tokens_in, 150);
    assert_eq!(ant.cache_read_tokens, 50);
    assert_eq!(ant.tokens_out, 80);

    let oai = extract_usage(
        Provider::OpenAi,
        &json!({"usage": {"prompt_tokens": 200, "completion_tokens": 40, "prompt_tokens_details": {"cached_tokens": 60}}}),
    )
    .expect("openai");
    assert_eq!(oai.tokens_in, 140);
    assert_eq!(oai.cache_read_tokens, 60);
    assert_eq!(oai.tokens_out, 40);

    let gem = extract_usage(
        Provider::Gemini,
        &json!({"usageMetadata": {"promptTokenCount": 300, "candidatesTokenCount": 90, "thoughtsTokenCount": 10, "cachedContentTokenCount": 100}}),
    )
    .expect("gemini");
    assert_eq!(gem.tokens_in, 200);
    assert_eq!(gem.cache_read_tokens, 100);
    assert_eq!(gem.tokens_out, 100);

    let loc = extract_usage(
        Provider::LocalVm,
        &json!({"usage": {"prompt_tokens": 50, "completion_tokens": 25}}),
    )
    .expect("local");
    assert_eq!(loc, Reported::new(50, 25));
}

#[test]
fn per_program_isolation_and_combined_token_and_usd_budgets() {
    let limits =
        limits::read("200000 tokens a day; $0.10 a day; desk $0.03 a day; mail 50000 tokens a day")
            .expect("limits");
    let mut ledger = Ledger::new();

    // `desk` spends $0.025 (25_000 micro-dollars), leaving $0.005 for `desk`.
    assert_eq!(
        ledger.take_cost(
            &limits,
            utc(),
            "c1",
            "desk",
            Cost::priced(5_000, 25_000),
            NOON
        ),
        Ok(())
    );
    assert!(ledger.settle_cost("c1", Some(Reported::new(1_000, 500)), Some(25_000)));

    // `desk` trying to spend another $0.010 is blocked by desk's own $0.03 limit.
    let err = ledger
        .take_cost(
            &limits,
            utc(),
            "c2",
            "desk",
            Cost::priced(2_000, 10_000),
            NOON,
        )
        .expect_err("over desk budget");
    assert!(matches!(err, No::Over { ref limit, .. } if limit.asker.as_deref() == Some("desk")));

    // `mail` is isolated from `desk`'s limit and can still spend up to the cluster $0.10 cap!
    assert_eq!(
        ledger.take_cost(
            &limits,
            utc(),
            "c3",
            "mail",
            Cost::priced(10_000, 50_000),
            NOON
        ),
        Ok(())
    );
    assert!(ledger.settle_cost("c3", Some(Reported::new(4_000, 2_000)), Some(40_000)));

    // Unpriced call refused when a money limit applies.
    assert!(matches!(
        ledger.take_cost(&limits, utc(), "c4", "mail", Cost::tokens_only(1_000), NOON),
        Err(No::CostUnknown { .. })
    ));

    // Check view encoding includes USD cost.
    let (_, asker, u) = ledger
        .uses()
        .find(|(_, a, _)| *a == "mail")
        .expect("mail usage");
    let view = encode_use_view(utc().day(NOON), asker, u, Some("2026-12-25"));
    assert_eq!(view["cost_micro_dollars"], 40_000);
    assert_eq!(view["cost_usd"], "0.04");
}

#[test]
fn engine_enforces_in_flight_cap_round_robin_fairness_holds_and_retries() {
    let limits = limits::read("10000000 tokens a day; $50 a day").expect("limits");
    let prices = PriceTable::builtin();
    let mut engine = Engine::new(targets());

    // Fill all 16 in-flight slots on `anthropic` from asker `alpha`.
    let mut first_attempt_ids = Vec::new();
    for i in 0..MAX_IN_FLIGHT {
        let actions = engine.submit(
            &limits,
            utc(),
            &prices,
            &format!("init-{i}"),
            "alpha",
            anthropic_ask(256),
            NOON + 60 * SEC,
            NOON,
        );
        let dispatched = actions.iter().find_map(|a| match a {
            Action::Dispatch { attempt_id, .. } => Some(attempt_id.clone()),
            _ => None,
        });
        first_attempt_ids.push(dispatched.expect("dispatched"));
    }
    assert_eq!(engine.in_flight_for("anthropic"), MAX_IN_FLIGHT);

    // Queue 2 calls from `alpha`, 2 from `beta`, 1 from `gamma` -> must drain in
    // fair round-robin order: alpha, beta, gamma, alpha, beta!
    for (id, asker) in [
        ("q-a1", "alpha"),
        ("q-a2", "alpha"),
        ("q-b1", "beta"),
        ("q-b2", "beta"),
        ("q-g1", "gamma"),
    ] {
        let actions = engine.submit(
            &limits,
            utc(),
            &prices,
            id,
            asker,
            anthropic_ask(256),
            NOON + 60 * SEC,
            NOON,
        );
        assert!(
            actions
                .iter()
                .all(|a| !matches!(a, Action::Dispatch { .. })),
            "must queue when 16 in flight"
        );
    }
    assert_eq!(engine.waiting_len(), 5);

    // Snapshot & restore engine before draining to verify deterministic replay.
    engine = Engine::restore(&engine.state(), targets()).expect("restore engine");

    let mut drained_order = Vec::new();
    for attempt_id in first_attempt_ids.iter().take(5) {
        let actions = engine.on_outcome(
            &limits,
            utc(),
            &prices,
            attempt_id,
            AttemptOutcome::Response {
                status: 200,
                body: json!({"usage": {"input_tokens": 20, "output_tokens": 10}}),
                retry_after_micros: None,
            },
            NOON + SEC,
        );
        for action in actions {
            if let Action::Dispatch { call_id, .. } = action {
                drained_order.push(call_id);
            }
        }
    }
    assert_eq!(drained_order, ["q-a1", "q-b1", "q-g1", "q-a2", "q-b2"]);

    // Test 429 hold-off and alarm release on `openai`.
    let actions = engine.submit(
        &limits,
        utc(),
        &prices,
        "rate-1",
        "desk",
        openai_ask(128),
        NOON + 60 * SEC,
        NOON + 2 * SEC,
    );
    let aid = actions
        .iter()
        .find_map(|a| match a {
            Action::Dispatch { attempt_id, .. } => Some(attempt_id.clone()),
            _ => None,
        })
        .expect("openai dispatched");

    let actions = engine.on_outcome(
        &limits,
        utc(),
        &prices,
        &aid,
        AttemptOutcome::Response {
            status: 429,
            body: json!({"error": "rate limited"}),
            retry_after_micros: Some(10 * SEC),
        },
        NOON + 3 * SEC,
    );
    assert_eq!(
        engine.hold_until("openai", NOON + 3 * SEC),
        Some(NOON + 13 * SEC)
    );
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::SetAlarm { at_micros } if *at_micros == NOON + 13 * SEC))
    );

    // Alarm fires at hold expiry -> dispatches attempt #2 of `rate-1`.
    let actions = engine.on_alarm(&limits, utc(), NOON + 13 * SEC);
    let aid2 = actions
        .iter()
        .find_map(|a| match a {
            Action::Dispatch {
                call_id,
                attempt,
                attempt_id,
                ..
            } if call_id == "rate-1" && *attempt == 2 => Some(attempt_id.clone()),
            _ => None,
        })
        .expect("retried after 429 hold");

    // Two consecutive AnswerLost outcomes: attempt #2 retries as #3; attempt #3 gives `unknown`.
    let actions = engine.on_outcome(
        &limits,
        utc(),
        &prices,
        &aid2,
        AttemptOutcome::AnswerLost {
            detail: "socket dropped".into(),
        },
        NOON + 14 * SEC,
    );
    let aid3 = actions
        .iter()
        .find_map(|a| match a {
            Action::Dispatch {
                attempt,
                attempt_id,
                ..
            } if *attempt == 3 => Some(attempt_id.clone()),
            _ => None,
        })
        .expect("third attempt");

    let actions = engine.on_outcome(
        &limits,
        utc(),
        &prices,
        &aid3,
        AttemptOutcome::AnswerLost {
            detail: "socket dropped again".into(),
        },
        NOON + 15 * SEC,
    );
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Reply { call_id, body, .. }
            if call_id == "rate-1" && body["outcome"] == "unknown"
    )));
}

#[test]
fn queue_backpressure_rejects_beyond_256_and_expires_on_deadline() {
    let limits = limits::read("100000000 tokens a day").expect("limits");
    let prices = PriceTable::builtin();
    let mut engine = Engine::new(targets());

    // Occupy all 16 slots on `local` (`nl-runner` cluster VM).
    for i in 0..MAX_IN_FLIGHT {
        let actions = engine.submit(
            &limits,
            utc(),
            &prices,
            &format!("fly-{i}"),
            "desk",
            local_ask(64),
            NOON + 100 * SEC,
            NOON,
        );
        assert!(actions.iter().any(|a| matches!(a, Action::Dispatch { .. })));
    }

    // Fill all 256 waiting slots.
    for i in 0..MAX_WAITING {
        let actions = engine.submit(
            &limits,
            utc(),
            &prices,
            &format!("wait-{i}"),
            "desk",
            local_ask(64),
            NOON + 10 * SEC,
            NOON,
        );
        assert!(actions.iter().all(|a| !matches!(a, Action::Reply { .. })));
    }

    // The 257th waiting call is refused immediately.
    let overflow = engine.submit(
        &limits,
        utc(),
        &prices,
        "wait-overflow",
        "desk",
        local_ask(64),
        NOON + 10 * SEC,
        NOON,
    );
    assert!(overflow.iter().any(|a| matches!(
        a,
        Action::Reply { call_id, body, .. }
            if call_id == "wait-overflow" && body["outcome"] == "refused"
    )));

    // Advancing clock past deadline expires all 256 queued calls cleanly.
    let expired = engine.on_alarm(&limits, utc(), NOON + 10 * SEC);
    let expired_count = expired
        .iter()
        .filter(|a| matches!(a, Action::Reply { body, .. } if body["outcome"] == "expired"))
        .count();
    assert_eq!(expired_count, MAX_WAITING);
    assert_eq!(engine.waiting_len(), 0);
}

#[test]
fn property_test_combined_token_and_usd_limits_never_exceeded_across_restarts() {
    let all = limits::read(
        "10000 tokens a day; $0.05 a day; $0.20 a week; a $0.02 a day; b 4000 tokens a day",
    )
    .expect("limits");
    let zone = Zone::read("-05:00").expect("zone");

    for seed in 1..=10u64 {
        let mut s = seed;
        let mut any = move |below: u64| {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) % below
        };
        let mut ledger = Ledger::new();
        let mut open: Vec<(String, u64, u64)> = Vec::new();
        let mut now = NOON;
        for step in 0..800u64 {
            now += any(2 * HOUR);
            if open.is_empty() || any(3) > 0 {
                let asker = ["a", "b", "c"][usize::try_from(any(3)).expect("idx")];
                let tokens = 100 + any(2_000);
                let micros = 100 + any(10_000);
                let id = format!("s{step}");
                if ledger
                    .take_cost(&all, zone, &id, asker, Cost::priced(tokens, micros), now)
                    .is_ok()
                {
                    open.push((id, tokens, micros));
                }
            } else {
                let idx = usize::try_from(any(open.len() as u64)).expect("idx");
                let (id, max_tok, max_usd) = open.swap_remove(idx);
                match any(4) {
                    0 => assert!(ledger.lost(&id)),
                    1 => assert!(ledger.never_sent(&id)),
                    _ => {
                        let used_tok = any(max_tok + 1);
                        let used_usd = any(max_usd + 1);
                        assert!(ledger.settle_cost(
                            &id,
                            Some(Reported::new(used_tok, 0)),
                            Some(used_usd)
                        ));
                    }
                }
            }
            // Snapshot & restore after every step.
            ledger = Ledger::restore(&ledger.state()).expect("restore");
            for limit in &all {
                let (spent, held, _) = ledger.stands(limit, zone, now);
                let cap = match limit.cap {
                    Cap::Tokens(n) | Cap::MicroDollars(n) => n,
                };
                assert!(
                    spent + held <= cap,
                    "M1 violated for {limit}: spent={spent} held={held} cap={cap}"
                );
            }
        }
    }
    assert_eq!(MICRO_DOLLARS_PER_USD, 1_000_000);
}
