//! Wasm app call engine: converts HTTP requests into structured Felix call
//! records with deterministic `Idempotency-Key` deduplication and W4 secret
//! scrubbing (docs/components/web-gateway.md, invariants W1, W4, W5; T129, T132).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use nl_web::headers;
use nl_web_routes::{CallRoute, MAX_TIMEOUT_S};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::http::{HttpRequest, HttpResponse};
use crate::session::Caller;

/// Headers forwarded by default into a call record (`web-gateway.md`).
/// Never includes `cookie`, `authorization`, or client IP addresses (W4).
const DEFAULT_CALL_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "content-type",
    "if-none-match",
    "if-match",
];

/// Headers strictly forbidden from ever appearing in a call record (W4).
const FORBIDDEN_CALL_HEADERS: &[&str] = &[
    "cookie",
    "authorization",
    "proxy-authorization",
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "host",
];

/// Structured call record written to a Wasm program's input stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallRecord {
    pub id: String,
    pub what: String,
    /// Deadline in Unix microseconds.
    pub by: u64,
    /// Verified principal (`p:...`) or `"anyone"`.
    pub as_principal: String,
    /// Subset of groups named by the address.
    pub as_groups: Vec<String>,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    /// Strictly filtered headers (never secrets or client IP).
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl CallRecord {
    /// Encodes the call head and body into the canonical JSON record written
    /// to the program's input stream.
    pub fn to_json(&self) -> Value {
        let hdrs: Vec<Value> = self.headers.iter().map(|(k, v)| json!([k, v])).collect();
        let mut web = serde_json::Map::new();
        web.insert("method".to_owned(), Value::String(self.method.clone()));
        web.insert("path".to_owned(), Value::String(self.path.clone()));
        if let Some(q) = &self.query {
            web.insert("query".to_owned(), Value::String(q.clone()));
        }
        web.insert("headers".to_owned(), Value::Array(hdrs));
        let body_b64 = base64::engine::general_purpose::STANDARD.encode(&self.body);
        json!({
            "call": 1,
            "id": self.id,
            "what": self.what,
            "by": self.by,
            "as": self.as_principal,
            "as_groups": self.as_groups,
            "web": Value::Object(web),
            "body_base64": body_b64,
        })
    }
}

/// Answer returned by a Wasm workload on its output stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallAnswer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Result of publishing a call to the log and waiting for its answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallOutcome {
    Answered(CallAnswer),
    Refused { code: String, detail: String },
    Expired,
    Unavailable,
}

/// Computes the deterministic call ID when an authenticated caller provides an
/// `Idempotency-Key` header:
/// `hex(SHA-256(len_be64(as) || as || len_be64(host) || host || len_be64(key) || key))`.
///
/// For `"anyone"`, `Idempotency-Key` is always ignored so a stranger cannot
/// request another caller's answer (`web-gateway.md`, T129).
pub fn derive_call_id(caller: &str, host: &str, idempotency_key: Option<&str>) -> String {
    if caller != "anyone"
        && let Some(key) = idempotency_key
            .map(str::trim)
            .filter(|k| !k.is_empty() && k.len() <= 256 && k.bytes().all(|b| b.is_ascii_graphic()))
    {
        let mut h = Sha256::new();
        for field in [caller.as_bytes(), host.as_bytes(), key.as_bytes()] {
            let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
            h.update(len.to_be_bytes());
            h.update(field);
        }
        return hex(&h.finalize());
    }
    let mut rnd = [0u8; 16];
    let _ = SystemRandom::new().fill(&mut rnd);
    hex(&rnd)
}

/// Builds a W4-scrubbed [`CallRecord`] from an incoming HTTP request.
pub fn build_call_record(
    host: &str,
    route: &CallRoute,
    caller: &Caller,
    req: &HttpRequest,
    now_micros: u64,
) -> CallRecord {
    let (path, query) = req.path_and_query();
    let id = derive_call_id(&caller.principal, host, req.header("idempotency-key"));
    let timeout_secs = u64::from(route.timeout_s.unwrap_or(MAX_TIMEOUT_S).min(MAX_TIMEOUT_S));
    let by = now_micros.saturating_add(timeout_secs.saturating_mul(1_000_000));

    let mut filtered_headers = Vec::new();
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if FORBIDDEN_CALL_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        let allowed = DEFAULT_CALL_HEADERS.contains(&lower.as_str())
            || route.headers.iter().any(|h| h == &lower);
        if allowed {
            filtered_headers.push((lower, value.clone()));
        }
    }

    CallRecord {
        id,
        what: route.what.clone(),
        by,
        as_principal: caller.principal.clone(),
        as_groups: caller.groups.clone(),
        method: req.method.clone(),
        path: path.to_owned(),
        query: query.map(str::to_owned),
        headers: filtered_headers,
        body: req.body.clone(),
    }
}

/// Converts a [`CallOutcome`] into the HTTP response sent back to the browser
/// per `docs/components/web-gateway.md`, stripping `set-cookie` and enforcing
/// all mandatory security headers (`ALWAYS` + `POLICY`).
pub fn outcome_to_response(call_id: &str, outcome: CallOutcome) -> HttpResponse {
    match outcome {
        CallOutcome::Answered(answer) => {
            let mut hdrs: Vec<(String, String)> = headers::ALWAYS
                .into_iter()
                .chain([headers::POLICY])
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            for (k, v) in answer.headers {
                let lower = k.to_ascii_lowercase();
                if lower == "set-cookie"
                    || lower == "content-security-policy"
                    || lower == "content-length"
                    || lower == "transfer-encoding"
                    || headers::ALWAYS.iter().any(|(a, _)| *a == lower)
                {
                    continue;
                }
                hdrs.push((lower, v));
            }
            HttpResponse {
                status: answer.status,
                headers: hdrs,
                body: answer.body,
            }
        }
        CallOutcome::Refused { code, detail } => {
            let status = if code == "not_allowed" { 403 } else { 409 };
            HttpResponse::json(status, &json!({ "code": code, "detail": detail }))
        }
        CallOutcome::Expired => HttpResponse::json(
            504,
            &json!({
                "id": call_id,
                "detail": "call expired before an answer arrived; it may still be carried out if taken up in time"
            }),
        ),
        CallOutcome::Unavailable => HttpResponse::json(
            503,
            &json!({
                "id": call_id,
                "detail": "call log unavailable"
            }),
        ),
    }
}

/// Abstraction over the Felix call log so the gateway can execute against a
/// real Felix cluster or a shared in-memory log for failover testing.
pub trait CallLog: Send + Sync {
    fn publish_and_wait(&self, target_program: &str, call: &CallRecord) -> CallOutcome;
}

/// Handler function registered in [`InMemoryCallLog`] for a target program.
pub type ProgramHandler = Arc<dyn Fn(&CallRecord) -> CallOutcome + Send + Sync>;

/// Shared, thread-safe, deduplicating in-memory call log simulating Felix +
/// felixd's `requests with answers` (W1, W5).
///
/// Multiple independent [`crate::Gateway`] instances can share one
/// `InMemoryCallLog`: if Gateway #1 publishes a call and dies before writing
/// the HTTP response, Gateway #2 sees the same `(program, call.id)` already
/// answered on the log and returns the first answer without re-executing the
/// program!
#[derive(Default)]
pub struct InMemoryCallLog {
    inner: Mutex<InMemoryState>,
}

#[derive(Default)]
struct InMemoryState {
    handlers: BTreeMap<String, ProgramHandler>,
    /// Recorded call log in publish order (for W4 secret-leak auditing).
    recorded: Vec<(String, CallRecord)>,
    /// Deduplicated answers keyed by `(program, call.id)`.
    answers: BTreeMap<(String, String), CallOutcome>,
    /// Execution counter per program (for verifying zero double execution).
    executions: BTreeMap<String, u64>,
}

impl InMemoryCallLog {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers a deterministic handler for `program`.
    pub fn register(
        &self,
        program: impl Into<String>,
        handler: impl Fn(&CallRecord) -> CallOutcome + Send + Sync + 'static,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.handlers.insert(program.into(), Arc::new(handler));
        }
    }

    /// Returns how many times `program` actually executed (excluding deduplicated hits).
    pub fn execution_count(&self, program: &str) -> u64 {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.executions.get(program).copied())
            .unwrap_or(0)
    }

    /// Returns every call record published to the log so tests can audit W4
    /// (zero cookies, bearer tokens, or client IPs on the log).
    pub fn recorded_calls(&self) -> Vec<(String, CallRecord)> {
        self.inner
            .lock()
            .map(|g| g.recorded.clone())
            .unwrap_or_default()
    }
}

impl CallLog for InMemoryCallLog {
    fn publish_and_wait(&self, target_program: &str, call: &CallRecord) -> CallOutcome {
        let key = (target_program.to_owned(), call.id.clone());
        let handler = {
            let guard = match self.inner.lock() {
                Ok(g) => g,
                Err(_) => return CallOutcome::Unavailable,
            };
            if let Some(existing) = guard.answers.get(&key) {
                return existing.clone();
            }
            guard.handlers.get(target_program).cloned()
        };
        let Some(handler) = handler else {
            return CallOutcome::Unavailable;
        };
        let outcome = handler(call);
        if let Ok(mut guard) = self.inner.lock() {
            // Double-check in case two gateways raced on the same idempotency key.
            if let Some(existing) = guard.answers.get(&key) {
                return existing.clone();
            }
            guard
                .recorded
                .push((target_program.to_owned(), call.clone()));
            let count = guard
                .executions
                .entry(target_program.to_owned())
                .or_insert(0);
            *count = count.saturating_add(1);
            guard.answers.insert(key, outcome.clone());
        }
        outcome
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idempotency_key_is_bound_to_caller_and_host_and_ignored_for_anyone() {
        let a1 = derive_call_id("p:okta|ana", "receipts.example.org", Some("req-42"));
        let a2 = derive_call_id("p:okta|ana", "receipts.example.org", Some("req-42"));
        let b1 = derive_call_id("p:okta|ben", "receipts.example.org", Some("req-42"));
        let h2 = derive_call_id("p:okta|ana", "other.example.org", Some("req-42"));
        assert_eq!(a1, a2);
        assert_ne!(a1, b1);
        assert_ne!(a1, h2);

        // Ignored for `anyone` -> fresh random ID each call.
        let anon1 = derive_call_id("anyone", "receipts.example.org", Some("req-42"));
        let anon2 = derive_call_id("anyone", "receipts.example.org", Some("req-42"));
        assert_ne!(anon1, anon2);
    }

    #[test]
    fn scrubs_secrets_from_call_records_and_drops_set_cookie_from_answers() {
        let route = CallRoute {
            path: "/api/".to_owned(),
            to: "desk".to_owned(),
            what: "receipts:desk/web@1".to_owned(),
            timeout_s: Some(15),
            headers: vec!["x-custom".to_owned()],
        };
        let caller = Caller {
            principal: "p:okta|ana".to_owned(),
            groups: vec!["accounting".to_owned()],
            via_cookie: true,
        };
        let req = HttpRequest {
            method: "POST".to_owned(),
            target: "/api/receipts?draft=1".to_owned(),
            version: "HTTP/1.1".to_owned(),
            headers: vec![
                ("host".to_owned(), "receipts.example.org".to_owned()),
                ("cookie".to_owned(), "__Host-nl=topsecret".to_owned()),
                ("authorization".to_owned(), "Bearer secret-jwt".to_owned()),
                ("x-forwarded-for".to_owned(), "203.0.113.5".to_owned()),
                ("content-type".to_owned(), "application/json".to_owned()),
                ("x-custom".to_owned(), "ok".to_owned()),
            ],
            body: br#"{"amount":10}"#.to_vec(),
        };
        let rec = build_call_record("receipts.example.org", &route, &caller, &req, 1_000_000);
        let json_str = rec.to_json().to_string();
        assert!(!json_str.contains("topsecret"));
        assert!(!json_str.contains("secret-jwt"));
        assert!(!json_str.contains("203.0.113.5"));
        assert_eq!(
            rec.headers,
            vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("x-custom".to_owned(), "ok".to_owned()),
            ]
        );

        let resp = outcome_to_response(
            &rec.id,
            CallOutcome::Answered(CallAnswer {
                status: 201,
                headers: vec![
                    ("set-cookie".to_owned(), "evil=1".to_owned()),
                    (
                        "strict-transport-security".to_owned(),
                        "max-age=0".to_owned(),
                    ),
                    ("x-app".to_owned(), "yes".to_owned()),
                ],
                body: b"created".to_vec(),
            }),
        );
        assert_eq!(resp.status, 201);
        assert_eq!(resp.header("set-cookie"), None);
        assert_eq!(
            resp.header("strict-transport-security"),
            Some("max-age=31536000")
        );
        assert_eq!(resp.header("x-app"), Some("yes"));
    }
}
