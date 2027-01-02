//! Provider request validation, allowlists, usage extraction, and record
//! encoding for `getfelix:models/ask@1` (models-and-people.md, #552).
//!
//! What `models` cannot bound before sending is refused as `cost_unknown`:
//! images or files, provider-run tools (such as web search), more than one
//! completion per request (`n > 1`), server-side stored conversations, and
//! any field not on the provider's allowlist.

use serde_json::{Map, Value, json};

use crate::calendar::shown;
use crate::ledger::{Cost, Reported, Use, most_in};
use crate::limits::format_usd;
use crate::pricing::{ModelPrice, PriceTable, Provider};

/// Call `what` identifier for model requests.
pub const ASK_WHAT: &str = "getfelix:models/ask@1";

/// Output stream name for per-day, per-asker budget usage views.
pub const USE_VIEW: &str = "use";

/// Decoded body of a `getfelix:models/ask@1` call.
#[derive(Debug, Clone, PartialEq)]
pub struct AskRequest {
    /// Target provider name bound in `models` (e.g. `"main"` or `"local"`).
    pub to: String,
    /// Path appended to the provider base URL (e.g. `"messages"` or `"chat/completions"`).
    pub path: String,
    /// Upper bound on output tokens, checked against the provider's own limit field.
    pub most_out: u64,
    /// The provider's own JSON request payload.
    pub request: Value,
}

impl AskRequest {
    /// Decodes a `getfelix:models/ask@1` JSON body.
    pub fn decode(value: &Value) -> Result<AskRequest, (RefusalCode, String)> {
        let Some(obj) = value.as_object() else {
            return Err((
                RefusalCode::CostUnknown,
                "request body must be a JSON object".into(),
            ));
        };
        let to = obj
            .get("to")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                (
                    RefusalCode::NoSuchModel,
                    "missing target name \"to\"".into(),
                )
            })?
            .to_owned();
        let path = obj
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| (RefusalCode::CostUnknown, "missing provider \"path\"".into()))?
            .to_owned();
        let most_out = obj
            .get("most_out")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
            .ok_or_else(|| {
                (
                    RefusalCode::LimitMissing,
                    "missing positive \"most_out\" output token ceiling".into(),
                )
            })?;
        let request = obj
            .get("request")
            .cloned()
            .filter(Value::is_object)
            .ok_or_else(|| {
                (
                    RefusalCode::CostUnknown,
                    "missing \"request\" JSON object".into(),
                )
            })?;
        Ok(AskRequest {
            to,
            path,
            most_out,
            request,
        })
    }

    /// Encodes back to the canonical `getfelix:models/ask@1` JSON body.
    pub fn encode(&self) -> Value {
        json!({
            "to": self.to,
            "path": self.path,
            "most_out": self.most_out,
            "request": self.request,
        })
    }
}

/// Refusal codes defined by `docs/components/models-and-people.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalCode {
    OverBudget,
    TooLarge,
    NoSuchModel,
    LimitMissing,
    CostUnknown,
}

impl RefusalCode {
    pub fn as_str(self) -> &'static str {
        match self {
            RefusalCode::OverBudget => "over_budget",
            RefusalCode::TooLarge => "too_large",
            RefusalCode::NoSuchModel => "no_such_model",
            RefusalCode::LimitMissing => "limit_missing",
            RefusalCode::CostUnknown => "cost_unknown",
        }
    }
}

/// A validated model request with its exact upper-bound reservation cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCall {
    pub provider: Provider,
    pub model: String,
    pub max_tokens_in: u64,
    pub max_tokens_out: u64,
    pub cost: Cost,
}

/// Provider-specific allowlisted top-level fields.
const ANTHROPIC_FIELDS: &[&str] = &[
    "model",
    "max_tokens",
    "messages",
    "system",
    "temperature",
    "top_p",
    "top_k",
    "stop_sequences",
    "tools",
    "tool_choice",
    "metadata",
];

const OPENAI_FIELDS: &[&str] = &[
    "model",
    "messages",
    "input",
    "instructions",
    "max_tokens",
    "max_completion_tokens",
    "max_output_tokens",
    "temperature",
    "top_p",
    "stop",
    "n",
    "seed",
    "tools",
    "tool_choice",
    "response_format",
    "presence_penalty",
    "frequency_penalty",
    "user",
];

const GEMINI_FIELDS: &[&str] = &[
    "model",
    "contents",
    "systemInstruction",
    "system_instruction",
    "generationConfig",
    "generation_config",
    "safetySettings",
    "safety_settings",
    "tools",
    "toolConfig",
    "tool_config",
];

const LOCAL_VM_FIELDS: &[&str] = &[
    "model",
    "messages",
    "prompt",
    "max_tokens",
    "max_completion_tokens",
    "temperature",
    "top_p",
    "top_k",
    "stop",
    "n",
    "seed",
    "response_format",
    "tools",
    "tool_choice",
];

/// Validates `ask` for `provider`, enforcing field allowlists, rejecting
/// unbounded media/files/server-tools/multi-choice/stored-state, verifying the
/// output token ceiling equals `ask.most_out`, and computing upper-bound cost.
pub fn validate_ask(
    provider: Provider,
    ask: &AskRequest,
    prices: &PriceTable,
    requires_money: bool,
) -> Result<ValidatedCall, (RefusalCode, String)> {
    let Some(obj) = ask.request.as_object() else {
        return Err((
            RefusalCode::CostUnknown,
            "provider request must be a JSON object".into(),
        ));
    };

    // Streaming is not supported (an answer is one record).
    if obj.get("stream").and_then(Value::as_bool) == Some(true) {
        return Err((
            RefusalCode::CostUnknown,
            "streaming responses are not supported".into(),
        ));
    }

    let allowed = match provider {
        Provider::Anthropic => ANTHROPIC_FIELDS,
        Provider::OpenAi => OPENAI_FIELDS,
        Provider::Gemini => GEMINI_FIELDS,
        Provider::LocalVm => LOCAL_VM_FIELDS,
    };
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err((
                RefusalCode::CostUnknown,
                format!(
                    "field {key:?} is not on the {} allowlist",
                    provider.as_str()
                ),
            ));
        }
    }

    // Reject multi-answer generation (`n > 1` or `candidateCount > 1`).
    if let Some(n) = obj.get("n").and_then(Value::as_u64)
        && n != 1
    {
        return Err((
            RefusalCode::CostUnknown,
            format!("multiple answers (n={n}) are not allowed"),
        ));
    }
    if let Some(gen_cfg) = obj
        .get("generationConfig")
        .or_else(|| obj.get("generation_config"))
        .and_then(Value::as_object)
        && let Some(c) = gen_cfg
            .get("candidateCount")
            .or_else(|| gen_cfg.get("candidate_count"))
            .and_then(Value::as_u64)
        && c != 1
    {
        return Err((
            RefusalCode::CostUnknown,
            format!("multiple candidates (candidateCount={c}) are not allowed"),
        ));
    }

    // Reject media/files and provider-executed tools recursively.
    check_bounded_content(obj, provider)?;

    // Check that the provider's output token limit matches `most_out`.
    let provider_limit = extract_output_limit(provider, obj).ok_or_else(|| {
        (
            RefusalCode::LimitMissing,
            format!(
                "provider request for {} is missing its output token limit field",
                provider.as_str()
            ),
        )
    })?;
    if provider_limit != ask.most_out {
        return Err((
            RefusalCode::LimitMissing,
            format!(
                "provider limit ({provider_limit}) does not match most_out ({})",
                ask.most_out
            ),
        ));
    }

    // Extract model name (from request JSON or Gemini path).
    let model = extract_model(provider, obj, &ask.path).ok_or_else(|| {
        (
            RefusalCode::NoSuchModel,
            "request does not name a model".into(),
        )
    })?;

    // Compute exact serialized byte length of the provider request JSON.
    let raw_bytes = serde_json::to_vec(&ask.request)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    let max_tokens_in = most_in(raw_bytes);
    let max_tokens_out = ask.most_out;
    let max_tokens = max_tokens_in.saturating_add(max_tokens_out);

    let price = prices.lookup_for(provider, &model);
    let cost = match price {
        Some(p) => Cost::priced(
            max_tokens,
            p.most_micro_dollars(max_tokens_in, max_tokens_out),
        ),
        None if requires_money => {
            return Err((
                RefusalCode::CostUnknown,
                format!(
                    "model {model:?} has no price in the price table; a money limit cannot bound it"
                ),
            ));
        }
        None => Cost::tokens_only(max_tokens),
    };

    Ok(ValidatedCall {
        provider,
        model,
        max_tokens_in,
        max_tokens_out,
        cost,
    })
}

fn extract_output_limit(provider: Provider, obj: &Map<String, Value>) -> Option<u64> {
    match provider {
        Provider::Anthropic => obj.get("max_tokens").and_then(Value::as_u64),
        Provider::OpenAi => obj
            .get("max_completion_tokens")
            .or_else(|| obj.get("max_tokens"))
            .or_else(|| obj.get("max_output_tokens"))
            .and_then(Value::as_u64),
        Provider::Gemini => obj
            .get("generationConfig")
            .or_else(|| obj.get("generation_config"))
            .and_then(Value::as_object)
            .and_then(|cfg| {
                cfg.get("maxOutputTokens")
                    .or_else(|| cfg.get("max_output_tokens"))
            })
            .and_then(Value::as_u64),
        Provider::LocalVm => obj
            .get("max_tokens")
            .or_else(|| obj.get("max_completion_tokens"))
            .and_then(Value::as_u64),
    }
}

fn extract_model(provider: Provider, obj: &Map<String, Value>, path: &str) -> Option<String> {
    if let Some(m) = obj
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(m.to_owned());
    }
    if provider == Provider::Gemini {
        // Path form: `models/gemini-2.5-flash:generateContent`
        let rest = path.strip_prefix("models/").unwrap_or(path);
        let model = rest.split(':').next().filter(|s| !s.is_empty())?;
        return Some(model.to_owned());
    }
    None
}

/// Checks messages/contents/tools for unbounded items: images, files,
/// documents, and provider-executed tools (web_search, google_search,
/// code_execution, file_search).
fn check_bounded_content(
    obj: &Map<String, Value>,
    provider: Provider,
) -> Result<(), (RefusalCode, String)> {
    // Check tools for provider-executed tools.
    if let Some(tools) = obj.get("tools").and_then(Value::as_array) {
        for tool in tools {
            if let Some(t_obj) = tool.as_object() {
                if let Some(ty) = t_obj.get("type").and_then(Value::as_str)
                    && matches!(
                        ty,
                        "web_search"
                            | "web_search_preview"
                            | "web_search_20250305"
                            | "file_search"
                            | "code_interpreter"
                            | "computer_use"
                    )
                {
                    return Err((
                        RefusalCode::CostUnknown,
                        format!("provider-executed tool {ty:?} has unbounded cost"),
                    ));
                }
                if provider == Provider::Gemini {
                    for forbidden in [
                        "googleSearch",
                        "google_search",
                        "googleSearchRetrieval",
                        "codeExecution",
                        "code_execution",
                    ] {
                        if t_obj.contains_key(forbidden) {
                            return Err((
                                RefusalCode::CostUnknown,
                                format!("provider-executed tool {forbidden:?} has unbounded cost"),
                            ));
                        }
                    }
                }
            }
        }
    }

    // Recursively inspect messages/contents/input for image/file/document blocks.
    for field in ["messages", "contents", "input"] {
        if let Some(val) = obj.get(field) {
            scan_for_media(val, 0)?;
        }
    }
    Ok(())
}

const MAX_SCAN_DEPTH: usize = 32;

fn scan_for_media(value: &Value, depth: usize) -> Result<(), (RefusalCode, String)> {
    if depth > MAX_SCAN_DEPTH {
        return Err((
            RefusalCode::CostUnknown,
            "request nesting exceeds maximum inspectable depth".into(),
        ));
    }
    match value {
        Value::Array(items) => {
            for item in items {
                scan_for_media(item, depth.saturating_add(1))?;
            }
        }
        Value::Object(map) => {
            if let Some(ty) = map.get("type").and_then(Value::as_str)
                && matches!(
                    ty,
                    "image"
                        | "image_url"
                        | "input_image"
                        | "document"
                        | "file"
                        | "input_file"
                        | "audio"
                        | "input_audio"
                )
            {
                return Err((
                    RefusalCode::CostUnknown,
                    format!("media or file content block ({ty:?}) has unbounded token cost"),
                ));
            }
            for key in ["inlineData", "inline_data", "fileData", "file_data"] {
                if map.contains_key(key) {
                    return Err((
                        RefusalCode::CostUnknown,
                        format!("binary attachment ({key:?}) has unbounded token cost"),
                    ));
                }
            }
            for v in map.values() {
                scan_for_media(v, depth.saturating_add(1))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Extracts reported token usage from a provider's JSON response body.
///
/// Returns `None` if the response carries no usage object (in which case the
/// ledger counts the full reserved ceiling, M2).
pub fn extract_usage(provider: Provider, response: &Value) -> Option<Reported> {
    match provider {
        Provider::Anthropic => {
            let usage = response.get("usage")?.as_object()?;
            let base_in = usage.get("input_tokens")?.as_u64()?;
            let cache_create = usage
                .get("cache_creation_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cache_read = usage
                .get("cache_read_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let out = usage.get("output_tokens")?.as_u64()?;
            Some(Reported {
                tokens_in: base_in.saturating_add(cache_create),
                tokens_out: out,
                cache_read_tokens: cache_read,
            })
        }
        Provider::OpenAi | Provider::LocalVm => {
            let usage = response.get("usage")?.as_object()?;
            let raw_in = usage
                .get("prompt_tokens")
                .or_else(|| usage.get("input_tokens"))?
                .as_u64()?;
            let out = usage
                .get("completion_tokens")
                .or_else(|| usage.get("output_tokens"))?
                .as_u64()?;
            let cache_read = usage
                .get("prompt_tokens_details")
                .or_else(|| usage.get("input_tokens_details"))
                .and_then(Value::as_object)
                .and_then(|d| d.get("cached_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            // OpenAI reports `prompt_tokens` inclusive of `cached_tokens`.
            let non_cached = raw_in.saturating_sub(cache_read);
            Some(Reported {
                tokens_in: non_cached,
                tokens_out: out,
                cache_read_tokens: cache_read,
            })
        }
        Provider::Gemini => {
            let meta = response.get("usageMetadata")?.as_object()?;
            let raw_in = meta.get("promptTokenCount")?.as_u64()?;
            let cache_read = meta
                .get("cachedContentTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cand_out = meta
                .get("candidatesTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let thoughts_out = meta
                .get("thoughtsTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let non_cached = raw_in.saturating_sub(cache_read);
            Some(Reported {
                tokens_in: non_cached,
                tokens_out: cand_out.saturating_add(thoughts_out),
                cache_read_tokens: cache_read,
            })
        }
    }
}

/// Computes actual micro-dollar cost for `reported` under `price`.
pub fn reported_cost_micro_dollars(price: &ModelPrice, reported: Reported) -> u64 {
    price.cost_micro_dollars(
        reported.tokens_in,
        reported.tokens_out,
        reported.cache_read_tokens,
    )
}

/// Encodes an `answered` record for a completed model call.
pub fn encode_answered(
    status: u16,
    body: Value,
    reported: Option<Reported>,
    cost_micro_dollars: Option<u64>,
) -> Value {
    let (tokens_in, tokens_out) = match reported {
        Some(r) => (
            r.tokens_in.saturating_add(r.cache_read_tokens),
            r.tokens_out,
        ),
        None => (0, 0),
    };
    json!({
        "outcome": "answered",
        "status": status,
        "body": body,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "cost_micro_dollars": cost_micro_dollars,
        "cost_usd": cost_micro_dollars.map(format_usd),
    })
}

/// Encodes a `refused` record for a rejected model call.
pub fn encode_refused(code: RefusalCode, detail: &str, again: Option<u64>) -> Value {
    let mut map = Map::new();
    map.insert("outcome".to_owned(), json!("refused"));
    map.insert("reason".to_owned(), json!(code.as_str()));
    map.insert("detail".to_owned(), json!(detail));
    if let Some(again) = again {
        map.insert("again".to_owned(), json!(again));
    }
    Value::Object(map)
}

/// Encodes an `expired` record (waited in line until `by`).
pub fn encode_expired(detail: &str) -> Value {
    json!({
        "outcome": "expired",
        "detail": detail,
    })
}

/// Encodes an `unknown` record (sent, answer was lost, not tried again).
pub fn encode_unknown(detail: &str) -> Value {
    json!({
        "outcome": "unknown",
        "detail": detail,
    })
}

/// Encodes one row of the `use` view output (per day and asker).
pub fn encode_use_view(day: i64, asker: &str, u: &Use, prices_date: Option<&str>) -> Value {
    json!({
        "day": shown(day),
        "asker": asker,
        "calls": u.calls,
        "tokens_in": u.tokens_in,
        "tokens_out": u.tokens_out,
        "tokens_lost": u.tokens_lost,
        "tokens_total": u.tokens(),
        "cost_micro_dollars": u.micro_dollars(),
        "cost_usd": format_usd(u.micro_dollars()),
        "refused": u.refused,
        "prices_date": prices_date,
    })
}
