//! Multi-provider pricing table in integer micro-dollars per million tokens.
//!
//! Prices are a setting, by model (models-and-people.md, #552). A model
//! without a price can only be governed by token limits; money limits refuse
//! unpriced models as `cost_unknown`.
//!
//! All arithmetic uses `u128` ceiling division (`div_ceil(1_000_000)`) so
//! fractional micro-dollars always round up and what is counted is never less
//! than what the provider will bill (M2).

use std::collections::BTreeMap;
use std::fmt;

use crate::limits::parse_usd;

const MILLION: u128 = 1_000_000;

/// Model provider supported by `models`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Provider {
    Anthropic,
    OpenAi,
    Gemini,
    /// A model running in a local VM of the cluster via `nl-runner`
    /// (e.g. `/app/llm/server`, #552 Piece 6).
    LocalVm,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Anthropic => "anthropic",
            Provider::OpenAi => "openai",
            Provider::Gemini => "gemini",
            Provider::LocalVm => "nl-runner",
        }
    }

    pub fn parse(name: &str) -> Option<Provider> {
        match name.trim() {
            "anthropic" => Some(Provider::Anthropic),
            "openai" => Some(Provider::OpenAi),
            "gemini" | "google" => Some(Provider::Gemini),
            "nl-runner" | "local" | "vm" => Some(Provider::LocalVm),
            _ => None,
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Price of one model in micro-dollars per 1,000,000 tokens.
///
/// For example, `$3.00 / 1M input` is `3_000_000` micro-dollars per million
/// tokens (3 micro-dollars per token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelPrice {
    pub provider: Provider,
    pub model: String,
    pub input_per_million_micros: u64,
    pub output_per_million_micros: u64,
    /// Price for cached input tokens read. Defaults to `input_per_million_micros`.
    pub cache_read_per_million_micros: u64,
}

impl ModelPrice {
    pub fn new(
        provider: Provider,
        model: impl Into<String>,
        input_per_million_micros: u64,
        output_per_million_micros: u64,
    ) -> ModelPrice {
        ModelPrice {
            provider,
            model: model.into(),
            input_per_million_micros,
            output_per_million_micros,
            cache_read_per_million_micros: input_per_million_micros,
        }
    }

    pub fn with_cache_read(mut self, cache_read_per_million_micros: u64) -> ModelPrice {
        self.cache_read_per_million_micros = cache_read_per_million_micros;
        self
    }

    /// Exact ceiling cost in micro-dollars for reported token counts.
    ///
    /// `tokens_in` is non-cached input tokens; `cache_read` is cached input
    /// tokens (charged at `cache_read_per_million_micros`); `tokens_out` is
    /// output tokens. Never rounds down (M2).
    pub fn cost_micro_dollars(&self, tokens_in: u64, tokens_out: u64, cache_read: u64) -> u64 {
        let in_part =
            u128::from(tokens_in).saturating_mul(u128::from(self.input_per_million_micros));
        let cache_part =
            u128::from(cache_read).saturating_mul(u128::from(self.cache_read_per_million_micros));
        let out_part =
            u128::from(tokens_out).saturating_mul(u128::from(self.output_per_million_micros));
        let total_scaled = in_part.saturating_add(cache_part).saturating_add(out_part);
        let micros = total_scaled.div_ceil(MILLION);
        u64::try_from(micros).unwrap_or(u64::MAX)
    }

    /// Upper-bound reservation cost in micro-dollars before a call goes out
    /// (M1): assumes all input tokens pay the full (non-cached) input rate and
    /// all `max_out` tokens are produced.
    pub fn most_micro_dollars(&self, max_in: u64, max_out: u64) -> u64 {
        self.cost_micro_dollars(max_in, max_out, 0)
    }
}

/// Pricing table across providers, with an optional effective date shown on
/// the budget page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PriceTable {
    pub effective_date: Option<String>,
    models: BTreeMap<String, ModelPrice>,
}

impl PriceTable {
    pub fn new() -> PriceTable {
        PriceTable::default()
    }

    /// Built-in default prices for Anthropic, OpenAI, Gemini, and local
    /// cluster VM models (`nl-runner`).
    pub fn builtin() -> PriceTable {
        let mut table = PriceTable {
            effective_date: Some("2026-12-25".to_owned()),
            models: BTreeMap::new(),
        };
        let entries = [
            // Anthropic
            ModelPrice::new(
                Provider::Anthropic,
                "claude-opus-4-20250514",
                15_000_000,
                75_000_000,
            )
            .with_cache_read(1_500_000),
            ModelPrice::new(
                Provider::Anthropic,
                "claude-sonnet-4-20250514",
                3_000_000,
                15_000_000,
            )
            .with_cache_read(300_000),
            ModelPrice::new(
                Provider::Anthropic,
                "claude-3-7-sonnet-20250219",
                3_000_000,
                15_000_000,
            )
            .with_cache_read(300_000),
            ModelPrice::new(
                Provider::Anthropic,
                "claude-3-5-sonnet-20241022",
                3_000_000,
                15_000_000,
            )
            .with_cache_read(300_000),
            ModelPrice::new(
                Provider::Anthropic,
                "claude-3-5-haiku-20241022",
                800_000,
                4_000_000,
            )
            .with_cache_read(80_000),
            // OpenAI
            ModelPrice::new(Provider::OpenAi, "gpt-4.1", 2_000_000, 8_000_000)
                .with_cache_read(500_000),
            ModelPrice::new(Provider::OpenAi, "gpt-4.1-mini", 400_000, 1_600_000)
                .with_cache_read(100_000),
            ModelPrice::new(Provider::OpenAi, "gpt-4o", 2_500_000, 10_000_000)
                .with_cache_read(1_250_000),
            ModelPrice::new(Provider::OpenAi, "gpt-4o-mini", 150_000, 600_000)
                .with_cache_read(75_000),
            ModelPrice::new(Provider::OpenAi, "o3-mini", 1_100_000, 4_400_000)
                .with_cache_read(550_000),
            // Gemini
            ModelPrice::new(Provider::Gemini, "gemini-2.5-pro", 1_250_000, 10_000_000)
                .with_cache_read(312_500),
            ModelPrice::new(Provider::Gemini, "gemini-2.5-flash", 150_000, 600_000)
                .with_cache_read(37_500),
            ModelPrice::new(Provider::Gemini, "gemini-2.0-flash", 100_000, 400_000)
                .with_cache_read(25_000),
            // Local cluster VM provider (`nl-runner`): zero external API USD cost.
            ModelPrice::new(Provider::LocalVm, "nl-runner", 0, 0).with_cache_read(0),
            ModelPrice::new(Provider::LocalVm, "local", 0, 0).with_cache_read(0),
        ];
        for entry in entries {
            table.insert(entry);
        }
        table
    }

    pub fn insert(&mut self, price: ModelPrice) {
        self.models.insert(price.model.clone(), price);
    }

    pub fn iter(&self) -> impl Iterator<Item = &ModelPrice> {
        self.models.values()
    }

    /// Looks up a model price by exact name.
    pub fn lookup(&self, model: &str) -> Option<&ModelPrice> {
        self.models.get(model)
    }

    /// Looks up a model price for `provider` and `model`.
    ///
    /// For [`Provider::LocalVm`], falls back to the `"nl-runner"` or `"local"`
    /// entry if the specific local model name has no custom price, so local
    /// cluster VMs work out of the box at $0 external API spend while still
    /// honoring token limits.
    pub fn lookup_for(&self, provider: Provider, model: &str) -> Option<&ModelPrice> {
        if let Some(found) = self.models.get(model)
            && found.provider == provider
        {
            return Some(found);
        }
        if provider == Provider::LocalVm {
            return self
                .models
                .get("nl-runner")
                .or_else(|| self.models.get("local"))
                .filter(|p| p.provider == Provider::LocalVm);
        }
        None
    }

    /// Parses a prices setting string:
    /// `date 2026-12-25; anthropic claude-sonnet-4-20250514 3.00/15.00; openai gpt-4o 2.50/10.00/1.25`
    ///
    /// Each entry is `<provider> <model> <in_usd_per_M>/<out_usd_per_M>[/<cache_usd_per_M>]`.
    pub fn parse(text: &str) -> Result<PriceTable, String> {
        let mut table = PriceTable::new();
        for raw in text.split(';') {
            let part = raw.trim();
            if part.is_empty() {
                continue;
            }
            let words: Vec<&str> = part.split_whitespace().collect();
            match words.as_slice() {
                ["date", date] => {
                    if date.len() != 10 {
                        return Err(format!("date {date:?} must be YYYY-MM-DD"));
                    }
                    table.effective_date = Some((*date).to_owned());
                }
                [prov, model, rates] => {
                    let Some(provider) = Provider::parse(prov) else {
                        return Err(format!(
                            "unknown provider {prov:?}; expected anthropic, openai, gemini or nl-runner"
                        ));
                    };
                    if model.is_empty() || model.len() > 128 {
                        return Err(format!("invalid model name {model:?}"));
                    }
                    let rate_parts: Vec<&str> = rates.split('/').collect();
                    let (in_rate, out_rate, cache_rate) = match rate_parts.as_slice() {
                        [r_in, r_out] => {
                            let i = parse_usd(r_in)
                                .ok_or_else(|| format!("invalid input price {r_in:?}"))?;
                            let o = parse_usd(r_out)
                                .ok_or_else(|| format!("invalid output price {r_out:?}"))?;
                            (i, o, i)
                        }
                        [r_in, r_out, r_cache] => {
                            let i = parse_usd(r_in)
                                .ok_or_else(|| format!("invalid input price {r_in:?}"))?;
                            let o = parse_usd(r_out)
                                .ok_or_else(|| format!("invalid output price {r_out:?}"))?;
                            let c = parse_usd(r_cache)
                                .ok_or_else(|| format!("invalid cache price {r_cache:?}"))?;
                            (i, o, c)
                        }
                        _ => {
                            return Err(format!(
                                "invalid price {rates:?}; write <in>/<out> or <in>/<out>/<cache> in USD per 1M tokens"
                            ));
                        }
                    };
                    table.insert(
                        ModelPrice::new(provider, *model, in_rate, out_rate)
                            .with_cache_read(cache_rate),
                    );
                }
                _ => {
                    let snippet: String = part.chars().take(80).collect();
                    return Err(format!(
                        "{snippet:?} isn't a price entry; write \"<provider> <model> <in>/<out>\" or \"date YYYY-MM-DD\""
                    ));
                }
            }
        }
        Ok(table)
    }
}
