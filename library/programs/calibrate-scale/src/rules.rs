//! Configuration parsing and validation for `calibrate-scale`.

use std::collections::BTreeMap;

use crate::text::{is_pointer, number};

/// Built-in physical unit conversion presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    None,
    CToF,
    FToC,
    BarToPsi,
    PsiToBar,
    WToKw,
}

impl Preset {
    fn parse(text: &str) -> Option<Preset> {
        match text {
            "none" => Some(Preset::None),
            "c-to-f" => Some(Preset::CToF),
            "f-to-c" => Some(Preset::FToC),
            "bar-to-psi" => Some(Preset::BarToPsi),
            "psi-to-bar" => Some(Preset::PsiToBar),
            "w-to-kw" => Some(Preset::WToKw),
            _ => None,
        }
    }

    /// Applies the preset conversion to `raw`.
    #[must_use]
    pub fn apply(self, raw: f64) -> f64 {
        const PSI_PER_BAR: f64 = 14.503_773_773;
        match self {
            Preset::None => raw,
            Preset::CToF => raw * 1.8 + 32.0,
            Preset::FToC => (raw - 32.0) * (5.0 / 9.0),
            Preset::BarToPsi => raw * PSI_PER_BAR,
            Preset::PsiToBar => raw / PSI_PER_BAR,
            Preset::WToKw => raw * 0.001,
        }
    }

    /// Default output unit tag associated with this preset, if any.
    #[must_use]
    pub const fn default_unit(self) -> Option<&'static str> {
        match self {
            Preset::None => None,
            Preset::CToF => Some("F"),
            Preset::FToC => Some("C"),
            Preset::BarToPsi => Some("psi"),
            Preset::PsiToBar => Some("bar"),
            Preset::WToKw => Some("kW"),
        }
    }
}

/// Validated settings for `calibrate-scale`.
#[derive(Clone, Debug, PartialEq)]
pub struct Rules {
    pub(crate) value: String,
    pub(crate) key: Option<String>,
    pub(crate) preset: Preset,
    pub(crate) scale: f64,
    pub(crate) offset: f64,
    pub(crate) clamp_min: Option<f64>,
    pub(crate) clamp_max: Option<f64>,
    pub(crate) decimals: u8,
    pub(crate) unit: Option<String>,
}

impl Rules {
    /// Parses settings with defaults applied.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if any setting is unknown or invalid.
    pub fn read(settings: impl IntoIterator<Item = (String, String)>) -> Result<Rules, String> {
        let mut given: BTreeMap<String, String> = settings
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .collect();

        let value = match given.remove("value") {
            Some(v) if is_pointer(&v) => v,
            Some(v) => return Err(format!("value is not a JSON pointer field: {v:?}")),
            None => "/value".to_owned(),
        };

        let key = match given.remove("key") {
            Some(k) if is_pointer(&k) => Some(k),
            Some(k) => return Err(format!("key is not a JSON pointer field: {k:?}")),
            None => None,
        };

        let preset = match given.remove("preset") {
            Some(p) => Preset::parse(&p).ok_or_else(|| {
                format!(
                    "preset must be one of none, c-to-f, f-to-c, bar-to-psi, psi-to-bar, w-to-kw, not {p:?}"
                )
            })?,
            None => Preset::None,
        };

        let scale = match given.remove("scale") {
            Some(s) => number(&s).ok_or_else(|| format!("scale is not a finite number: {s:?}"))?,
            None => 1.0,
        };

        let offset = match given.remove("offset") {
            Some(s) => number(&s).ok_or_else(|| format!("offset is not a finite number: {s:?}"))?,
            None => 0.0,
        };

        let clamp_min = match given.remove("clamp-min") {
            Some(s) => {
                Some(number(&s).ok_or_else(|| format!("clamp-min is not a finite number: {s:?}"))?)
            }
            None => None,
        };

        let clamp_max = match given.remove("clamp-max") {
            Some(s) => {
                Some(number(&s).ok_or_else(|| format!("clamp-max is not a finite number: {s:?}"))?)
            }
            None => None,
        };

        if let (Some(lo), Some(hi)) = (clamp_min, clamp_max)
            && hi < lo
        {
            return Err(format!("clamp-max ({hi}) is less than clamp-min ({lo})"));
        }

        let decimals = match given.remove("decimals") {
            Some(d) => {
                if d.contains('.') {
                    return Err(format!("decimals must be a whole number 0..=6, not {d:?}"));
                }
                let parsed: u8 =
                    d.parse().ok().filter(|n| *n <= 6).ok_or_else(|| {
                        format!("decimals must be a whole number 0..=6, not {d:?}")
                    })?;
                parsed
            }
            None => 2,
        };

        let unit = given
            .remove("unit")
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty());

        if !given.is_empty() {
            let names: Vec<&str> = given.keys().map(String::as_str).collect();
            return Err(format!("no such setting: {}", names.join(", ")));
        }

        Ok(Rules {
            value,
            key,
            preset,
            scale,
            offset,
            clamp_min,
            clamp_max,
            decimals,
            unit,
        })
    }
}
