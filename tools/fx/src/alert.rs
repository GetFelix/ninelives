//! `fx alert`: manage alert rules and notification targets (`webhook` / `mail`)
//! stored as Felix admission records (#339).
//!
//! - `fx alert rules [--json]`
//! - `fx alert targets [--json]`
//! - `fx alert rule-set <name> --of <scope> --metric <metric> (--above|--below|--at-least|--at-most) <N> [--for-s <S>] --target <target> [--again-s <S>]`
//! - `fx alert rule-delete <name>`
//! - `fx alert target-set <name> --webhook <url> [--secret <ref>] [--header K=V]...`
//! - `fx alert target-set <name> --mail-host <host> [--mail-port <port>] --from <addr> --to <addr>... [--secret <ref>]`
//! - `fx alert target-delete <name>`
//!
//! Mutating subcommands route through [`crate::typed`] (respecting the I13
//! write boundary); read-only `rules` and `targets` return [`List`].

use std::collections::BTreeMap;
use std::time::Duration;

use ninelives_reader::alerts::AlertConfig;
use ninelives_reader::conn::Conn;
use ninelives_reader::figures::FiringAlert;
use ninelives_reader::settings::Setting as Connection;
use nl_figures::is_name;
use nl_figures::notify::{AlertRule, AlertScope, Comparison, NotificationTarget, TargetPolicy};
use serde_json::{Map, Value, json};

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped};
use crate::typed::{Ask, CONTROL, Given};

/// Which read-only alert listing was requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListKind {
    Rules,
    Targets,
}

impl ListKind {
    pub(crate) fn command_name(self) -> &'static str {
        match self {
            ListKind::Rules => "alert rules",
            ListKind::Targets => "alert targets",
        }
    }
}

/// `fx alert rules` or `fx alert targets`: read-only listing from the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct List {
    pub(crate) kind: ListKind,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// Parses arguments following `fx alert`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut iter = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut wait: Option<u64> = None;
    let mut given: Vec<(&str, String)> = Vec::new();

    // Rule flags
    let mut of: Option<String> = None;
    let mut metric: Option<String> = None;
    let mut threshold: Option<(Comparison, u64)> = None;
    let mut for_s: Option<u64> = None;
    let mut again_s: Option<u64> = None;
    let mut target_id: Option<String> = None;

    // Target flags
    let mut webhook_url: Option<String> = None;
    let mut secret_ref: Option<String> = None;
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut mail_host: Option<String> = None;
    let mut mail_port: Option<u16> = None;
    let mut mail_from: Option<String> = None;
    let mut mail_to: Vec<String> = Vec::new();

    while let Some(arg) = iter.next() {
        let mut value = || {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--wait-secs" => {
                let raw = value()?;
                let seconds = raw.parse::<u64>().ok().filter(|n| (1..=3600).contains(n));
                if wait.is_some() {
                    return Err("--wait-secs given twice".to_owned());
                }
                wait = Some(seconds.ok_or("--wait-secs is 1 to 3600")?);
            }
            "--of" | "--scope" => {
                if of.replace(value()?).is_some() {
                    return Err(format!("{arg} given twice"));
                }
            }
            "--metric" | "--figure" => {
                if metric.replace(value()?).is_some() {
                    return Err(format!("{arg} given twice"));
                }
            }
            "--above" => set_threshold(&mut threshold, Comparison::Above, &value()?)?,
            "--below" => set_threshold(&mut threshold, Comparison::Below, &value()?)?,
            "--at-least" => set_threshold(&mut threshold, Comparison::AtLeast, &value()?)?,
            "--at-most" => set_threshold(&mut threshold, Comparison::AtMost, &value()?)?,
            "--for-s" | "--duration-s" => {
                let raw = value()?;
                let n = raw
                    .parse::<u64>()
                    .map_err(|_| format!("{arg} must be a whole number of seconds"))?;
                if for_s.replace(n).is_some() {
                    return Err(format!("{arg} given twice"));
                }
            }
            "--again-s" => {
                let raw = value()?;
                let n = raw
                    .parse::<u64>()
                    .map_err(|_| "--again-s must be a whole number of seconds".to_owned())?;
                if again_s.replace(n).is_some() {
                    return Err("--again-s given twice".to_owned());
                }
            }
            "--target" | "--target-id" | "--tell" => {
                if target_id.replace(value()?).is_some() {
                    return Err(format!("{arg} given twice"));
                }
            }
            "--webhook" | "--url" => {
                if webhook_url.replace(value()?).is_some() {
                    return Err(format!("{arg} given twice"));
                }
            }
            "--secret" | "--secret-ref" => {
                if secret_ref.replace(value()?).is_some() {
                    return Err(format!("{arg} given twice"));
                }
            }
            "--header" => {
                let raw = value()?;
                let Some((k, v)) = raw.split_once('=') else {
                    return Err("--header must be KEY=VALUE".to_owned());
                };
                headers.insert(k.trim().to_owned(), v.trim().to_owned());
            }
            "--mail-host" | "--smtp-host" => {
                if mail_host.replace(value()?).is_some() {
                    return Err(format!("{arg} given twice"));
                }
            }
            "--mail-port" | "--smtp-port" => {
                let raw = value()?;
                let p = raw
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| format!("{arg} must be a port between 1 and 65535"))?;
                if mail_port.replace(p).is_some() {
                    return Err(format!("{arg} given twice"));
                }
            }
            "--from" => {
                if mail_from.replace(value()?).is_some() {
                    return Err("--from given twice".to_owned());
                }
            }
            "--to" => {
                let raw = value()?;
                for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    mail_to.push(entry.to_owned());
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    let flag = escape(arg.as_bytes());
                    return Err(format!("unknown flag {flag:?} for fx alert"));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }

    let ask = match words.as_slice() {
        ["rules"] => {
            if wait.is_some() {
                return Err("--wait-secs is not for fx alert rules".to_owned());
            }
            return Ok(Command::AlertList(Box::new(List {
                kind: ListKind::Rules,
                json,
                conn: conn(&given, env)?,
            })));
        }
        ["targets"] => {
            if wait.is_some() {
                return Err("--wait-secs is not for fx alert targets".to_owned());
            }
            return Ok(Command::AlertList(Box::new(List {
                kind: ListKind::Targets,
                json,
                conn: conn(&given, env)?,
            })));
        }
        ["rule-set", name] => {
            if !is_name(name) {
                return Err(format!(
                    "{:?} is not a valid alert rule name (lowercase a-z, 0-9, '-')",
                    escape(name.as_bytes())
                ));
            }
            let scope_str =
                of.ok_or("fx alert rule-set requires --of <node/X|node/*|vm/X|vm/*>")?;
            let scope = AlertScope::parse(&scope_str).ok_or_else(|| {
                format!(
                    "invalid scope {:?}: use node/<name>, node/*, vm/<name>, or vm/*",
                    escape(scope_str.as_bytes())
                )
            })?;
            let metric_str = metric.ok_or(
                "fx alert rule-set requires --metric <cpu|mem|data|rd|wr|rx|tx|quiet|...>",
            )?;
            let (comparison, thresh) = threshold.ok_or(
                "fx alert rule-set requires one of --above, --below, --at-least, or --at-most",
            )?;
            let target = target_id.ok_or("fx alert rule-set requires --target <target-id>")?;
            let candidate = AlertRule {
                metric: metric_str,
                threshold: thresh,
                comparison,
                duration_s: for_s.unwrap_or(0),
                scope,
                target_id: target,
                again_s,
            };
            let validated = AlertRule::read(&candidate.to_body())
                .map_err(|no| format!("invalid alert rule: {}", no.word()))?;
            Ask::AlertRuleSet {
                name: (*name).to_owned(),
                rule: validated,
            }
        }
        ["rule-delete", name] => {
            if !is_name(name) {
                return Err(format!(
                    "{:?} is not a valid alert rule name",
                    escape(name.as_bytes())
                ));
            }
            Ask::AlertRuleDelete {
                name: (*name).to_owned(),
            }
        }
        ["target-set", name] => {
            if !is_name(name) {
                return Err(format!(
                    "{:?} is not a valid notification target name (lowercase a-z, 0-9, '-')",
                    escape(name.as_bytes())
                ));
            }
            let target = match (webhook_url, mail_host) {
                (Some(url), None) => NotificationTarget::Webhook {
                    url,
                    secret_ref,
                    headers,
                },
                (None, Some(smtp_host)) => {
                    let from = mail_from.ok_or("mail target requires --from <email>")?;
                    if mail_to.is_empty() {
                        return Err("mail target requires at least one --to <email>".to_owned());
                    }
                    NotificationTarget::Mail {
                        smtp_host,
                        port: mail_port.unwrap_or(587),
                        from,
                        to: mail_to,
                        secret_ref,
                    }
                }
                (Some(_), Some(_)) => {
                    return Err("give either --webhook or --mail-host, not both".to_owned());
                }
                (None, None) => {
                    return Err(
                        "fx alert target-set requires --webhook <https://...> or --mail-host <host>"
                            .to_owned(),
                    );
                }
            };
            let validated = NotificationTarget::read(&target.to_body(), TargetPolicy::strict())
                .map_err(|no| format!("invalid notification target: {}", no.word()))?;
            Ask::AlertTargetSet {
                name: (*name).to_owned(),
                target: validated,
            }
        }
        ["target-delete", name] => {
            if !is_name(name) {
                return Err(format!(
                    "{:?} is not a valid notification target name",
                    escape(name.as_bytes())
                ));
            }
            Ask::AlertTargetDelete {
                name: (*name).to_owned(),
            }
        }
        _ => {
            return Err(
                "give fx alert rules | targets | rule-set <name> ... | rule-delete <name> | target-set <name> ... | target-delete <name>"
                    .to_owned(),
            );
        }
    };

    Ok(Command::Typed(Box::new(Given {
        ask,
        wait: Duration::from_secs(wait.unwrap_or(WAIT_SECS)),
        json,
        conn: conn(&given, env)?,
    })))
}

fn set_threshold(
    slot: &mut Option<(Comparison, u64)>,
    cmp: Comparison,
    raw: &str,
) -> Result<(), String> {
    if slot.is_some() {
        return Err("give only one of --above, --below, --at-least, --at-most".to_owned());
    }
    let val = raw
        .parse::<u64>()
        .map_err(|_| format!("threshold {raw:?} must be a whole number"))?;
    *slot = Some((cmp, val));
    Ok(())
}

/// Formats `fx alert rules` for humans.
pub(crate) fn rules_text(cfg: &AlertConfig, firing: &[FiringAlert]) -> String {
    if cfg.rules.is_empty() {
        return "no alert rules configured\n".to_owned();
    }
    let mut rows: Vec<[String; 6]> = vec![[
        "RULE".to_owned(),
        "SCOPE".to_owned(),
        "CONDITION".to_owned(),
        "DURATION".to_owned(),
        "TARGET".to_owned(),
        "STATUS".to_owned(),
    ]];
    for stored in cfg.rules.values() {
        let r = &stored.rule;
        let active: Vec<&str> = firing
            .iter()
            .filter(|f| f.rule == stored.name)
            .map(|f| f.of.as_str())
            .collect();
        let status = if active.is_empty() {
            "quiet".to_owned()
        } else {
            format!("firing ({})", active.join(", "))
        };
        let duration = if r.duration_s == 0 {
            "immediate".to_owned()
        } else {
            format!("{}s", r.duration_s)
        };
        rows.push([
            escape(stored.name.as_bytes()),
            escape(r.scope.as_of().as_bytes()),
            format!("{} {} {}", r.metric, r.comparison.name(), r.threshold),
            duration,
            escape(r.target_id.as_bytes()),
            escape(status.as_bytes()),
        ]);
    }
    format_table(&rows, cfg.whole)
}

/// Formats `fx alert rules --json`.
pub(crate) fn rules_json(cfg: &AlertConfig, firing: &[FiringAlert]) -> String {
    let rules: Map<String, Value> = cfg
        .rules
        .iter()
        .map(|(name, stored)| {
            let active: Vec<&str> = firing
                .iter()
                .filter(|f| f.rule == *name)
                .map(|f| f.of.as_str())
                .collect();
            (
                name.clone(),
                json!({
                    "owner": stored.owner,
                    "offset": stored.offset,
                    "rule": stored.rule.to_body(),
                    "firing": active,
                }),
            )
        })
        .collect();
    escaped(json!({
        "command": "alert rules",
        "namespace": CONTROL,
        "rules": rules,
        "complete": cfg.whole,
    }))
    .to_string()
}

/// Formats `fx alert targets` for humans.
pub(crate) fn targets_text(cfg: &AlertConfig) -> String {
    if cfg.targets.is_empty() {
        return "no notification targets configured\n".to_owned();
    }
    let mut rows: Vec<[String; 4]> = vec![[
        "TARGET".to_owned(),
        "KIND".to_owned(),
        "DESTINATION".to_owned(),
        "SECRET".to_owned(),
    ]];
    for stored in cfg.targets.values() {
        let secret = match &stored.target {
            NotificationTarget::Webhook { secret_ref, .. }
            | NotificationTarget::Mail { secret_ref, .. } => {
                secret_ref.as_deref().unwrap_or("-").to_owned()
            }
        };
        rows.push([
            escape(stored.name.as_bytes()),
            stored.target.kind_name().to_owned(),
            escape(stored.target.destination_summary().as_bytes()),
            escape(secret.as_bytes()),
        ]);
    }
    format_table(&rows, cfg.whole)
}

/// Formats `fx alert targets --json`.
pub(crate) fn targets_json(cfg: &AlertConfig) -> String {
    let targets: Map<String, Value> = cfg
        .targets
        .iter()
        .map(|(name, stored)| {
            (
                name.clone(),
                json!({
                    "owner": stored.owner,
                    "offset": stored.offset,
                    "target": stored.target.to_body(),
                }),
            )
        })
        .collect();
    escaped(json!({
        "command": "alert targets",
        "namespace": CONTROL,
        "targets": targets,
        "complete": cfg.whole,
    }))
    .to_string()
}

fn format_table<const N: usize>(rows: &[[String; N]], whole: bool) -> String {
    let mut widths = [0usize; N];
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.len());
            }
        }
    }
    let mut out = String::new();
    for row in rows {
        let cells: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(i, cell)| {
                let w = widths.get(i).copied().unwrap_or(0);
                format!("{cell:<w$}")
            })
            .collect();
        out.push_str(cells.join("  ").trim_end());
        out.push('\n');
    }
    if !whole {
        out.push_str("note: earlier admission records were trimmed; some entries may be missing\n");
    }
    out
}

#[cfg(test)]
mod tests;
