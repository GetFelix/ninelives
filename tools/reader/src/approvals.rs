//! Reading pending approval questions from felixd's `views` cache
//! (docs/components/models-and-people.md, #552 Pieces 1 & 2).
//!
//! Each app runs its own `approvals` workload (`<app>-approvals`) and writes
//! open questions to its `waiting` view under key `<n>` (`<workload>/waiting/<n>`).
//! This module reads across every app in the namespace, verifies each
//! question's canonical SHA-256 digest (P3), and produces the sorted list
//! shown by `fx waiting` and Mission Control.

use felixd_core::views::{self, Entry as ViewEntry, Value as ViewValue};
use felixd_core::{names, output};
use nl_approvals::{Question, WAITING_VIEW};
use serde_json::Value;

use crate::cluster::Caches;
use crate::path::{StreamRef, valid_id};
use crate::walk::{self, Log, ReadError};

/// One pending approval question read from a workload's `waiting` view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingItem {
    /// App name when the workload follows `<app>-approvals`, or `None`.
    pub app: Option<String>,
    /// Workload id (e.g. `receipts-approvals`).
    pub workload: String,
    /// Canonical user-facing path (e.g. `/app/receipts/approvals/41`).
    pub path: String,
    /// Output stream offset on `wl.<workload>.out` that wrote this view entry.
    pub at: u64,
    pub question: Question,
}

/// All pending approval questions found across the namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaitingList {
    pub items: Vec<WaitingItem>,
    /// View entries under `*/waiting/*` that failed decoding or digest check.
    pub unreadable: usize,
}

/// Canonical path for question `n` of `workload`.
pub fn canonical_path(workload: &str, n: u64) -> (Option<String>, String) {
    if let Some(app) = workload.strip_suffix("-approvals")
        && !app.is_empty()
        && valid_id(app)
    {
        return (Some(app.to_owned()), format!("/app/{app}/approvals/{n}"));
    }
    (None, format!("/proc/{workload}/{n}"))
}

/// Parses a question target as accepted by `fx say`:
/// - `/app/<app>/approvals/<n>` -> `("<app>-approvals", n)`
/// - `/proc/<workload>/<n>` -> `("<workload>", n)`
/// - `<app>/<n>` -> `("<app>-approvals", n)`
pub fn parse_target(target: &str) -> Result<(String, u64), String> {
    let target = target.trim();
    if let Some(rest) = target.strip_prefix("/app/") {
        let parts: Vec<&str> = rest.split('/').collect();
        let [app, "approvals", num] = parts.as_slice() else {
            return Err(format!("expected /app/<app>/approvals/<n>, got {target:?}"));
        };
        if !valid_id(app) {
            return Err(format!("invalid app name {app:?}"));
        }
        let n = parse_num(num)?;
        let workload = format!("{app}-approvals");
        if !valid_id(&workload) {
            return Err(format!("workload id {workload:?} is too long"));
        }
        return Ok((workload, n));
    }
    if let Some(rest) = target.strip_prefix("/proc/") {
        let Some((workload, num)) = rest.split_once('/') else {
            return Err(format!("expected /proc/<workload>/<n>, got {target:?}"));
        };
        if !valid_id(workload) {
            return Err(format!("invalid workload id {workload:?}"));
        }
        let n = parse_num(num)?;
        return Ok((workload.to_owned(), n));
    }
    if let Some((app, num)) = target.split_once('/')
        && !app.contains('/')
        && !num.contains('/')
    {
        if !valid_id(app) {
            return Err(format!("invalid app name {app:?}"));
        }
        let n = parse_num(num)?;
        let workload = format!("{app}-approvals");
        if !valid_id(&workload) {
            return Err(format!("workload id {workload:?} is too long"));
        }
        return Ok((workload, n));
    }
    Err(format!(
        "give a question path such as /app/receipts/approvals/41 or receipts/41, not {target:?}"
    ))
}

fn parse_num(text: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("question number {text:?} must be a positive integer"))
}

/// Decodes one `views` cache entry under `<workload>/waiting/<n>`.
async fn decode_entry<L: Log>(
    log: &L,
    workload: &str,
    expected_n: u64,
    raw: &[u8],
) -> Result<Option<WaitingItem>, ReadError> {
    let Ok(entry) = ViewEntry::decode(raw) else {
        return Ok(None);
    };
    let bytes = match entry.value {
        ViewValue::Payload(b) => b,
        ViewValue::Deleted => return Ok(None),
        ViewValue::Elsewhere => {
            let stream = StreamRef::named(&names::output_stream(workload));
            let end = entry.at.saturating_add(1);
            let records = walk::read(log, &stream, entry.at, end).await?;
            let Some(rec) = records.first() else {
                return Ok(None);
            };
            let Ok(output::Record::Output(_, addressed)) = output::decode(&rec.payload) else {
                return Ok(None);
            };
            addressed.payload.to_vec()
        }
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return Ok(None);
    };
    let Some(question) = Question::decode(&value) else {
        return Ok(None);
    };
    if question.n != expected_n {
        return Ok(None);
    }
    let (app, path) = canonical_path(workload, question.n);
    Ok(Some(WaitingItem {
        app,
        workload: workload.to_owned(),
        path,
        at: entry.at,
        question,
    }))
}

/// Parses a `views` key `<workload>/waiting/<n>`.
fn parse_view_key(key: &str) -> Option<(&str, u64)> {
    let mut parts = key.splitn(3, '/');
    let workload = parts.next()?;
    let view = parts.next()?;
    let num = parts.next()?;
    if view != WAITING_VIEW || !valid_id(workload) {
        return None;
    }
    let n = num.parse::<u64>().ok().filter(|&n| n > 0)?;
    Some((workload, n))
}

/// Reads all pending approval questions from the `views` cache, optionally
/// filtered to one `app_filter`.
pub async fn waiting<L: Log + Caches>(
    log: &L,
    app_filter: Option<&str>,
) -> Result<WaitingList, ReadError> {
    let entries = log.entries(names::VIEWS).await?;
    let mut list = WaitingList::default();
    for (key, raw) in entries {
        let Some((workload, n)) = parse_view_key(&key) else {
            continue;
        };
        let (app, _) = canonical_path(workload, n);
        if let Some(wanted) = app_filter
            && app.as_deref() != Some(wanted)
            && workload != wanted
        {
            continue;
        }
        match decode_entry(log, workload, n, &raw).await? {
            Some(item) => list.items.push(item),
            None => {
                // Deleted view entries are closed questions, not unreadable ones.
                if ViewEntry::decode(&raw)
                    .map(|e| !matches!(e.value, ViewValue::Deleted))
                    .unwrap_or(true)
                {
                    list.unreadable = list.unreadable.saturating_add(1);
                }
            }
        }
    }
    list.items.sort_by(|a, b| {
        a.question
            .asked_at
            .cmp(&b.question.asked_at)
            .then_with(|| a.workload.cmp(&b.workload))
            .then_with(|| a.question.n.cmp(&b.question.n))
    });
    Ok(list)
}

/// Reads one specific pending question from `views` key `<workload>/waiting/<n>`.
pub async fn read_one<L: Log + Caches>(
    log: &L,
    workload: &str,
    n: u64,
) -> Result<Option<WaitingItem>, ReadError> {
    let key = views::entry_key(workload, WAITING_VIEW, &n.to_string());
    let Some(raw) = log.cache_get(names::VIEWS, &key).await? else {
        return Ok(None);
    };
    decode_entry(log, workload, n, &raw).await
}

#[cfg(test)]
mod tests;
