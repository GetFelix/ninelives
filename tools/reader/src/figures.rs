//! Live and rolled-up VM figures from the `figures` workload's `out` view in
//! namespace `system` (docs/components/figures.md).
//!
//! `nl-figures` writes per-VM current readings at
//! `figures/out/vm/<segment(owner)>/<name>/<made>/now` and time-series rollups
//! at `.../m/YYYY-MM-DDTHH` (60 one-minute slots), `.../h/YYYY-MM-DD` (24
//! one-hour slots), and `.../d/YYYY-MM` (one-day slots). Missing readings are
//! JSON `null` (`None`), never zero (F3).

use std::fmt::Write as _;

use felixd_core::names;
use felixd_core::output::{self, Record as OutRecord};
use felixd_core::views::{self, Entry as ViewEntry, Value as ViewValue};
use serde_json::Value;

use crate::path::StreamRef;
use crate::walk::{self, Log, ReadError};

/// Workload and output name `nl-figures` writes under in `views`.
const WORKLOAD: &str = "figures";
const OUTPUT: &str = "out";

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 86_400_000;

/// Time range shown in VM metric charts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Range {
    /// Last 60 minutes (1-minute slots).
    Hour,
    /// Last 24 hours (1-hour slots).
    Day,
    /// Last 7 days (1-day slots).
    Week,
}

/// Latest reading of a VM (`.../now`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// Wall-clock timestamp in Unix milliseconds.
    pub at_ms: u64,
    /// CPU usage in thousandths of allocated vCPUs (`0..=1000`, so 420 = 42.0%).
    pub cpu_permille: u64,
    /// Memory usage in thousandths of allocated RAM (`0..=1000`).
    pub mem_permille: u64,
    /// Resident memory in KiB.
    pub mem_kib: u64,
    /// Disk read rate in bytes/sec.
    pub rd_bps: u64,
    /// Disk write rate in bytes/sec.
    pub wr_bps: u64,
    /// Network receive rate in bytes/sec.
    pub rx_bps: u64,
    /// Network transmit rate in bytes/sec.
    pub tx_bps: u64,
}

/// Rolled-up time series for one VM across a [`Range`].
/// Every vector has the same length; `None` marks a gap (F3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Series {
    pub start_ms: u64,
    pub step_ms: u64,
    pub cpu_avg: Vec<Option<u64>>,
    pub cpu_high: Vec<Option<u64>>,
    pub mem_avg: Vec<Option<u64>>,
    pub mem_high: Vec<Option<u64>>,
    pub mem_kib_avg: Vec<Option<u64>>,
    pub rd_avg: Vec<Option<u64>>,
    pub wr_avg: Vec<Option<u64>>,
    pub rx_avg: Vec<Option<u64>>,
    pub tx_avg: Vec<Option<u64>>,
}

impl Series {
    /// Whether any slot holds at least one real sample.
    pub fn has_data(&self) -> bool {
        self.cpu_avg.iter().any(Option::is_some)
            || self.mem_avg.iter().any(Option::is_some)
            || self.rd_avg.iter().any(Option::is_some)
            || self.wr_avg.iter().any(Option::is_some)
            || self.rx_avg.iter().any(Option::is_some)
            || self.tx_avg.iter().any(Option::is_some)
    }
}

/// Encodes a principal as one figures key segment (matching
/// `nl_figures::place::segment`).
pub fn segment(principal: &str) -> String {
    let mut out = String::with_capacity(principal.len());
    for b in principal.bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.' {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "_{b:02x}");
        }
    }
    out
}

/// Key prefix inside `figures/out/` for a VM.
pub fn vm_prefix(owner: &str, name: &str, made: u64) -> String {
    format!("vm/{}/{name}/{made}", segment(owner))
}

/// Reads the current snapshot (`.../now`) for one VM from `control` (`system`).
pub async fn read_now<C: Log>(
    control: &C,
    owner: &str,
    name: &str,
    made: u64,
) -> Result<Option<Now>, ReadError> {
    let key = format!("{}/now", vm_prefix(owner, name, made));
    let Some(bytes) = get_view(control, &key).await? else {
        return Ok(None);
    };
    Ok(decode_now(&bytes))
}

/// Reads a rolled-up [`Series`] ending at `now_ms` for one VM from `control`
/// (`system`). Returns an empty-slots series (all `None`) if no buckets exist.
pub async fn read_series<C: Log>(
    control: &C,
    owner: &str,
    name: &str,
    made: u64,
    range: Range,
    now_ms: u64,
) -> Result<Series, ReadError> {
    let prefix = vm_prefix(owner, name, made);
    let (step_ms, slots, keys) = bucket_plan(&prefix, range, now_ms);
    let end_slot = now_ms.checked_div(step_ms).unwrap_or(0);
    let start_slot = end_slot.saturating_sub(u64::try_from(slots.saturating_sub(1)).unwrap_or(0));
    let start_ms = start_slot.saturating_mul(step_ms);

    let mut out = Series {
        start_ms,
        step_ms,
        cpu_avg: vec![None; slots],
        cpu_high: vec![None; slots],
        mem_avg: vec![None; slots],
        mem_high: vec![None; slots],
        mem_kib_avg: vec![None; slots],
        rd_avg: vec![None; slots],
        wr_avg: vec![None; slots],
        rx_avg: vec![None; slots],
        tx_avg: vec![None; slots],
    };

    for key in keys {
        let Some(bytes) = get_view(control, &key).await? else {
            continue;
        };
        let Some(bucket) = decode_bucket(&bytes) else {
            continue;
        };
        if bucket.step_ms != step_ms {
            continue;
        }
        merge_bucket(&mut out, &bucket);
    }

    Ok(out)
}

async fn get_view<C: Log>(control: &C, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
    let cache_key = views::entry_key(WORKLOAD, OUTPUT, key);
    let Some(bytes) = control.cache_get(names::VIEWS, &cache_key).await? else {
        return Ok(None);
    };
    let Ok(entry) = ViewEntry::decode(&bytes) else {
        return Ok(None);
    };
    match entry.value {
        ViewValue::Payload(v) if !v.is_empty() => Ok(Some(v)),
        ViewValue::Payload(_) | ViewValue::Deleted => Ok(None),
        ViewValue::Elsewhere => {
            let stream = StreamRef::named(&names::output_stream(WORKLOAD));
            let records =
                match walk::read(control, &stream, entry.at, entry.at.saturating_add(1)).await {
                    Ok(records) => records,
                    Err(ReadError::Trimmed { .. } | ReadError::NotWritten) => return Ok(None),
                    Err(e) => return Err(e),
                };
            let found = records.iter().find_map(|rec| {
                let OutRecord::Output(_, addressed) = output::decode(&rec.payload).ok()? else {
                    return None;
                };
                (addressed.name == OUTPUT && addressed.key == Some(key.as_bytes()))
                    .then(|| addressed.payload.to_vec())
            });
            Ok(found)
        }
    }
}

fn decode_now(bytes: &[u8]) -> Option<Now> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    if v.get("format").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let num = |k: &str| v.get(k).and_then(Value::as_u64);
    Some(Now {
        at_ms: num("at")?,
        cpu_permille: num("cpu").unwrap_or(0),
        mem_permille: num("mem").unwrap_or(0),
        mem_kib: num("mem_kib").unwrap_or(0),
        rd_bps: num("rd").unwrap_or(0),
        wr_bps: num("wr").unwrap_or(0),
        rx_bps: num("rx").unwrap_or(0),
        tx_bps: num("tx").unwrap_or(0),
    })
}

fn decode_bucket(bytes: &[u8]) -> Option<Series> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    if v.get("format").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let start_ms = v.get("start").and_then(Value::as_u64)?;
    let step_ms = v.get("step_ms").and_then(Value::as_u64)?;
    if step_ms == 0 {
        return None;
    }
    let arr = |field: &str, kind: &str| -> Vec<Option<u64>> {
        v.get(field)
            .and_then(|f| f.get(kind))
            .and_then(Value::as_array)
            .map(|a| a.iter().map(Value::as_u64).collect())
            .unwrap_or_default()
    };
    Some(Series {
        start_ms,
        step_ms,
        cpu_avg: arr("cpu", "avg"),
        cpu_high: arr("cpu", "high"),
        mem_avg: arr("mem", "avg"),
        mem_high: arr("mem", "high"),
        mem_kib_avg: arr("mem_kib", "avg"),
        rd_avg: arr("rd", "avg"),
        wr_avg: arr("wr", "avg"),
        rx_avg: arr("rx", "avg"),
        tx_avg: arr("tx", "avg"),
    })
}

fn merge_bucket(dst: &mut Series, src: &Series) {
    let len = src
        .cpu_avg
        .len()
        .max(src.mem_avg.len())
        .max(src.rd_avg.len())
        .max(src.rx_avg.len());
    for i in 0..len {
        let Some(slot_ms) = src
            .start_ms
            .checked_add((i as u64).saturating_mul(src.step_ms))
        else {
            continue;
        };
        if slot_ms < dst.start_ms {
            continue;
        }
        let delta = slot_ms.saturating_sub(dst.start_ms);
        let Some(idx) = delta.checked_div(dst.step_ms) else {
            continue;
        };
        let Ok(j) = usize::try_from(idx) else {
            continue;
        };
        copy_slot(&mut dst.cpu_avg, j, src.cpu_avg.get(i).copied().flatten());
        copy_slot(&mut dst.cpu_high, j, src.cpu_high.get(i).copied().flatten());
        copy_slot(&mut dst.mem_avg, j, src.mem_avg.get(i).copied().flatten());
        copy_slot(&mut dst.mem_high, j, src.mem_high.get(i).copied().flatten());
        copy_slot(
            &mut dst.mem_kib_avg,
            j,
            src.mem_kib_avg.get(i).copied().flatten(),
        );
        copy_slot(&mut dst.rd_avg, j, src.rd_avg.get(i).copied().flatten());
        copy_slot(&mut dst.wr_avg, j, src.wr_avg.get(i).copied().flatten());
        copy_slot(&mut dst.rx_avg, j, src.rx_avg.get(i).copied().flatten());
        copy_slot(&mut dst.tx_avg, j, src.tx_avg.get(i).copied().flatten());
    }
}

fn copy_slot(dst: &mut [Option<u64>], index: usize, value: Option<u64>) {
    if let (Some(slot), Some(val)) = (dst.get_mut(index), value) {
        *slot = Some(val);
    }
}

fn bucket_plan(prefix: &str, range: Range, now_ms: u64) -> (u64, usize, Vec<String>) {
    match range {
        Range::Hour => {
            let prev = now_ms.saturating_sub(HOUR_MS);
            let mut keys = Vec::new();
            let k1 = format!("{prefix}/m/{}", fmt_hour(prev));
            let k2 = format!("{prefix}/m/{}", fmt_hour(now_ms));
            keys.push(k1);
            if keys.first().map(String::as_str) != Some(k2.as_str()) {
                keys.push(k2);
            }
            (MINUTE_MS, 60, keys)
        }
        Range::Day => {
            let prev = now_ms.saturating_sub(DAY_MS);
            let mut keys = Vec::new();
            let k1 = format!("{prefix}/h/{}", fmt_day(prev));
            let k2 = format!("{prefix}/h/{}", fmt_day(now_ms));
            keys.push(k1);
            if keys.first().map(String::as_str) != Some(k2.as_str()) {
                keys.push(k2);
            }
            (HOUR_MS, 24, keys)
        }
        Range::Week => {
            let prev = now_ms.saturating_sub(DAY_MS.saturating_mul(7));
            let mut keys = Vec::new();
            let k1 = format!("{prefix}/d/{}", fmt_month(prev));
            let k2 = format!("{prefix}/d/{}", fmt_month(now_ms));
            keys.push(k1);
            if keys.first().map(String::as_str) != Some(k2.as_str()) {
                keys.push(k2);
            }
            (DAY_MS, 7, keys)
        }
    }
}

/// Converts Unix milliseconds to UTC `(year, month, day, hour)` using Howard
/// Hinnant's civil-from-days algorithm.
fn utc_parts(ms: u64) -> (i64, u32, u32, u32) {
    let secs = ms / 1_000;
    let days = (secs / 86_400) as i64;
    let hour = ((secs % 86_400) / 3_600) as u32;
    let z = days.saturating_add(719_468);
    let era = if z >= 0 {
        z / 146_097
    } else {
        (z.saturating_sub(146_096)) / 146_097
    };
    let doe = z.saturating_sub(era.saturating_mul(146_097)) as u64;
    let yoe = (doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096))
        / 365;
    let y = (yoe as i64).saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = (doy.saturating_mul(5).saturating_add(2)) / 153;
    let d = doy
        .saturating_sub((mp.saturating_mul(153).saturating_add(2)) / 5)
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if m <= 2 { y.saturating_add(1) } else { y };
    (year, m as u32, d as u32, hour)
}

fn fmt_hour(ms: u64) -> String {
    let (y, m, d, h) = utc_parts(ms);
    format!("{y:04}-{m:02}-{d:02}T{h:02}")
}

fn fmt_day(ms: u64) -> String {
    let (y, m, d, _) = utc_parts(ms);
    format!("{y:04}-{m:02}-{d:02}")
}

fn fmt_month(ms: u64) -> String {
    let (y, m, _, _) = utc_parts(ms);
    format!("{y:04}-{m:02}")
}

#[cfg(test)]
mod tests {
    use felixd_core::views::{Entry, Value as ViewValue};
    use serde_json::json;

    use super::*;
    use crate::testing::{MemLog, run};

    #[test]
    fn segment_escapes_non_key_bytes() {
        assert_eq!(segment("ops-1.a"), "ops-1.a");
        assert_eq!(segment("p:dev/Admin"), "p_3adev_2f_41dmin");
    }

    #[test]
    fn utc_formatting_matches_known_epochs() {
        // 2026-12-30T18:15:00Z
        let ms = 1_798_654_500_000u64;
        assert_eq!(fmt_hour(ms), "2026-12-30T18");
        assert_eq!(fmt_day(ms), "2026-12-30");
        assert_eq!(fmt_month(ms), "2026-12");
    }

    #[test]
    fn reads_now_and_hour_series_preserving_gaps() {
        let mut log = MemLog::default();
        let owner = "p:dev";
        let prefix = vm_prefix(owner, "demo-vm", 47);

        let now_payload = json!({
            "format": 1,
            "at": 1_798_654_500_000u64,
            "cpu": 420,
            "mem": 615,
            "mem_kib": 524_288,
            "rd": 1024,
            "wr": 2048,
            "rx": 4096,
            "tx": 8192
        })
        .to_string()
        .into_bytes();
        let entry = Entry {
            at: 10,
            value: ViewValue::Payload(now_payload),
        };
        log.caches.insert(
            (
                names::VIEWS.to_owned(),
                views::entry_key(WORKLOAD, OUTPUT, &format!("{prefix}/now")),
            ),
            entry.encode(),
        );

        // Hour bucket for 2026-12-30T18:00:00Z (1_798_653_600_000 ms)
        let bucket_start = 1_798_653_600_000u64;
        let bucket_payload = json!({
            "format": 1,
            "start": bucket_start,
            "step_ms": 60_000u64,
            "cpu": {"avg": [100, null, 350], "high": [150, null, 500]},
            "mem": {"avg": [500, null, 520], "high": [510, null, 530]},
            "mem_kib": {"avg": [500_000, null, 520_000]},
            "rd": {"avg": [100, null, 200]},
            "wr": {"avg": [50, null, 75]},
            "rx": {"avg": [10, null, 20]},
            "tx": {"avg": [5, null, 15]}
        })
        .to_string()
        .into_bytes();
        let b_entry = Entry {
            at: 11,
            value: ViewValue::Payload(bucket_payload),
        };
        log.caches.insert(
            (
                names::VIEWS.to_owned(),
                views::entry_key(WORKLOAD, OUTPUT, &format!("{prefix}/m/2026-12-30T18")),
            ),
            b_entry.encode(),
        );

        run(async {
            let now = read_now(&log, owner, "demo-vm", 47).await.unwrap().unwrap();
            assert_eq!(now.cpu_permille, 420);
            assert_eq!(now.mem_kib, 524_288);
            assert_eq!(now.tx_bps, 8192);

            let series = read_series(
                &log,
                owner,
                "demo-vm",
                47,
                Range::Hour,
                bucket_start + 120_000,
            )
            .await
            .unwrap();
            assert_eq!(series.cpu_avg.len(), 60);
            assert!(series.has_data());
            // Last 3 slots correspond to offsets 0, 1, 2 of the bucket.
            assert_eq!(series.cpu_avg[57], Some(100));
            assert_eq!(series.cpu_avg[58], None);
            assert_eq!(series.cpu_avg[59], Some(350));
        });
    }
}
