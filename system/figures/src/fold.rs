//! The history that graphs are drawn from: reports folded into the minutes of
//! an hour, the hours of a day and the days of a month.
//!
//! Each of these is one value in a cache, written again each time a step of it
//! is over, and a last time when all of it is. Every step has the average and
//! the highest of each figure. An average counts each report for the time it
//! spans, and comes from the reports themselves at all three lengths, so an
//! hour's isn't an average of averages.
//!
//! A report may wait up to a minute before it is sent, so an hour is over two
//! minutes after its end. The time is the broker's, taken from the
//! record, and it only goes forward here.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::report::MAX_AGO_MS;
use crate::{Figure, Figures};

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// The last moment a view can be about, in the year 9999.
const END: u64 = 253_402_300_800_000;

/// The three lengths of a view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Length {
    /// An hour, in minutes.
    Hour,
    /// A day, in hours.
    Day,
    /// A month, in days.
    Month,
}

impl Length {
    pub const ALL: [Length; 3] = [Length::Hour, Length::Day, Length::Month];

    /// How long one step of it is.
    pub fn step_ms(self) -> u64 {
        match self {
            Length::Hour => MINUTE,
            Length::Day => HOUR,
            Length::Month => DAY,
        }
    }

    /// The start and the end of the one that `at` is in.
    fn around(self, at: u64) -> (u64, u64) {
        let of = |len: u64| {
            let start = at.checked_div(len).unwrap_or(0).saturating_mul(len);
            (start, start.saturating_add(len))
        };
        match self {
            Length::Hour => of(HOUR),
            Length::Day => of(DAY),
            Length::Month => {
                let (_, _, day) = date(at);
                let first = (at / DAY).saturating_sub(day.saturating_sub(1));
                // The first of the next month is within 31 days, and the
                // days before it are this month's.
                let mut next = first.saturating_add(28);
                while date(next.saturating_mul(DAY)).2 != 1 {
                    next = next.saturating_add(1);
                }
                (first.saturating_mul(DAY), next.saturating_mul(DAY))
            }
        }
    }

    /// The end of a view's key: `m/2026-12-24T21`, `h/2026-12-24`, `d/2026-12`.
    /// In UTC, and in the order of time.
    pub fn key(self, start_ms: u64) -> String {
        let (year, month, day) = date(start_ms);
        match self {
            Length::Hour => {
                let hour = (start_ms % DAY) / HOUR;
                format!("m/{year:04}-{month:02}-{day:02}T{hour:02}")
            }
            Length::Day => format!("h/{year:04}-{month:02}-{day:02}"),
            Length::Month => format!("d/{year:04}-{month:02}"),
        }
    }
}

/// Year, month and day of a moment, in UTC.
fn date(at_ms: u64) -> (u64, u64, u64) {
    let days = at_ms.min(END) / DAY;
    // Days are counted from March 1 of the year 0, so that a leap day is a
    // year's last. 400 years have 146,097.
    #[expect(clippy::arithmetic_side_effects, reason = "days is at most 2,932,896")]
    {
        let z = days + 719_468;
        let era = z / 146_097;
        let doe = z % 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + u64::from(month <= 2);
        (year, month, day)
    }
}

/// What one figure was over a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Sum {
    /// Each value times the milliseconds it stood for. A value is at most
    /// 2^60 and a month has under 2^32 of them.
    sum: u128,
    ms: u64,
    high: u64,
}

type Step = [Option<Sum>; Figure::ALL.len()];

/// One view that isn't over yet.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Open {
    length: Length,
    start: u64,
    end: u64,
    steps: BTreeMap<u64, Step>,
    /// It holds something that no output has.
    unsaid: bool,
    /// The step that the last look was in.
    seen: u64,
}

impl Open {
    fn step_of(&self, at: u64) -> u64 {
        at.saturating_sub(self.start)
            .checked_div(self.length.step_ms())
            .unwrap_or(0)
    }

    fn add(&mut self, at: u64, span_ms: u64, figures: &Figures) {
        let step = self.steps.entry(self.step_of(at)).or_default();
        for (figure, value) in figures.iter() {
            let Some(place) = step.get_mut(figure as usize) else {
                continue;
            };
            let sum = place.get_or_insert_default();
            sum.sum = sum
                .sum
                .saturating_add(u128::from(value).saturating_mul(span_ms.into()));
            sum.ms = sum.ms.saturating_add(span_ms);
            sum.high = sum.high.max(value);
        }
        self.unsaid = true;
    }

    fn value(&self) -> String {
        let mut out = Map::new();
        out.insert("format".to_owned(), 1.into());
        out.insert("start".to_owned(), self.start.into());
        out.insert("step_ms".to_owned(), self.length.step_ms().into());
        for figure in Figure::ALL {
            let mut avg = Vec::new();
            let mut high = Vec::new();
            for (at, step) in &self.steps {
                let Some(sum) = step.get(figure as usize).copied().flatten() else {
                    continue;
                };
                let at = usize::try_from(*at).unwrap_or(usize::MAX).min(60);
                // A gap in the reports is a gap here (F3).
                avg.resize(at, Value::Null);
                high.resize(at, Value::Null);
                let mean = sum.sum.checked_div(sum.ms.into()).unwrap_or(0);
                avg.push(u64::try_from(mean).unwrap_or(u64::MAX).into());
                high.push(sum.high.into());
            }
            if !avg.is_empty() {
                let mut both = Map::new();
                both.insert("avg".to_owned(), avg.into());
                both.insert("high".to_owned(), high.into());
                out.insert(figure.name().to_owned(), both.into());
            }
        }
        Value::from(out).to_string()
    }
}

/// A value to put in the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// `node/core-2/m/2026-12-24T21`.
    pub key: String,
    pub value: String,
    /// It is over, and won't be written again.
    pub last: bool,
}

/// The open views of everything that figures are about.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fold {
    /// By the start of their keys, such as `node/core-2`.
    open: BTreeMap<String, Vec<Open>>,
    now: u64,
}

impl Fold {
    /// Takes the figures of `of` over the `span_ms` that ended at `ended_ms`,
    /// from a record appended at `appended_ms`. Gives what is over since the
    /// last call, about anything.
    pub fn add(
        &mut self,
        of: &str,
        figures: &Figures,
        span_ms: u64,
        ended_ms: u64,
        appended_ms: u64,
    ) -> Vec<Written> {
        // Before time goes on, so that the last report of a minute is in what
        // is written of it.
        self.put(of, figures, span_ms, ended_ms, self.now.max(appended_ms));
        self.pass(appended_ms)
    }

    fn put(&mut self, of: &str, figures: &Figures, span_ms: u64, ended_ms: u64, now: u64) {
        // Nothing is of the future, and what waited for too long is of a view
        // that may be over.
        let ended = ended_ms.min(now).min(END);
        if figures.is_empty() || ended == 0 || ended.saturating_add(MAX_AGO_MS) < now {
            return;
        }
        // A span that ends with a minute is that minute's.
        let at = ended.saturating_sub(1);
        let open = self.open.entry(of.to_owned()).or_default();
        for length in Length::ALL {
            let (start, end) = length.around(at);
            let found = open
                .iter_mut()
                .find(|o| o.length == length && o.start == start);
            if let Some(found) = found {
                found.add(at, span_ms, figures);
                continue;
            }
            let mut new = Open {
                length,
                start,
                end,
                steps: BTreeMap::new(),
                unsaid: false,
                seen: 0,
            };
            new.seen = new.step_of(at);
            new.add(at, span_ms, figures);
            open.push(new);
        }
    }

    /// Time goes on to `now_ms`, with no report. Gives what is over since the
    /// last call.
    pub fn pass(&mut self, now_ms: u64) -> Vec<Written> {
        let before = self.now;
        self.now = self.now.max(now_ms);
        let mut out = Vec::new();
        // Nothing is over but at a minute's end.
        if before / MINUTE == self.now / MINUTE {
            return out;
        }
        let now = self.now;
        self.open.retain(|of, views| {
            views.retain_mut(|view| {
                let last = now > view.end.saturating_add(MAX_AGO_MS);
                // The hours and days wait for what may still come of them.
                let wait = if view.length == Length::Hour {
                    0
                } else {
                    MAX_AGO_MS
                };
                let step = view.step_of(now.saturating_sub(wait));
                if last || (view.unsaid && step > view.seen) {
                    view.seen = step;
                    view.unsaid = false;
                    out.push(Written {
                        key: format!("{of}/{}", view.length.key(view.start)),
                        value: view.value(),
                        last,
                    });
                }
                !last
            });
            !views.is_empty()
        });
        out
    }

    /// What `of` starts with is gone: its open views are forgotten.
    pub fn forget(&mut self, of: &str) {
        self.open.remove(of);
    }
}

/// The value of the key `…/now`.
pub fn now(figures: &Figures, ended_ms: u64) -> String {
    let mut out = Map::new();
    out.insert("format".to_owned(), 1.into());
    out.insert("at".to_owned(), ended_ms.into());
    for (figure, value) in figures.iter() {
        out.insert(figure.name().to_owned(), value.into());
    }
    Value::from(out).to_string()
}

/// A view, read back to draw it or to try a rule on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub start_ms: u64,
    pub step_ms: u64,
    figures: BTreeMap<Figure, Vec<Option<(u64, u64)>>>,
}

impl View {
    pub fn read(raw: &[u8]) -> Option<View> {
        let value: Value = serde_json::from_slice(raw).ok()?;
        let number = |key: &str| value.get(key).and_then(Value::as_u64);
        if number("format") != Some(1) {
            return None;
        }
        let mut figures = BTreeMap::new();
        for figure in Figure::ALL {
            let Some(both) = value.get(figure.name()) else {
                continue;
            };
            let list = |key: &str| both.get(key).and_then(Value::as_array);
            let steps = list("avg")?
                .iter()
                .zip(list("high")?)
                .map(|(avg, high)| Some((avg.as_u64()?, high.as_u64()?)))
                .collect();
            figures.insert(figure, steps);
        }
        Some(View {
            start_ms: number("start")?,
            step_ms: number("step_ms").filter(|ms| *ms != 0)?,
            figures,
        })
    }

    /// The average and the highest of a figure in each step, first to last.
    /// The steps after the last known one are left out.
    pub fn steps(&self, figure: Figure) -> &[Option<(u64, u64)>] {
        self.figures.get(&figure).map_or(&[], Vec::as_slice)
    }
}
