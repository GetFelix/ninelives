//! A machine's counters, from the text that the kernel and the services give,
//! and what two readings say of the time between them.
//!
//! The service opens the files. Here is only their text, so all of it runs in
//! a test. A counter that is lower than before started anew, as after a restart
//! or when a card was taken out and put back, and says nothing of this span.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Figure, Figures, share};

/// A machine's counters at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Node {
    /// Processor time in ticks: busy, and in all.
    pub cpu: Option<(u64, u64)>,
    /// Memory in KiB: in use, and in all.
    pub mem: Option<(u64, u64)>,
    /// The data partition in blocks: in use, and in all.
    pub data: Option<(u64, u64)>,
    /// Bytes read and written since the start, for each disk.
    pub disks: BTreeMap<String, (u64, u64)>,
    /// Bytes in and out since the start, for each network card.
    pub cards: BTreeMap<String, (u64, u64)>,
}

impl Node {
    /// The figures of the `span_ms` between an earlier reading and this one.
    pub fn since(&self, before: &Node, span_ms: u64) -> Figures {
        let mut out = Figures::default();
        if let (Some((busy, all)), Some((busy0, all0))) = (self.cpu, before.cpu)
            && let (Some(busy), Some(all)) = (busy.checked_sub(busy0), all.checked_sub(all0))
        {
            out.set(Figure::Cpu, share(busy, all));
        }
        if let Some((used, all)) = self.mem {
            out.set(Figure::Mem, share(used, all));
            out.set(Figure::MemKib, Some(all));
        }
        if let Some((used, all)) = self.data {
            out.set(Figure::Data, share(used, all));
        }
        let (rd, wr) = rates(&self.disks, &before.disks, span_ms);
        out.set(Figure::Rd, rd);
        out.set(Figure::Wr, wr);
        let (rx, tx) = rates(&self.cards, &before.cards, span_ms);
        out.set(Figure::Rx, rx);
        out.set(Figure::Tx, tx);
        out
    }
}

/// A VM's counters at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Vm {
    /// Microseconds of processor time since its slot started.
    pub cpu_us: Option<u64>,
    /// Bytes of memory that it takes of the machine.
    pub mem: Option<u64>,
    /// Bytes read and written, and bytes in and out, since it started.
    pub disk: Option<(u64, u64)>,
    pub net: Option<(u64, u64)>,
}

impl Vm {
    /// The figures of the `span_ms` between an earlier reading and this one,
    /// for a VM with `vcpus` processors.
    pub fn since(&self, before: &Vm, span_ms: u64, vcpus: u32) -> Figures {
        let mut out = Figures::default();
        let used = self.cpu_us.zip(before.cpu_us);
        let used = used.and_then(|(now, then)| now.checked_sub(then));
        let had = span_ms.saturating_mul(1000).saturating_mul(vcpus.into());
        out.set(Figure::Cpu, used.and_then(|used| share(used, had)));
        out.set(Figure::MemKib, self.mem.map(|bytes| bytes >> 10));
        let of = |now: Option<(u64, u64)>, then: Option<(u64, u64)>| match (now, then) {
            (Some((a, b)), Some((a0, b0))) => (rate(a, a0, span_ms), rate(b, b0, span_ms)),
            _ => (None, None),
        };
        let (rd, wr) = of(self.disk, before.disk);
        out.set(Figure::Rd, rd);
        out.set(Figure::Wr, wr);
        let (rx, tx) = of(self.net, before.net);
        out.set(Figure::Rx, rx);
        out.set(Figure::Tx, tx);
        out
    }
}

/// Bytes a second, unless the counter started anew.
fn rate(now: u64, before: u64, span_ms: u64) -> Option<u64> {
    let bytes = u128::from(now.checked_sub(before)?);
    let rate = bytes.saturating_mul(1000).checked_div(span_ms.into())?;
    u64::try_from(rate).ok()
}

/// The rates of all devices that both readings have. A device that came or
/// started anew counts from its next span. With none at all there is no rate.
fn rates(
    now: &BTreeMap<String, (u64, u64)>,
    before: &BTreeMap<String, (u64, u64)>,
    span_ms: u64,
) -> (Option<u64>, Option<u64>) {
    let both = || {
        now.iter()
            .filter_map(|(name, n)| Some((n, before.get(name)?)))
    };
    let sum = |rates: &mut dyn Iterator<Item = Option<u64>>| {
        rates.flatten().fold(None, |sum: Option<u64>, r| {
            Some(sum.unwrap_or(0).saturating_add(r))
        })
    };
    (
        sum(&mut both().map(|(n, b)| rate(n.0, b.0, span_ms))),
        sum(&mut both().map(|(n, b)| rate(n.1, b.1, span_ms))),
    )
}

/// `/proc/stat`: ticks that all processors were busy, and all ticks.
pub fn cpu(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().find_map(|l| l.strip_prefix("cpu "))?;
    // user, nice, system, idle, iowait, irq, softirq, steal. The two for
    // guests that follow are in user and nice already.
    let mut ticks = [0; 8];
    let mut words = line.split_ascii_whitespace();
    for t in &mut ticks {
        *t = words.next()?.parse().ok()?;
    }
    let [user, nice, system, idle, iowait, irq, softirq, steal] = ticks;
    let busy = sum(&[user, nice, system, irq, softirq, steal])?;
    Some((busy, sum(&[busy, idle, iowait])?))
}

/// `/proc/meminfo`: KiB in use, and in all. What the kernel can give back at
/// once isn't in use.
pub fn memory(meminfo: &str) -> Option<(u64, u64)> {
    let kib = |key: &str| {
        let line = meminfo.lines().find_map(|l| l.strip_prefix(key))?;
        let mut words = line.split_ascii_whitespace();
        let n: u64 = words.next()?.parse().ok()?;
        (words.next() == Some("kB")).then_some(n)
    };
    let all = kib("MemTotal:")?;
    Some((all.checked_sub(kib("MemAvailable:")?)?, all))
}

/// `/proc/diskstats`: bytes read and written of each disk in `disks`. The
/// caller names whole disks, since a partition's bytes are in its disk's too.
pub fn disks(diskstats: &str, disks: &BTreeSet<String>) -> BTreeMap<String, (u64, u64)> {
    let line = |line: &str| {
        let words: Vec<&str> = line.split_ascii_whitespace().take(14).collect();
        let name = words.get(2).filter(|name| disks.contains(**name))?;
        // Sectors here are 512 bytes, whatever the disk's own are.
        let bytes = |at: usize| words.get(at)?.parse::<u64>().ok()?.checked_mul(512);
        Some(((*name).to_owned(), (bytes(5)?, bytes(9)?)))
    };
    diskstats.lines().filter_map(line).collect()
}

/// `/proc/net/dev`: bytes in and out of each card in `cards`. The caller names
/// the machine's own, since a VM's bytes pass its tap and a bridge as well.
pub fn cards(dev: &str, cards: &BTreeSet<String>) -> BTreeMap<String, (u64, u64)> {
    let line = |line: &str| {
        let (name, rest) = line.split_once(':')?;
        let name = Some(name.trim()).filter(|name| cards.contains(*name))?;
        let words: Vec<&str> = rest.split_ascii_whitespace().collect();
        let bytes = |at: usize| words.get(at)?.parse::<u64>().ok();
        Some((name.to_owned(), (bytes(0)?, bytes(8)?)))
    };
    dev.lines().filter_map(line).collect()
}

/// `cpu.stat` of a control group: microseconds of processor time.
pub fn group_cpu(stat: &str) -> Option<u64> {
    let line = stat.lines().find_map(|l| l.strip_prefix("usage_usec "))?;
    line.trim().parse().ok()
}

/// What a service's metrics port says of `name`: the sum over its labels,
/// without what is after the point.
///
/// The text is a service's, which may have been broken into, so it is read a
/// line at a time and nothing in it is kept. `port` text is cut at 1 MiB.
pub fn metric(port: &str, name: &str) -> Option<u64> {
    let mut end = port.len().min(1 << 20);
    while !port.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let mut sum: Option<u64> = None;
    for line in port.get(..end)?.lines() {
        let Some(rest) = line.strip_prefix(name) else {
            continue;
        };
        let value = match rest.as_bytes().first() {
            Some(b' ' | b'\t') => rest,
            // A label's value may hold a brace, and never a bare quote.
            Some(b'{') => after_labels(rest)?,
            _ => continue,
        };
        // A time may follow the value.
        let word = value.split_ascii_whitespace().next()?;
        sum = Some(sum.unwrap_or(0).checked_add(whole(word)?)?);
    }
    sum
}

fn after_labels(text: &str) -> Option<&str> {
    let mut quoted = false;
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '}' if !quoted => return text.get(at.checked_add(1)?..),
            _ => {}
        }
    }
    None
}

/// A metric's number as a whole one. Below 0, or no number, is nothing.
fn whole(word: &str) -> Option<u64> {
    if let Ok(n) = word.parse::<u64>() {
        return Some(n);
    }
    let n: f64 = word.parse().ok()?;
    // Up to 2^63 a cast is exact enough, and never wraps.
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    (0.0..9.2e18).contains(&n).then_some(n as u64)
}

fn sum(ticks: &[u64]) -> Option<u64> {
    ticks.iter().try_fold(0_u64, |sum, t| sum.checked_add(*t))
}
