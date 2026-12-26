//! Which name gets a certificate next, and when a failure is tried again.
//!
//! The authorities count: a few failures an hour for one name, and so many
//! certificates a week. Whoever goes past that waits for days, so this machine
//! keeps well below. It is a function of what it is told, the time included,
//! and starts empty after a restart.

use std::collections::BTreeMap;

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// Orders an hour, for all names together.
pub const PER_HOUR: usize = 5;

/// When to renew: a third of the life before its end, and up to a day (or a
/// tenth of the life, if that is less) after that, so that machines set up
/// together don't all ask at once. `pick` is any number, from this machine's
/// randomness.
pub fn renew_at(not_before: u64, not_after: u64, pick: u64) -> u64 {
    let life = not_after.saturating_sub(not_before);
    let third = life.checked_div(3).unwrap_or(0);
    let spread = life.checked_div(10).unwrap_or(0).min(DAY);
    not_after
        .saturating_sub(third)
        .saturating_add(pick.checked_rem(spread).unwrap_or(0))
}

/// Whether to warn: less than a fifth of its life is left.
pub fn is_late(not_before: u64, not_after: u64, now: u64) -> bool {
    let life = not_after.saturating_sub(not_before);
    not_after.saturating_sub(now) < life.checked_div(5).unwrap_or(0)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Name {
    /// When it is due.
    at: u64,
    /// Failures since the last certificate.
    failures: u32,
}

/// The open addresses' names and when each is due.
#[derive(Debug, Default)]
pub struct Plan {
    names: BTreeMap<String, Name>,
    /// When the last orders began, at most [`PER_HOUR`].
    orders: Vec<u64>,
}

impl Plan {
    pub fn new() -> Plan {
        Plan::default()
    }

    /// An address is open and its certificate is to be renewed `at`, or it has
    /// none, and `at` is now.
    pub fn open(&mut self, host: &str, at: u64) {
        let name = Name { at, failures: 0 };
        self.names.entry(host.to_owned()).or_insert(name);
    }

    pub fn close(&mut self, host: &str) {
        self.names.remove(host);
    }

    /// The name to order for now: the one that has been due longest. It counts
    /// as an order.
    pub fn next(&mut self, now: u64) -> Option<String> {
        self.orders.retain(|&at| now.saturating_sub(at) < HOUR);
        if self.orders.len() >= PER_HOUR {
            return None;
        }
        let due = self.names.iter().filter(|(_, name)| name.at <= now);
        let (host, _) = due.min_by_key(|(_, name)| name.at)?;
        self.orders.push(now);
        Some(host.clone())
    }

    /// Its certificate is there, and to be renewed `at`.
    pub fn done(&mut self, host: &str, at: u64) {
        if let Some(name) = self.names.get_mut(host) {
            *name = Name { at, failures: 0 };
        }
    }

    /// It failed: again after 10 minutes, then twice as long each time, up to a
    /// day, and never before the authority said.
    pub fn failed(&mut self, host: &str, now: u64, asked: Option<u64>) {
        if let Some(name) = self.names.get_mut(host) {
            let doubled = 1u64.checked_shl(name.failures).unwrap_or(u64::MAX);
            let wait = MINUTE.saturating_mul(10).saturating_mul(doubled).min(DAY);
            name.at = now.saturating_add(wait.max(asked.unwrap_or(0)));
            name.failures = name.failures.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_798_190_400;

    #[test]
    fn it_renews_with_a_third_left_and_warns_with_a_fifth() {
        let end = T + 90 * DAY;
        for pick in [0, 1, DAY - 1, DAY, u64::MAX] {
            let at = renew_at(T, end, pick);
            assert!((T + 60 * DAY..T + 61 * DAY).contains(&at), "{pick}");
            assert!(!is_late(T, end, at));
        }
        assert!(!is_late(T, end, T + 72 * DAY));
        assert!(is_late(T, end, T + 72 * DAY + 1));
        assert!(is_late(T, end, end + DAY));
        // Six days, which some authorities offer.
        let at = renew_at(T, T + 6 * DAY, u64::MAX);
        assert!((T + 4 * DAY..T + 5 * DAY).contains(&at));
        renew_at(end, T, 7);
        renew_at(0, 0, 7);
    }

    #[test]
    fn at_most_five_orders_an_hour() {
        let mut plan = Plan::new();
        for i in 0..8 {
            plan.open(&format!("h{i}.example"), T + i);
        }
        assert_eq!(plan.next(T - 1), None);
        let now = T + 100;
        for i in 0..5 {
            let host = plan.next(now + i).expect("one is due");
            assert_eq!(host, format!("h{i}.example"), "the longest due first");
            plan.done(&host, now + 60 * DAY);
        }
        assert_eq!(plan.next(now + HOUR - 1), None);
        assert_eq!(plan.next(now + HOUR).as_deref(), Some("h5.example"));
        assert_eq!(
            plan.next(now + HOUR),
            None,
            "the first of the five made room for one"
        );
    }

    #[test]
    fn a_name_that_fails_waits_longer_each_time() {
        let mut plan = Plan::new();
        plan.open("a.example", T);
        let mut now = T;
        let mut waits = Vec::new();
        for _ in 0..12 {
            assert!(plan.next(now).is_some());
            plan.failed("a.example", now, None);
            let mut wait = 0;
            while plan.next(now + wait).is_none() {
                wait += MINUTE;
            }
            plan.orders.clear();
            waits.push(wait / MINUTE);
            now += wait;
        }
        assert_eq!(
            waits,
            [10, 20, 40, 80, 160, 320, 640, 1280, 1440, 1440, 1440, 1440]
        );
        plan.failed("a.example", now, Some(3 * DAY));
        assert_eq!(plan.next(now + 3 * DAY - 1), None);
        assert!(plan.next(now + 3 * DAY).is_some());

        // Telling it again that the address is open changes nothing.
        plan.failed("a.example", now, None);
        plan.open("a.example", now);
        assert_eq!(plan.next(now + 60), None);
        plan.close("a.example");
        plan.done("a.example", 0);
        assert_eq!(plan.next(now + 30 * DAY), None);
    }
}
