//! Alert rules and where they notify (#339). A rule is a record, so who set
//! it and when is on the log, and whether it fired is a decision a workload
//! made over the collector's reports, which replay can check. Sending the
//! notification is an effect (0013), so a mail or webhook is sent at most
//! once per firing, under the alerting workload's lease.
//!
//! This build evaluates the sample's rules over the sample's figures, the
//! same way the workload would, so a preview of a new rule shows whether it
//! would be firing now.

/// What a rule watches.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Metric {
    Cpu,
    Memory,
    Disk,
    /// Seconds since the machine's last report.
    Silent,
}

impl Metric {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Metric::Cpu => "cpu %",
            Metric::Memory => "memory %",
            Metric::Disk => "disk %",
            Metric::Silent => "seconds since last report",
        }
    }
}

/// Where a firing goes: an effect kind and its target.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Target {
    pub(crate) name: &'static str,
    pub(crate) effect: &'static str,
    /// The address, shown to people with the grant to see targets; a
    /// webhook's secret is a credential the executor resolves, never here.
    pub(crate) to: &'static str,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Rule {
    pub(crate) name: String,
    /// A machine id, a VM name, or `*` for every machine.
    pub(crate) subject: String,
    pub(crate) metric: Metric,
    pub(crate) above: u32,
    /// How many consecutive reports must be above, so one spike does not page.
    pub(crate) for_reports: u32,
    pub(crate) target: &'static str,
    pub(crate) set_by: &'static str,
}

impl Rule {
    /// The record a rule is written as.
    pub(crate) fn record(&self) -> String {
        format!(
            "publish sys.alerts  ninelives:alert/rule@1\n  name        {}\n  subject     {}\n  metric      {}\n  above       {}\n  for         {} reports\n  target      {}",
            self.name,
            self.subject,
            self.metric.name(),
            self.above,
            self.for_reports,
            self.target
        )
    }

    /// Whether the rule is firing over `reports`, oldest first: the last
    /// `for_reports` of them are all above. Fewer reports than that never
    /// fire.
    pub(crate) fn firing(&self, reports: &[u32]) -> bool {
        let n = usize::try_from(self.for_reports).unwrap_or(usize::MAX);
        n > 0 && reports.len() >= n && reports.iter().rev().take(n).all(|v| *v > self.above)
    }

    /// The subjects the rule covers among `machines`.
    pub(crate) fn covers(&self, subject: &str) -> bool {
        self.subject == "*" || self.subject == subject
    }
}

pub(crate) fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "ops-pager",
            effect: "ninelives:notify/webhook@1",
            to: "https://pager.example/hooks/lab-west",
        },
        Target {
            name: "oncall-mail",
            effect: "ninelives:notify/mail@1",
            to: "oncall@getfelix.dev",
        },
    ]
}

pub(crate) fn rules() -> Vec<Rule> {
    let r = |name: &str, subject: &str, metric, above, for_reports, target| Rule {
        name: name.to_string(),
        subject: subject.to_string(),
        metric,
        above,
        for_reports,
        target,
        set_by: "gabriel@getfelix.dev",
    };
    vec![
        r("machine-silent", "*", Metric::Silent, 120, 1, "ops-pager"),
        r("cpu-busy", "*", Metric::Cpu, 90, 5, "ops-pager"),
        r("memory-high", "*", Metric::Memory, 80, 3, "oncall-mail"),
        r(
            "pg-replica-disk",
            "pg-replica",
            Metric::Disk,
            90,
            2,
            "oncall-mail",
        ),
    ]
}

/// The last reports of `metric` for `subject` in the sample, oldest first.
pub(crate) fn reports(subject: &str, metric: Metric) -> Vec<u32> {
    match (subject, metric) {
        // worker-2 stopped reporting at 13:52:02; the reading is 14:05.
        ("worker-2", Metric::Silent) => vec![1, 1, 778],
        (_, Metric::Silent) => vec![1, 1, 1],
        // gpu-1 holds a model in memory.
        ("gpu-1", Metric::Memory) => vec![81, 81, 81],
        ("pg-replica", Metric::Disk) => vec![71, 72, 72],
        (_, Metric::Memory) => vec![50, 52, 51],
        (_, Metric::Disk) => vec![20, 20, 21],
        (_, Metric::Cpu) => vec![30, 34, 31],
    }
}

/// The subjects each rule is firing for, given the subjects there are.
pub(crate) fn firing<'a>(rule: &Rule, subjects: &[&'a str]) -> Vec<&'a str> {
    subjects
        .iter()
        .copied()
        .filter(|s| rule.covers(s) && rule.firing(&reports(s, rule.metric)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str) -> Rule {
        rules().into_iter().find(|r| r.name == name).unwrap()
    }

    #[test]
    fn a_rule_fires_only_when_enough_reports_are_above() {
        let r = Rule {
            for_reports: 3,
            ..rule("memory-high")
        };
        assert!(r.firing(&[10, 81, 82, 90]));
        assert!(!r.firing(&[81, 82, 80]));
        assert!(!r.firing(&[90, 90]));
        assert!(
            !Rule {
                for_reports: 0,
                ..r
            }
            .firing(&[99])
        );
    }

    #[test]
    fn the_sample_fires_for_the_lost_machine_and_the_model_host() {
        let subjects = ["core-1", "worker-2", "gpu-1", "pg-replica"];
        assert_eq!(firing(&rule("machine-silent"), &subjects), vec!["worker-2"]);
        assert_eq!(firing(&rule("memory-high"), &subjects), vec!["gpu-1"]);
        assert!(firing(&rule("pg-replica-disk"), &subjects).is_empty());
    }

    #[test]
    fn every_rule_names_a_target_and_its_record_says_so() {
        let names: Vec<_> = targets().iter().map(|t| t.name).collect();
        for r in rules() {
            assert!(names.contains(&r.target), "{}", r.name);
            assert!(r.record().contains(&format!("target      {}", r.target)));
        }
    }
}
