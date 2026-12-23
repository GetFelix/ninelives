//! Alert rules and where they notify (#339). A rule is a record, so who set
//! it and when is on the log, and whether it fired is a decision a workload
//! made over the collector's reports, which replay can check. Sending the
//! notification is an effect (0013), so a mail or webhook is sent at most
//! once per firing, under the alerting workload's lease.
//!
//! A machine that stops reporting sends nothing more, so the silent rule
//! cannot run over its reports. The alerting workload also wakes on a tick
//! (felixd's `time/now`), and at each tick it records, for every machine,
//! the seconds since that machine's last report; the silent rule runs over
//! those.
//!
//! This build evaluates the sample's rules over the sample's figures, the
//! same way the workload would, so a preview of a new rule shows whether it
//! would be firing now.

use crate::data;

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

    /// Whether the rule covers `subject`. `*` covers every machine and
    /// nothing else, so a machine rule never fires for a VM.
    pub(crate) fn covers(&self, subject: &Subject<'_>) -> bool {
        if self.subject == "*" {
            subject.machine
        } else {
            self.subject == subject.name
        }
    }

    /// What the rule waits for, in words.
    pub(crate) fn when(&self) -> String {
        match self.metric {
            Metric::Silent => format!(
                "no report from {} for over {} s, checked at each tick",
                self.subject, self.above
            ),
            m => format!(
                "{} over {} on {}, {} reports running",
                m.name(),
                self.above,
                self.subject,
                self.for_reports
            ),
        }
    }
}

/// Something a rule can name: a machine, or a resource such as a VM.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Subject<'a> {
    pub(crate) name: &'a str,
    pub(crate) machine: bool,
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

/// The sample's VMs' disk reports, oldest first. Machines' figures come
/// from [`data::machines`].
const VM_DISK: [(&str, [u32; 3]); 1] = [("pg-replica", [71, 72, 72])];

/// The last reports of `metric` for `subject` in the sample, oldest first.
/// The sample holds one figure per machine, its latest, so each of a
/// machine's last three reports is that figure. A machine that stopped
/// reporting has no reports since; for the silent rule, the values are the
/// seconds since its last report at the last three ticks.
pub(crate) fn reports(subject: &str, metric: Metric) -> Vec<u32> {
    if let Some(m) = data::machines().into_iter().find(|m| m.id == subject) {
        let figure = match metric {
            // worker-2's last report was 13:52:02; the last tick is 14:05:00.
            Metric::Silent if m.lost() => return vec![658, 718, 778],
            Metric::Silent => return vec![1, 1, 1],
            Metric::Cpu => m.cpu_pct,
            Metric::Memory => m.mem_pct,
            Metric::Disk => m.disk_pct,
        };
        return figure.map(|v| vec![v; 3]).unwrap_or_default();
    }
    match metric {
        Metric::Disk => VM_DISK
            .iter()
            .find(|(name, _)| *name == subject)
            .map(|(_, r)| r.to_vec())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// The subjects a rule is firing for, given the subjects there are.
pub(crate) fn firing<'a>(rule: &Rule, subjects: &[Subject<'a>]) -> Vec<&'a str> {
    subjects
        .iter()
        .filter(|s| rule.covers(s) && rule.firing(&reports(s.name, rule.metric)))
        .map(|s| s.name)
        .collect()
}

/// The sample's subjects: every machine, and the VMs the rules name.
pub(crate) fn subjects(rules: &[Rule]) -> Vec<Subject<'_>> {
    let mut out: Vec<Subject<'_>> = data::machines()
        .into_iter()
        .map(|m| Subject {
            name: m.id,
            machine: true,
        })
        .collect();
    for r in rules {
        if r.subject != "*" && !out.iter().any(|s| s.name == r.subject) {
            out.push(Subject {
                name: r.subject.as_str(),
                machine: false,
            });
        }
    }
    out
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
        let rules = rules();
        let subjects = subjects(&rules);
        assert_eq!(firing(&rule("machine-silent"), &subjects), vec!["worker-2"]);
        assert_eq!(firing(&rule("memory-high"), &subjects), vec!["gpu-1"]);
        assert!(firing(&rule("cpu-busy"), &subjects).is_empty());
        assert!(firing(&rule("pg-replica-disk"), &subjects).is_empty());
    }

    #[test]
    fn a_rule_on_every_machine_never_fires_for_a_vm() {
        let vm = Subject {
            name: "pg-replica",
            machine: false,
        };
        for r in rules().into_iter().filter(|r| r.subject == "*") {
            assert!(!r.covers(&vm), "{}", r.name);
        }
        let disk_full = Rule {
            subject: "*".to_string(),
            metric: Metric::Disk,
            above: 50,
            for_reports: 1,
            ..rule("pg-replica-disk")
        };
        assert!(!firing(&disk_full, &[vm]).contains(&"pg-replica"));
        assert!(disk_full.covers(&Subject {
            name: "storage-1",
            machine: true
        }));
    }

    #[test]
    fn reports_are_the_sample_machines_figures() {
        assert_eq!(reports("worker-3", Metric::Cpu), vec![71, 71, 71]);
        assert_eq!(reports("gpu-1", Metric::Memory), vec![81, 81, 81]);
        assert!(reports("worker-2", Metric::Cpu).is_empty());
        assert_eq!(reports("pg-replica", Metric::Disk), vec![71, 72, 72]);
    }

    #[test]
    fn the_silent_rule_is_described_by_ticks_not_reports() {
        let r = rule("machine-silent");
        assert!(r.when().contains("tick"));
        assert!(!r.when().contains("reports running"));
        assert!(rule("cpu-busy").when().contains("5 reports running"));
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
