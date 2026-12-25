//! A workload's spec, in the words its page shows. In the desktop build only.

use std::collections::BTreeMap;

use ninelives_reader::path::StreamRef;
use ninelives_reader::status::WorkloadSpec;

use crate::data::thousands;
use crate::follow::clean;

/// What a person asks of a spec. Its text can be anything.
pub(crate) fn facts(spec: &WorkloadSpec) -> Vec<(&'static str, String)> {
    /// The upgrades listed, newest first.
    const UPGRADES: usize = 5;
    let all = |of: &mut dyn Iterator<Item = String>| clean(&of.collect::<Vec<_>>().join(", "));
    let labels =
        |of: &BTreeMap<String, String>| all(&mut of.iter().map(|(k, v)| format!("{k}={v}")));
    let mut facts = vec![
        (
            "Reads",
            all(&mut spec.inputs.iter().map(|i| StreamRef::named(i).path())),
        ),
        (
            if spec.upgrades.is_empty() {
                "Module"
            } else {
                "First module"
            },
            clean(&spec.module),
        ),
    ];
    for upgrade in spec.upgrades.iter().rev().take(UPGRADES) {
        let sure = if upgrade.provisional {
            ", not confirmed yet"
        } else {
            ""
        };
        facts.push((
            "Upgrade",
            format!(
                "{} from input @{}{sure}",
                clean(&upgrade.module),
                thousands(upgrade.at)
            ),
        ));
    }
    if spec.upgrades.len() > UPGRADES {
        facts.push((
            "Older upgrades",
            spec.upgrades.len().saturating_sub(UPGRADES).to_string(),
        ));
    }
    if let Some(owner) = &spec.owner {
        facts.push(("Owner", clean(owner)));
    }
    if !spec.labels.is_empty() {
        facts.push(("Labels", labels(&spec.labels)));
    }
    if !spec.on.is_empty() {
        facts.push(("Only on machines with", labels(&spec.on)));
    }
    if let Some(group) = &spec.group {
        facts.push(("Placed with", all(&mut group.members.iter().cloned())));
    }
    if let Some(view) = &spec.view {
        facts.push(("Keeps", format!("the newest {} of each key", clean(view))));
    }
    facts.push((
        "May ask for",
        if spec.effects.kinds.is_empty() {
            "nothing outside the log".to_string()
        } else {
            all(&mut spec.effects.kinds.iter().cloned())
        },
    ));
    if !spec.effects.credentials.is_empty() {
        facts.push((
            "May use the credentials",
            all(&mut spec.effects.credentials.iter().cloned()),
        ));
    }
    facts.push((
        "Limits",
        format!(
            "{} MiB of memory, {} fuel a call",
            thousands(spec.limits.max_memory_bytes >> 20),
            thousands(spec.limits.fuel_per_call)
        ),
    ));
    if !spec.skips.is_empty() {
        facts.push(("Steps passed over", spec.skips.len().to_string()));
    }
    if let Some(record) = spec.record {
        facts.push(("Record", format!("/sys/specs@{record}")));
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(more: &str) -> BTreeMap<&'static str, String> {
        let spec = format!(
            r#"{{"module":"aa","inputs":["wl.stats.out","sensors.humidity"],"output":"wl.x.out","state":"running"{more}}}"#
        );
        facts(&WorkloadSpec::decode(spec.as_bytes()).unwrap())
            .into_iter()
            .collect()
    }

    #[test]
    fn what_it_reads_is_said_as_paths() {
        let plain = said("");
        assert_eq!(plain["Reads"], "/proc/stats, /stream/sensors.humidity");
        assert_eq!(plain["Module"], "aa");
        assert_eq!(plain["May ask for"], "nothing outside the log");
        assert!(plain["Limits"].starts_with("64 MiB"), "{plain:?}");
        assert!(!plain.contains_key("Owner") && !plain.contains_key("Record"));
    }

    #[test]
    fn what_a_spec_adds_is_shown_and_made_safe() {
        let more = said(
            r#","owner":"p:\u202edev","labels":{"team":"a"},"view":"alert","record":7,"upgrades":[{"at":5,"module":"bb"},{"at":9,"module":"cc","provisional":true}],"effects":{"kinds":["felixd:http/fetch@0.1.0"],"credentials":["shop"]}"#,
        );
        assert_eq!(more["Owner"], "p:\u{fffd}dev");
        assert_eq!(more["Labels"], "team=a");
        assert_eq!(more["First module"], "aa");
        assert_eq!(more["Upgrade"], "bb from input @5");
        assert_eq!(more["Record"], "/sys/specs@7");
        assert_eq!(more["May ask for"], "felixd:http/fetch@0.1.0");
        assert_eq!(more["May use the credentials"], "shop");
    }
}
