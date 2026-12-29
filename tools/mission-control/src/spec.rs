//! A workload's spec, in the words its page shows. In the desktop build only.

use std::collections::BTreeMap;

use ninelives_reader::cluster::Standing;
use ninelives_reader::path::StreamRef;
use ninelives_reader::status::WorkloadSpec;

use crate::data::thousands;
use crate::follow::clean;
use crate::links::{Read, Ties};

/// What a person asks of a spec. Its text can be anything.
pub(crate) fn facts(id: &str, spec: &WorkloadSpec) -> Vec<(&'static str, String)> {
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
    // Several inputs are stepped in the order of a merge log.
    let step = if spec.merged() { "step" } else { "input" };
    for upgrade in spec.upgrades.iter().rev().take(UPGRADES) {
        let sure = if upgrade.provisional {
            ", not confirmed yet"
        } else {
            ""
        };
        facts.push((
            "Upgrade",
            format!(
                "{} from {step} @{}{sure}",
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
        facts.push((
            "Placed with",
            all(&mut group.members.iter().filter(|m| *m != id).cloned()),
        ));
    }
    if let Some(view) = &spec.view {
        facts.push(("Keeps", format!("the newest {} of each key", clean(view))));
    }
    // The ones in force after every upgrade. A program that goes by names
    // lists no effects, since the names say what it may ask for.
    let names = spec.names_at(u64::MAX);
    if !names.is_empty() {
        let mut each = names.iter().map(|(name, is)| format!("{name} {}", is.to));
        facts.push(("Names", all(&mut each)));
    }
    let mut kinds = spec.effects.kinds.clone();
    kinds.extend(names.kinds());
    facts.push((
        "May ask for",
        if kinds.is_empty() {
            "nothing outside the log".to_string()
        } else {
            all(&mut kinds.into_iter())
        },
    ));
    let mut credentials = spec.effects.credentials.clone();
    credentials.extend(names.credentials());
    if !credentials.is_empty() {
        facts.push(("May use the credentials", all(&mut credentials.into_iter())));
    }
    facts.push((
        "Limits",
        format!(
            "{} of memory, {} fuel a call",
            memory(spec.limits.max_memory_bytes),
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

/// What feeds it. The reader checked the streams' names, and a setting's value
/// is shown only in a field, as it is, since a second program can start with it.
pub(crate) fn ties(at: &Standing) -> Ties {
    let output = |stream: &String| at.reads_output.get(stream).map(|name| clean(name));
    let label = |name: &str| at.spec.labels.get(name).map(|value| clean(value));
    let entry = label("library.publisher").zip(label("library.entry"));
    let settings = at.spec.settings.iter();
    Ties {
        reads: at
            .spec
            .inputs
            .iter()
            .map(|stream| Read::of(stream, output(stream).as_deref()))
            .collect(),
        entry: entry.map(|(publisher, name)| format!("{publisher}/{name}")),
        settings: settings
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
    }
}

/// Bytes in the largest unit that says them exactly.
fn memory(bytes: u64) -> String {
    for (shift, unit) in [(30_u32, "GiB"), (20, "MiB"), (10, "KiB")] {
        let n = bytes >> shift;
        if n > 0 && n << shift == bytes {
            return format!("{} {unit}", thousands(n));
        }
    }
    format!("{} bytes", thousands(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(inputs: &str, more: &str) -> Vec<(&'static str, String)> {
        let spec =
            format!(r#"{{"module":"aa",{inputs},"output":"wl.x.out","state":"running"{more}}}"#);
        facts("x", &WorkloadSpec::decode(spec.as_bytes()).unwrap())
    }

    fn all<'a>(facts: &'a [(&'static str, String)], name: &str) -> Vec<&'a str> {
        let named = facts.iter().filter(|(n, _)| *n == name);
        named.map(|(_, v)| v.as_str()).collect()
    }

    const TWO: &str = r#""inputs":["wl.stats.out","sensors.humidity"]"#;
    const UPGRADES: &str =
        r#","upgrades":[{"at":5,"module":"bb"},{"at":9,"module":"cc","provisional":true}]"#;

    #[test]
    fn a_program_that_goes_by_names_says_what_each_is() {
        let named = said(
            r#""inputs":["shop.products","shop.sales"]"#,
            r#","names":{"in":{"read":"shop.sales"},"reference":{"read":"shop.products"},
                "rates":{"ask":{"kind":"felixd:http/fetch@0.1.0","target":"https://rates.example/","credential":"rates"}}}"#,
        );
        assert_eq!(
            all(&named, "Names"),
            [
                "in reads shop.sales, rates asks felixd:http/fetch@0.1.0 on \
                 https://rates.example/ with credential rates, reference reads shop.products"
            ]
        );
        assert_eq!(all(&named, "May ask for"), ["felixd:http/fetch@0.1.0"]);
        assert_eq!(all(&named, "May use the credentials"), ["rates"]);
        assert!(all(&said(TWO, ""), "Names").is_empty());
    }

    #[test]
    fn a_plain_spec_says_what_it_reads_and_its_limits() {
        let plain = said(TWO, "");
        assert_eq!(
            all(&plain, "Reads"),
            ["/proc/stats, /stream/sensors.humidity"]
        );
        assert_eq!(all(&plain, "Module"), ["aa"]);
        assert_eq!(all(&plain, "May ask for"), ["nothing outside the log"]);
        assert_eq!(
            all(&plain, "Limits"),
            ["64 MiB of memory, 50,000,000 fuel a call"]
        );
        assert_eq!(plain.len(), 4, "{plain:?}");
    }

    #[test]
    fn an_upgrade_is_at_an_input_or_at_a_step_of_several() {
        let one = said(r#""input":"in""#, UPGRADES);
        assert_eq!(all(&one, "First module"), ["aa"]);
        assert_eq!(
            all(&one, "Upgrade"),
            ["cc from input @9, not confirmed yet", "bb from input @5"]
        );
        assert_eq!(all(&said(TWO, UPGRADES), "Upgrade")[1], "bb from step @5");
    }

    #[test]
    fn what_a_spec_adds_is_shown_and_made_safe() {
        let more = said(
            TWO,
            r#","owner":"p:\u202edev","labels":{"team":"a"},"on":{"zone":"b"},"view":"alert","record":7,"skips":[3,4],"group":{"name":"g","members":["w","x"]},"effects":{"kinds":["felixd:http/fetch@0.1.0"],"credentials":["shop"]}"#,
        );
        for (name, value) in [
            ("Owner", "p:\u{fffd}dev"),
            ("Labels", "team=a"),
            ("Only on machines with", "zone=b"),
            ("Placed with", "w"),
            ("Keeps", "the newest alert of each key"),
            ("May ask for", "felixd:http/fetch@0.1.0"),
            ("May use the credentials", "shop"),
            ("Steps passed over", "2"),
            ("Record", "/sys/specs@7"),
        ] {
            assert_eq!(all(&more, name), [value], "{name}");
        }
    }

    #[test]
    fn memory_is_never_rounded() {
        for (bytes, said) in [
            (64 << 20, "64 MiB"),
            (512 << 10, "512 KiB"),
            (1_500, "1,500 bytes"),
        ] {
            assert_eq!(memory(bytes), said);
        }
    }
}
