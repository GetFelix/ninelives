//! A create wizard generated from a request schema (`form` in the widget
//! set). Its steps come from the plugin's create action and its fields from
//! the request type's schema; mission control knows neither ahead of time.
//! The plan it shows before Submit is the request and admission's answer:
//! the grant, the request's own checks, and whether a machine serving the
//! plugin can hold it. Which machine is the placement controller's choice,
//! made after admission, so the plan names the machines that fit.

use crate::data::Machine;
use crate::plugins::{Object, Plugin};

/// One field of a request schema.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Field {
    pub(crate) name: &'static str,
    /// The wizard step it belongs to.
    pub(crate) step: &'static str,
    pub(crate) label: &'static str,
    pub(crate) input: Input,
    pub(crate) default: &'static str,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Input {
    Text,
    /// Several lines, such as cloud-init user data.
    Lines,
    Number {
        min: u32,
        max: u32,
    },
    Choice(&'static [&'static str]),
}

/// The images the sample's image library holds (#328).
pub(crate) const IMAGES: &[&str] = &[
    "debian-13-cloud",
    "ubuntu-24.04-cloud",
    "alpine-3.21-cloud",
    "win-server-2025.iso",
];

/// The schema of request type `request`, as the plugin's bundle declares it.
pub(crate) fn schema(request: &str) -> Option<Vec<Field>> {
    let f = |name, step, label, input, default| Field {
        name,
        step,
        label,
        input,
        default,
    };
    (request == "ninelives:vm/create@1").then(|| {
        vec![
            f("name", "image", "Name", Input::Text, "web-1"),
            f(
                "image",
                "image",
                "Image",
                Input::Choice(IMAGES),
                "debian-13-cloud",
            ),
            f(
                "vcpus",
                "size",
                "vCPUs",
                Input::Number { min: 1, max: 32 },
                "2",
            ),
            f(
                "memory_gib",
                "size",
                "Memory, GiB",
                Input::Number { min: 1, max: 256 },
                "4",
            ),
            f(
                "disk_gib",
                "disks",
                "Root disk, GiB",
                Input::Number { min: 8, max: 4096 },
                "40",
            ),
            f(
                "storage",
                "disks",
                "Storage",
                Input::Choice(&["storage-local"]),
                "storage-local",
            ),
            f(
                "network",
                "network",
                "Network",
                Input::Choice(&["lab"]),
                "lab",
            ),
            f("hostname", "cloud-init", "Hostname", Input::Text, "web-1"),
            f(
                "user_data",
                "cloud-init",
                "User data",
                Input::Lines,
                "#cloud-config\nusers:\n  - name: ops\n    ssh_authorized_keys: []",
            ),
        ]
    })
}

/// The wizard's values, by field name.
pub(crate) type Values = Vec<(&'static str, String)>;

pub(crate) fn defaults(fields: &[Field]) -> Values {
    fields
        .iter()
        .map(|f| (f.name, f.default.to_string()))
        .collect()
}

fn value<'a>(values: &'a Values, name: &str) -> &'a str {
    values
        .iter()
        .find(|(k, _)| *k == name)
        .map_or("", |(_, v)| v.as_str())
}

/// The request as it would be written: its type, then each field. Text is
/// escaped by the page, which renders it as text.
pub(crate) fn request(request: &str, fields: &[Field], values: &Values) -> String {
    let mut out = vec![format!("publish sys.intake  {request}")];
    for f in fields {
        let v = value(values, f.name);
        let shown = if f.input == Input::Lines {
            format!("{} lines", v.lines().count())
        } else {
            v.to_string()
        };
        out.push(format!("  {:<11} {shown}", f.name));
    }
    out.join("\n")
}

/// One check in the plan.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Check {
    pub(crate) what: &'static str,
    pub(crate) result: Result<String, String>,
}

/// A name a resource can take: 1 to 63 of `a-z`, `0-9` and `-`, starting
/// with a letter, as a hostname label.
fn good_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=63).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.last()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The object a create names, `<noun>:<name>`, which admission checks the
/// grant on.
pub(crate) fn object(noun: &str, values: &Values) -> String {
    format!("{noun}:{}", value(values, "name"))
}

fn number(values: &Values, fields: &[Field], name: &str) -> Result<u32, String> {
    let raw = value(values, name);
    let n: u32 = raw
        .trim()
        .parse()
        .map_err(|_| format!("{name} is not a whole number"))?;
    match fields.iter().find(|f| f.name == name).map(|f| &f.input) {
        Some(Input::Number { min, max }) if n < *min || n > *max => {
            Err(format!("{name} must be {min} to {max}"))
        }
        _ => Ok(n),
    }
}

/// What a name or hostname must be.
const LABEL: &str = "1 to 63 of a-z, 0-9 and -, starting with a letter and not ending with -";

/// vCPUs and GiB of memory left on `m` for a new VM. Every VM placed on the
/// machine keeps its vCPUs and memory, a stopped one too, so starting it
/// again never fails for room. The machine's reported memory in use already
/// holds its running VMs, so a stopped VM's memory is counted on top of it.
pub(crate) fn room(m: &Machine, objects: &[Object]) -> (u32, u32) {
    let on: Vec<&Object> = objects
        .iter()
        .filter(|o| o.host.as_deref() == Some(m.id) && o.field("vcpus").is_some())
        .collect();
    let vcpus = on
        .iter()
        .filter_map(|o| o.field("vcpus")?.parse::<u32>().ok())
        .fold(0u32, u32::saturating_add);
    let stopped_mem = on
        .iter()
        .filter(|o| o.state == "stopped")
        .filter_map(|o| {
            o.field("memory")?
                .split_whitespace()
                .next()?
                .parse::<u32>()
                .ok()
        })
        .fold(0u32, u32::saturating_add);
    let used_mem = m
        .mem_gib
        .saturating_mul(m.mem_pct.unwrap_or(100))
        .checked_div(100)
        .unwrap_or(m.mem_gib)
        .saturating_add(stopped_mem);
    (
        m.cores.saturating_sub(vcpus),
        m.mem_gib.saturating_sub(used_mem),
    )
}

/// Admission's answer to the create, check by check. `may` is the person's
/// grant check for the action.
pub(crate) fn plan(
    plugin: &Plugin,
    fields: &[Field],
    values: &Values,
    machines: &[Machine],
    objects: &[Object],
    may: Result<(), String>,
) -> Vec<Check> {
    let name = value(values, "name");
    // A volume may have a VM's name.
    let taken = |o: &Object| o.name == name && plugin.kinds.iter().any(|k| k.kind == o.kind);
    let mut checks = vec![Check {
        what: "Grant",
        result: may.map(|()| "your role holds it".to_string()),
    }];
    checks.push(Check {
        what: "Name",
        result: if !good_name(name) {
            Err(LABEL.to_string())
        } else if objects.iter().any(taken) {
            Err(format!("{name} exists already"))
        } else {
            Ok(name.to_string())
        },
    });
    if fields.iter().any(|f| f.name == "hostname") {
        let host = value(values, "hostname");
        checks.push(Check {
            what: "Hostname",
            result: if good_name(host) {
                Ok(host.to_string())
            } else {
                Err(LABEL.to_string())
            },
        });
    }
    let image = value(values, "image");
    checks.push(Check {
        what: "Image",
        result: if IMAGES.contains(&image) {
            Ok(format!("{image}, in the image library"))
        } else {
            Err(format!("{image} is not in the image library"))
        },
    });
    let size = number(values, fields, "vcpus")
        .and_then(|v| Ok((v, number(values, fields, "memory_gib")?)))
        .and_then(|s| number(values, fields, "disk_gib").map(|_| s));
    let fits = match &size {
        Err(why) => Err(why.clone()),
        Ok((vcpus, mem)) => {
            let hosts: Vec<&str> = machines
                .iter()
                .filter(|m| !m.lost() && plugin.serving.contains(&m.id))
                .filter(|m| {
                    let (c, g) = room(m, objects);
                    c >= *vcpus && g >= *mem
                })
                .map(|m| m.id)
                .collect();
            if hosts.is_empty() {
                Err(format!(
                    "no machine up that serves {} has {vcpus} vCPUs and {mem} GiB free",
                    plugin.id
                ))
            } else {
                Ok(format!("fits on {}; placement picks one", hosts.join(", ")))
            }
        }
    };
    checks.push(Check {
        what: "A machine can hold it",
        result: fits,
    });
    checks
}

pub(crate) fn admitted(checks: &[Check]) -> bool {
    checks.iter().all(|c| c.result.is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data;
    use crate::plugins;

    fn vm_plugin() -> Plugin {
        plugins::sample()
            .into_iter()
            .find(|p| p.id == "ninelives:vm-qemu")
            .unwrap()
    }

    fn set(values: &mut Values, name: &'static str, v: &str) {
        for (k, old) in values.iter_mut() {
            if *k == name {
                *old = v.to_string();
            }
        }
    }

    fn check(values: &Values) -> Vec<Check> {
        let fields = schema("ninelives:vm/create@1").unwrap();
        plan(
            &vm_plugin(),
            &fields,
            values,
            &data::machines(),
            &plugins::objects(),
            Ok(()),
        )
    }

    #[test]
    fn every_step_the_plugin_declares_has_fields() {
        let plugins = plugins::sample();
        let (_, vm) = plugins::by_noun(&plugins, "vm").unwrap();
        let create = vm.action("create").unwrap();
        let fields = schema(create.request).unwrap();
        for step in create.steps {
            assert!(fields.iter().any(|f| f.step == *step), "{step}");
        }
        assert!(fields.iter().all(|f| create.steps.contains(&f.step)));
    }

    #[test]
    fn the_defaults_would_be_admitted() {
        let fields = schema("ninelives:vm/create@1").unwrap();
        let checks = check(&defaults(&fields));
        assert!(admitted(&checks), "{checks:?}");
        let text = request("ninelives:vm/create@1", &fields, &defaults(&fields));
        assert!(text.starts_with("publish sys.intake  ninelives:vm/create@1\n  name"));
        assert!(text.contains("user_data   4 lines"), "{text}");
    }

    #[test]
    fn a_taken_name_a_bad_size_or_no_room_is_refused() {
        let fields = schema("ninelives:vm/create@1").unwrap();
        let mut v = defaults(&fields);
        set(&mut v, "name", "build-runner");
        assert!(!admitted(&check(&v)));
        // A volume of that name does not take it.
        let mut v = defaults(&fields);
        set(&mut v, "name", "pgdata");
        assert!(admitted(&check(&v)));
        let mut v = defaults(&fields);
        set(&mut v, "name", "Web_1");
        assert!(!admitted(&check(&v)));
        let mut v = defaults(&fields);
        set(&mut v, "vcpus", "40");
        let c = check(&v);
        assert_eq!(
            c.last().unwrap().result,
            Err("vcpus must be 1 to 32".to_string())
        );
        // 32 vCPUs fit nowhere: worker-1 and worker-3 have VMs, and worker-2
        // is lost.
        let mut v = defaults(&fields);
        set(&mut v, "vcpus", "32");
        assert!(c.iter().any(|c| c.what == "A machine can hold it"));
        assert!(check(&v).last().unwrap().result.is_err());
    }

    #[test]
    fn a_missing_grant_refuses_it() {
        let fields = schema("ninelives:vm/create@1").unwrap();
        let checks = plan(
            &vm_plugin(),
            &fields,
            &defaults(&fields),
            &data::machines(),
            &plugins::objects(),
            Err("Needs vm.create".to_string()),
        );
        assert!(!admitted(&checks));
    }

    #[test]
    fn room_counts_the_vms_on_a_machine() {
        let machines = data::machines();
        let w1 = machines.iter().find(|m| m.id == "worker-1").unwrap();
        // 32 cores less build-runner's 8 and win-test's 4.
        // 128 GiB less the 60 in use and stopped win-test's 8.
        assert_eq!(room(w1, &plugins::objects()), (20, 60));
    }

    #[test]
    fn a_name_is_a_hostname_label() {
        assert!(good_name("web-1"));
        assert!(!good_name("web-"));
        assert!(!good_name("-web"));
        assert!(!good_name("1web"));
        assert!(!good_name(""));
    }

    #[test]
    fn the_hostname_is_checked_and_the_grant_is_on_the_named_object() {
        let fields = schema("ninelives:vm/create@1").unwrap();
        let values: Values = defaults(&fields)
            .into_iter()
            .map(|(k, v)| match k {
                "hostname" => (k, "web-".to_string()),
                _ => (k, v),
            })
            .collect();
        assert_eq!(object("vm", &values), "vm:web-1");
        let checks = plan(
            &plugins::sample()[0],
            &fields,
            &values,
            &data::machines(),
            &plugins::objects(),
            Ok(()),
        );
        let host = checks.iter().find(|c| c.what == "Hostname").unwrap();
        assert!(host.result.is_err());
    }
}
