//! `fx vm firewall list|allow|deny|clear|group <vm>`: per-NIC firewall rules
//! and security groups (#340).
//!
//! `list` reads the VM's latest granted description from admission and prints
//! each NIC's security groups and ordered firewall rules alongside the
//! admission decision offset so changes trace back with `fx why`.
//!
//! `allow`, `deny`, `clear`, and `group` emit a `ninelives:vm/reconfigure@1`
//! request through admission with optimistic concurrency (`--if` or the latest
//! granted request offset).

use std::fmt::Write as _;
use std::time::Duration;

use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::vms::{Described, VmSpecNic, spec as parse_spec};
use nl_vm_placement::body::{
    FirewallActionAsk, FirewallDirectionAsk, FirewallProtocolAsk, FirewallRuleAsk,
};
use serde_json::{Value, json};

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::escape;
use crate::typed::{Ask, FirewallOp, FirewallRuleSpec, Given, NicSelector};

use super::vm_name;

/// `fx vm firewall list <vm>`: reads per-NIC firewall rules and security groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FirewallList {
    pub(crate) name: String,
    pub(crate) nic: Option<NicSelector>,
    pub(crate) json: bool,
    pub(crate) conn: Box<ninelives_reader::conn::Conn>,
}

#[derive(Default)]
struct FwFlags {
    nic: Option<String>,
    direction: Option<String>,
    proto: Option<String>,
    port: Option<String>,
    cidr: Option<String>,
    comment: Option<String>,
    add: Option<String>,
    remove: Option<String>,
    all: bool,
    seen: Option<String>,
    wait: Option<String>,
}

impl FwFlags {
    fn given(&self) -> Vec<&'static str> {
        [
            ("--nic", self.nic.is_some()),
            ("--direction", self.direction.is_some()),
            ("--proto", self.proto.is_some()),
            ("--port", self.port.is_some()),
            ("--cidr", self.cidr.is_some()),
            ("--comment", self.comment.is_some()),
            ("--add", self.add.is_some()),
            ("--remove", self.remove.is_some()),
            ("--all", self.all),
            ("--if", self.seen.is_some()),
            ("--wait-secs", self.wait.is_some()),
        ]
        .into_iter()
        .filter(|(_, set)| *set)
        .map(|(flag, _)| flag)
        .collect()
    }
}

/// Parses `fx vm firewall ...` after the word `firewall`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut iter = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut flags = FwFlags::default();
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = iter.next() {
        let mut value = || {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        let once = |slot: &mut Option<String>, val: String| match slot.replace(val) {
            Some(_) => Err(format!("{arg} given twice")),
            None => Ok(()),
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--nic" => once(&mut flags.nic, value()?)?,
            "--direction" | "--dir" => once(&mut flags.direction, value()?)?,
            "--proto" | "--protocol" => once(&mut flags.proto, value()?)?,
            "--port" | "--ports" => once(&mut flags.port, value()?)?,
            "--cidr" => once(&mut flags.cidr, value()?)?,
            "--comment" => once(&mut flags.comment, value()?)?,
            "--add" => once(&mut flags.add, value()?)?,
            "--remove" => once(&mut flags.remove, value()?)?,
            "--all" if flags.all => return Err("--all given twice".to_owned()),
            "--all" => flags.all = true,
            "--if" => once(&mut flags.seen, value()?)?,
            "--wait-secs" => once(&mut flags.wait, value()?)?,
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx vm firewall",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }
    let usage = "give fx vm firewall list|allow|deny|clear|group <vm>";
    let (action, vm) = match words.as_slice() {
        [action, vm] => (*action, vm_name(vm)?),
        _ => return Err(usage.to_owned()),
    };
    let takes: &[&str] = match action {
        "list" => &["--nic"],
        "allow" | "deny" => &[
            "--nic",
            "--direction",
            "--proto",
            "--port",
            "--cidr",
            "--comment",
            "--if",
            "--wait-secs",
        ],
        "clear" => &["--nic", "--all", "--if", "--wait-secs"],
        "group" => &["--nic", "--add", "--remove", "--if", "--wait-secs"],
        _ => return Err(usage.to_owned()),
    };
    if let Some(flag) = flags.given().into_iter().find(|f| !takes.contains(f)) {
        return Err(format!("{flag} is not for fx vm firewall {action}"));
    }

    let nic = match flags.nic.as_deref() {
        None => None,
        Some(raw) => Some(parse_nic_selector(raw)?),
    };

    if action == "list" {
        return Ok(Command::VmFirewallList(Box::new(FirewallList {
            name: vm,
            nic,
            json,
            conn: conn(&given, env)?,
        })));
    }

    let seen = flags
        .seen
        .as_deref()
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| "--if is a request's offset on sys.intake, as fx vm describe says")
        })
        .transpose()?;
    let wait = match flags.wait.as_deref() {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    let target_nic = nic.unwrap_or(NicSelector::Index(0));

    let op = match action {
        "allow" | "deny" => {
            let rule = build_rule(action == "allow", &flags)?;
            FirewallOp::AddRule(rule)
        }
        "clear" => {
            if flags.all && flags.nic.is_some() {
                return Err("give either --nic or --all with fx vm firewall clear".to_owned());
            }
            FirewallOp::Clear {
                all_nics: flags.all,
            }
        }
        "group" => match (&flags.add, &flags.remove) {
            (Some(sg), None) => {
                check_sg_name(sg)?;
                FirewallOp::AddGroup(sg.clone())
            }
            (None, Some(sg)) => {
                check_sg_name(sg)?;
                FirewallOp::RemoveGroup(sg.clone())
            }
            (Some(_), Some(_)) => {
                return Err("give either --add or --remove with fx vm firewall group".to_owned());
            }
            (None, None) => {
                return Err("give --add <group> or --remove <group>".to_owned());
            }
        },
        _ => return Err(usage.to_owned()),
    };

    Ok(Command::Typed(Box::new(Given {
        ask: Ask::VmFirewall {
            vm,
            nic: target_nic,
            op,
            seen,
        },
        wait: Duration::from_secs(wait),
        json,
        conn: conn(&given, env)?,
    })))
}

fn parse_nic_selector(raw: &str) -> Result<NicSelector, String> {
    if let Ok(index) = raw.parse::<usize>() {
        if index >= 4 {
            return Err("--nic index is 0 to 3".to_owned());
        }
        return Ok(NicSelector::Index(index));
    }
    if ninelives_reader::path::valid_id(raw) {
        return Ok(NicSelector::Network(raw.to_owned()));
    }
    Err("--nic is a 0-based card index (0..3) or a network name".to_owned())
}

fn check_sg_name(sg: &str) -> Result<(), String> {
    if ninelives_reader::path::valid_id(sg) {
        Ok(())
    } else {
        Err(
            "a security group name is 1 to 64 of a-z, 0-9 and '-', starting with a letter or digit"
                .to_owned(),
        )
    }
}

fn build_rule(allow: bool, flags: &FwFlags) -> Result<FirewallRuleSpec, String> {
    let dir_str = flags.direction.as_deref().unwrap_or("ingress");
    let direction = match dir_str {
        "ingress" => FirewallDirectionAsk::Ingress,
        "egress" => FirewallDirectionAsk::Egress,
        _ => return Err("--direction is ingress or egress".to_owned()),
    };
    let proto_str = match (flags.proto.as_deref(), flags.port.is_some()) {
        (Some(p), _) => p,
        (None, true) => "tcp",
        (None, false) => "any",
    };
    let protocol = match proto_str {
        "any" => FirewallProtocolAsk::Any,
        "tcp" => FirewallProtocolAsk::Tcp,
        "udp" => FirewallProtocolAsk::Udp,
        "icmp" => FirewallProtocolAsk::Icmp,
        _ => return Err("--proto is any, tcp, udp or icmp".to_owned()),
    };
    let action = if allow {
        FirewallActionAsk::Allow
    } else {
        FirewallActionAsk::Drop
    };
    let ask = FirewallRuleAsk {
        direction,
        action,
        protocol,
        ports: flags.port.clone(),
        cidr: flags.cidr.clone(),
        comment: flags.comment.clone(),
    };
    // Validate with vm-placement's exact checks before sending.
    ask.to_rule().map_err(|e| e.to_string())?;
    Ok(FirewallRuleSpec {
        direction: dir_str.to_owned(),
        action: if allow { "allow" } else { "drop" }.to_owned(),
        protocol: proto_str.to_owned(),
        ports: flags.port.clone(),
        cidr: flags.cidr.clone(),
        comment: flags.comment.clone(),
    })
}

/// Formats `fx vm firewall list` output from a VM's latest granted description.
#[must_use]
pub(crate) fn render_list(
    vm: &str,
    body: &Value,
    decision: u64,
    seen: u64,
    nic_filter: Option<&NicSelector>,
    as_json: bool,
) -> String {
    let described = Described {
        body: body.clone(),
        decision,
        seen,
    };
    let parsed = parse_spec(&described);
    let selected: Vec<(usize, &VmSpecNic)> = parsed
        .nic_details
        .iter()
        .enumerate()
        .filter(|(idx, nic)| match nic_filter {
            None => true,
            Some(NicSelector::Index(want)) => idx == want,
            Some(NicSelector::Network(net)) => nic.network == *net,
        })
        .collect();

    if as_json {
        let nics: Vec<Value> = selected
            .iter()
            .map(|(idx, nic)| {
                let rules: Vec<Value> = nic
                    .firewall
                    .iter()
                    .map(|r| {
                        let mut obj = serde_json::Map::new();
                        obj.insert("direction".to_owned(), json!(r.direction));
                        obj.insert("action".to_owned(), json!(r.action));
                        obj.insert("protocol".to_owned(), json!(r.protocol));
                        if let Some(p) = &r.ports {
                            obj.insert("ports".to_owned(), json!(p));
                        }
                        if let Some(c) = &r.cidr {
                            obj.insert("cidr".to_owned(), json!(c));
                        }
                        if let Some(cm) = &r.comment {
                            obj.insert("comment".to_owned(), json!(cm));
                        }
                        Value::Object(obj)
                    })
                    .collect();
                json!({
                    "nic": idx,
                    "network": nic.network,
                    "security_groups": nic.security_groups,
                    "firewall": rules,
                })
            })
            .collect();
        let out = json!({
            "vm": vm,
            "decision": decision,
            "if": seen,
            "why": format!("/proc/admission@{decision}"),
            "nics": nics,
        });
        return serde_json::to_string_pretty(&out).unwrap_or_else(|_| out.to_string()) + "\n";
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "VM {vm} (decision wl.admission.out:{decision}, --if {seen}, trace: fx why /proc/admission@{decision})"
    );
    if selected.is_empty() {
        let _ = writeln!(out, "  (no matching network cards)");
        return out;
    }
    for (idx, nic) in selected {
        let groups = if nic.security_groups.is_empty() {
            "none".to_owned()
        } else {
            nic.security_groups.join(", ")
        };
        let _ = writeln!(
            out,
            "NIC {idx} ({})  security groups: {groups}",
            nic.network
        );
        if nic.firewall.is_empty() {
            let _ = writeln!(out, "  (no explicit firewall rules)");
        } else {
            for (r_idx, r) in nic.firewall.iter().enumerate() {
                let ports = r.ports.as_deref().unwrap_or("*");
                let cidr = r.cidr.as_deref().unwrap_or("0.0.0.0/0");
                let comment = r
                    .comment
                    .as_deref()
                    .map(|c| format!("  # {c}"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  [{r_idx}] {:<7} {:<5} {:<4} ports={:<11} cidr={cidr}{comment}",
                    r.direction, r.action, r.protocol, ports
                );
            }
        }
    }
    out
}
