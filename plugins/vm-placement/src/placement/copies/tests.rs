#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use serde_json::{Value, json};

use super::super::{Input, NicOut, VM, VOLUME};
use super::*;
use crate::pick::{Machine, PLUGINS, Reason};
use crate::placement::action;
use crate::placement::tests::cause;

/// What is kept of copies fits the VMs and volumes that there are. Adds each
/// machine's parts to `lists`.
pub(in crate::placement) fn whole(p: &Placement, lists: &mut BTreeMap<String, Lists>) {
    for copy in p.copies.values() {
        assert!(!copy.vms.is_empty());
        for (host, part) in &copy.parts {
            if copy.stage.told().is_some() {
                let l = lists.entry(host.clone()).or_default();
                l.copies.insert(format!("{}.{host}", copy.id));
                assert!(!matches!(part.said, Said::GaveUp(_)));
            }
        }
    }
    for (name, vm) in &p.vms {
        let Some(of) = &vm.rare.copy else {
            assert_ne!(vm.phase, Phase::Cloning);
            continue;
        };
        let copy = &p.copies[&of.name];
        assert_eq!(copy.id, of.id);
        assert!(copy.vms.contains(name));
        assert_eq!(vm.phase == Phase::Cloning, copy.stage.making());
        match copy.stage {
            Stage::Over => assert!(matches!(vm.phase, Phase::Deleting { .. })),
            Stage::Kept if vm.phase == Phase::Live => assert!(!of.trying),
            _ => {}
        }
        let volumes = vm.disks.iter().filter_map(|d| p.vols.get(d));
        for id in volumes.filter_map(|v| v.rare.of_try.as_ref()) {
            assert_eq!(*id, copy.id);
        }
    }
    // A clone made for a try is a disk of a VM of that copy, always.
    for (name, vol) in &p.vols {
        if vol.rare.of_try.is_some() {
            let vm = &p.vms[vol.attached.as_ref().unwrap()];
            assert_eq!(vm.of_try(), vol.rare.of_try.as_deref());
            assert!(vm.disks.contains(name));
        }
    }
}

/// The machines, with the drivers doing what they are told of volumes and VMs.
struct Run {
    p: Placement,
    offset: u64,
    out: Vec<Output>,
}

fn machine(memory_mib: u64, pool_gib: u64) -> Machine {
    Machine {
        vcpus: 16,
        memory_mib,
        pool_bytes: pool_gib << 30,
        labels: BTreeSet::new(),
        plugins: PLUGINS.iter().map(|p| (*p).to_owned()).collect(),
        heard: BTreeMap::new(),
        arm: false,
        stops_ms: 0,
        migrate_addr: None,
    }
}

impl Run {
    /// Two machines of which each has room for one VM of [`Self::app`], the
    /// app's network and its copy's.
    fn new() -> Run {
        let mut run = Run {
            p: Placement::new(),
            offset: 0x100,
            out: Vec::new(),
        };
        for host in ["pve-1", "pve-2"] {
            let facts = Some(machine(8192, 100));
            let host = host.to_owned();
            run.step(Input::Machine { host, facts });
        }
        run.network("shop-net", 120, None);
        run.network("office", 7, None);
        run
    }

    fn step(&mut self, input: Input) -> &[Output] {
        self.out = self.p.step(input);
        super::super::tests::whole(&self.p);
        &self.out
    }

    fn network(&mut self, name: &str, vlan: u16, copy: Option<&str>) {
        self.step(Input::Network {
            name: name.to_owned(),
            vlan: Some(vlan),
            copy: copy.map(str::to_owned),
            addr: None,
        });
    }

    /// A request, and what came of it at once.
    fn ask(&mut self, kind: &str, name: &str, body: Value) -> Outcome {
        self.offset += 1;
        let kind = format!("ninelives:{kind}@1");
        let cause = Cause {
            stream: "wl.admission.out".to_owned(),
            offset: self.offset,
            request: self.offset,
        };
        self.step(Input::Decision {
            cause,
            by: "ann".to_owned(),
            of: Of::kind(&kind),
            name: name.to_owned(),
            action: action(&kind, &body).unwrap(),
        });
        self.answers().pop().unwrap().2
    }

    fn answers(&self) -> Vec<(Of, String, Outcome)> {
        let answers = self.out.iter().filter_map(|o| match o {
            Output::Answer(a) => Some((a.of, a.name.clone(), a.outcome.clone())),
            _ => None,
        });
        answers.collect()
    }

    /// What the last step told of the copies: the request each is of, and how far
    /// it is.
    fn states(&self) -> Vec<(u64, &'static str)> {
        let states = self.out.iter().filter_map(|o| match o {
            Output::Copy {
                name,
                request,
                state,
            } => {
                assert_eq!(name, "shop-try");
                Some((*request, *state))
            }
            _ => None,
        });
        states.collect()
    }

    /// The entries that the last step wrote, those of machines' lists aside.
    fn desired(&self) -> Vec<(String, Option<Value>)> {
        let desired = self.out.iter().filter_map(|o| match o {
            Output::Desired { key, value } if !key.contains(".host.") => {
                let value = value.as_ref().map(|v| serde_json::from_slice(v).unwrap());
                Some((key.clone(), value))
            }
            _ => None,
        });
        desired.collect()
    }

    /// The entry last written of the VM `name`.
    fn entry(&self, name: &str) -> Value {
        serde_json::from_str(self.p.vms[name].written.as_ref().unwrap()).unwrap()
    }

    /// storage-local has every volume that is listed as its entry says.
    fn volumes_there(&mut self) {
        let mut there = Vec::new();
        for (vm, v) in &self.p.vms {
            if v.phase != Phase::Cloning {
                there.push((
                    v.host.clone(),
                    v.vars.clone(),
                    crate::VARS_BYTES,
                    vm.clone(),
                ));
            }
        }
        for v in self.p.vols.values() {
            if let Some((host, vm)) = v.host.clone().zip(v.owner.clone()) {
                there.push((host, v.id.clone(), v.bytes, vm));
            }
        }
        let mut out = Vec::new();
        for (host, id, length, owner) in there {
            let (length, owner) = (Some(length), Some(owner));
            #[rustfmt::skip]
            self.step(Input::Volume { host, id, length, owner, has: Has::default(), why: None });
            out.append(&mut self.out);
        }
        self.out = out;
    }

    /// An app of a database with two disks on pve-1 and a web server on pve-2,
    /// as large as their machines have room for one more of.
    fn app(&mut self) {
        self.step(crate::placement::tests::image("library/debian", 1, 1 << 30));
        let db = json!({"vcpus": 2, "memory_mib": 4096,
            "disks": [{"size_gib": 20, "boot": true, "image": "library/debian"},
                {"size_gib": 40, "name": "shop-data"}],
            "nics": [{"network": "shop-net", "address": "10.20.0.40"}, {"network": "office"}],
            "cloud_init": {"user": "ops"}});
        let web = json!({"vcpus": 1, "memory_mib": 4096,
            "disks": [{"size_gib": 10, "boot": true}], "nics": [{"network": "shop-net"}]});
        for (name, body, host) in [("shop-db", db, "pve-1"), ("shop-web", web, "pve-2")] {
            let host = host.to_owned();
            assert_eq!(self.ask("vm/create", name, body), Outcome::Placed { host });
        }
        self.volumes_there();
    }

    fn copy(&mut self, vms: Value) -> Outcome {
        let networks = json!({"shop-net": "shop-try-net"});
        let body = json!({"ends": 1_790_000_000, "vms": vms, "networks": networks});
        self.ask("vm/copy", "shop-try", body)
    }

    fn said(&mut self, host: &str, id: &str, said: Said) {
        self.step(Input::Copied {
            host: host.to_owned(),
            id: id.to_owned(),
            said,
        });
    }

    /// Both machines say `said`.
    fn both(&mut self, id: &str, said: &Said) {
        self.said("pve-1", id, said.clone());
        assert_eq!(
            self.desired(),
            [],
            "a phase has to wait for the other machine"
        );
        self.said("pve-2", id, said.clone());
    }

    /// The whole app is copied, from the request to the VMs' entries.
    fn copied(&mut self) -> String {
        let hosts = ["pve-1", "pve-2"].map(str::to_owned).to_vec();
        assert_eq!(self.copy(both()), Outcome::Copying { hosts });
        let request = self.offset;
        assert_eq!(self.states(), [(request, "making")]);
        let id = format!("c{request:x}");
        self.network("shop-try-net", 130, Some("shop-try"));
        self.both(&id, &Said::Ready);
        self.both(&id, &Said::Cloned);
        self.said("pve-1", &id, Said::Done(40));
        self.said("pve-2", &id, Said::Done(90));
        let still_ms = 90;
        let copied = (
            Of::Copy,
            "shop-try".to_owned(),
            Outcome::Copied { still_ms },
        );
        assert_eq!(self.answers(), [copied]);
        assert_eq!(self.states(), [(request, "made")]);
        id
    }

    /// The files that are to be deleted are.
    fn deleted(&mut self) -> Vec<(u64, &'static str)> {
        let mut states = Vec::new();
        let mut gone = Vec::new();
        for (id, whose) in &self.p.files {
            let host = match whose {
                Whose::Volume(name) => self.p.vols[name].host.clone().unwrap(),
                Whose::Vars(vm) => self.p.vms[vm].host.clone(),
            };
            let deleting = match whose {
                Whose::Volume(name) => self.p.vols[name].rare.deleting.is_some(),
                Whose::Vars(vm) => matches!(
                    self.p.vms[vm].phase,
                    Phase::Deleting {
                        doomed: Some(_),
                        ..
                    }
                ),
            };
            if deleting {
                gone.push((host, id.clone()));
            }
        }
        for (host, id) in gone {
            let (length, owner) = (None, None);
            #[rustfmt::skip]
            self.step(Input::Volume { host, id, length, owner, has: Has::default(), why: None });
            assert_eq!(self.answers(), []);
            states.extend(self.states());
        }
        states
    }

    fn names(&self) -> (Vec<&str>, Vec<&str>) {
        let vms = self.p.vms.keys().map(String::as_str).collect();
        (vms, self.p.vols.keys().map(String::as_str).collect())
    }
}

fn both() -> Value {
    json!({"shop-try-db": {"of": "shop-db"}, "shop-try-web": {"of": "shop-web"}})
}

const APP: [&str; 2] = ["shop-db", "shop-web"];
const DISKS: [&str; 3] = ["shop-data", "shop-db-disk0", "shop-web-disk0"];

/// Every machine is ready before one pauses a VM, and all have cloned before one
/// lets go. Then each copied VM starts as its original was, on its own networks.
#[test]
fn an_app_on_two_machines_is_copied_a_phase_at_a_time() {
    let mut run = Run::new();
    run.app();
    let hosts = ["pve-1", "pve-2"].map(str::to_owned).to_vec();
    assert_eq!(run.copy(both()), Outcome::Copying { hosts });
    let id = format!("c{:x}", run.offset);
    // Their network isn't there yet.
    assert_eq!(run.desired(), []);
    run.network("shop-try-net", 130, Some("shop-try"));
    let key = |host: &str| format!("vm-qemu.copy.{id}.{host}");
    let old = |name: &str| run.p.vols[name].id.clone();
    let (db0, data) = (old("shop-db-disk0"), old("shop-data"));
    let vars = run.p.vms["shop-db"].vars.clone();
    let at = run.offset;
    let entry = |told: &str| {
        json!({"format": 1, "copy": id, "ends": 1_790_000_000, "do": told, "vms": [
            {"vm": "shop-db", "as": "shop-try-db", "volumes": [
                [vars, format!("v{at:x}-c0")], [db0, format!("v{at:x}-c1")],
                [data, format!("v{at:x}-c2")]]}]})
    };
    let desired = run.desired();
    assert_eq!(desired[0], (key("pve-1"), Some(entry("ready"))));
    assert_eq!(desired[1].0, key("pve-2"));
    let list = |run: &Run, key: &str| {
        run.out.iter().find_map(|o| match o {
            Output::Desired { key: k, value } if k == key => {
                Some(serde_json::from_slice::<Value>(value.as_ref().unwrap()).unwrap())
            }
            _ => None,
        })
    };
    let had = json!({"format": 1, "vms": ["shop-db"], "copies": [format!("{id}.pve-1")]});
    assert_eq!(list(&run, "vm-qemu.host.pve-1"), Some(had));

    run.both(&id, &Said::Ready);
    assert_eq!(run.desired()[0].1, Some(entry("clone")));
    run.both(&id, &Said::Cloned);
    assert_eq!(run.desired()[0].1, Some(entry("go-on")));
    // Nothing of its VMs is told to anybody until both are done.
    run.said("pve-1", &id, Said::Done(40));
    assert_eq!(run.out, []);
    run.said("pve-2", &id, Said::Done(90));
    let desired = run.desired();
    assert_eq!(desired[0], (key("pve-1"), None));
    assert_eq!(desired[1], (key("pve-2"), None));
    let volume = json!({"format": 1, "host": "pve-1", "owner": "shop-try-db", "try": id,
        "length": 20u64 << 30, "image": format!("library/{:064x}", 1)});
    let volumes: BTreeMap<_, _> = desired[2..].iter().cloned().collect();
    assert_eq!(volumes.len(), 5);
    assert_eq!(volumes[&format!("{VOLUME}v{at:x}-c1")], Some(volume));
    assert!(volumes[&format!("{VOLUME}v{at:x}-c0")].as_ref().unwrap()["try"] == json!(id));
    let gone = json!({"format": 1, "vms": ["shop-db"]});
    assert_eq!(list(&run, "vm-qemu.host.pve-1"), Some(gone));
    // The card in the office has its cable out, and wants no address.
    let mac = run.p.vms["shop-db"].nics[0].0;
    assert!(run.out.contains(&Output::Nics {
        vm: "shop-try-db".to_owned(),
        copy: Some("shop-try".to_owned()),
        nics: Some(vec![NicOut {
            nic: 0,
            mac,
            network: "shop-try-net".to_owned(),
            address: Some([10, 20, 0, 40].into()),
        }]),
    }));

    run.volumes_there();
    let (was, now) = (run.entry("shop-db"), run.entry("shop-try-db"));
    assert_eq!(now["power"], "on");
    let (was, now) = (&was["spec"], &now["spec"]);
    for (field, at) in [("mac", 0), ("mac", 1)] {
        assert_eq!(now["nics"][at][field], was["nics"][at][field]);
    }
    assert_eq!(now["nics"][0]["vlan"], 130);
    assert_eq!(now["nics"][1]["vlan"], Value::Null);
    let serials = |spec: &Value| {
        let disks = spec["disks"].as_array().unwrap().iter();
        disks.map(|d| d["serial"].clone()).collect::<Vec<_>>()
    };
    assert_eq!(serials(now), serials(was));
    assert_eq!(serials(now), ["shop-db-disk0", "shop-data"]);
    assert_eq!(now["disks"][1]["volume"], format!("v{at:x}-c2"));
    assert_eq!(now["cloud_init"]["instance"], "shop-db");
    assert_eq!(now["cloud_init"]["host_name"], "shop-db");
    assert_eq!(was["cloud_init"]["host_name"], "shop-db");
    assert_eq!(was["cloud_init"].get("instance"), None);
}

#[test]
fn an_app_on_one_machine_takes_one_phase() {
    let mut run = Run::new();
    run.app();
    run.network("shop-try-net", 130, Some("shop-try"));
    let one = json!({"shop-try-db": {"of": "shop-db", "vcpus": 1, "memory_mib": 1024}});
    let hosts = vec!["pve-1".to_owned()];
    assert_eq!(run.copy(one), Outcome::Copying { hosts });
    assert_eq!(run.desired()[0].1.as_ref().unwrap()["do"], "whole");
    let id = format!("c{:x}", run.offset);
    run.said("pve-1", &id, Said::Done(12));
    run.volumes_there();
    let entry = run.entry("shop-try-db");
    assert_eq!(entry["spec"]["memory_mib"], 1024);
    // A second copy of the same VM goes beside it. A copy of the copy doesn't.
    let again = json!({"ends": 5, "vms": {"b": {"of": "shop-db", "memory_mib": 256}}});
    let hosts = vec!["pve-1".to_owned()];
    assert_eq!(run.ask("vm/copy", "b", again), Outcome::Copying { hosts });
    let of_copy = json!({"ends": 5, "vms": {"c": {"of": "shop-try-db"}}});
    let refused = Outcome::Refused(Refusal::OfCopy("shop-try-db".to_owned()));
    assert_eq!(run.ask("vm/copy", "c", of_copy), refused);
}

/// Whatever goes wrong, nothing of the copy stays, and the ids that a clone may
/// still be made under are used up.
#[test]
fn a_copy_that_a_machine_gives_up_leaves_nothing() {
    for stage in 0..4 {
        let mut run = Run::new();
        run.app();
        run.copy(both());
        let id = format!("c{:x}", run.offset);
        if stage > 0 {
            run.network("shop-try-net", 130, Some("shop-try"));
            for said in [Said::Ready, Said::Cloned].iter().take(stage - 1) {
                run.both(&id, said);
            }
        }
        let why = if stage == 0 {
            // Its network is never made.
            run.p.spoke("vm-qemu", 0);
            for tick in 1..=LIMIT_MS / 10_000 + 1 {
                run.p.spoke("vm-qemu", tick * 10_000);
            }
            run.step(Input::Machine {
                host: "pve-2".to_owned(),
                facts: Some(machine(8192, 100)),
            });
            "its networks weren't made in time".to_owned()
        } else {
            run.said("pve-2", &id, Said::GaveUp("no room".to_owned()));
            "pve-2: no room".to_owned()
        };
        let told = Outcome::Refused(Refusal::GivenUp(why));
        assert_eq!(run.answers(), [(Of::Copy, "shop-try".to_owned(), told)]);
        let desired = run.desired();
        assert!(desired.iter().all(|(_, value)| value.is_none()));
        let volumes = desired.iter().filter(|(k, _)| k.starts_with(VOLUME));
        assert_eq!(volumes.count(), 5);
        let parts = desired.iter().filter(|(k, _)| k.starts_with(COPY));
        assert_eq!(parts.count(), if stage == 0 { 0 } else { 2 });
        // What a machine says late changes nothing, and the name is taken until
        // the last file is gone.
        run.said("pve-1", &id, Said::Done(3));
        assert_eq!(run.out, []);
        let request = run.offset;
        assert_eq!(run.copy(both()), Outcome::Refused(Refusal::CopyExists));
        assert_eq!(run.states(), [], "that would be of the other one");
        assert_eq!(run.deleted(), [(request, "over")]);
        assert_eq!(run.names(), (APP.to_vec(), DISKS.to_vec()));
        assert_eq!(run.p.copies.len(), 0);
        if stage == 0 {
            run.network("shop-try-net", 130, Some("shop-try"));
        }
        run.copied();
    }
}

/// One volume that storage-local ended takes the whole copy with it, and nobody
/// is told of a request they didn't make.
#[test]
fn a_copy_ends_as_one() {
    for ended in ["disk", "vars", "asked"] {
        let mut run = Run::new();
        run.app();
        run.copied();
        let request = run.offset;
        run.volumes_there();
        if ended == "asked" {
            let end = |run: &mut Run| run.ask("vm/end", "shop-try", json!({}));
            assert_eq!(end(&mut run), Outcome::Deleting);
            let out = run.out.clone();
            assert_eq!(end(&mut run), Outcome::Refused(Refusal::Deleting));
            run.out = out;
        } else {
            let id = match ended {
                "disk" => run.p.vols["shop-try-db-disk1"].id.clone(),
                _ => run.p.vms["shop-try-db"].vars.clone(),
            };
            let host = "pve-2".to_owned();
            run.step(Input::Ended {
                host,
                id: id.clone(),
            });
            assert_eq!(run.out, [], "another machine's to say");
            let host = "pve-1".to_owned();
            run.step(Input::Ended { host, id });
            assert_eq!(run.answers(), []);
        }
        assert_eq!(run.states(), [(request, "ending")]);
        let vms = [format!("{VM}shop-try-db"), format!("{VM}shop-try-web")];
        assert_eq!(run.desired(), vms.map(|key| (key, None)));
        for (host, name) in [("pve-1", "shop-try-db"), ("pve-2", "shop-try-web")] {
            run.step(Input::Vm {
                host: host.to_owned(),
                name: name.to_owned(),
                here: false,
                why: None,
                guest_off: false,
            });
            assert_eq!(run.states(), []);
        }
        assert_eq!(run.deleted(), [(request, "over")]);
        assert_eq!(run.names(), (APP.to_vec(), DISKS.to_vec()));
        assert_eq!(run.p.copies.len(), 0);
    }
}

/// Somebody who doesn't wait until it is made is heard too, and nobody ends what
/// somebody has kept. A copy that is refused at once is over, since its networks
/// were asked for beside it.
#[test]
fn a_copy_is_ended_by_hand() {
    let mut run = Run::new();
    run.app();
    let end = |run: &mut Run| run.ask("vm/end", "shop-try", json!({}));
    assert_eq!(end(&mut run), Outcome::Refused(Refusal::NoSuchCopy));
    let missing = json!({"shop-try-db": {"of": "shop-dn"}});
    let refused = Outcome::Refused(Refusal::NoOriginal("shop-dn".to_owned()));
    assert_eq!(run.copy(missing), refused);
    assert_eq!(run.states(), [(run.offset, "over")]);
    run.copy(both());
    let request = run.offset;
    assert_eq!(end(&mut run), Outcome::Deleting);
    let told = Outcome::Refused(Refusal::GivenUp("ann ended it".to_owned()));
    let answers = run.answers().into_iter().map(|(_, _, outcome)| outcome);
    assert_eq!(answers.collect::<Vec<_>>(), [told, Outcome::Deleting]);
    assert_eq!(run.deleted(), [(request, "over")]);
    run.network("shop-try-net", 130, Some("shop-try"));
    run.copied();
    for host in ["pve-1", "pve-2"] {
        let facts = Some(machine(8192, 400));
        let host = host.to_owned();
        run.step(Input::Machine { host, facts });
    }
    let kept = run.ask("vm/keep", "shop-try", json!({}));
    assert_eq!(kept, Outcome::Changed);
    assert_eq!(run.states().last().map(|s| s.1), Some("kept"));
    assert_eq!(end(&mut run), Outcome::Refused(Refusal::Kept));
}

/// A copy is promised memory and no room on the disks (0035). One that is kept
/// is promised it like any volume, if there is as much.
#[test]
fn a_copy_that_is_kept_is_promised_its_room() {
    let mut run = Run::new();
    run.app();
    let pool = |run: &Run, host: &str| run.p.promised[host].need.pool_bytes;
    let had = pool(&run, "pve-1");
    let vms = json!({"vms": run.p.vms.len()});
    run.p.quota(cause(0), nl_quota::SET, "ann", &vms);
    let over = run.copy(both());
    assert!(
        matches!(over, Outcome::Refused(Refusal::OverQuota(_))),
        "{over:?}"
    );
    run.p.quota(cause(0), nl_quota::DELETE, "ann", &json!({}));
    let body = json!({});
    let none = Outcome::Refused(Refusal::NoSuchCopy);
    assert_eq!(run.ask("vm/keep", "shop-try", body.clone()), none);
    run.copied();
    assert_eq!(pool(&run, "pve-1"), had);
    assert_eq!(run.p.promised["pve-1"].need.memory_mib, 8192);
    // 60 GiB more on a machine of 100 that has promised as much.
    let Outcome::Refused(Refusal::NoRoomOn(host, Reason::Pool { .. })) =
        run.ask("vm/keep", "shop-try", body.clone())
    else {
        panic!("{:?}", run.answers());
    };
    assert_eq!(host, "pve-1");
    let facts = Some(machine(8192, 200));
    let host = "pve-1".to_owned();
    run.step(Input::Machine { host, facts });
    // Its volumes were nobody's until now. Its VMs were theirs all along.
    let theirs = run.p.used["ann"];
    let volumes = nl_quota::Quota {
        volumes: Some(theirs.volumes),
        ..Default::default()
    };
    let everyone = |run: &mut Run, quota: nl_quota::Quota| {
        let quota = run
            .p
            .quota(cause(0), nl_quota::SET, "everyone", &quota.body());
        assert!(quota.is_some());
    };
    everyone(&mut run, volumes);
    let Outcome::Refused(Refusal::OverQuota(over)) = run.ask("vm/keep", "shop-try", body.clone())
    else {
        panic!("{:?}", run.answers());
    };
    assert_eq!(over.limit, theirs.volumes);
    let volumes = nl_quota::Quota {
        volumes: Some(over.would),
        ..Default::default()
    };
    everyone(&mut run, volumes);
    assert_eq!(
        run.ask("vm/keep", "shop-try", body.clone()),
        Outcome::Changed
    );
    assert_eq!(run.p.used["ann"].volumes, over.would);
    let desired = run.desired();
    assert_eq!(desired.len(), 5);
    assert!(
        desired
            .iter()
            .all(|(_, v)| v.as_ref().unwrap().get("try").is_none())
    );
    assert_eq!(pool(&run, "pve-1"), 2 * had);
    assert_eq!(run.ask("vm/keep", "shop-try", body), Outcome::Changed);
    assert_eq!(run.desired(), []);
    // One that its machine had ended by then isn't there, and takes nothing of
    // what somebody has kept with it.
    let id = run.p.vols["shop-try-db-disk1"].id.clone();
    let host = "pve-1".to_owned();
    run.step(Input::Ended { host, id });
    assert_eq!(run.desired(), []);
    let why = run.p.vms["shop-try-db"].rare.says.clone().unwrap();
    assert!(why.starts_with("its disk shop-try-db-disk1: "), "{why}");
    assert!(run.p.vms.values().all(|vm| vm.phase == Phase::Live));
    // It is as any app now: its disks grow, and stay without their VM.
    run.volumes_there();
    let grow = json!({"size_gib": 41});
    assert_eq!(
        run.ask("volume/grow", "shop-try-db-disk1", grow),
        Outcome::Changed
    );
    let keep = json!({"volumes": "keep"});
    assert_eq!(run.ask("vm/delete", "shop-try-db", keep), Outcome::Deleting);
    run.step(Input::Vm {
        host: "pve-1".to_owned(),
        name: "shop-try-db".to_owned(),
        here: false,
        why: None,
        guest_off: false,
    });
    let deletes = run.desired();
    assert_eq!(deletes.len(), 1, "its variable store alone: {deletes:?}");
}

#[test]
fn what_is_a_copys_stays_in_it() {
    let mut run = Run::new();
    run.app();
    run.copied();
    run.volumes_there();
    let vm = |network: &str, disk: Value| json!({"vcpus": 1, "memory_mib": 256, "disks": [disk], "nics": [{"network": network}]});
    let new = json!({"size_gib": 1, "boot": true});
    let of_copy = |what: &str| Outcome::Refused(Refusal::OfCopy(what.to_owned()));
    let made = run.ask("vm/create", "spy", vm("shop-try-net", new));
    assert_eq!(made, of_copy("shop-try-net"));
    let disk = json!({"volume": "shop-data", "boot": true});
    let Outcome::Refused(Refusal::Attached { .. }) =
        run.ask("vm/reconfigure", "shop-try-web", vm("shop-net", disk))
    else {
        panic!("{:?}", run.answers());
    };
    // Its VMs can be changed. One that is put on another network has its cable
    // out there, and none loses a disk of the copy's.
    let own = json!({"volume": "shop-try-web-disk0", "boot": true});
    let moved = run.ask("vm/reconfigure", "shop-try-web", vm("office", own));
    assert_eq!(moved, Outcome::Changed);
    assert_eq!(
        run.entry("shop-try-web")["spec"]["nics"][0]["vlan"],
        Value::Null
    );
    let cards = |o: &Output| matches!(o, Output::Nics { nics: Some(n), .. } if n.is_empty());
    assert!(run.out.iter().any(cards));
    let other = json!({"size_gib": 1, "boot": true});
    let Outcome::Refused(Refusal::NotOffered(_)) =
        run.ask("vm/reconfigure", "shop-try-web", vm("office", other))
    else {
        panic!("{:?}", run.answers());
    };
    let grow = json!({"size_gib": 90});
    let Outcome::Refused(Refusal::NotOffered(_)) =
        run.ask("volume/grow", "shop-try-web-disk0", grow)
    else {
        panic!("{:?}", run.answers());
    };
    // Deleted alone, its clones go too, whatever is asked: they have no room.
    let keep = json!({"volumes": "keep"});
    assert_eq!(
        run.ask("vm/delete", "shop-try-web", keep.clone()),
        Outcome::Deleting
    );
    run.step(Input::Vm {
        host: "pve-2".to_owned(),
        name: "shop-try-web".to_owned(),
        here: false,
        why: None,
        guest_off: false,
    });
    assert_eq!(run.desired().len(), 2);
    assert_eq!(run.p.copies["shop-try"].vms.len(), 2);
}

#[test]
fn what_cant_be_copied_is_refused() {
    let mut run = Run::new();
    run.app();
    let ask = |run: &mut Run, vms: Value, networks: Value| {
        let body = json!({"ends": 5, "vms": vms, "networks": networks});
        match run.ask("vm/copy", "t", body) {
            Outcome::Refused(r) => r,
            other => panic!("{other:?}"),
        }
    };
    let name = |s: &str| s.to_owned();
    let db = json!({"t-db": {"of": "shop-db"}});
    let none = json!({});
    let r = ask(&mut run, json!({"t-db": {"of": "shop"}}), none.clone());
    assert_eq!(r, Refusal::NoOriginal(name("shop")));
    let r = ask(
        &mut run,
        json!({"shop-web": {"of": "shop-db"}}),
        none.clone(),
    );
    assert_eq!(r, Refusal::Taken(name("shop-web")));
    let r = ask(&mut run, db.clone(), json!({"shop-nat": "t-net"}));
    assert_eq!(r, Refusal::NoNetwork(name("shop-nat")));
    let r = ask(&mut run, db.clone(), json!({"shop-net": "office"}));
    assert_eq!(r, Refusal::Taken(name("office")));
    run.network("home", 0, None);
    let r = ask(&mut run, db.clone(), json!({"home": "t-home"}));
    assert_eq!(r, Refusal::NotOffered("a copy of the home network"));
    let more = json!({"t-db": {"of": "shop-db", "vcpus": 3}});
    let r = ask(&mut run, more, none.clone());
    assert_eq!(r, Refusal::NotOffered("a copy larger than its original"));
    let twice = json!({"a": {"of": "shop-db"}, "b": {"of": "shop-db"}});
    let Refusal::Body(_) = ask(&mut run, twice, none.clone()) else {
        panic!("a VM twice in a copy");
    };
    // Its machine has room for one more, and then for none.
    let small = json!({"ends": 5, "vms": {"s": {"of": "shop-db", "memory_mib": 1024}}});
    let hosts = vec![name("pve-1")];
    assert_eq!(run.ask("vm/copy", "s", small), Outcome::Copying { hosts });
    let Refusal::NoRoomOn(host, Reason::Memory { .. }) = ask(&mut run, db.clone(), none.clone())
    else {
        panic!("more memory than there is");
    };
    assert_eq!(host, "pve-1");
    // One that is being made is neither copied nor changed.
    let r = ask(&mut run, json!({"t": {"of": "s"}}), none.clone());
    assert_eq!(r, Refusal::OfCopy(name("s")));
    let start = run.ask("vm/start", "s", none.clone());
    assert_eq!(start, Outcome::Refused(Refusal::NotReady(name("s"))));
    let keep = run.ask("vm/keep", "s", none.clone());
    assert_eq!(keep, Outcome::Refused(Refusal::NotReady(name("s"))));
    // One whose disks aren't there yet, or that is going.
    let body = json!({"vcpus": 1, "memory_mib": 256, "disks": [{"size_gib": 1, "boot": true}]});
    run.ask("vm/create", "new", body);
    let r = ask(&mut run, json!({"t": {"of": "new"}}), none.clone());
    assert_eq!(r, Refusal::NotReady(name("new")));
    run.ask("vm/delete", "shop-web", json!({"volumes": "keep"}));
    let r = ask(&mut run, json!({"t": {"of": "shop-web"}}), none);
    assert_eq!(r, Refusal::NotReady(name("shop-web")));
}

/// Its drivers' reports are taken by the claim epoch, as any of theirs, and only
/// from the machine that they are about.
#[test]
fn a_machine_speaks_for_its_own_part() {
    let mut run = Run::new();
    run.app();
    run.network("shop-try-net", 130, Some("shop-try"));
    run.copy(both());
    let id = format!("c{:x}", run.offset);
    let mut said = |host: &str, of: &str, epoch: u64, state: &str| {
        let event = crate::read::Event {
            resource: format!("vm-qemu.copy.{id}.{of}"),
            epoch,
            host: host.to_owned(),
            status: json!({"state": state, "still_ms": 5, "why": "x", "here": false}),
        };
        run.p.observed(&event);
        run.p.copies.get("shop-try").map(|c| {
            let said = |host: &str| c.parts[host].said.clone();
            (said("pve-1"), said("pve-2"))
        })
    };
    let new = Some((Said::New, Said::New));
    assert_eq!(said("pve-1", "pve-2", 9, "ready"), new);
    assert_eq!(said("pve-3", "pve-3", 9, "ready"), new);
    let one = Some((Said::Ready, Said::New));
    assert_eq!(said("pve-1", "pve-1", 3, "ready"), one);
    assert_eq!(said("pve-1", "pve-1", 2, "new"), one);
    assert_eq!(said("pve-1", "pve-1", 3, "unheard-of"), one);
    let two = Some((Said::Ready, Said::Ready));
    assert_eq!(said("pve-2", "pve-2", 1, "ready"), two);
}

/// A machine that is replaced begins its claims anew.
#[test]
fn another_machine_of_that_name_is_heard() {
    let mut run = Run::new();
    run.app();
    run.copy(both());
    let part = format!("c{:x}.pve-1", run.offset);
    *run.p.part_epoch("pve-1", &part).unwrap() = 7;
    run.p.forget_epochs("pve-1", "storage-local");
    assert_eq!(run.p.part_epoch("pve-1", &part), Some(&mut 7));
    run.p.forget_epochs("pve-1", "vm-qemu");
    assert_eq!(run.p.part_epoch("pve-1", &part), Some(&mut 0));
    assert_eq!(run.p.part_epoch("pve-2", &part), None);
}
