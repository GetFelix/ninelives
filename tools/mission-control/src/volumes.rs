//! Volumes: disks with a name, an owner and a path, which stay when the VM
//! that used them is gone (docs/components/volumes-and-networks.md). A volume
//! here is the sample's: the fields of `vm-placement`'s record, and what no
//! record that is read yet says of it. [`kept`] has a cluster's.

use crate::plugins::{Cell, Object, Ref, Rows, VM, VOLUME};

pub(crate) mod kept;
// The same from a cluster, through the reader.
#[cfg(all(feature = "desktop", unix))]
pub(crate) mod read;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// One volume.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Volume {
    pub(crate) name: String,
    /// Its file's name, which no other volume ever has.
    pub(crate) id: String,
    /// In bytes, as `used` is.
    pub(crate) length: u64,
    pub(crate) owner: String,
    /// The offset of the decision that made it.
    pub(crate) made: u64,
    /// The library image it was made from.
    pub(crate) image: Option<String>,
    /// The machine it is on, once it is on one.
    pub(crate) host: Option<String>,
    /// The VM that has it.
    pub(crate) vm: Option<String>,
    pub(crate) deleting: bool,

    // The rest is not in that record.
    /// The VM whose QEMU still has its file, after a detach.
    pub(crate) open_in: Option<String>,
    /// The VM it was made with, until it is detached.
    pub(crate) made_for: Option<String>,
    /// What it takes on its machine's disk.
    pub(crate) used: Option<u64>,
    pub(crate) snapshots: Vec<Snapshot>,
    /// Newest first.
    pub(crate) history: Vec<(String, String)>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Snapshot {
    pub(crate) name: String,
    pub(crate) taken: String,
    pub(crate) length: u64,
    /// The blocks that only it still has.
    pub(crate) used: u64,
}

/// Where a volume stands, with the VM or the machine that matters for it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum State {
    Attached(String),
    Free(String),
    /// Kept on two machines, and no VM has it.
    FreeOnTwo,
    /// On this storage box, and no VM has it.
    FreeOnBox(String),
    NotPlaced,
    Detaching(String),
    MachineDown(String),
    /// The machine that sees to it on a storage box doesn't report.
    HolderDown(String),
    Deleting,
}

impl State {
    /// Where a volume stands: on `host`, had by `vm`, still open in `open_in`
    /// after a detach, when the machines in `down` do not report.
    fn of(
        deleting: bool,
        host: Option<&str>,
        vm: Option<&str>,
        open_in: Option<&str>,
        down: &[String],
    ) -> State {
        if deleting {
            return State::Deleting;
        }
        let Some(host) = host else {
            return State::NotPlaced;
        };
        if down.iter().any(|id| id == host) {
            return State::MachineDown(host.to_string());
        }
        match (vm, open_in) {
            (Some(vm), _) => State::Attached(vm.to_string()),
            (None, Some(vm)) => State::Detaching(vm.to_string()),
            (None, None) => State::Free(host.to_string()),
        }
    }

    pub(crate) fn word(&self) -> &'static str {
        match self {
            State::Attached(_) => "attached",
            State::Free(_) | State::FreeOnTwo | State::FreeOnBox(_) => "free",
            State::NotPlaced => "not placed",
            State::Detaching(_) => "detaching",
            State::MachineDown(_) | State::HolderDown(_) => "machine down",
            State::Deleting => "deleting",
        }
    }

    /// What it means for the person, in one sentence.
    pub(crate) fn means(&self) -> String {
        match self {
            State::Attached(vm) => format!("Only {vm} can use it until it is detached."),
            State::Free(host) => {
                format!("No VM has it, and a VM that is given it will run on {host}.")
            }
            State::FreeOnTwo => "No VM has it.".to_string(),
            State::FreeOnBox(storage) => {
                format!("No VM has it, and a VM on any machine that reaches {storage} can have it.")
            }
            State::NotPlaced => {
                "It goes to a machine with the first VM that uses it, and takes no room until then."
                    .to_string()
            }
            State::Detaching(vm) => {
                format!("{vm} still has it open, so no other VM can have it yet.")
            }
            State::MachineDown(host) => {
                format!("Its only copy is on {host}, so it is out of reach until {host} is back.")
            }
            State::HolderDown(host) => format!(
                "Its data is on the storage box. No other machine may use it until {host} is back, or is known to be off."
            ),
            State::Deleting => {
                "It is gone once its machine says that its file is deleted.".to_string()
            }
        }
    }
}

impl Volume {
    /// Where it stands when the machines in `down` do not report.
    pub(crate) fn state(&self, down: &[String]) -> State {
        let (host, vm) = (self.host.as_deref(), self.vm.as_deref());
        State::of(self.deleting, host, vm, self.open_in.as_deref(), down)
    }

    /// The room its machine keeps free for it, in bytes: its whole size, and
    /// as much again for each snapshot (0033). None before it is on one.
    pub(crate) fn set_aside(&self) -> Option<u64> {
        self.host.as_ref()?;
        let snapshots = self.snapshots.iter().map(|s| s.length);
        Some(snapshots.fold(self.length, u64::saturating_add))
    }

    /// What it and its snapshots take of that room, in bytes.
    pub(crate) fn takes(&self) -> Option<u64> {
        let snapshots = self.snapshots.iter().map(|s| s.used);
        Some(snapshots.fold(self.used?, u64::saturating_add))
    }

    /// As its list and its page show it.
    pub(crate) fn object(&self, down: &[String]) -> Object {
        let state = self.state(down);
        let used = match (self.takes(), &state) {
            (None, _) => "nothing yet".to_string(),
            (Some(n), State::MachineDown(_)) => format!("{} when last reported", size(n)),
            (Some(n), _) => size(n),
        };
        let mut notes = Vec::new();
        if let Some(vm) = &self.made_for {
            notes.push(format!(
                "It was made for {vm}, so deleting {vm} offers to delete it too."
            ));
        }
        if !self.snapshots.is_empty() {
            notes.push(
                "Each snapshot is counted at the volume's whole size, though it takes far less, so that a VM never meets a full disk."
                    .to_string(),
            );
        }
        let or = |text: &Option<String>, none: &str| text.as_deref().unwrap_or(none).to_string();
        Object {
            kind: VOLUME,
            name: self.name.clone(),
            host: self.host.clone(),
            attached: self
                .vm
                .iter()
                .chain(&self.open_in)
                .map(|vm| Ref::new(VM, vm))
                .collect(),
            state: state.word(),
            means: state.means(),
            notes,
            fields: vec![
                ("path", format!("/vol/{}", self.name)),
                ("size", size(self.length)),
                (
                    "set_aside",
                    self.set_aside()
                        .map_or_else(|| "nothing yet".to_string(), size),
                ),
                ("used", used),
                ("machine", or(&self.host, "not placed")),
                ("made_for", or(&self.made_for, "no VM")),
                ("owner", self.owner.clone()),
                ("image", or(&self.image, "none, it began empty")),
                ("file", self.id.clone()),
                ("decision", format!("/proc/admission@{}", self.made)),
            ],
            rows: vec![Rows {
                title: "Snapshots",
                columns: &["Name", "Taken", "Set aside", "Used"],
                rows: self
                    .snapshots
                    .iter()
                    .map(|s| {
                        vec![
                            Cell::text(&s.name),
                            Cell::text(&s.taken),
                            Cell::text(&size(s.length)),
                            Cell::text(&size(s.used)),
                        ]
                    })
                    .collect(),
                empty: "It has no snapshots.",
            }],
            history: self.history.clone(),
        }
    }
}

/// A length as people write it, in whole GiB or, below one, MiB.
fn size(bytes: u64) -> String {
    let whole = |unit: u64| bytes.checked_div(unit).unwrap_or(0);
    match whole(GIB) {
        0 => format!("{} MiB", whole(MIB)),
        n => format!("{n} GiB"),
    }
}

fn gib(n: u64) -> u64 {
    n.saturating_mul(GIB)
}

/// The sample's volumes, by name: one or more in each state but `deleting`.
pub(crate) fn sample() -> Vec<Volume> {
    let volume = |name: &str, made: u64, owner: &str, length: u64, history: &[(&str, &str)]| {
        let history = history.iter();
        Volume {
            name: name.to_string(),
            id: format!("v{made:x}"),
            length: gib(length),
            owner: format!("{owner}@getfelix.dev"),
            made,
            image: None,
            host: None,
            vm: None,
            deleting: false,
            open_in: None,
            made_for: None,
            used: None,
            snapshots: Vec::new(),
            history: history
                .map(|(at, what)| (at.to_string(), what.to_string()))
                .collect(),
        }
    };
    let on = |host: &str, used: u64, v: Volume| Volume {
        host: Some(host.to_string()),
        used: Some(gib(used)),
        ..v
    };
    let held = |vm: &str, v: Volume| Volume {
        vm: Some(vm.to_string()),
        ..v
    };
    // A disk that came with a VM: its file has the VM's decision in its name.
    let disk = |vm: &str, image: Option<&str>, v: Volume| Volume {
        id: format!("{}-d0", v.id),
        image: image.map(str::to_string),
        made_for: Some(vm.to_string()),
        ..held(vm, v)
    };
    let snapshot = |name: &str, taken: &str, length: u64, used: u64| Snapshot {
        name: name.to_string(),
        taken: taken.to_string(),
        length: gib(length),
        used,
    };
    vec![
        volume(
            "archive",
            391,
            "lee",
            250,
            &[(
                "Dec 23, 11:20",
                "made by lee@getfelix.dev, on no machine yet",
            )],
        ),
        on(
            "worker-1",
            64,
            held(
                "build-runner",
                volume(
                    "build-cache",
                    207,
                    "sam",
                    200,
                    &[
                        (
                            "Dec 20, 10:31",
                            "attached to build-runner and placed on worker-1",
                        ),
                        (
                            "Dec 20, 10:29",
                            "made by sam@getfelix.dev, on no machine yet",
                        ),
                    ],
                ),
            ),
        ),
        on(
            "worker-1",
            21,
            disk(
                "build-runner",
                Some("debian-13-cloud"),
                volume(
                    "build-runner-disk1",
                    203,
                    "sam",
                    80,
                    &[(
                        "Dec 20, 10:02",
                        "made with build-runner by sam@getfelix.dev, on worker-1",
                    )],
                ),
            ),
        ),
        on(
            "worker-2",
            3,
            disk(
                "ci-cache",
                Some("alpine-3.21-cloud"),
                volume(
                    "ci-cache-disk1",
                    246,
                    "lee",
                    20,
                    &[
                        ("13:52:02", "worker-2 stopped reporting"),
                        (
                            "Dec 21, 17:05",
                            "made with ci-cache by lee@getfelix.dev, on worker-2",
                        ),
                    ],
                ),
            ),
        ),
        on(
            "worker-3",
            12,
            volume(
                "old-wiki",
                188,
                "priya",
                50,
                &[
                    (
                        "Dec 22, 15:10",
                        "detached: wiki was deleted, its volume stayed",
                    ),
                    (
                        "Dec 19, 22:14",
                        "made by priya@getfelix.dev and placed on worker-3 with wiki",
                    ),
                ],
            ),
        ),
        on(
            "worker-3",
            9,
            disk(
                "pg-replica",
                Some("debian-13-cloud"),
                volume(
                    "pg-replica-disk1",
                    231,
                    "priya",
                    40,
                    &[(
                        "Dec 21, 09:15",
                        "made with pg-replica by priya@getfelix.dev, on worker-3",
                    )],
                ),
            ),
        ),
        Volume {
            snapshots: vec![
                snapshot("before-17", "Dec 22, 20:00", 200, gib(4)),
                snapshot("first-load", "Dec 21, 11:40", 200, MIB.saturating_mul(610)),
            ],
            ..on(
                "worker-3",
                83,
                held(
                    "pg-replica",
                    volume(
                        "pgdata",
                        229,
                        "priya",
                        200,
                        &[
                            ("Dec 22, 20:00", "snapshot before-17 by priya@getfelix.dev"),
                            ("Dec 21, 11:40", "snapshot first-load by priya@getfelix.dev"),
                            (
                                "Dec 21, 09:15",
                                "attached to pg-replica and placed on worker-3",
                            ),
                            (
                                "Dec 21, 09:12",
                                "made by priya@getfelix.dev, on no machine yet",
                            ),
                        ],
                    ),
                ),
            )
        },
        Volume {
            open_in: Some("build-runner".to_string()),
            ..on(
                "worker-1",
                38,
                volume(
                    "scratch",
                    215,
                    "sam",
                    60,
                    &[
                        (
                            "14:03:10",
                            "detach from build-runner asked by sam@getfelix.dev",
                        ),
                        (
                            "Dec 20, 14:47",
                            "attached to build-runner and placed on worker-1",
                        ),
                        (
                            "Dec 20, 14:45",
                            "made by sam@getfelix.dev, on no machine yet",
                        ),
                    ],
                ),
            )
        },
        on(
            "worker-1",
            31,
            disk(
                "win-test",
                None,
                volume(
                    "win-test-disk1",
                    262,
                    "sam",
                    120,
                    &[(
                        "Dec 22, 09:30",
                        "made with win-test by sam@getfelix.dev, on worker-1",
                    )],
                ),
            ),
        ),
    ]
}

#[cfg(test)]
mod tests;
