//! What a person fills in to make a volume, a network or a virtual machine.
//! Every field is text, checked by the code that sends it. What is needed has
//! no value until the person gives one, as with `fx`.

use std::collections::{BTreeMap, BTreeSet};

use super::Noun;
use crate::library::form::quoted;

/// The fields' places, which are also their ids on the page.
pub(crate) const NAME: &str = "make-name";
pub(crate) const SIZE: &str = "make-size";
pub(crate) const IMAGE: &str = "make-image";
pub(crate) const MACHINE: &str = "make-machine";
pub(crate) const LABELS: &str = "make-labels";
pub(crate) const SUBNET: &str = "make-subnet";
pub(crate) const POOL: &str = "make-pool";
pub(crate) const GATEWAY: &str = "make-gateway";
pub(crate) const DNS: &str = "make-dns";
pub(crate) const VLAN: &str = "make-vlan";
pub(crate) const VCPUS: &str = "make-vcpus";
pub(crate) const MEMORY: &str = "make-memory";
pub(crate) const NETWORKS: &str = "make-networks";
pub(crate) const USER: &str = "make-user";
pub(crate) const HOST_NAME: &str = "make-host-name";
pub(crate) const KEYS: &str = "make-keys";
/// Of an attach or a detach.
pub(crate) const VOLUME: &str = "change-volume";
pub(crate) const VM: &str = "change-vm";
pub(crate) const SERIAL: &str = "change-serial";
/// What is wrong with no one field.
pub(crate) const WHOLE: &str = "";

/// The most disks and cards a VM has, so the form does not offer more.
pub(crate) const MOST_DISKS: usize = 8;

/// The file that `fx vm create` would read the keys from.
const KEY_FILE: &str = "keys.pub";

/// One disk of a VM to make.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Disk {
    /// Tells it from the others while the form is open.
    pub(crate) id: u32,
    /// A volume there is. Otherwise a new one.
    pub(crate) there: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Part {
    Size,
    Image,
    Name,
    Volume,
}

impl Disk {
    /// The place of one of its fields.
    pub(crate) fn place(&self, part: Part) -> String {
        let part = match part {
            Part::Size => "size",
            Part::Image => "image",
            Part::Name => "name",
            Part::Volume => "volume",
        };
        format!("disk-{}-{part}", self.id)
    }
}

/// What was filled in.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Form {
    pub(crate) noun: Noun,
    /// By place. One that was never typed in is not there.
    fields: BTreeMap<String, String>,
    /// The machines' own network, and otherwise a private one.
    pub(crate) lan: bool,
    /// The first is the one a VM boots from.
    pub(crate) disks: Vec<Disk>,
}

impl Form {
    pub(crate) fn new(noun: Noun) -> Form {
        Form {
            noun,
            fields: BTreeMap::new(),
            lan: false,
            disks: match noun {
                Noun::Vm => vec![Disk::default()],
                Noun::Volume | Noun::Network => Vec::new(),
            },
        }
    }

    pub(crate) fn set(&mut self, place: &str, text: &str) {
        self.fields.insert(place.to_string(), text.to_string());
    }

    /// As it was typed.
    pub(crate) fn typed(&self, place: &str) -> &str {
        self.fields.get(place).map_or("", String::as_str)
    }

    /// Without the spaces around it.
    pub(crate) fn text(&self, place: &str) -> &str {
        self.typed(place).trim()
    }

    /// The text, unless nothing was given.
    pub(crate) fn given(&self, place: &str) -> Option<&str> {
        Some(self.text(place)).filter(|t| !t.is_empty())
    }

    /// The words of a field that takes several.
    pub(crate) fn words(&self, place: &str) -> Vec<String> {
        let split = self
            .text(place)
            .split(|c: char| c.is_whitespace() || c == ',');
        split
            .filter(|w| !w.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// The public keys, one a line, as `fx` reads a file of them.
    pub(crate) fn keys(&self) -> Vec<String> {
        let lines = self.text(KEYS).lines().map(str::trim);
        lines
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect()
    }

    pub(crate) fn name(&self) -> &str {
        self.text(NAME)
    }

    pub(crate) fn add_disk(&mut self) {
        let next = self.disks.iter().map(|d| d.id).max();
        self.disks.push(Disk {
            id: next.map_or(0, |id| id.saturating_add(1)),
            there: false,
        });
    }

    /// Takes a disk away, with what was typed of it.
    pub(crate) fn drop_disk(&mut self, id: u32) {
        self.disks.retain(|d| d.id != id);
        let its = format!("disk-{id}-");
        self.fields.retain(|place, _| !place.starts_with(&its));
    }

    /// `disk` as `fx vm create --disk` takes it.
    pub(crate) fn disk(&self, disk: &Disk) -> String {
        if disk.there {
            return self.text(&disk.place(Part::Volume)).to_string();
        }
        let mut out = format!("new:{}", self.text(&disk.place(Part::Size)));
        for (part, key) in [(Part::Image, "image"), (Part::Name, "name")] {
            if let Some(value) = self.given(&disk.place(part)) {
                out.push_str(&format!(",{key}={value}"));
            }
        }
        out
    }

    /// The `fx` command that sends the same.
    pub(crate) fn command(&self) -> String {
        let mut words = vec![format!(
            "fx {} create {}",
            self.noun.noun(),
            quoted(self.name())
        )];
        let mut flag = |flag: &str, value: &str| words.push(format!("{flag} {}", quoted(value)));
        let one: &[(&str, &str)] = match self.noun {
            Noun::Volume => &[("--size", SIZE), ("--image", IMAGE), ("--machine", MACHINE)],
            Noun::Network => &[
                ("--subnet", SUBNET),
                ("--pool", POOL),
                ("--gateway", GATEWAY),
            ],
            Noun::Vm => &[("--vcpus", VCPUS), ("--memory", MEMORY)],
        };
        // What is needed is shown also while it is empty.
        let needed = [SIZE, SUBNET, POOL, VCPUS, MEMORY];
        for (name, place) in one {
            if needed.contains(place) || self.given(place).is_some() {
                flag(name, self.text(place));
            }
        }
        if self.noun == Noun::Network {
            for server in self.words(DNS) {
                flag("--dns", &server);
            }
            match self.lan {
                true => words.push("--lan".to_string()),
                false => {
                    if let Some(vlan) = self.given(VLAN) {
                        flag("--vlan", vlan);
                    }
                }
            }
            return words.join(" \\\n  ");
        }
        for disk in &self.disks {
            flag("--disk", &self.disk(disk));
        }
        if self.noun == Noun::Vm {
            for network in self.words(NETWORKS) {
                flag("--network", &network);
            }
        }
        for label in self.words(LABELS) {
            flag("--label", &label);
        }
        if self.noun == Noun::Vm {
            for (name, place) in [("--user", USER), ("--host-name", HOST_NAME)] {
                if let Some(value) = self.given(place) {
                    flag(name, value);
                }
            }
            if !self.keys().is_empty() {
                flag("--ssh-key", KEY_FILE);
            }
        }
        words.join(" \\\n  ")
    }

    /// What the command needs beside it.
    pub(crate) fn beside(&self) -> Option<String> {
        (self.noun == Noun::Vm && !self.keys().is_empty())
            .then(|| format!("Put the public keys in the file {KEY_FILE} first."))
    }
}

/// A form with what the person has been to. What is wrong with a field is said
/// once they left it, or once they tried to send.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Filling {
    pub(crate) form: Form,
    seen: BTreeSet<String>,
    pub(crate) tried: bool,
}

impl Filling {
    pub(crate) fn of(form: Form) -> Filling {
        Filling {
            form,
            seen: BTreeSet::new(),
            tried: false,
        }
    }

    pub(crate) fn see(&mut self, place: &str) {
        self.seen.insert(place.to_string());
    }

    /// What to say is wrong with the field at `place` now.
    pub(crate) fn said(&self, faults: &super::Faults, place: &str) -> Option<String> {
        let now = self.tried || self.seen.contains(place);
        faults.get(place).filter(|_| now).cloned()
    }
}
