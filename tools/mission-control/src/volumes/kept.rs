//! Volumes as a cluster's records tell of them, with nothing that those do
//! not hold, such as the room used. Snapshots and where the copies of a volume
//! of two are kept are recorded, and not shown yet.

use super::State;
use crate::data::thousands;
use crate::feed::Hollow;

/// The namespace the records are in, with the decisions they name (0019).
pub(crate) const NAMESPACE: &str = "system";

/// What a person needs to read them.
pub(crate) const GRANT: &str = "stream.subscribe on wl.vm-placement.out in the namespace system";

/// One configured external storage box (NFS, iSCSI, or Ceph RBD).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct StorageBox {
    pub(crate) name: String,
    /// Backend kind label (`"NFS"`, `"iSCSI"`, `"Ceph"`, or raw unknown kind).
    pub(crate) kind: String,
    /// Whether creating a volume on this box requires an iSCSI LUN number.
    pub(crate) needs_lun: bool,
    /// Primary target / export / pool endpoint summary.
    pub(crate) endpoint: String,
    /// Access or authentication summary (e.g. `uid 0, gid 0` or `CHAP via san-login`).
    pub(crate) access: String,
    pub(crate) owner: String,
}

/// Every volume the records tell of, and how much of them was read.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Kept {
    /// By name.
    pub(crate) volumes: Vec<Entry>,
    /// External storage boxes configured on the cluster (`storage/<name>`).
    pub(crate) boxes: Vec<StorageBox>,
    /// Older records were not read, and reading began at this one.
    pub(crate) from: Option<u64>,
    /// How many were left out because no path can have their names.
    pub(crate) unnamed: usize,
}

/// One volume, by its latest record.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Entry {
    pub(crate) name: String,
    /// What the record says, or why this build cannot read it.
    pub(crate) record: Result<Record, String>,
}

/// What `vm-placement`'s record of a volume says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Record {
    /// Its file's name, which no other volume ever has.
    pub(crate) id: String,
    /// In bytes.
    pub(crate) length: u64,
    pub(crate) owner: String,
    /// The offset of the decision that made it, in [`NAMESPACE`].
    pub(crate) made: u64,
    pub(crate) image: Option<String>,
    /// The machine it is on, once it is on one.
    pub(crate) host: Option<String>,
    /// It is kept on two machines, and then `host` is none.
    pub(crate) twice: bool,
    /// The storage box it is on. `host` is then the machine that sees to it.
    pub(crate) storage: Option<String>,
    /// The VM that has it.
    pub(crate) vm: Option<String>,
    pub(crate) deleting: bool,
    /// What its machine does not do for it, in the machine's own words.
    pub(crate) refused: Option<String>,
}

/// Records that were not read, or volumes left out, are worth saying, so then
/// it is not empty.
impl Hollow for Kept {
    fn hollow(&self) -> bool {
        self.volumes.is_empty() && self.boxes.is_empty() && self.left_out().is_empty()
    }
}

impl Kept {
    /// What is missing here, a sentence or two for each reason.
    pub(crate) fn left_out(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self.from {
            None => {}
            // They went while they were being read, after the first ones.
            Some(0) => out.push(
                "Some records were gone before they could be read. A volume may be missing here, or shown as it was before."
                    .to_string(),
            ),
            Some(from) => out.push(format!(
                "Records before @{} were not read. A volume that has not changed since then is missing here.",
                thousands(from)
            )),
        }
        match self.unnamed {
            0 => {}
            1 => out.push("1 volume is left out because its name cannot be shown.".to_string()),
            n => out.push(format!(
                "{} volumes are left out because their names cannot be shown.",
                thousands(u64::try_from(n).unwrap_or(u64::MAX))
            )),
        }
        out
    }
}

impl Record {
    /// Where it stands when the machines in `down` do not report. A volume
    /// that was detached is free here, as the record does not say whether the
    /// VM still has it open.
    pub(crate) fn state(&self, down: &[String]) -> State {
        let (host, vm) = (self.host.as_deref(), self.vm.as_deref());
        if let (Some(storage), false) = (&self.storage, self.deleting) {
            return match (host.filter(|h| down.iter().any(|id| id == h)), vm) {
                (Some(host), _) => State::HolderDown(host.to_string()),
                (None, Some(vm)) => State::Attached(vm.to_string()),
                (None, None) => State::FreeOnBox(storage.clone()),
            };
        }
        match (self.twice && !self.deleting, vm) {
            (true, Some(vm)) => State::Attached(vm.to_string()),
            (true, None) => State::FreeOnTwo,
            _ => State::of(self.deleting, host, vm, None, down),
        }
    }
}

/// What the pages show of volumes with `?state=`: other names than the whole
/// sample's, so the page check can tell when those get in.
pub(crate) fn sample() -> Kept {
    let record = |made: u64, gib: u64, host: Option<&str>, vm: Option<&str>| Record {
        id: format!("v{made:x}"),
        length: super::gib(gib),
        owner: "sam@getfelix.dev".to_string(),
        made,
        image: None,
        host: host.map(str::to_string),
        twice: false,
        storage: None,
        vm: vm.map(str::to_string),
        deleting: false,
        refused: None,
    };
    let entry = |name: &str, record| Entry {
        name: name.to_string(),
        record: Ok(record),
    };
    let volumes = vec![
        entry(
            "attic",
            Record {
                deleting: true,
                ..record(174, 30, Some("worker-3"), None)
            },
        ),
        entry(
            "ci-data",
            Record {
                image: Some("getfelix/alpine-3.21".to_string()),
                ..record(247, 20, Some("worker-2"), Some("ci"))
            },
        ),
        entry("cold-store", record(392, 250, None, None)),
        entry("ledger", record(230, 200, Some("worker-3"), Some("db"))),
        Entry {
            name: "mail".to_string(),
            record: Err("format 2, not 1, the volume records this build reads".to_string()),
        },
        entry(
            "photos",
            Record {
                refused: Some("too little room: 120 GiB asked for, 64 GiB free".to_string()),
                ..record(263, 120, Some("worker-1"), Some("files"))
            },
        ),
        entry("reports", record(189, 50, Some("worker-3"), None)),
        entry(
            "scans",
            Record {
                storage: Some("nas".to_string()),
                ..record(312, 500, None, None)
            },
        ),
        entry(
            "vault",
            Record {
                twice: true,
                ..record(301, 80, None, None)
            },
        ),
    ];
    let boxes = vec![
        StorageBox {
            name: "ceph-pool".to_string(),
            kind: "Ceph".to_string(),
            needs_lun: false,
            endpoint: "10.10.0.11:3300 · pool vms".to_string(),
            access: "user nl-vms · cred ceph-vms (secure)".to_string(),
            owner: "sam@getfelix.dev".to_string(),
        },
        StorageBox {
            name: "nas".to_string(),
            kind: "NFS".to_string(),
            needs_lun: false,
            endpoint: "10.0.0.5:/volume1/vms".to_string(),
            access: "NFSv3 · uid 0, gid 0".to_string(),
            owner: "sam@getfelix.dev".to_string(),
        },
        StorageBox {
            name: "san".to_string(),
            kind: "iSCSI".to_string(),
            needs_lun: true,
            endpoint: "10.0.0.6:3260 · iqn.2026-12.org.example:vms".to_string(),
            access: "CHAP nl · cred san-login".to_string(),
            owner: "sam@getfelix.dev".to_string(),
        },
    ];
    Kept {
        volumes,
        boxes,
        from: None,
        unnamed: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volumes;

    fn down() -> Vec<String> {
        vec!["worker-2".to_string()]
    }

    fn word(name: &str, down: &[String]) -> &'static str {
        let all = sample().volumes;
        let entry = all.iter().find(|e| e.name == name).unwrap();
        entry.record.as_ref().unwrap().state(down).word()
    }

    #[test]
    fn a_record_stands_as_the_samples_volumes_do() {
        for (name, says) in [
            ("ledger", "attached"),
            ("reports", "free"),
            ("cold-store", "not placed"),
            ("ci-data", "machine down"),
            ("attic", "deleting"),
        ] {
            assert_eq!(word(name, &down()), says, "{name}");
        }
        // Nothing is down that is not known to be.
        assert_eq!(word("ci-data", &[]), "attached");
    }

    #[test]
    fn a_volume_on_two_machines_is_placed_though_it_names_none() {
        let mut vault = sample().volumes.pop().unwrap().record.unwrap();
        assert_eq!(vault.state(&down()), State::FreeOnTwo);
        vault.vm = Some("db".to_string());
        assert_eq!(vault.state(&down()), State::Attached("db".to_string()));
        vault.deleting = true;
        assert_eq!(vault.state(&down()), State::Deleting);
    }

    #[test]
    fn a_volume_on_a_storage_box_is_not_lost_with_a_machine() {
        let all = sample().volumes;
        let scans = all.iter().find(|e| e.name == "scans").unwrap();
        let mut scans = scans.record.clone().unwrap();
        assert_eq!(scans.state(&down()), State::FreeOnBox("nas".to_string()));
        (scans.host, scans.vm) = (Some("worker-2".to_string()), Some("db".to_string()));
        assert_eq!(scans.state(&[]), State::Attached("db".to_string()));
        let held = scans.state(&down());
        assert_eq!(
            (held.word(), held.means().contains("only copy")),
            ("machine down", false)
        );
        scans.deleting = true;
        assert_eq!(scans.state(&down()), State::Deleting);
    }

    #[test]
    fn what_was_not_read_is_said() {
        assert!(sample().left_out().is_empty());
        let part = Kept {
            from: Some(4_096),
            unnamed: 2,
            ..Kept::default()
        };
        let said = part.left_out();
        assert_eq!(said.len(), 2);
        assert!(said[0].starts_with("Records before @4,096 were not read."));
        assert!(said[1].starts_with("2 volumes are left out"));
        // A gap further on, after reading from the first record.
        let gap = Kept {
            from: Some(0),
            ..Kept::default()
        };
        assert!(!gap.left_out()[0].contains("@0"));
    }

    #[test]
    fn a_read_in_part_that_found_nothing_is_not_no_volumes() {
        assert!(Kept::default().hollow());
        for part in [
            Kept {
                from: Some(4_096),
                ..Kept::default()
            },
            Kept {
                unnamed: 1,
                ..Kept::default()
            },
        ] {
            assert!(!part.hollow());
        }
    }

    #[test]
    fn it_has_no_name_of_the_whole_sample() {
        let whole = volumes::sample();
        for entry in sample().volumes {
            assert!(whole.iter().all(|v| v.name != entry.name), "{}", entry.name);
        }
    }
}
