#![allow(clippy::arithmetic_side_effects)]

use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

/// A machine's files under a directory of its own.
pub(crate) struct Machine(pub(crate) PathBuf);

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Machine {
    pub(crate) fn new() -> Machine {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("nl-figures-{}-{next}", std::process::id());
        let machine = Machine(std::env::temp_dir().join(name));
        machine.write("proc/sys/kernel/random/boot_id", "2c91a4d8-0000\n");
        for hardware in [
            "sys/block/nvme0n1/device/model",
            "sys/class/net/eno1/device/vendor",
        ] {
            machine.write(hardware, "x\n");
        }
        for made in ["sys/block/dm-0/size", "sys/class/net/tap3/mtu"] {
            machine.write(made, "1\n");
        }
        machine.counters(0);
        machine
    }

    /// The counters after `n` spans of 10 seconds: 4 processors of which one is
    /// busy, 1 MB/s read, 2 MB/s in.
    pub(crate) fn counters(&self, n: u64) {
        let (busy, idle) = (1000 + n * 1000, 9000 + n * 3000);
        self.write(
            "proc/stat",
            &format!("cpu  {busy} 0 0 {idle} 0 0 0 0 0 0\n"),
        );
        self.write("proc/uptime", &format!("{}.25 0.00\n", 100 + n * 10));
        self.write("proc/meminfo", "MemTotal: 4000 kB\nMemAvailable: 1000 kB\n");
        let sectors = n * 10_000_000 / 512;
        self.write(
            "proc/diskstats",
            &format!(
                " 259 0 nvme0n1 1 0 {sectors} 0 1 0 0 0 0 0 0\n 253 0 dm-0 1 0 {sectors} 0 1 0 0 0 0 0 0\n"
            ),
        );
        let bytes = n * 20_000_000;
        self.write(
            "proc/net/dev",
            &format!("eno1: {bytes} 0 0 0 0 0 0 0 0 0\ntap3: {bytes} 0 0 0 0 0 0 0 0 0\n"),
        );
    }

    pub(crate) fn slot(&self, slot: u64, cpu_us: u64, mem: u64) {
        let run = format!("slots/{slot}/run");
        self.write(
            &format!("{run}/cpu.stat"),
            &format!("usage_usec {cpu_us}\n"),
        );
        self.write(&format!("{run}/memory.current"), &format!("{mem}\n"));
    }

    pub(crate) fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    pub(crate) fn places(&self) -> Places {
        Places {
            proc: self.0.join("proc"),
            sys: self.0.join("sys"),
            data: None,
            slots: Some(self.0.join("slots")),
        }
    }
}

#[test]
fn hardware_counts_and_what_is_on_it_does_not() {
    let machine = Machine::new();
    machine.counters(1);
    let node = machine.places().node();
    assert_eq!(node.cpu, Some((2000, 14_000)));
    assert_eq!(node.mem, Some((3000, 4000)));
    assert_eq!(node.disks.keys().collect::<Vec<_>>(), ["nvme0n1"]);
    assert_eq!(node.cards.keys().collect::<Vec<_>>(), ["eno1"]);
    assert_eq!(node.data, None);
    assert_eq!(machine.places().uptime(), Some(110_250));
    assert_eq!(machine.places().boot().as_deref(), Some("2c91a4d8-0000"));
}

/// F3: a file that isn't there is a figure that is missing.
#[test]
fn a_machine_that_shows_nothing() {
    let nowhere = PathBuf::from("/nonexistent");
    let places = Places {
        proc: nowhere.clone(),
        sys: nowhere.clone(),
        data: Some(nowhere.clone()),
        slots: Some(nowhere),
    };
    assert_eq!(places.node(), Node::default());
    assert_eq!(places.slot(1), Vm::default());
    assert_eq!((places.boot(), places.uptime()), (None, None));
    assert_eq!(Places::default().slot(1), Vm::default(), "no slots here");
}

#[test]
fn a_slot_s_group() {
    let machine = Machine::new();
    machine.slot(3, 5, 1 << 30);
    machine.write("slots/3/launcher/cpu.stat", "usage_usec 99\n");
    let vm = machine.places().slot(3);
    assert_eq!((vm.cpu_us, vm.mem), (Some(5), Some(1 << 30)));
    machine.write("slots/3/run/memory.current", "max\n");
    assert_eq!(machine.places().slot(3).mem, None);
}

/// This machine, whatever it is.
#[test]
fn a_real_linux() {
    let places = Places {
        data: Some(std::env::temp_dir()),
        ..Places::default()
    };
    assert_eq!(places.boot().unwrap().len(), 36);
    assert!(places.uptime().unwrap() > 0);
    let node = places.node();
    let (busy, all) = node.cpu.unwrap();
    assert!(busy > 0 && busy < all);
    let (used, all) = node.mem.unwrap();
    assert!(used > 0 && used < all);
    let (used, all) = node.data.unwrap();
    assert!(used <= all && all > 0);
}
