use nl_figures::Figure::*;
use nl_figures::{Figure, Figures};

use super::*;
use crate::machine::tests::Machine;
use crate::port::tests::{answering, ok};

fn figures(of: &[(Figure, u64)]) -> Figures {
    let mut figures = Figures::default();
    for (figure, value) in of {
        figures.set(*figure, Some(*value));
    }
    figures
}

fn reader(machine: &Machine, ports: &[(Service, SocketAddr)]) -> Reader {
    let ports = ports.iter().copied().collect();
    let incarnation = "0f1e2d3c4b5a69788796a5b4c3d2e1f0".to_owned();
    Reader::new("core-2".to_owned(), incarnation, machine.places(), ports).unwrap()
}

fn driver(vms: &[(&str, u64, u64)]) -> String {
    let mut port = String::new();
    for (vm, slot, bytes) in vms {
        port.push_str(&format!(
            "nl_vm_slot{{vm=\"{vm}\"}} {slot}\nnl_vm_vcpus{{vm=\"{vm}\"}} 2\n\
             nl_vm_disk_read_bytes_total{{vm=\"{vm}\",disk=\"0\"}} {bytes}\n\
             nl_vm_disk_read_bytes_total{{vm=\"{vm}\",disk=\"1\"}} {bytes}\n\
             nl_vm_disk_written_bytes_total{{vm=\"{vm}\",disk=\"0\"}} 0\n"
        ));
    }
    port
}

fn reading(machine: &Machine, port: &str) -> Reading {
    Reading {
        up_ms: machine.places().uptime().unwrap(),
        node: machine.places().node(),
        vms: vms(port, |slot| machine.places().slot(slot)),
        services: BTreeMap::new(),
    }
}

#[test]
fn ten_seconds_of_a_machine_and_a_vm() {
    let machine = Machine::new();
    let reader = reader(&machine, &[]);
    machine.slot(3, 1_000_000, 1 << 30);
    let before = reading(&machine, &driver(&[("shop", 3, 0)]));
    machine.counters(1);
    machine.slot(3, 6_000_000, 2 << 30);
    let now = reading(&machine, &driver(&[("shop", 3, 5_000_000)]));

    let report = reader.between(&before, now, 10_000);
    let node = [
        (Cpu, 250),
        (Mem, 750),
        (MemKib, 4000),
        (Rd, 999_987),
        (Wr, 0),
        (Rx, 2_000_000),
        (Tx, 0),
    ];
    assert_eq!(report.node, figures(&node));
    // Half of one of its two processors' time, and both of its disks. Nothing
    // is said of its network, which the port left out.
    let vm = [(Cpu, 250), (MemKib, 2 << 20), (Rd, 1_000_000), (Wr, 0)];
    assert_eq!(report.vms["shop"], figures(&vm));
    assert_eq!(
        (report.machine.as_str(), report.span_ms),
        ("core-2", 10_000)
    );
}

/// A VM that moved to another slot has another group's counters.
#[test]
fn a_vm_in_another_slot_starts_anew() {
    let machine = Machine::new();
    let reader = reader(&machine, &[]);
    machine.slot(3, 1_000_000, 1 << 30);
    machine.slot(4, 9_000_000, 1 << 30);
    let before = reading(&machine, &driver(&[("shop", 3, 0)]));
    let now = reading(&machine, &driver(&[("shop", 4, 5_000_000), ("new", 3, 0)]));
    let report = reader.between(&before, now, 10_000);
    let only_mem = figures(&[(MemKib, 1 << 20)]);
    assert_eq!(report.vms["shop"], only_mem);
    assert_eq!(report.vms["new"], only_mem);
}

/// The driver's port can name what it likes, and fill no report with it.
#[test]
fn a_driver_that_was_broken_into() {
    let long = "x".repeat(64);
    let port = driver(&[(&long, 1, 0), ("Shop", 1, 0), ("a/b", 1, 0), ("", 1, 0)]);
    assert!(vms(&port, |_| Vm::default()).is_empty());

    let names: Vec<_> = (0..2000).map(|n| format!("{n:063}")).collect();
    let many: Vec<_> = names.iter().map(|n| (n.as_str(), 1, 1 << 59)).collect();
    let machine = Machine::new();
    let reader = reader(&machine, &[]);
    let full = |_: u64, by: u64| Vm {
        cpu_us: Some(by),
        mem: Some(u64::MAX),
        disk: Some((by << 50, by << 50)),
        net: Some((by << 50, by << 50)),
    };
    let now = |by| Reading {
        vms: vms(&driver(&many), |slot| full(slot, by)),
        ..Reading::default()
    };
    let report = reader.between(&now(1), now(100), 10_000);
    assert_eq!(report.vms.len(), MAX_VMS);
    let long = report.write().unwrap().len();
    assert!(long < 60 << 10, "{long}");
}

#[tokio::test]
async fn reports_from_ports_and_files() {
    let machine = Machine::new();
    machine.slot(3, 1_000_000, 1 << 30);
    let ports = [
        (
            Service::Broker,
            answering(ok("felix_ready_state 1\n")).await,
        ),
        (
            Service::VmDriver,
            answering(ok(&driver(&[("shop", 3, 7)]))).await,
        ),
        (Service::Felixd, answering("no\r\n\r\n".to_owned()).await),
    ];
    let mut reader = reader(&machine, &ports);
    assert_eq!(reader.report().await, None, "nothing to compare with");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let (_, report) = reader.report().await.unwrap();
    assert!(report.span_ms >= 5);
    assert_eq!(
        (report.boot.as_str(), report.up_ms),
        ("2c91a4d8-0000", 100_250)
    );
    assert_eq!(report.vms["shop"].get(MemKib), Some(1 << 20));
    assert_eq!(report.vms["shop"].get(Rd), Some(0));
    let services: Vec<_> = report
        .services
        .iter()
        .map(|(name, says)| (name.as_str(), says["up"], says.len()))
        .collect();
    assert_eq!(
        services,
        [("broker", 1, 2), ("felixd", 0, 1), ("vm-driver", 1, 1)]
    );
    assert_eq!(Report::read(&report.write().unwrap()), Ok(report));
}
