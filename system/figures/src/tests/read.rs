use std::collections::BTreeSet;

use super::figures;
use crate::Figure::*;
use crate::read::*;

const STAT: &str = "cpu  10132153 290696 3084719 46828483 16683 0 25195 1000 175628 0
cpu0 1393280 32966 572056 13343292 6130 0 17875 0 23933 0
intr 199292 0 0
";
const MEMINFO: &str = "MemTotal:       65536000 kB\nMemFree:          812344 kB\nMemAvailable:   23592960 kB\nHugePages_Total:       0\n";
const DISKSTATS: &str = " 259       0 nvme0n1 512 3 4096 77 1024 9 8192 88 0 200 165 0 0 0 0 0 0
 259       1 nvme0n1p1 500 0 4000 77 1000 0 8000 88 0 200 165 0 0 0 0 0 0
 253       0 dm-0 900 0 4096 0 1033 0 8192 0 0 0 0 0 0 0 0 0 0
   8       0 sda 1 0 10 0 1 0 20 0 0 0 0
";
const DEV: &str = "Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999   21000    0    0    0     0          0         0  9999999   21000    0    0    0     0       0          0
  eno1:1000000    7000    0    0    0     0          0         0   500000    3000    0    0    0     0       0          0
  tap3: 77 1 0 0 0 0 0 0 88 1 0 0 0 0 0 0
";

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

#[test]
fn the_kernels_files() {
    let busy = 10_132_153 + 290_696 + 3_084_719 + 25_195 + 1000;
    assert_eq!(cpu(STAT), Some((busy, busy + 46_828_483 + 16_683)));
    assert_eq!(memory(MEMINFO), Some((41_943_040, 65_536_000)));
    let got = disks(DISKSTATS, &names(&["nvme0n1", "sda", "sdb"]));
    assert_eq!(got.len(), 2, "no partition, no mapping");
    assert_eq!(got["nvme0n1"], (4096 * 512, 8192 * 512));
    assert_eq!(got["sda"], (5120, 10240));
    let got = cards(DEV, &names(&["eno1"]));
    assert_eq!(
        got.into_iter().collect::<Vec<_>>(),
        [("eno1".to_owned(), (1_000_000, 500_000))]
    );
    assert_eq!(
        group_cpu("usage_usec 123\nuser_usec 100\nsystem_usec 23\n"),
        Some(123)
    );
}

/// A file that is cut off gives nothing, or what is whole in it.
#[test]
fn a_file_that_is_cut_off() {
    for cut in 0..70 {
        let got = cpu(&STAT[..cut]);
        assert!(got.is_none() || cut > 52, "{cut} {got:?}");
    }
    assert_eq!(memory("MemTotal: 5 kB\n"), None);
    assert_eq!(memory("MemTotal: 5 kB\nMemAvailable: 9 kB\n"), None);
    assert_eq!(memory("MemTotal: 5\nMemAvailable: 1 kB\n"), None);
    let all = names(&["nvme0n1", "eno1"]);
    for cut in 0..DISKSTATS.len() {
        assert!(disks(&DISKSTATS[..cut], &all).len() <= 1);
    }
    for cut in 0..DEV.len() {
        assert!(cards(&DEV[..cut], &all).len() <= 1);
    }
    assert_eq!(group_cpu(""), None);
}

fn node() -> Node {
    Node {
        cpu: Some((1000, 10_000)),
        mem: Some((640, 1000)),
        data: Some((41, 100)),
        disks: [("a".to_owned(), (0, 0)), ("b".to_owned(), (500, 900))].into(),
        cards: [("eno1".to_owned(), (100, 0))].into(),
    }
}

#[test]
fn a_machine_between_two_readings() {
    let mut now = node();
    now.cpu = Some((1312, 11_000));
    now.disks.insert("a".to_owned(), (12_000_000, 0));
    now.disks.insert("b".to_owned(), (500, 1900));
    now.disks.insert("new".to_owned(), (u64::MAX, u64::MAX));
    now.cards.insert("eno1".to_owned(), (9_000_100, 1));
    assert_eq!(
        now.since(&node(), 10_000),
        figures(&[
            (Cpu, 312),
            (Mem, 640),
            (MemKib, 1000),
            (Data, 410),
            (Rd, 1_200_000),
            (Wr, 100),
            (Rx, 900_000),
            (Tx, 0),
        ])
    );
}

/// F3: what isn't known is left out, and never 0.
#[test]
fn a_counter_that_started_anew_says_nothing() {
    let mut now = node();
    now.cpu = Some((999, 11_000));
    now.disks.insert("a".to_owned(), (5000, 5000));
    now.disks.insert("b".to_owned(), (0, 0));
    now.cards.insert("eno1".to_owned(), (0, 10));
    let got = now.since(&node(), 1000);
    assert_eq!(got.get(Cpu), None);
    assert_eq!(
        (got.get(Rd), got.get(Wr)),
        (Some(5000), Some(5000)),
        "only the disk that went on"
    );
    assert_eq!((got.get(Rx), got.get(Tx)), (None, Some(10)));
    // The first reading there is, and a span of no time.
    let first = node().since(&Node::default(), 10_000);
    assert_eq!(first, figures(&[(Mem, 640), (MemKib, 1000), (Data, 410)]));
    assert_eq!(node().since(&node(), 0).get(Rd), None);
    assert_eq!(
        node().since(&node(), 10).get(Cpu),
        None,
        "no tick has passed"
    );
}

#[test]
fn a_vm_between_two_readings() {
    let then = Vm {
        cpu_us: Some(1_000_000),
        mem: Some(1),
        disk: Some((0, 0)),
        net: None,
    };
    let now = Vm {
        cpu_us: Some(1_000_000 + 3_480_000),
        mem: Some(8 << 30),
        disk: Some((0, 409_600)),
        net: Some((1, 1)),
    };
    assert_eq!(
        now.since(&then, 10_000, 4),
        figures(&[(Cpu, 87), (MemKib, 8 << 20), (Rd, 0), (Wr, 40_960)])
    );
    assert_eq!(now.since(&then, 10_000, 0).get(Cpu), None);
    assert_eq!(Vm::default().since(&then, 10_000, 4), figures(&[]));
}

#[test]
fn a_metrics_port() {
    let port = "# HELP felix_up Whether it is up\n# TYPE felix_up gauge\nfelix_up 1\nfelix_up_total 7\nfelix_behind{stream=\"a}\\\"b\",x=\"1\"} 3\nfelix_behind{stream=\"b\"} 4.9 1798146240\nbig 1.5e+06\nneg -1\nnan NaN\ninf +Inf\nopen{a=\"1\n";
    assert_eq!(metric(port, "felix_up"), Some(1));
    assert_eq!(metric(port, "felix_behind"), Some(7));
    assert_eq!(metric(port, "big"), Some(1_500_000));
    for name in ["neg", "nan", "inf", "open", "felix", "none", ""] {
        assert_eq!(metric(port, name), None, "{name}");
    }
    assert_eq!(
        metric(&format!("a {0}\na{{b=\"c\"}} {0}\n", u64::MAX), "a"),
        None,
        "too much"
    );
    let long = "é".repeat(1 << 20);
    assert_eq!(metric(&format!("{long}\na 1\n"), "a"), None);
}

#[test]
fn seconds_metrics_scale_to_milliseconds() {
    let port = "\
felixd_step_duration_seconds_sum{workload=\"a\"} 0.0006
felixd_step_duration_seconds_sum{workload=\"b\"} 0.0006
felix_storage_sync_duration_seconds_sum 1.2349
zero 0
neg -0.5
nan NaN
inf +Inf
huge 1e18
";
    assert_eq!(metric_ms(port, "felixd_step_duration_seconds_sum"), Some(1));
    assert_eq!(
        metric_ms(port, "felix_storage_sync_duration_seconds_sum"),
        Some(1_234)
    );
    assert_eq!(metric_ms(port, "zero"), Some(0));
    for name in ["neg", "nan", "inf", "huge", "missing"] {
        assert_eq!(metric_ms(port, name), None, "{name}");
    }
}

/// Half a number at the cut is another number.
#[test]
fn the_line_at_the_cut_is_left_out() {
    let mut port = "# x\n".repeat((1 << 18) - 4);
    port.push_str("a 1\nbc 23456789012\n");
    assert!(port.len() > 1 << 20);
    assert_eq!(metric(&port, "a"), Some(1));
    assert_eq!(metric(&port, "bc"), None);
}

#[test]
fn a_metric_for_each_vm() {
    let port = "rd{vm=\"shop\",disk=\"0\"} 5\nrd{disk=\"1\",vm=\"shop\"} 7\nrd{vm=\"db\"} 1\n\
        rd 100\nrd{disk=\"vm\"} 100\nrd{xvm=\"no\"} 100\nrd{x=\"a\\\",vm=\\\"no\",vm=\"mail\"} 2\n\
        rd{vm=\"a\\\\b\"} 9\nrd{vm=\"bad\"} -1\nrd{vm=\"open} 1\nrds{vm=\"other\"} 1\n";
    let got: Vec<_> = metric_by(port, "rd", "vm").into_iter().collect();
    let want = [("db", 1), ("mail", 2), ("shop", 12)];
    assert_eq!(got, want.map(|(vm, n)| (vm.to_owned(), n)));
    let much = format!(
        "rd{{vm=\"a\"}} {0}\nrd{{vm=\"a\"}} 1\nrd{{vm=\"a\"}} 1\n",
        u64::MAX
    );
    assert!(metric_by(&much, "rd", "vm").is_empty(), "too much");
}

#[test]
fn how_long_a_machine_is_up() {
    assert_eq!(uptime("65021.07 253920.90\n"), Some(65_021_070));
    assert_eq!(uptime("0.00 0.00\n"), Some(0));
    for bad in ["", "65021", "65021.07", "x.00 1\n", "1.x 1\n", "1.123 1\n"] {
        assert_eq!(uptime(bad), None, "{bad}");
    }
}
