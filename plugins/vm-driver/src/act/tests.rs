#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::sync::Mutex;

use super::*;
use nl_vm_qemu::{Disk, VmSpec};

/// The records a journal got, in order.
#[derive(Default)]
struct Book {
    records: Vec<String>,
    next: u64,
    fail_outcome: bool,
}

impl Journal for Book {
    async fn intent(&mut self, intent: Intent) -> Result<u64> {
        let at = self.next;
        self.next += 1;
        self.records.push(format!(
            "{at} intent {} e{} v{} {}",
            intent.resource, intent.epoch, intent.desired_version, intent.step
        ));
        Ok(at)
    }

    async fn outcome(&mut self, intent: u64, result: Verdict, detail: &str) -> Result<u64> {
        if self.fail_outcome {
            anyhow::bail!("broker gone");
        }
        let at = self.next;
        self.next += 1;
        self.records
            .push(format!("{at} outcome {intent} {result:?} {detail}"));
        Ok(at)
    }
}

/// A host that records each call's key and answers from `answer`.
struct Fake {
    calls: Mutex<Vec<String>>,
    answer: Done,
}

impl Fake {
    fn new(answer: Done) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            answer,
        }
    }

    fn call(&self, what: String) -> Done {
        self.calls.lock().unwrap().push(what);
        self.answer.clone()
    }
}

impl Host for Fake {
    async fn open_disks(&self, key: &ActionKey, vm: &VmId, version: u64) -> Done {
        self.call(format!("open {} {} v{version}", key, vm.as_str()))
    }
    async fn start(&self, key: &ActionKey, spec: &VmSpec) -> Done {
        self.call(format!("start {} {}", key, spec.id.as_str()))
    }
    async fn power_down(&self, key: &ActionKey, vm: &VmId) -> Done {
        self.call(format!("power-down {} {}", key, vm.as_str()))
    }
    async fn kill(&self, key: &ActionKey, vm: &VmId) -> Done {
        self.call(format!("kill {} {}", key, vm.as_str()))
    }
    async fn drain(&self, key: &ActionKey, vm: &VmId) -> Done {
        self.call(format!("drain {} {}", key, vm.as_str()))
    }
    async fn probe(&self, key: &ActionKey, intent: &Intent) -> Done {
        self.call(format!("probe {} {}", key, intent.step))
    }
}

fn vm() -> VmId {
    VmId::new("vm-1").unwrap()
}

const KEY: &str = "vm-qemu.vm.vm-1";

#[tokio::test]
async fn a_step_is_an_intent_the_host_call_and_an_outcome() {
    let mut book = Book::default();
    let host = Fake::new(Done::Yes);
    let spec = VmSpec {
        id: vm(),
        vcpus: 1,
        memory_mib: 128,
        disks: vec![Disk {
            serial: "b".to_owned(),
            read_only: false,
            boot: true,
        }],
        nics: Vec::new(),
        cloud_init: None,
    };
    let step = Step::Start { version: 4, spec };
    let got = take(&mut book, &host, KEY, 9, 4, &vm(), &step)
        .await
        .unwrap();
    assert_eq!(got, Some(Done::Yes));
    assert_eq!(
        book.records,
        ["0 intent vm-qemu.vm.vm-1 e9 v4 start", "1 outcome 0 Done "]
    );
    let calls = host.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    // The host gets the intent's key: resource, version, step, offset.
    let expected = Intent {
        resource: KEY.to_owned(),
        epoch: 9,
        desired_version: 4,
        step: "start".to_owned(),
    }
    .key(0)
    .to_string();
    assert_eq!(calls[0], format!("start {expected} vm-1"));
}

#[tokio::test]
async fn reasons_and_failures_reach_the_outcome() {
    let mut book = Book::default();
    take(
        &mut book,
        &Fake::new(Done::Yes),
        KEY,
        1,
        2,
        &vm(),
        &Step::PowerDown(Why::Off),
    )
    .await
    .unwrap();
    take(
        &mut book,
        &Fake::new(Done::Failed("QMP closed".to_owned())),
        KEY,
        1,
        2,
        &vm(),
        &Step::Kill(Why::StopTimeout),
    )
    .await
    .unwrap();
    take(
        &mut book,
        &Fake::new(Done::Unknown("no answer".to_owned())),
        KEY,
        1,
        2,
        &vm(),
        &Step::Drain,
    )
    .await
    .unwrap();
    assert_eq!(
        book.records,
        [
            "0 intent vm-qemu.vm.vm-1 e1 v2 power-down",
            "1 outcome 0 Done off",
            "2 intent vm-qemu.vm.vm-1 e1 v2 kill",
            "3 outcome 2 Failed QMP closed",
            "4 intent vm-qemu.vm.vm-1 e1 v2 drain",
            "5 outcome 4 Unknown no answer",
        ]
    );
}

#[tokio::test]
async fn steps_with_nothing_on_the_host_write_nothing() {
    let mut book = Book::default();
    let host = Fake::new(Done::Yes);
    for step in [Step::Nothing, Step::WaitUntil(5), Step::Release] {
        assert_eq!(
            take(&mut book, &host, KEY, 1, 1, &vm(), &step)
                .await
                .unwrap(),
            None
        );
    }
    assert!(book.records.is_empty());
    assert!(host.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_outcome_that_cannot_be_written_is_an_error() {
    let mut book = Book {
        fail_outcome: true,
        ..Book::default()
    };
    assert!(
        take(
            &mut book,
            &Fake::new(Done::Yes),
            KEY,
            1,
            1,
            &vm(),
            &Step::Drain
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn open_intents_are_probed_and_settled() {
    let mut book = Book {
        next: 10,
        ..Book::default()
    };
    let open = [
        (
            3,
            Intent {
                resource: KEY.to_owned(),
                epoch: 2,
                desired_version: 5,
                step: "start".to_owned(),
            },
        ),
        (
            7,
            Intent {
                resource: KEY.to_owned(),
                epoch: 2,
                desired_version: 5,
                step: "power-down".to_owned(),
            },
        ),
    ];
    let host = Fake::new(Done::Unknown("QEMU gone".to_owned()));
    assert_eq!(recover(&mut book, &host, &open).await.unwrap(), (0, 0, 2));
    assert_eq!(
        book.records,
        [
            "10 outcome 3 Unknown QEMU gone",
            "11 outcome 7 Unknown QEMU gone"
        ]
    );
    let calls = host.calls.lock().unwrap();
    assert_eq!(calls[0], format!("probe {} start", open[0].1.key(3)));
}
