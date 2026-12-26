use nl_quota::Used;

use super::*;

const ANA: &str = "6d0ce178acf95d6ce72c35985b520740c25bc24d6ec0c8779d342f6915f42aa0";
const BEN: &str = "75c22c83bd2b37d68ea8f49ed31071ce1acb2f8a37d42d360562a8d295858c6b";

fn settings() -> Vec<String> {
    [
        "--brokers",
        "felix.lab:5000",
        "--server-name",
        "felix.lab",
        "--ca-file",
        "/ca.pem",
        "--tenant",
        "t",
        "--namespace",
        "ns",
        "--token-file",
        "/token",
    ]
    .map(str::to_owned)
    .to_vec()
}

fn parsed(line: &str) -> Result<Command, String> {
    let mut args: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    args.extend(settings());
    parse(&args, &|_| None)
}

fn asked(line: &str) -> Ask {
    match parsed(line).unwrap() {
        Command::Typed(given) => given.ask,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_quota_is_sent_whole() {
    let ask = asked("set everyone --vms 5 --memory 32GiB --volumes-size 500 --networks 0");
    assert_eq!(ask.command(), "quota set");
    let request = ask.request().unwrap();
    assert_eq!(request.kind, nl_quota::SET);
    assert_eq!(request.key, "everyone");
    assert_eq!(
        request.body,
        json!({"vms": 5, "memory_mib": 32768, "volumes_gib": 500, "networks": 0})
    );
    let request = asked(&format!("set {ANA} --memory 1536M --volumes 3 --vcpus 8"));
    let request = request.request().unwrap();
    assert_eq!(
        request.body,
        json!({"vcpus": 8, "memory_mib": 1536, "volumes": 3})
    );
    let request = asked(&format!("delete {ANA}")).request().unwrap();
    assert_eq!(
        (request.kind.as_str(), request.body),
        (nl_quota::DELETE, json!({}))
    );
    assert!(matches!(parsed("ls --json"), Ok(Command::QuotaList(l)) if l.json));
}

#[test]
fn what_is_no_quota_is_refused_before_anything_is_sent() {
    for (line, why) in [
        (
            "set everyone",
            "say what to limit: --vms, --vcpus, --memory, --volumes, --volumes-size, --networks",
        ),
        ("set ana --vms 1", "\"ana\" is not a person's principal"),
        (
            "set everyone --memory 32",
            "--memory 32 is not an amount of memory, such as 32GiB",
        ),
        ("set everyone --memory 1.5GiB", "is not an amount of memory"),
        ("set everyone --vms 05", "--vms 05 is not a whole number"),
        ("set everyone --vms -1", "--vms -1 is not a whole number"),
        ("set everyone --vms 1 --vms 2", "--vms given twice"),
        (
            "set everyone --cpus 4",
            "unknown flag \"--cpus\" for fx quota",
        ),
        ("delete everyone --vms 1", "only fx quota set takes limits"),
        ("ls --wait-secs 5", "--wait-secs is not for fx quota ls"),
        (
            "ls ana",
            "give fx quota set|delete <principal|everyone> or fx quota ls",
        ),
        (
            "",
            "give fx quota set|delete <principal|everyone> or fx quota ls",
        ),
    ] {
        let said = parsed(line).unwrap_err();
        assert!(said.contains(why), "{line}: {said}");
    }
}

#[test]
fn a_list_says_what_each_person_has_and_may_have() {
    let quota = |body| Quota::read(&body).unwrap();
    let mut found = Counted {
        quotas: [
            (
                "everyone".to_owned(),
                quota(json!({"vms": 5, "memory_mib": 32768})),
            ),
            (BEN.to_owned(), quota(json!({"networks": 1}))),
        ]
        .into(),
        used: [(
            ANA.to_owned(),
            Used {
                vms: 2,
                vcpus: 6,
                memory_mib: 1536,
                volumes: 3,
                volumes_gib: 120,
                networks: 1,
            },
        )]
        .into(),
        whole: true,
    };
    let pad = " ".repeat(64 + 12 - 3);
    let all = " ".repeat(64 + 12 - 8);
    let one = " ".repeat(12);
    assert_eq!(
        text(&found),
        format!(
            "WHO{pad}  VMS      VCPUS  MEMORY            VOLUMES  SIZE    NETWORKS\n\
             everyone{all}  up to 5  -      up to 32GiB       -        -       -\n\
             {ANA}{one}  2 of 5   6      1536MiB of 32GiB  3        120GiB  1\n\
             {BEN} (own quota)  0        0      0MiB              0        0GiB    0 of 1\n"
        )
    );
    let said: Value = serde_json::from_str(&json(&found)).unwrap();
    assert_eq!(
        said["quotas"]["everyone"],
        json!({"vms": 5, "memory_mib": 32768})
    );
    assert_eq!(said["used"][ANA]["volumes_gib"], 120);
    assert_eq!(said["complete"], true);
    found.used.clear();
    found.quotas.clear();
    found.whole = false;
    let said = text(&found);
    assert!(said.starts_with("nobody has VMs") && said.contains("may be missing"));
}
