#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use super::*;
use crate::s3::{Credentials, Endpoint};

const NOW: i64 = 1_766_620_800;
const CHUNK: ChunkId = ChunkId([0xab; 32]);

fn signer() -> Signer {
    Signer {
        endpoint: Endpoint {
            host: "s3.example".to_owned(),
            port: None,
            region: "lab".to_owned(),
            bucket: "store".to_owned(),
        },
        creds: Credentials::new("AKIAEXAMPLE", "secretsecretsecretsecret"),
        prefix: "cluster".to_owned(),
        images_key: [7; 32],
        repository_key: None,
    }
}

fn steps() -> [Step; 4] {
    let (vm, backup) = ("db".to_owned(), "b7".to_owned());
    [
        Step::Asked(What::BackUp {
            vm: vm.clone(),
            backup: backup.clone(),
        }),
        Step::Asked(What::Prune {
            vm: vm.clone(),
            backups: vec![backup.clone()],
        }),
        Step::Asked(What::Collect),
        Step::Restore { vm, backup },
    ]
}

fn at(vm: &str, backup: &str) -> (String, String) {
    (vm.to_owned(), backup.to_owned())
}

/// Which of the four steps gets links for `want`.
fn who(want: &Want) -> Vec<bool> {
    let got = steps().map(|step| signer().for_step(&step, std::slice::from_ref(want), NOW));
    for refused in got.iter().filter_map(|links| links.as_ref().err()) {
        assert_eq!(*refused, Refused::Step);
    }
    got.iter().map(Result::is_ok).collect()
}

#[test]
fn a_step_gets_links_for_what_it_does_and_no_more() {
    let (back_up, prune, collect, restore) = (0, 1, 2, 3);
    let only = |which: &[usize]| (0..4).map(|n| which.contains(&n)).collect::<Vec<_>>();
    let manifest = |(vm, backup)| Want::Manifest { vm, backup };
    let new = |(vm, backup)| Want::NewManifest { vm, backup };
    let drop = |(vm, backup)| Want::DropManifest { vm, backup };
    for (want, which) in [
        (Want::Config, &[back_up, prune, collect, restore][..]),
        (Want::NewConfig, &[back_up]),
        (Want::Send(CHUNK), &[back_up]),
        (Want::Chunk(CHUNK), &[restore]),
        (Want::DropChunk(CHUNK), &[collect]),
        (manifest(at("db", "b7")), &[collect, restore]),
        (manifest(at("db", "b8")), &[collect]),
        (manifest(at("mail", "b7")), &[collect]),
        (new(at("db", "b7")), &[back_up]),
        // Another backup of its own VM, and one of another VM's.
        (new(at("db", "b8")), &[]),
        (new(at("mail", "b7")), &[]),
        (drop(at("db", "b7")), &[prune]),
        (drop(at("db", "b8")), &[]),
        (drop(at("mail", "b7")), &[]),
        (Want::Backups { after: None }, &[collect]),
        (
            Want::Chunks {
                after: Some("t".to_owned()),
            },
            &[collect],
        ),
    ] {
        assert_eq!(who(&want), only(which), "{want:?}");
    }
}

#[test]
fn one_that_the_step_does_not_need_refuses_them_all() {
    let wants = [Want::Send(CHUNK), Want::DropChunk(CHUNK)];
    let [back_up, ..] = steps();
    assert_eq!(signer().for_step(&back_up, &wants, NOW), Err(Refused::Step));
    assert_eq!(
        signer().for_step(&back_up, &[], NOW),
        Err(Refused::Malformed)
    );
    let many = vec![Want::Send(CHUNK); MOST + 1];
    assert_eq!(
        signer().for_step(&back_up, &many, NOW),
        Err(Refused::Malformed)
    );
}

#[test]
fn nothing_that_is_there_is_written_over() {
    let [back_up, ..] = steps();
    let wants = [
        Want::NewConfig,
        Want::Send(CHUNK),
        Want::NewManifest {
            vm: "db".to_owned(),
            backup: "b7".to_owned(),
        },
    ];
    let links = signer().for_step(&back_up, &wants, NOW).unwrap().concat();
    let methods: Vec<&str> = links.iter().map(|l| l.method.as_str()).collect();
    assert_eq!(methods, ["PUT", "HEAD", "PUT", "PUT"]);
    for link in links.iter().filter(|l| l.method == "PUT") {
        // The store holds the sender to a header that is signed.
        let signed = "X-Amz-SignedHeaders=host%3Bif-none-match";
        assert!(link.url.contains(signed), "{}", link.url);
    }
    let chunk = format!("https://s3.example/store/{}?", CHUNK.object("cluster"));
    assert!(links[2].url.starts_with(&chunk), "{}", links[2].url);
}

#[test]
fn a_name_does_not_lead_out_of_the_backups() {
    let [_, _, collect, _] = steps();
    for (vm, backup) in [
        ("..", "b"),
        ("db", "../../config"),
        ("db", ""),
        ("", "b"),
        ("-x", "b"),
        ("Db", "b"),
    ] {
        let want = Want::Manifest {
            vm: vm.to_owned(),
            backup: backup.to_owned(),
        };
        let got = signer().for_step(&collect, &[want], NOW);
        assert_eq!(got, Err(Refused::Malformed), "{vm}/{backup}");
    }
}
