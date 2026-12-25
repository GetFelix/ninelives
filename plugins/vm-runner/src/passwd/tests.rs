#![allow(clippy::unwrap_used)]

use super::*;

const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
postgres:x:999:999::/var/lib/postgresql:/bin/bash
broken line
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
";

const GROUP: &str = "root:x:0:
daemon:x:1:
ssl-cert:x:101:postgres
postgres:x:999:
www-data:x:33:
logs:x:4:postgres,www-data
";

#[test]
fn names_and_numbers_as_docker_reads_them() {
    let r = |u| resolve(u, PASSWD, GROUP);
    assert_eq!(
        r("postgres").unwrap(),
        Ids {
            uid: 999,
            gid: 999,
            groups: vec![4, 101],
            home: "/var/lib/postgresql".into()
        }
    );
    assert_eq!(r("").unwrap(), r("root").unwrap());
    assert_eq!((r("").unwrap().uid, r("").unwrap().gid), (0, 0));
    // A listed uid takes its gid; an unlisted one gid 0.
    assert_eq!(r("33").unwrap().gid, 33);
    let unlisted = r("1000").unwrap();
    assert_eq!(
        (unlisted.uid, unlisted.gid, unlisted.home.as_str()),
        (1000, 0, "/")
    );
    assert!(unlisted.groups.is_empty());
    // A group by number or name.
    assert_eq!(r("1000:1000").unwrap().gid, 1000);
    assert_eq!(r("www-data:logs").unwrap().gid, 4);
    // Naming one leaves the others out.
    assert!(r("postgres:postgres").unwrap().groups.is_empty());
    // A name the image does not list is refused, never guessed.
    assert_eq!(r("nobody"), Err(Unknown("user nobody".into())));
    assert_eq!(r("postgres:staff"), Err(Unknown("group staff".into())));
}

#[test]
fn an_image_without_the_files_has_root_and_numbers() {
    assert_eq!(resolve("", "", "").unwrap().uid, 0);
    assert_eq!(resolve("5:6", "", "").unwrap().gid, 6);
    assert!(resolve("app", "", "").is_err());
}
