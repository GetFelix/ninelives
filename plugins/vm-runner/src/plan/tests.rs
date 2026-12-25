#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

fn description() -> Description {
    Description::read(
        br#"{"format": 1, "containers": [
            {"name": "db", "disk": "c0", "args": ["postgres"], "user": "postgres",
             "env": {"PGDATA": "/var/lib/postgresql/data", "A": "1"},
             "volumes": {"pgdata": "/var/lib/postgresql/data"}},
            {"name": "web", "disk": "c1", "args": ["/app/serve"], "user": "0:0",
             "volumes": {"uploads": "/srv/uploads"}}],
          "volumes": ["pgdata", "uploads"],
          "generate": [{"name": "db-password", "bytes": 32,
                        "file": "/run/secrets/db-password", "for": ["db"]}]}"#,
    )
    .unwrap()
}

#[test]
fn images_then_volumes_each_at_a_place_of_its_own() {
    let p = plan(&description());
    assert_eq!(
        p.mounts,
        [
            Mount::Image {
                device: "/dev/disk/by-id/virtio-c0".into(),
                at: "/run/nl/images/db".into()
            },
            Mount::Image {
                device: "/dev/disk/by-id/virtio-c1".into(),
                at: "/run/nl/images/web".into()
            },
            Mount::Volume {
                device: "/dev/disk/by-id/virtio-v-pgdata".into(),
                at: "/run/nl/volumes/pgdata".into()
            },
            Mount::Volume {
                device: "/dev/disk/by-id/virtio-v-uploads".into(),
                at: "/run/nl/volumes/uploads".into()
            },
        ]
    );
}

#[test]
fn a_container_gets_a_volumes_data_and_only_the_values_for_it() {
    let p = plan(&description());
    assert_eq!(
        p.values,
        [Value {
            name: "db-password".into(),
            bytes: 32,
            kept: "/run/nl/volumes/pgdata/generated/db-password".into()
        }]
    );
    let db = &p.launches[0];
    assert_eq!(
        db.binds,
        [
            Bind {
                from: "/run/nl/volumes/pgdata/data".into(),
                to: "/var/lib/postgresql/data".into(),
                read_only: false
            },
            Bind {
                from: "/run/nl/volumes/pgdata/generated/db-password".into(),
                to: "/run/secrets/db-password".into(),
                read_only: true
            },
        ]
    );
    // The value is kept beside data, never inside what a container mounts.
    assert!(
        db.binds
            .iter()
            .filter(|b| !b.read_only)
            .all(|b| !p.values[0].kept.starts_with(&b.from))
    );
    let web = &p.launches[1];
    assert_eq!(web.binds.len(), 1);
    assert!(web.binds.iter().all(|b| !b.from.contains("generated")));
    assert_eq!(
        (web.image.as_str(), web.root.as_str()),
        ("/run/nl/images/web", "/run/nl/roots/web")
    );
    assert_eq!(db.env, ["A=1", "PGDATA=/var/lib/postgresql/data"]);
}

#[test]
fn no_new_privs_for_anyone_but_root() {
    let p = plan(&description());
    assert!(p.launches[0].no_new_privs);
    assert!(!p.launches[1].no_new_privs);
    for (user, nnp) in [
        ("", false),
        ("root", false),
        ("0", false),
        ("root:root", false),
        ("1000:1000", true),
        ("www-data", true),
    ] {
        assert_eq!(!is_root(user), nnp, "{user}");
    }
}

#[test]
fn what_a_container_is_kept_from() {
    for cap in ["MKNOD", "NET_RAW", "AUDIT_WRITE", "SYS_ADMIN", "SYS_MODULE"] {
        assert!(!CAPABILITIES.contains(&cap), "{cap}");
    }
    assert!(READ_ONLY.contains(&"/proc/sys") && READ_ONLY.contains(&"/sys"));
    assert!(MASKED.contains(&"/proc/kcore"));
    // No serial port, no virtio port and no block device (R8).
    assert!(DEVICES.iter().all(|d| !d.starts_with("tty") || *d == "tty"));
    assert!(
        DEVICES
            .iter()
            .all(|d| !d.starts_with("vd") && !d.starts_with("vport") && !d.starts_with("hvc"))
    );
}
