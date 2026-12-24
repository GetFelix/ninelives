use super::*;

#[test]
fn a_device_number_is_major_colon_minor_and_a_newline() {
    assert_eq!(parse_device_number(b"253:65536\n"), Some((253, 65536)));
    assert_eq!(parse_device_number(b"10:224\n"), Some((10, 224)));
}

#[test]
fn anything_else_is_not_a_device_number() {
    for bad in [
        &b"253:0"[..],
        b"253\n",
        b":0\n",
        b"253:\n",
        b"+1:0\n",
        b"1:-0\n",
        b"1: 0\n",
        b"1:0\n\n",
        b"4294967296:0\n",
        b"\xff:0\n",
        b"",
    ] {
        assert_eq!(parse_device_number(bad), None, "{bad:?}");
    }
}

#[test]
fn a_log_is_copied_whole_up_to_the_joins_bound() {
    assert!(fits(0));
    assert!(fits(MAX_EVENT_LOG));
    assert!(!fits(MAX_EVENT_LOG.saturating_add(1)));
}

#[test]
fn a_config_without_a_join_has_no_holder() {
    let c = crate::config::load(include_bytes!("../../../images/init.toml")).unwrap();
    assert!(c.services.iter().all(|s| !s.first_boot));
    assert_eq!(holder(&c), None);
}

#[test]
fn results_read_as_the_records_say_them() {
    assert_eq!(Device::Given.result(), "given");
    assert_eq!(Device::Absent.result(), "absent");
    assert_eq!(Log::Copied.result(), "copied");
    assert_eq!(Log::Absent.result(), "absent");
    assert_eq!(Log::TooLong.result(), "too long");
}

fn image_with(signer: bool, join: bool) -> crate::config::Config {
    // VALID has a join at 1003.
    let mut c = crate::config::load(crate::config::tests::VALID.as_bytes()).unwrap();
    if !join {
        c.services.retain(|s| !s.first_boot);
    }
    if signer {
        let mut s = c.services.iter().find(|s| !s.first_boot).unwrap().clone();
        s.name = SIGNER.to_owned();
        s.uid = 1200;
        s.gid = 1200;
        c.services.push(s);
    }
    c
}

#[test]
fn the_device_is_the_join_s_and_nl_tpm_s_on_a_first_boot_and_nl_tpm_s_after() {
    let both = image_with(true, true);
    assert_eq!(
        access(&both, true),
        Some(Access {
            uid: 1200,
            gid: 1003
        })
    );
    assert_eq!(
        access(&both, false),
        Some(Access {
            uid: 1200,
            gid: 1200
        })
    );
    let join_only = image_with(false, true);
    assert_eq!(access(&join_only, true), Some(Access { uid: 0, gid: 1003 }));
    assert_eq!(access(&join_only, false), None);
    let signer_only = image_with(true, false);
    assert_eq!(
        access(&signer_only, true),
        Some(Access {
            uid: 1200,
            gid: 1200
        })
    );
    assert_eq!(access(&image_with(false, false), true), None);
}
