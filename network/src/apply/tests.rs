#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::lease::check;
use crate::testutil::{frame, lease_options};
use crate::wire::parse;

fn lease() -> Lease {
    check(&parse(&frame(1, "10.0.2.15", &lease_options(5))).unwrap()).unwrap()
}

fn nic() -> Nic {
    Nic {
        index: 3,
        name: "eth0".into(),
        mac: [0x52, 0x54, 0, 1, 2, 3],
        metric: 100,
    }
}

#[test]
fn every_step_is_one_request_in_order() {
    let l = lease();
    let mut sent = Vec::new();
    run(&rtnl::plan(None, &l), &nic(), &l, |r| {
        sent.push(u16::from_ne_bytes([r[4], r[5]]));
        Ok(())
    })
    .unwrap();
    assert_eq!(
        sent,
        vec![rtnl::RTM_NEWADDR, rtnl::RTM_SETLINK, rtnl::RTM_NEWROUTE]
    );
}

#[test]
fn a_removal_that_finds_nothing_goes_on_and_any_other_failure_stops() {
    let l = lease();
    let mut n = 0;
    run(&rtnl::plan_removal(&l), &nic(), &l, |_| {
        n += 1;
        Err(io::Error::from_raw_os_error(libc_errno::ESRCH))
    })
    .unwrap();
    assert_eq!(n, 2);
    let mut n = 0;
    let e = run(&rtnl::plan(None, &l), &nic(), &l, |_| {
        n += 1;
        Err(io::Error::from_raw_os_error(1))
    })
    .unwrap_err();
    assert_eq!((n, e.raw_os_error()), (1, Some(1)));
    // An add that finds nothing is a failure.
    let e = run(&rtnl::plan(None, &l), &nic(), &l, |_| {
        Err(io::Error::from_raw_os_error(libc_errno::ENODEV))
    });
    assert!(e.is_err());
}
