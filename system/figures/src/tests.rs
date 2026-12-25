#![allow(clippy::arithmetic_side_effects)]

mod fold;
mod read;
mod report;
mod rules;

use crate::*;

pub(crate) fn figures(set: &[(Figure, u64)]) -> Figures {
    let mut out = Figures::default();
    for (figure, value) in set {
        out.set(*figure, Some(*value));
    }
    out
}

#[test]
fn a_share_is_in_thousandths_and_never_of_nothing() {
    assert_eq!(share(1, 3), Some(333));
    assert_eq!(share(5, 3), Some(1000));
    assert_eq!(share(u64::MAX, u64::MAX), Some(1000));
    assert_eq!(share(0, 0), None);
}

#[test]
fn names_go_both_ways() {
    for figure in Figure::ALL {
        assert_eq!(Figure::named(figure.name()), Some(figure));
    }
    assert_eq!(Figure::named("quiet"), None);
    let f = figures(&[(Figure::Cpu, 2000), (Figure::Tx, u64::MAX)]);
    assert_eq!(
        f.iter().collect::<Vec<_>>(),
        [(Figure::Cpu, 1000), (Figure::Tx, 1 << 60)]
    );
}
