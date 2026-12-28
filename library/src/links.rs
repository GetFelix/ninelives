//! What feeds what: which program writes the stream another reads
//! (docs/components/connecting.md). There is no record of a connection. The
//! specs say it all.

use std::collections::{BTreeMap, BTreeSet};

/// The program whose output `stream` is, by its name: `id` in `wl.<id>.out`.
pub fn writer(stream: &str) -> Option<&str> {
    let id = stream.strip_prefix("wl.")?.strip_suffix(".out")?;
    // An id has no dot.
    (!id.is_empty() && !id.contains('.')).then_some(id)
}

/// The streams each program reads, by its id.
pub type Reads = BTreeMap<String, Vec<String>>;

/// The programs from `from` back to `to`, when following what each one reads
/// comes to `to`: `to` reading `from` would close a loop. It begins with `from`
/// and ends with `to`, and is the shortest there is.
pub fn back(reads: &Reads, from: &str, to: &str) -> Option<Vec<String>> {
    let mut seen = BTreeSet::from([from]);
    let mut ways = vec![vec![from]];
    while !ways.is_empty() {
        let mut next = Vec::new();
        for way in ways {
            let Some(last) = way.last() else { continue };
            if *last == to {
                return Some(way.into_iter().map(str::to_owned).collect());
            }
            let sources = reads.get(*last).into_iter().flatten();
            for source in sources.filter_map(|stream| writer(stream)) {
                if seen.insert(source) {
                    let mut longer = way.clone();
                    longer.push(source);
                    next.push(longer);
                }
            }
        }
        ways = next;
    }
    None
}

/// The programs that read what `id` writes, in the order of their ids.
pub fn readers<'a>(reads: &'a Reads, id: &str) -> Vec<&'a str> {
    let of = |streams: &Vec<String>| streams.iter().any(|s| writer(s) == Some(id));
    let readers = reads.iter().filter(|(_, streams)| of(streams));
    readers.map(|(reader, _)| reader.as_str()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reads(all: &[(&str, &[&str])]) -> Reads {
        let one = |(id, streams): &(&str, &[&str])| {
            let streams = streams.iter().map(|s| (*s).to_owned()).collect();
            ((*id).to_owned(), streams)
        };
        all.iter().map(one).collect()
    }

    #[test]
    fn a_writer_is_read_from_the_name_of_an_output_stream_alone() {
        assert_eq!(writer("wl.load-summary.out"), Some("load-summary"));
        for other in [
            "wl.load.in",
            "wl..out",
            "wl.a.b.out",
            "load.out",
            "wl.out",
            "orders",
        ] {
            assert_eq!(writer(other), None, "{other}");
        }
    }

    #[test]
    fn a_loop_is_found_through_any_number_of_programs() {
        let all = reads(&[
            ("a", &["readings"]),
            ("b", &["wl.a.out"]),
            ("c", &["orders", "wl.b.out"]),
        ]);
        assert_eq!(
            back(&all, "c", "a"),
            Some(vec!["c".into(), "b".into(), "a".into()])
        );
        assert_eq!(back(&all, "a", "a"), Some(vec!["a".into()]));
        assert_eq!(back(&all, "a", "c"), None);
        assert_eq!(back(&all, "gone", "c"), None);
    }

    /// Specs of programs that were removed and started again can hold a loop
    /// that this program is no part of.
    #[test]
    fn a_loop_among_others_does_not_hold_the_look_up() {
        let all = reads(&[
            ("a", &["wl.b.out"]),
            ("b", &["wl.a.out"]),
            ("c", &["wl.b.out"]),
        ]);
        assert_eq!(back(&all, "a", "c"), None);
        assert_eq!(readers(&all, "b"), ["a", "c"]);
        assert!(readers(&all, "c").is_empty());
    }
}
