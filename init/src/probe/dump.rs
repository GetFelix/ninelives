//! `init probe dump`: a service that crashes, to check that the crash runs
//! nothing and writes nothing (kernel.md, K13 and "Test plan"). Its first
//! instance checks that it is dumpable, so a kernel that could dump cores
//! would dump this one, notes that it is about to abort in its state
//! directory, its working directory, and aborts: `SIGABRT`, whose default
//! action dumps core. The init records the exit by signal and starts the
//! next instance, which lists its working directory: it must hold the note
//! and nothing else, so no core file was written where a stock
//! `core_pattern` would put one. It notes what it found and, if all held,
//! stays running until the shutdown stops it; otherwise it exits with a bit
//! for each part that did not hold, and every later instance exits the
//! same. That nothing was run is the inspector's half: `core_pattern` does
//! not exist, so no pipe helper can be named, and every process it sees is
//! in a service's cgroup.
//!
//! The note carries the boot id, so a note from an earlier boot of the same
//! disk counts as none.

/// `init probe dump`: it was not dumpable, so its crash could not show
/// whether the kernel dumps cores.
pub(crate) const DUMP_NOT_DUMPABLE: i32 = 8;
/// `init probe dump`: after the crash, its working directory held a file
/// other than its note.
pub(crate) const DUMP_FILE: i32 = 16;
/// `init probe dump`: its boot id, its dumpable flag or its working
/// directory could not be read.
pub(crate) const DUMP_UNREADABLE: i32 = 32;
/// `init probe dump`: its note could not be written.
pub(crate) const DUMP_NOTE: i32 = 64;

/// Its note's name in its state directory, its working directory.
pub(crate) const NOTE: &str = "dump";

/// What the note says, for this boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Note {
    /// No note for this boot: this is the first instance.
    Fresh,
    /// The first instance was about to abort.
    Aborting,
    /// An instance has checked, and this is what it found.
    Checked(i32),
}

/// The note in `text`, for the boot `boot_id`. A note from another boot,
/// or one that does not parse, is [`Note::Fresh`].
pub(crate) fn parse(text: &str, boot_id: &str) -> Note {
    let mut words = text.split_whitespace();
    if words.next() != Some(boot_id.trim()) {
        return Note::Fresh;
    }
    let note = match (words.next(), words.next()) {
        (Some("aborting"), None) => return Note::Aborting,
        (Some("checked"), Some(code)) => code.parse::<i32>().ok().map(Note::Checked),
        _ => None,
    };
    match (note, words.next()) {
        (Some(note), None) => note,
        _ => Note::Fresh,
    }
}

/// The note's text for `note` in the boot `boot_id`.
pub(crate) fn text(note: Note, boot_id: &str) -> String {
    let boot_id = boot_id.trim();
    match note {
        Note::Fresh => String::new(),
        Note::Aborting => format!("{boot_id} aborting\n"),
        Note::Checked(code) => format!("{boot_id} checked {code}\n"),
    }
}

/// The names in its working directory other than its note, sorted: what a
/// crash may have left there.
pub(crate) fn left_behind(names: &[String]) -> Vec<String> {
    let mut left: Vec<String> = names.iter().filter(|n| *n != NOTE).cloned().collect();
    left.sort();
    left
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux {
    use rustix::process::{DumpableBehavior, dumpable_behavior};

    use super::{
        DUMP_FILE, DUMP_NOT_DUMPABLE, DUMP_NOTE, DUMP_UNREADABLE, NOTE, Note, left_behind, parse,
        text,
    };

    #[allow(clippy::print_stdout)]
    fn line(text: &str) {
        println!("init probe dump: {text}");
    }

    /// Writes the note with write-and-rename, so a kill never leaves half.
    fn write(note: Note, boot_id: &str) -> i32 {
        let tmp = format!("{NOTE}.tmp");
        let wrote =
            std::fs::write(&tmp, text(note, boot_id)).and_then(|()| std::fs::rename(&tmp, NOTE));
        match wrote {
            Ok(()) => 0,
            Err(e) => {
                line(&format!("WRONG: writing its note: {e}"));
                DUMP_NOTE
            }
        }
    }

    /// The first instance: check it is dumpable, note it, abort.
    fn crash(boot_id: &str) -> i32 {
        match dumpable_behavior() {
            Ok(DumpableBehavior::NotDumpable) => {
                line("WRONG: it is not dumpable, so its crash would show nothing");
                return DUMP_NOT_DUMPABLE | write(Note::Checked(DUMP_NOT_DUMPABLE), boot_id);
            }
            Ok(_) => {}
            Err(e) => {
                line(&format!("WRONG: reading its dumpable flag: {e}"));
                return DUMP_UNREADABLE | write(Note::Checked(DUMP_UNREADABLE), boot_id);
            }
        }
        let code = write(Note::Aborting, boot_id);
        if code != 0 {
            return code;
        }
        line("dumpable; aborting");
        std::process::abort()
    }

    /// The next instance: its working directory must hold the note alone.
    fn check(boot_id: &str) -> i32 {
        let names = std::fs::read_dir(".").and_then(|entries| {
            entries
                .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
                .collect::<Result<Vec<_>, _>>()
        });
        let code = match names {
            Ok(names) => {
                let left = left_behind(&names);
                if left.is_empty() {
                    line("its crash left nothing in its working directory");
                    0
                } else {
                    line(&format!(
                        "WRONG: its crash left {left:?} in its working directory"
                    ));
                    DUMP_FILE
                }
            }
            Err(e) => {
                line(&format!("WRONG: listing its working directory: {e}"));
                DUMP_UNREADABLE
            }
        };
        code | write(Note::Checked(code), boot_id)
    }

    fn stay() -> ! {
        line("checked; running until stopped");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }

    pub(crate) fn run() -> i32 {
        let boot_id = match std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            Ok(id) => id,
            Err(e) => {
                line(&format!("WRONG: reading its boot id: {e}"));
                return DUMP_UNREADABLE;
            }
        };
        let note = std::fs::read_to_string(NOTE).map_or(Note::Fresh, |t| parse(&t, &boot_id));
        let code = match note {
            Note::Fresh => crash(&boot_id),
            Note::Aborting => check(&boot_id),
            Note::Checked(code) => code,
        };
        if code == 0 {
            stay();
        }
        line(&format!("exiting {code}"));
        code
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) use linux::run;

#[cfg(test)]
mod tests;
