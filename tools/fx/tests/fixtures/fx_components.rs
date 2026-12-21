//! Writes the components `fx at` is tested with, built from felixd's own
//! example workloads by felixd-testkit, into the directory given. Run from a
//! felixd checkout as tests/fixtures/README.md says.

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).expect("give the output directory"));
    std::fs::create_dir_all(&out).expect("create the output directory");
    for (file, name, features) in [
        ("counter.wasm", "counter", &[][..]),
        ("counter-changed.wasm", "counter", &["changed"][..]),
        ("window.wasm", "window", &[][..]),
        ("faulty.wasm", "faulty", &[][..]),
    ] {
        let bytes = felixd_testkit::workload_with(name, features);
        std::fs::write(out.join(file), bytes).expect("write the component");
    }
}
