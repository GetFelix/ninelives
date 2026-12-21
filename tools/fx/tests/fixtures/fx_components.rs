//! Writes the components `fx at` is tested with, built by felixd-testkit
//! from felixd's example workloads and `witness.rs`, into the directory given:
//! those named after it, or all. Run from a felixd checkout as
//! tests/fixtures/README.md says.

/// The file, its workload, and the workload's cargo features.
const COMPONENTS: [(&str, &str, &[&str]); 5] = [
    ("counter.wasm", "counter", &[]),
    ("counter-changed.wasm", "counter", &["changed"]),
    ("window.wasm", "window", &[]),
    ("faulty.wasm", "faulty", &[]),
    ("witness.wasm", "witness", &[]),
];

fn main() {
    let mut args = std::env::args().skip(1);
    let out = std::path::PathBuf::from(args.next().expect("give the output directory"));
    let wanted: Vec<String> = args.collect();
    for name in &wanted {
        assert!(
            COMPONENTS.iter().any(|(file, ..)| file == name),
            "no component {name}"
        );
    }
    std::fs::create_dir_all(&out).expect("create the output directory");
    for (file, name, features) in COMPONENTS {
        if !wanted.is_empty() && !wanted.iter().any(|w| w == file) {
            continue;
        }
        let bytes = felixd_testkit::workload_with(name, features);
        std::fs::write(out.join(file), bytes).expect("write the component");
    }
}
