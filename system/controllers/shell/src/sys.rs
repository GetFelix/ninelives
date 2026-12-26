//! felixd's contract, as wit-bindgen writes it.

wit_bindgen::generate!({
    path: "../wit/0.5",
    world: "workload",
    pub_export_macro: true,
    export_macro_name: "export",
});
