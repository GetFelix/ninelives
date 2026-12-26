#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::cell::RefCell;

use ninelives_reader::testing::run;

use super::*;

/// Every put on `modules`, in order.
#[derive(Default)]
struct Modules(RefCell<Vec<(String, Vec<u8>)>>);

impl Intake for Modules {
    async fn put_module(&self, key: &str, value: Vec<u8>) -> Result<(), WriteError> {
        self.0.borrow_mut().push((key.to_owned(), value));
        Ok(())
    }

    async fn publish_request(&self, _: &str, _: Vec<u8>, _: u64) -> Result<Published, WriteError> {
        panic!("an upload publishes nothing")
    }
}

#[test]
fn a_large_module_goes_up_in_chunks_with_its_head_last() {
    // Past what one cache value holds; only the upload is tried.
    let bytes = (0..(module::CHUNK_BYTES * 2 + 7)).map(|i| (i % 251) as u8);
    let module = Module::new(bytes.collect());
    let modules = Modules::default();
    run(put_module(&modules, &module)).unwrap();
    let puts = modules.0.borrow();
    let keys: Vec<&str> = puts.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(
        keys,
        [
            module::chunk_key(&module.hash, 0),
            module::chunk_key(&module.hash, 1),
            module::chunk_key(&module.hash, 2),
            module.hash.clone()
        ]
    );
    let Ok(module::Head::Chunked(manifest)) = module::read_head(&module.hash, &puts[3].1) else {
        panic!()
    };
    assert_eq!((manifest.len(), manifest.bytes()), (3, module.len()));
}

#[test]
fn what_is_not_a_module_is_not_uploaded() {
    let modules = Modules::default();
    let error = run(put_module(&modules, &Module::new(b"not wasm".to_vec()))).unwrap_err();
    assert!(format!("{error:#}").contains("does not read back"));
    assert!(modules.0.borrow().is_empty());
}
