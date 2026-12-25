#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use zeroize::Zeroizing;

use super::*;

/// The Keychain's items in memory, with what was asked of it.
#[derive(Default)]
struct Fake {
    items: BTreeMap<String, Vec<u8>>,
    deleted: Vec<String>,
    broken: bool,
}

/// A fake shared with the test, which looks into it after the store used
/// it.
#[derive(Clone, Default)]
struct Shared(Rc<std::cell::RefCell<Fake>>);

impl Items for Shared {
    fn set(&mut self, account: &str, item: &[u8]) -> Result<(), String> {
        let mut fake = self.0.borrow_mut();
        if fake.broken {
            return Err("the login keychain did not take the key: locked".to_owned());
        }
        fake.items.insert(account.to_owned(), item.to_vec());
        Ok(())
    }

    fn find(&mut self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let fake = self.0.borrow();
        if fake.broken {
            return Err("the login keychain: locked".to_owned());
        }
        Ok(fake.items.get(account).map(|i| Zeroizing::new(i.clone())))
    }

    fn delete(&mut self, account: &str) -> Result<(), String> {
        let mut fake = self.0.borrow_mut();
        if fake.broken {
            return Err("the login keychain: locked".to_owned());
        }
        fake.items.remove(account);
        fake.deleted.push(account.to_owned());
        Ok(())
    }
}

/// A store on a fake Keychain and a clock the test sets.
fn store() -> (Keychain<Shared>, Shared, Rc<Cell<u64>>) {
    let items = Shared::default();
    let clock = Rc::new(Cell::new(1_000));
    let now = Rc::clone(&clock);
    (
        Keychain::new(items.clone(), Box::new(move || now.get())),
        items,
        clock,
    )
}

#[test]
fn an_item_is_its_end_time_then_its_secret() {
    let item = seal(0x0102_0304_0506_0708, b"key");
    assert_eq!(
        item.as_slice(),
        b"nlfx\x01\x01\x02\x03\x04\x05\x06\x07\x08key"
    );
    assert_eq!(item.len(), HEADER + 3);
    assert_eq!(open(&item), Some((0x0102_0304_0506_0708, &b"key"[..])));
    // An empty secret is still an item.
    assert_eq!(open(&seal(7, b"")), Some((7, &b""[..])));
}

#[test]
fn bytes_fx_did_not_seal_do_not_open() {
    let good = seal(99, b"secret");
    for short in 0..HEADER {
        assert_eq!(open(&good[..short]), None, "{short} bytes");
    }
    let mut magic = good.to_vec();
    magic[0] = b'N';
    assert_eq!(open(&magic), None);
    let mut version = good.to_vec();
    version[4] = 2;
    assert_eq!(open(&version), None);
    // A secret stored bare, as another program would.
    assert_eq!(open(b"just a password, longer than a header"), None);
}

#[test]
fn a_key_is_there_until_its_end_then_gone_and_deleted() {
    let (mut keys, items, clock) = store();
    keys.put("ninelives-fx:person:ab", b"pkcs8", 60).unwrap();
    // Kept with its end time, never bare.
    let kept = items.0.borrow().items["ninelives-fx:person:ab"].clone();
    assert_eq!(open(&kept), Some((1_060, &b"pkcs8"[..])));
    clock.set(1_059);
    assert_eq!(
        keys.get("ninelives-fx:person:ab")
            .unwrap()
            .unwrap()
            .as_slice(),
        b"pkcs8"
    );
    assert!(items.0.borrow().deleted.is_empty());
    // At its end, as the keyring's timeout: gone, and the item deleted.
    clock.set(1_060);
    assert!(keys.get("ninelives-fx:person:ab").unwrap().is_none());
    assert!(items.0.borrow().items.is_empty());
    assert_eq!(items.0.borrow().deleted, ["ninelives-fx:person:ab"]);
}

#[test]
fn a_put_replaces_the_item_and_its_end() {
    let (mut keys, items, clock) = store();
    keys.put("k", b"first", 10).unwrap();
    clock.set(1_005);
    keys.put("k", b"second", 100).unwrap();
    assert_eq!(items.0.borrow().items.len(), 1);
    clock.set(1_050);
    assert_eq!(keys.get("k").unwrap().unwrap().as_slice(), b"second");
    clock.set(1_105);
    assert!(keys.get("k").unwrap().is_none());
}

#[test]
fn nothing_is_kept_without_an_end() {
    let (mut keys, items, _) = store();
    let e = keys.put("k", b"key", 0).unwrap_err();
    assert!(e.contains("without an end"), "{e}");
    assert!(items.0.borrow().items.is_empty());
}

#[test]
fn an_item_that_does_not_read_is_deleted_and_not_presented() {
    let (mut keys, items, _) = store();
    items
        .0
        .borrow_mut()
        .items
        .insert("k".to_owned(), b"a bare secret".to_vec());
    assert!(keys.get("k").unwrap().is_none());
    assert!(items.0.borrow().items.is_empty());
    // An end further off than fx ever puts an item for is not fx's.
    let far = 1_000 + u64::from(u32::MAX) + 1;
    items
        .0
        .borrow_mut()
        .items
        .insert("k".to_owned(), seal(far, b"key").to_vec());
    assert!(keys.get("k").unwrap().is_none());
    assert!(items.0.borrow().items.is_empty());
    // The longest fx puts is still there.
    keys.put("k", b"key", u32::MAX).unwrap();
    assert_eq!(keys.get("k").unwrap().unwrap().as_slice(), b"key");
}

#[test]
fn missing_and_removed_items_are_none() {
    let (mut keys, items, _) = store();
    assert!(keys.get("none").unwrap().is_none());
    // Nothing found, so nothing deleted.
    assert!(items.0.borrow().deleted.is_empty());
    keys.put("k", b"key", 5).unwrap();
    keys.remove("k").unwrap();
    assert!(keys.get("k").unwrap().is_none());
    keys.remove("k").unwrap();
}

#[test]
fn the_keychains_errors_are_the_stores() {
    let (mut keys, items, _) = store();
    items.0.borrow_mut().broken = true;
    assert!(
        keys.put("k", b"key", 5)
            .unwrap_err()
            .contains("did not take")
    );
    assert!(keys.get("k").unwrap_err().contains("login keychain"));
    assert!(keys.remove("k").unwrap_err().contains("login keychain"));
}

/// The real login keychain, under a service of the test's own. Where the
/// keychain can't be reached (no login keychain, or one locked with nobody
/// to unlock it) the test says so on stderr and passes, unless
/// `FX_KEYCHAIN_REQUIRED` is set, as CI's macOS job sets it: there it
/// fails.
#[cfg(target_os = "macos")]
#[test]
fn the_login_keychain_keeps_ends_and_deletes_a_key() {
    let service = format!("ninelives-fx-test-{}", std::process::id());
    let account = "ninelives-fx:test:person";
    let clock = Rc::new(Cell::new(crate::tokens::now()));
    let now = Rc::clone(&clock);
    let mut keys = Keychain::new(Login::of(&service), Box::new(move || now.get()));
    if let Err(e) = keys.put(account, b"key bytes", 60) {
        assert!(
            std::env::var_os("FX_KEYCHAIN_REQUIRED").is_none(),
            "the login keychain can't be reached and FX_KEYCHAIN_REQUIRED is set: {e}"
        );
        eprintln!("SKIPPED the_login_keychain_keeps_ends_and_deletes_a_key: {e}");
        return;
    }
    let mut raw = Login::of(&service);
    assert_eq!(keys.get(account).unwrap().unwrap().as_slice(), b"key bytes");
    // Replaced, not added beside.
    let token = vec![b't'; 8 * 1024];
    keys.put(account, &token, 60).unwrap();
    assert_eq!(keys.get(account).unwrap().unwrap().as_slice(), token);
    // Kept with its end, never bare.
    let kept = raw.find(account).unwrap().unwrap();
    assert_eq!(open(&kept).map(|(_, s)| s.len()), Some(token.len()));
    // At its end: gone, and deleted from the keychain itself.
    clock.set(clock.get() + 60);
    assert!(keys.get(account).unwrap().is_none());
    assert!(raw.find(account).unwrap().is_none());
    // Put again, then removed; a second removal is no error.
    keys.put(account, b"again", 60).unwrap();
    keys.remove(account).unwrap();
    assert!(raw.find(account).unwrap().is_none());
    keys.remove(account).unwrap();
    assert!(keys.get("ninelives-fx:test:none").unwrap().is_none());
}
