//! What the app does to the page it is drawn in: keys that work wherever
//! focus is, its title, and saving a file.
//!
//! The browser build calls the browser's own interfaces. Dioxus's
//! `document::eval` would compile a string as code there, and the content
//! security policy (decision 0020, `csp.txt`) refuses that. The desktop and
//! mobile builds draw in the system's web view and reach it only through a
//! script.

pub(crate) use imp::{asked_state, on_key, save, set_theme};

/// Names the window, or the browser's tab, after the page in it.
pub(crate) fn name(page: &str) {
    const APP: &str = "NineLives mission control";
    imp::set_title(&if page.is_empty() {
        APP.to_string()
    } else {
        format!("{page} · {APP}")
    });
}

/// The keys that move the shared moment.
fn is_step(key: &str) -> bool {
    matches!(key, "[" | "]" | "l" | "L")
}

/// Writes `text` to a file of this name in `dir`, or of the next free one, and
/// never over a file that is there. Only the person may read it: it can hold
/// what others may not see.
#[cfg(any(feature = "desktop", feature = "mobile"))]
fn write_new(dir: &std::path::Path, name: &str, text: &str) -> std::io::Result<std::path::PathBuf> {
    use std::io::{ErrorKind, Write};
    const TRIES: u32 = 100;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let (stem, end) = name.rsplit_once('.').unwrap_or((name, "txt"));
    for n in 0..TRIES {
        let path = dir.join(match n {
            0 => format!("{stem}.{end}"),
            n => format!("{stem} ({n}).{end}"),
        });
        let mut file = match options.open(&path) {
            Ok(file) => file,
            Err(why) if why.kind() == ErrorKind::AlreadyExists => continue,
            Err(why) => return Err(why),
        };
        // Half an export would read as a whole one.
        if let Err(why) = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
        {
            let _ = std::fs::remove_file(&path);
            return Err(why);
        }
        return Ok(path);
    }
    Err(ErrorKind::AlreadyExists.into())
}

#[cfg(not(any(feature = "desktop", feature = "mobile")))]
mod imp {
    use dioxus::core::Runtime;
    use wasm_bindgen::prelude::*;
    use web_sys::{
        Blob, BlobPropertyBag, Element, HtmlAnchorElement, HtmlInputElement, KeyboardEvent, Url,
    };

    /// Calls `act` with each step key pressed outside a field, and takes
    /// Ctrl K to the search box. For the life of the page: call it once.
    pub(crate) fn on_key(mut act: impl FnMut(&str) + 'static) {
        let Some(document) = web_sys::window().and_then(|w| w.document()) else {
            return;
        };
        // The browser calls the listener outside Dioxus, which has to know
        // whose signals are being written.
        let runtime = Runtime::current();
        let scope = runtime.current_scope_id();
        let page = document.clone();
        let listener = Closure::<dyn FnMut(KeyboardEvent)>::new(move |e: KeyboardEvent| {
            let command = e.ctrl_key() || e.meta_key();
            if command && e.key().eq_ignore_ascii_case("k") {
                e.prevent_default();
                let search = page.get_element_by_id("jump");
                if let Some(s) = search.and_then(|s| s.dyn_into::<HtmlInputElement>().ok()) {
                    // Failing to focus leaves the focus where it was.
                    let _ = s.focus();
                    s.select();
                }
                return;
            }
            let typing = e
                .target()
                .and_then(|t| t.dyn_into::<Element>().ok())
                .and_then(|t| t.closest("input, textarea, select").ok().flatten())
                .is_some();
            if !typing && !command && !e.alt_key() && e.key() == "/" {
                e.prevent_default();
                let search = page.get_element_by_id("jump");
                if let Some(s) = search.and_then(|s| s.dyn_into::<HtmlInputElement>().ok()) {
                    let _ = s.focus();
                    s.select();
                }
                return;
            }
            if !typing && !command && !e.alt_key() && super::is_step(&e.key()) {
                runtime.in_scope(scope, || act(&e.key()));
            }
        });
        let added =
            document.add_event_listener_with_callback("keydown", listener.as_ref().unchecked_ref());
        if added.is_ok() {
            listener.forget();
        }
    }

    /// Sets or clears `:root[data-theme='light']` on the web document root.
    pub(crate) fn set_theme(light: bool) {
        if let Some(root) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.document_element())
        {
            if light {
                let _ = root.set_attribute("data-theme", "light");
            } else {
                let _ = root.remove_attribute("data-theme");
            }
        }
    }

    /// The `state` the page's address asks for (`?state=stale`).
    pub(crate) fn asked_state() -> Option<String> {
        let search = web_sys::window()?.location().search().ok()?;
        search
            .trim_start_matches('?')
            .split('&')
            .find_map(|p| p.strip_prefix("state="))
            .map(str::to_string)
    }

    pub(super) fn set_title(title: &str) {
        if let Some(document) = web_sys::window().and_then(|w| w.document()) {
            document.set_title(title);
        }
    }

    /// Hands `text` to the browser as a file to download. The browser says
    /// where it went, so this has no words for it.
    pub(crate) fn save(name: &str, mime: &str, text: &str) -> Result<Option<String>, String> {
        // Each step fails only if the browser lacks the interface.
        try_save(name, mime, text)
            .map(|()| None)
            .map_err(|_| "this browser cannot save files".to_string())
    }

    fn try_save(name: &str, mime: &str, text: &str) -> Result<(), JsValue> {
        let window = web_sys::window().ok_or(JsValue::NULL)?;
        let document = window.document().ok_or(JsValue::NULL)?;
        let kind = BlobPropertyBag::new();
        kind.set_type(mime);
        let parts = js_sys::Array::of1(&JsValue::from_str(text));
        let url = Url::create_object_url_with_blob(&Blob::new_with_str_sequence_and_options(
            &parts, &kind,
        )?)?;
        let link: HtmlAnchorElement = document.create_element("a")?.dyn_into()?;
        link.set_href(&url);
        link.set_download(name);
        link.click();
        // The browser reads the address after this returns.
        let done = Closure::once_into_js(move || Url::revoke_object_url(&url));
        window
            .set_timeout_with_callback_and_timeout_and_arguments_0(done.unchecked_ref(), 1000)
            .map(drop)
    }
}

#[cfg(any(feature = "desktop", feature = "mobile"))]
mod imp {
    use dioxus::prelude::*;

    /// Calls `act` with each step key pressed outside a field, and takes
    /// Ctrl K to the search box. For the life of the page: call it once.
    pub(crate) fn on_key(mut act: impl FnMut(&str) + 'static) {
        spawn(async move {
            let mut keys = document::eval(
                r#"document.addEventListener('keydown', (e) => {
                    const typing = e.target && e.target.closest && e.target.closest('input, textarea, select');
                    if (((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') || (!typing && !e.ctrlKey && !e.metaKey && !e.altKey && e.key === '/')) {
                        e.preventDefault();
                        const s = document.getElementById('jump');
                        if (s) { s.focus(); s.select(); }
                        return;
                    }
                    if (!typing && !e.ctrlKey && !e.metaKey && !e.altKey) dioxus.send(e.key);
                });"#,
            );
            while let Ok(key) = keys.recv::<String>().await {
                if super::is_step(&key) {
                    act(&key);
                }
            }
        });
    }

    pub(crate) fn set_theme(_light: bool) {}

    /// Only the web build has an address to ask with.
    pub(crate) fn asked_state() -> Option<String> {
        None
    }

    pub(super) fn set_title(title: &str) {
        document::document().set_title(title.to_string());
    }

    /// Writes `text` to a new file among the person's downloads and says where
    /// it is. The web view is not asked: its window refuses every address but
    /// the app's own, a download's too, and without a word.
    pub(crate) fn save(name: &str, _mime: &str, text: &str) -> Result<Option<String>, String> {
        let home = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .filter(|home| home.is_absolute())
            .ok_or("there is no home directory")?;
        let downloads = home.join("Downloads");
        let dir = if downloads.is_dir() { downloads } else { home };
        super::write_new(&dir, name, text)
            .map(|path| Some(path.display().to_string()))
            .map_err(|why| format!("{}: {why}", dir.display()))
    }
}

#[cfg(all(test, feature = "desktop", unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_saved_file_is_new_whole_and_the_persons_own() {
        let dir = std::env::temp_dir().join(format!("mc-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = write_new(&dir, "audit-1.csv", "one").unwrap();
        let second = write_new(&dir, "audit-1.csv", "two").unwrap();
        assert_eq!(first, dir.join("audit-1.csv"));
        assert_eq!(second, dir.join("audit-1 (1).csv"));
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "one");
        assert_eq!(std::fs::read_to_string(&second).unwrap(), "two");
        let mode = std::fs::metadata(&first).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(write_new(&dir.join("gone"), "audit-1.csv", "x").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
