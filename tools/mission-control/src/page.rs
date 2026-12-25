//! What the app does to the page it is drawn in: keys that work wherever
//! focus is, its title, and saving a file.
//!
//! The browser build calls the browser's own interfaces. Dioxus's
//! `document::eval` would compile a string as code there, and the content
//! security policy (decision 0020, `csp.txt`) refuses that. The desktop and
//! mobile builds draw in the system's web view and reach it only through a
//! script.

pub(crate) use imp::{asked_state, on_key, save};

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

    /// Saves `text` as a file the person downloads.
    pub(crate) fn save(name: &str, mime: &str, text: &str) {
        // Each step fails only if the browser lacks the interface.
        let _ = try_save(name, mime, text);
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
                    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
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

    /// Only the web build has an address to ask with.
    pub(crate) fn asked_state() -> Option<String> {
        None
    }

    pub(super) fn set_title(title: &str) {
        document::document().set_title(title.to_string());
    }

    /// Saves `text` as a file the person downloads.
    pub(crate) fn save(name: &str, mime: &str, text: &str) {
        // The text goes to the page as a message, never spliced into the
        // script, so a record cannot run as code.
        let script = document::eval(
            r#"const [name, mime, text] = await dioxus.recv();
            const url = URL.createObjectURL(new Blob([text], { type: mime }));
            const a = document.createElement('a');
            a.href = url; a.download = name; a.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);"#,
        );
        let _ = script.send((name, mime, text));
    }
}
