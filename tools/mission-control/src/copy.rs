//! One-click clipboard copy controls without script evaluation.
//!
//! - On web (`wasm32`), writes through `window.navigator.clipboard.writeText`
//!   via `js_sys::Reflect` (no extra crate features required, CSP-clean).
//! - On desktop, pipes UTF-8 text to the OS clipboard tool (`pbcopy` on macOS;
//!   `wl-copy`, `xclip`, or `xsel` on Linux) on a background thread so the UI
//!   never blocks.

use dioxus::prelude::*;

/// Writes `text` to the platform clipboard, returning whether a clipboard
/// mechanism was invoked.
pub(crate) fn write_clipboard(text: String) -> bool {
    imp::write(text)
}

#[cfg(target_arch = "wasm32")]
mod imp {
    use wasm_bindgen::JsCast;
    use wasm_bindgen::prelude::JsValue;

    pub(super) fn write(text: String) -> bool {
        let Some(window) = web_sys::window() else {
            return false;
        };
        let Ok(navigator) = js_sys::Reflect::get(&window, &JsValue::from_str("navigator")) else {
            return false;
        };
        let Ok(clipboard) = js_sys::Reflect::get(&navigator, &JsValue::from_str("clipboard"))
        else {
            return false;
        };
        if clipboard.is_undefined() || clipboard.is_null() {
            return false;
        }
        let Ok(write_fn) = js_sys::Reflect::get(&clipboard, &JsValue::from_str("writeText")) else {
            return false;
        };
        let Ok(func) = write_fn.dyn_into::<js_sys::Function>() else {
            return false;
        };
        func.call1(&clipboard, &JsValue::from_str(&text)).is_ok()
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use std::io::Write;
    use std::process::{Command, Stdio};

    pub(super) fn write(text: String) -> bool {
        std::thread::spawn(move || {
            let _ = try_os_clipboard(&text);
        });
        true
    }

    fn try_os_clipboard(text: &str) -> bool {
        #[cfg(target_os = "macos")]
        let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];
        #[cfg(not(target_os = "macos"))]
        let candidates: &[(&str, &[&str])] = &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];
        for (bin, args) in candidates {
            let Ok(mut child) = Command::new(bin)
                .args(*args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            else {
                continue;
            };
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            if child.wait().is_ok_and(|s| s.success()) {
                return true;
            }
        }
        false
    }
}

/// Schedules clearing `copied` back to `false` after 1.5 s without pulling in
/// extra dependencies on web.
#[cfg(all(feature = "desktop", unix))]
fn schedule_reset(mut copied: Signal<bool>, seq: Signal<u32>, expected: u32) {
    spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        if *seq.peek() == expected {
            copied.set(false);
        }
    });
}

#[cfg(all(not(all(feature = "desktop", unix)), target_arch = "wasm32"))]
fn schedule_reset(mut copied: Signal<bool>, seq: Signal<u32>, expected: u32) {
    use dioxus::core::Runtime;
    use wasm_bindgen::JsCast;
    use wasm_bindgen::closure::Closure;

    let Some(window) = web_sys::window() else {
        return;
    };
    let runtime = Runtime::current();
    let scope = runtime.current_scope_id();
    let done = Closure::once_into_js(move || {
        runtime.in_scope(scope, || {
            if *seq.peek() == expected {
                copied.set(false);
            }
        });
    });
    let _ =
        window.set_timeout_with_callback_and_timeout_and_arguments_0(done.unchecked_ref(), 1500);
}

#[cfg(all(not(all(feature = "desktop", unix)), not(target_arch = "wasm32")))]
fn schedule_reset(copied: Signal<bool>, seq: Signal<u32>, expected: u32) {
    let _ = (copied, seq, expected);
}

/// Tactile copy button that flips cleanly from `"Copy"` to `"Copied"` for 1.5 s.
#[component]
pub(crate) fn CopyButton(
    text: String,
    #[props(default = "Copy".to_string())] label: String,
    #[props(default = false)] compact: bool,
    #[props(default)] aria_label: Option<String>,
) -> Element {
    let mut copied = use_signal(|| false);
    let mut seq = use_signal(|| 0u32);
    let is_copied = copied();
    let cls = match (compact, is_copied) {
        (true, true) => "copy-btn compact copied",
        (true, false) => "copy-btn compact",
        (false, true) => "copy-btn copied",
        (false, false) => "copy-btn",
    };
    let accessible = aria_label.unwrap_or_else(|| {
        if is_copied {
            "Copied to clipboard".to_string()
        } else {
            format!("Copy {label}")
        }
    });
    rsx! {
        button {
            r#type: "button",
            class: cls,
            "aria-label": accessible,
            title: if is_copied { "Copied to clipboard" } else { "Copy to clipboard" },
            onclick: {
                let text = text.clone();
                move |_| {
                    let _ = write_clipboard(text.clone());
                    let next = seq.peek().wrapping_add(1);
                    seq.set(next);
                    copied.set(true);
                    schedule_reset(copied, seq, next);
                }
            },
            if is_copied {
                svg {
                    view_box: "0 0 16 16",
                    width: "13",
                    height: "13",
                    fill: "none",
                    stroke: "currentColor",
                    stroke_width: "2",
                    stroke_linecap: "round",
                    stroke_linejoin: "round",
                    "aria-hidden": "true",
                    path { d: "M3.2 8.4l3 3 6.6-6.8" }
                }
                span { "Copied" }
            } else {
                svg {
                    view_box: "0 0 16 16",
                    width: "13",
                    height: "13",
                    fill: "none",
                    stroke: "currentColor",
                    stroke_width: "1.6",
                    stroke_linecap: "round",
                    stroke_linejoin: "round",
                    "aria-hidden": "true",
                    rect { x: "5.5", y: "5.5", width: "8", height: "8", rx: "1.5" }
                    path { d: "M3.5 10.5H3a1.5 1.5 0 0 1-1.5-1.5V3A1.5 1.5 0 0 1 3 1.5h6A1.5 1.5 0 0 1 10.5 3v.5" }
                }
                span { "{label}" }
            }
        }
    }
}

/// Code snippet container with a top-right one-click copy pill.
#[component]
pub(crate) fn CodeBlock(
    code: String,
    #[props(default)] tabindex: Option<&'static str>,
    #[props(default)] aria_label: Option<String>,
) -> Element {
    rsx! {
        div { class: "code-box",
            pre { class: "code", tabindex, {code.clone()} }
            CopyButton {
                text: code,
                compact: true,
                aria_label: aria_label.unwrap_or_else(|| "Copy command".to_string()),
            }
        }
    }
}

/// Compact monospace canonical path pill (e.g. `/vm/db`, `/proc/temp-alerts`)
/// with built-in one-click copy.
#[component]
pub(crate) fn PathPill(path: String) -> Element {
    rsx! {
        span { class: "path-pill",
            code { class: "mono xs", "{path}" }
            CopyButton {
                text: path.clone(),
                label: "Copy".to_string(),
                compact: true,
                aria_label: format!("Copy path {path}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn copy_module_has_no_eval() {
        let src = include_str!("copy.rs");
        assert!(!src.contains(concat!("document", "::eval")));
    }
}
