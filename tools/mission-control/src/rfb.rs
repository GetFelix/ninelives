//! Pure-Rust RFB 3.8 (VNC) client state machine and 24-bit BMP data-URI
//! framebuffer encoder for graphical VM consoles (`Which::Screen` over
//! `system-consoles/plg.vm.console.<vm>.{in,out}`).
//!
//! Zero external crates, zero `unsafe`, bounded framebuffer dimensions
//! (max 1920x1200) so a hostile guest display cannot exhaust memory.

#![cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]

const MAX_WIDTH: usize = 1920;
const MAX_HEIGHT: usize = 1200;
const MAX_RX_BUF: usize = 8 * 1024 * 1024;

/// RFB 3.8 handshake & message parsing state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Version,
    SecurityTypes,
    SecurityResult,
    ServerInit,
    Normal,
}

/// Pure-Rust RFB 3.8 client speaking Raw encoding (32-bit BGRA little-endian).
#[derive(Debug)]
pub(crate) struct RfbClient {
    stage: Stage,
    rx: Vec<u8>,
    width: usize,
    height: usize,
    name: String,
    /// BGR24 framebuffer in top-to-bottom row order (`width * height * 3`).
    bgr: Vec<u8>,
    dirty: bool,
    frames: u64,
}

/// Output produced by feeding bytes from the RFB server into [`RfbClient`].
#[derive(Debug, Default)]
pub(crate) struct StepOut {
    /// Bytes to send back to the RFB server (`In::Data`).
    pub(crate) send: Vec<u8>,
    /// True once a new framebuffer rectangle has been painted.
    pub(crate) frame_updated: bool,
    /// Optional human-readable error if the server violated RFB 3.8.
    pub(crate) error: Option<String>,
}

impl Default for RfbClient {
    fn default() -> Self {
        Self::new()
    }
}

impl RfbClient {
    pub(crate) fn new() -> Self {
        Self {
            stage: Stage::Version,
            rx: Vec::new(),
            width: 0,
            height: 0,
            name: String::new(),
            bgr: Vec::new(),
            dirty: false,
            frames: 0,
        }
    }

    pub(crate) fn ready(&self) -> bool {
        self.stage == Stage::Normal && self.width > 0 && self.height > 0
    }

    pub(crate) fn resolution(&self) -> Option<(usize, usize)> {
        self.ready().then_some((self.width, self.height))
    }

    pub(crate) fn desktop_name(&self) -> &str {
        &self.name
    }

    pub(crate) fn frame_count(&self) -> u64 {
        self.frames
    }

    /// Feeds raw bytes received from `plg.vm.console.<vm>.out` into the RFB
    /// parser and returns any response bytes to write back to `in`.
    pub(crate) fn feed(&mut self, data: &[u8]) -> StepOut {
        let mut out = StepOut::default();
        if self.rx.len().saturating_add(data.len()) > MAX_RX_BUF {
            out.error = Some("RFB receive buffer exceeded 8 MiB limit".to_string());
            return out;
        }
        self.rx.extend_from_slice(data);

        loop {
            let progressed = match self.stage {
                Stage::Version => self.step_version(&mut out),
                Stage::SecurityTypes => self.step_security_types(&mut out),
                Stage::SecurityResult => self.step_security_result(&mut out),
                Stage::ServerInit => self.step_server_init(&mut out),
                Stage::Normal => self.step_normal(&mut out),
            };
            if out.error.is_some() || !progressed {
                break;
            }
        }
        out
    }

    /// Builds a `FramebufferUpdateRequest` for the entire display.
    pub(crate) fn request_update(&self, incremental: bool) -> Vec<u8> {
        let w = u16::try_from(self.width).unwrap_or(0);
        let h = u16::try_from(self.height).unwrap_or(0);
        let mut msg = Vec::with_capacity(10);
        msg.push(3); // FramebufferUpdateRequest
        msg.push(u8::from(incremental));
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&w.to_be_bytes());
        msg.extend_from_slice(&h.to_be_bytes());
        msg
    }

    /// Encodes a single RFB `KeyEvent` (press or release of an X11 keysym).
    pub(crate) fn key_event(down: bool, keysym: u32) -> Vec<u8> {
        let mut msg = Vec::with_capacity(8);
        msg.push(4); // KeyEvent
        msg.push(u8::from(down));
        msg.extend_from_slice(&[0, 0]);
        msg.extend_from_slice(&keysym.to_be_bytes());
        msg
    }

    /// Encodes an RFB `Ctrl+Alt+Del` key sequence.
    pub(crate) fn ctrl_alt_del() -> Vec<u8> {
        const CTRL_L: u32 = 0xffe3;
        const ALT_L: u32 = 0xffe9;
        const DELETE: u32 = 0xffff;
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&Self::key_event(true, CTRL_L));
        out.extend_from_slice(&Self::key_event(true, ALT_L));
        out.extend_from_slice(&Self::key_event(true, DELETE));
        out.extend_from_slice(&Self::key_event(false, DELETE));
        out.extend_from_slice(&Self::key_event(false, ALT_L));
        out.extend_from_slice(&Self::key_event(false, CTRL_L));
        out
    }

    /// Encodes printable ASCII text (plus `\n` as Return) into RFB KeyEvents.
    pub(crate) fn type_text(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for ch in text.chars() {
            let keysym = match ch {
                '\n' | '\r' => 0xff0d,
                '\t' => 0xff09,
                c if (' '..='~').contains(&c) => u32::from(c),
                _ => continue,
            };
            out.extend_from_slice(&Self::key_event(true, keysym));
            out.extend_from_slice(&Self::key_event(false, keysym));
        }
        out
    }

    /// Renders the current framebuffer into a `data:image/bmp;base64,...` URI
    /// suitable for `<img src="...">`, clearing the dirty flag.
    pub(crate) fn take_bmp_data_uri(&mut self) -> Option<String> {
        if !self.ready() || !self.dirty {
            return None;
        }
        self.dirty = false;
        let bmp = encode_bmp24(self.width, self.height, &self.bgr)?;
        let b64 = base64_encode(&bmp);
        Some(format!("data:image/bmp;base64,{b64}"))
    }

    fn step_version(&mut self, out: &mut StepOut) -> bool {
        if self.rx.len() < 12 {
            return false;
        }
        let head = self.rx.get(..12).unwrap_or_default();
        if !head.starts_with(b"RFB ") {
            out.error = Some("Server did not send RFB protocol greeting".to_string());
            return false;
        }
        self.rx.drain(..12);
        out.send.extend_from_slice(b"RFB 003.008\n");
        self.stage = Stage::SecurityTypes;
        true
    }

    fn step_security_types(&mut self, out: &mut StepOut) -> bool {
        let Some(&count) = self.rx.first() else {
            return false;
        };
        let n = usize::from(count);
        if n == 0 {
            out.error = Some("RFB server refused connection (0 security types)".to_string());
            return false;
        }
        if self.rx.len() < n.saturating_add(1) {
            return false;
        }
        let has_none = self
            .rx
            .get(1..n.saturating_add(1))
            .is_some_and(|types| types.contains(&1));
        self.rx.drain(..n.saturating_add(1));
        if !has_none {
            out.error = Some("RFB server does not offer skipauth/None security type".to_string());
            return false;
        }
        out.send.push(1); // Security type: None
        self.stage = Stage::SecurityResult;
        true
    }

    fn step_security_result(&mut self, out: &mut StepOut) -> bool {
        if self.rx.len() < 4 {
            return false;
        }
        let code = read_u32_be(&self.rx, 0).unwrap_or(1);
        self.rx.drain(..4);
        if code != 0 {
            out.error = Some(format!("RFB security handshake failed (code {code})"));
            return false;
        }
        out.send.push(1); // ClientInit: shared = 1
        self.stage = Stage::ServerInit;
        true
    }

    fn step_server_init(&mut self, out: &mut StepOut) -> bool {
        if self.rx.len() < 24 {
            return false;
        }
        let w = usize::from(read_u16_be(&self.rx, 0).unwrap_or(0));
        let h = usize::from(read_u16_be(&self.rx, 2).unwrap_or(0));
        let name_len = usize::try_from(read_u32_be(&self.rx, 20).unwrap_or(0)).unwrap_or(0);
        let total = 24usize.saturating_add(name_len);
        if self.rx.len() < total {
            return false;
        }
        if w == 0 || h == 0 || w > MAX_WIDTH || h > MAX_HEIGHT {
            out.error = Some(format!("Unsupported framebuffer resolution {w}x{h}"));
            return false;
        }
        let name_bytes = self.rx.get(24..total).unwrap_or_default();
        self.name = String::from_utf8_lossy(name_bytes).into_owned();
        self.rx.drain(..total);

        self.width = w;
        self.height = h;
        self.bgr = vec![0u8; w.saturating_mul(h).saturating_mul(3)];
        self.dirty = false;
        self.stage = Stage::Normal;

        // SetPixelFormat: 32bpp, depth 24, little-endian, true-color, R=16, G=8, B=0 (BGRA)
        let mut pf = [0u8; 20];
        pf[0] = 0; // SetPixelFormat
        pf[4] = 32; // bits-per-pixel
        pf[5] = 24; // depth
        pf[6] = 0; // big-endian = false
        pf[7] = 1; // true-colour = true
        pf[8..10].copy_from_slice(&255u16.to_be_bytes());
        pf[10..12].copy_from_slice(&255u16.to_be_bytes());
        pf[12..14].copy_from_slice(&255u16.to_be_bytes());
        pf[14] = 16; // red-shift
        pf[15] = 8; // green-shift
        pf[16] = 0; // blue-shift
        out.send.extend_from_slice(&pf);

        // SetEncodings: Raw (0) only for deterministic minimal decoding.
        let mut enc = Vec::with_capacity(8);
        enc.push(2); // SetEncodings
        enc.push(0);
        enc.extend_from_slice(&1u16.to_be_bytes());
        enc.extend_from_slice(&0i32.to_be_bytes());
        out.send.extend_from_slice(&enc);

        // Request initial full framebuffer.
        out.send.extend_from_slice(&self.request_update(false));
        true
    }

    fn step_normal(&mut self, out: &mut StepOut) -> bool {
        let Some(&msg_type) = self.rx.first() else {
            return false;
        };
        match msg_type {
            0 => self.parse_fb_update(out),
            1 => {
                // SetColourMapEntries
                if self.rx.len() < 6 {
                    return false;
                }
                let n = usize::from(read_u16_be(&self.rx, 4).unwrap_or(0));
                let need = 6usize.saturating_add(n.saturating_mul(6));
                if self.rx.len() < need {
                    return false;
                }
                self.rx.drain(..need);
                true
            }
            2 => {
                // Bell
                self.rx.drain(..1);
                true
            }
            3 => {
                // ServerCutText
                if self.rx.len() < 8 {
                    return false;
                }
                let len = usize::try_from(read_u32_be(&self.rx, 4).unwrap_or(0)).unwrap_or(0);
                let need = 8usize.saturating_add(len);
                if self.rx.len() < need {
                    return false;
                }
                self.rx.drain(..need);
                true
            }
            other => {
                out.error = Some(format!("Unsupported RFB server message type {other}"));
                false
            }
        }
    }

    fn parse_fb_update(&mut self, out: &mut StepOut) -> bool {
        if self.rx.len() < 4 {
            return false;
        }
        let n_rects = usize::from(read_u16_be(&self.rx, 2).unwrap_or(0));
        // Dry-run length calculation so partial packets wait without mutating rx.
        let mut cursor = 4usize;
        for _ in 0..n_rects {
            if self.rx.len() < cursor.saturating_add(12) {
                return false;
            }
            let rw = usize::from(read_u16_be(&self.rx, cursor.saturating_add(4)).unwrap_or(0));
            let rh = usize::from(read_u16_be(&self.rx, cursor.saturating_add(6)).unwrap_or(0));
            let enc = read_i32_be(&self.rx, cursor.saturating_add(8)).unwrap_or(-1);
            cursor = cursor.saturating_add(12);
            match enc {
                0 => {
                    let bytes = rw.saturating_mul(rh).saturating_mul(4);
                    if self.rx.len() < cursor.saturating_add(bytes) {
                        return false;
                    }
                    cursor = cursor.saturating_add(bytes);
                }
                -223 => {
                    // DesktopSize pseudo-encoding has 0 payload bytes.
                }
                other => {
                    out.error = Some(format!("Unsupported RFB rectangle encoding {other}"));
                    return false;
                }
            }
        }

        // Complete FramebufferUpdate present: apply every rectangle.
        let mut pos = 4usize;
        for _ in 0..n_rects {
            let rx = usize::from(read_u16_be(&self.rx, pos).unwrap_or(0));
            let ry = usize::from(read_u16_be(&self.rx, pos.saturating_add(2)).unwrap_or(0));
            let rw = usize::from(read_u16_be(&self.rx, pos.saturating_add(4)).unwrap_or(0));
            let rh = usize::from(read_u16_be(&self.rx, pos.saturating_add(6)).unwrap_or(0));
            let enc = read_i32_be(&self.rx, pos.saturating_add(8)).unwrap_or(0);
            pos = pos.saturating_add(12);

            if enc == -223 {
                if rw > 0 && rh > 0 && rw <= MAX_WIDTH && rh <= MAX_HEIGHT {
                    self.width = rw;
                    self.height = rh;
                    self.bgr = vec![0u8; rw.saturating_mul(rh).saturating_mul(3)];
                }
                continue;
            }
            let rect_bytes = rw.saturating_mul(rh).saturating_mul(4);
            let pixels = self
                .rx
                .get(pos..pos.saturating_add(rect_bytes))
                .unwrap_or_default();
            for row in 0..rh {
                let dy = ry.saturating_add(row);
                if dy >= self.height {
                    break;
                }
                for col in 0..rw {
                    let dx = rx.saturating_add(col);
                    if dx >= self.width {
                        break;
                    }
                    let src_idx = row.saturating_mul(rw).saturating_add(col).saturating_mul(4);
                    let dst_idx = dy
                        .saturating_mul(self.width)
                        .saturating_add(dx)
                        .saturating_mul(3);
                    if let (Some(src), Some(dst)) = (
                        pixels.get(src_idx..src_idx.saturating_add(3)),
                        self.bgr.get_mut(dst_idx..dst_idx.saturating_add(3)),
                    ) {
                        dst.copy_from_slice(src);
                    }
                }
            }
            pos = pos.saturating_add(rect_bytes);
        }
        self.rx.drain(..cursor);
        self.dirty = true;
        self.frames = self.frames.saturating_add(1);
        out.frame_updated = true;
        out.send.extend_from_slice(&self.request_update(true));
        true
    }
}

fn read_u16_be(buf: &[u8], at: usize) -> Option<u16> {
    let slice = buf.get(at..at.saturating_add(2))?;
    Some(u16::from_be_bytes([*slice.first()?, *slice.get(1)?]))
}

fn read_u32_be(buf: &[u8], at: usize) -> Option<u32> {
    let slice = buf.get(at..at.saturating_add(4))?;
    Some(u32::from_be_bytes([
        *slice.first()?,
        *slice.get(1)?,
        *slice.get(2)?,
        *slice.get(3)?,
    ]))
}

fn read_i32_be(buf: &[u8], at: usize) -> Option<i32> {
    read_u32_be(buf, at).map(|u| u as i32)
}

/// Encodes a top-down BGR24 framebuffer into a standard 24-bit Windows BMP.
fn encode_bmp24(width: usize, height: usize, bgr: &[u8]) -> Option<Vec<u8>> {
    let row_bytes = width.checked_mul(3)?;
    let pad = 4usize.saturating_sub(row_bytes & 3) & 3;
    let stride = row_bytes.checked_add(pad)?;
    let img_size = stride.checked_mul(height)?;
    let file_size = 54usize.checked_add(img_size)?;
    let file_size_u32 = u32::try_from(file_size).ok()?;
    let img_size_u32 = u32::try_from(img_size).ok()?;
    let w_i32 = i32::try_from(width).ok()?;
    let top_down_h = i32::try_from(height).ok()?.checked_neg()?;

    let mut out = Vec::with_capacity(file_size);
    // BITMAPFILEHEADER (14 bytes)
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&file_size_u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&w_i32.to_le_bytes());
    out.extend_from_slice(&top_down_h.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&img_size_u32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let zeros = [0u8; 3];
    for row in 0..height {
        let start = row.saturating_mul(row_bytes);
        let end = start.saturating_add(row_bytes);
        let line = bgr.get(start..end)?;
        out.extend_from_slice(line);
        if pad > 0 {
            out.extend_from_slice(zeros.get(..pad).unwrap_or_default());
        }
    }
    Some(out)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let mut i = 0usize;
    while i < input.len() {
        let b0 = *input.get(i).unwrap_or(&0);
        let b1 = input.get(i.saturating_add(1)).copied();
        let b2 = input.get(i.saturating_add(2)).copied();
        let n0 = usize::from(b0 >> 2);
        let n1 = usize::from(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4));
        let n2 = usize::from(((b1.unwrap_or(0) & 0x0f) << 2) | (b2.unwrap_or(0) >> 6));
        let n3 = usize::from(b2.unwrap_or(0) & 0x3f);
        out.push(char::from(*TABLE.get(n0).unwrap_or(&b'A')));
        out.push(char::from(*TABLE.get(n1).unwrap_or(&b'A')));
        out.push(if b1.is_some() {
            char::from(*TABLE.get(n2).unwrap_or(&b'A'))
        } else {
            '='
        });
        out.push(if b2.is_some() {
            char::from(*TABLE.get(n3).unwrap_or(&b'A'))
        } else {
            '='
        });
        i = i.saturating_add(3);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfb_handshake_and_raw_frame_render_bmp_data_uri() {
        let mut c = RfbClient::new();
        let o1 = c.feed(b"RFB 003.008\n");
        assert!(o1.error.is_none());
        assert_eq!(o1.send, b"RFB 003.008\n");

        let o2 = c.feed(&[1, 1]); // 1 security type: None (1)
        assert_eq!(o2.send, vec![1]);

        let o3 = c.feed(&0u32.to_be_bytes()); // SecurityResult: OK
        assert_eq!(o3.send, vec![1]); // ClientInit shared=1

        // ServerInit: 2x2 desktop named "vm"
        let mut init = Vec::new();
        init.extend_from_slice(&2u16.to_be_bytes());
        init.extend_from_slice(&2u16.to_be_bytes());
        init.extend_from_slice(&[0u8; 16]); // server pixel format
        init.extend_from_slice(&2u32.to_be_bytes());
        init.extend_from_slice(b"vm");
        let o4 = c.feed(&init);
        assert!(o4.error.is_none());
        assert!(c.ready());
        assert_eq!(c.resolution(), Some((2, 2)));
        assert_eq!(c.desktop_name(), "vm");
        assert!(!o4.send.is_empty());

        // FramebufferUpdate: 1 Raw rect 2x2
        let mut fbu = vec![0, 0, 0, 1];
        fbu.extend_from_slice(&0u16.to_be_bytes());
        fbu.extend_from_slice(&0u16.to_be_bytes());
        fbu.extend_from_slice(&2u16.to_be_bytes());
        fbu.extend_from_slice(&2u16.to_be_bytes());
        fbu.extend_from_slice(&0i32.to_be_bytes()); // Raw
        // 4 pixels BGRA
        for _ in 0..4 {
            fbu.extend_from_slice(&[0x10, 0x80, 0xf0, 0x00]);
        }
        let o5 = c.feed(&fbu);
        assert!(o5.error.is_none());
        assert!(o5.frame_updated);
        assert_eq!(c.frame_count(), 1);
        let uri = c.take_bmp_data_uri().unwrap();
        assert!(uri.starts_with("data:image/bmp;base64,"));
        // Calling again before next frame returns None (dirty cleared).
        assert!(c.take_bmp_data_uri().is_none());
    }

    #[test]
    fn encodes_ctrl_alt_del_and_text_key_events() {
        assert_eq!(RfbClient::ctrl_alt_del().len(), 48);
        assert_eq!(RfbClient::type_text("hi\n").len(), 3 * 16);
    }
}
