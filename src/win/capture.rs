//! Background worker. Each tick it grabs the screen area *behind* the window
//! (our window is excluded from capture via WDA_EXCLUDEFROMCAPTURE):
//!  * the part under the transparent hole is decoded as QR,
//!  * the whole area is downscaled + blurred and handed to the UI as the
//!    frosted ("acrylic") background — drawn only outside the hole.
//!
//! Never touches the network.

use super::ocr::{self, OcrError};
use qr_reader_rs::b64::{self, Outcome};
use qr_reader_rs::decode::{decode_gray, fit, Decoded};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC, SelectObject,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HGDIOBJ, SRCCOPY,
};
use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};

pub const WM_APP_RESULT: u32 = WM_APP + 1;
pub const WM_APP_BG: u32 = WM_APP + 2;
pub const WM_APP_OCR: u32 = WM_APP + 3;

/// Background downscale factor (the blur hides the low resolution).
const BG_DOWNSCALE: usize = 8;
const TICK: Duration = Duration::from_millis(80);
/// Frames without any QR before the same code may be reported again.
const FORGET_AFTER_EMPTY: u32 = 5;

pub struct Background {
    /// BGRA, opaque, row-major, `w * h * 4` bytes.
    pub px: Vec<u8>,
    pub w: u32,
    pub h: u32,
}

#[derive(Default)]
pub struct State {
    /// Window rectangle on screen (physical pixels).
    pub window: RECT,
    /// Hole rectangle relative to the window (physical pixels).
    pub hole: RECT,
    pub active: bool,
    /// Produce blurred backgrounds (only when the window is excluded from capture).
    pub background: bool,
    pub quit: bool,
    /// Latest new decode result, taken by the UI thread.
    pub result: Option<Vec<Decoded>>,
    /// Latest background, taken by the UI thread.
    pub bg: Option<Background>,
    /// The UI asks for one OCR pass over the hole.
    pub ocr_request: bool,
    /// Decoded result of the last OCR request, taken by the UI thread.
    pub ocr_result: Option<Result<Outcome, OcrError>>,
}

pub type Shared = Arc<Mutex<State>>;

fn hash_of<T: Hash + ?Sized>(v: &T) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

pub fn spawn(hwnd: HWND, shared: Shared) -> JoinHandle<()> {
    let hwnd_raw = hwnd.0 as isize;
    let post = move |msg: u32| unsafe {
        let _ = PostMessageW(Some(HWND(hwnd_raw as *mut _)), msg, WPARAM(0), LPARAM(0));
    };
    std::thread::Builder::new()
        .name("qr-scan".into())
        .spawn(move || {
            // Windows.Media.Ocr needs the thread in an apartment
            let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            // Only a hash of the last code is kept, never the content itself.
            let mut last: Option<u64> = None;
            let mut empty_streak = 0u32;
            let mut last_bg: u64 = 0;
            let mut tick: u64 = 0;
            loop {
                let (win, hole, active, want_bg, quit, want_ocr) = {
                    let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
                    (s.window, s.hole, s.active, s.background, s.quit, std::mem::take(&mut s.ocr_request))
                };
                if quit {
                    break;
                }
                if want_ocr {
                    // let DWM show the hole again first (the help panel may just have closed)
                    std::thread::sleep(Duration::from_millis(100));
                    // classify here, not on the UI thread: corrections may take up to TIME_LIMIT
                    let r = ocr_hole(hole_on_screen(win, hole)).map(|mut text| {
                        let o = b64::classify(&text, true);
                        qr_reader_rs::wipe::string(&mut text);
                        o
                    });
                    let stale = shared.lock().unwrap_or_else(|e| e.into_inner()).ocr_result.replace(r);
                    if let Some(Ok(mut o)) = stale {
                        o.wipe();
                    }
                    post(WM_APP_OCR);
                }
                if !active {
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
                tick += 1;
                let decode_now = tick.is_multiple_of(2); // ~160 ms
                let grab_rect = if want_bg { win } else { hole_on_screen(win, hole) };
                if !(want_bg || decode_now) {
                    std::thread::sleep(TICK);
                    continue;
                }
                if let Some((mut px, w, h)) = unsafe { grab(grab_rect) } {
                    if want_bg {
                        let bg = make_background(&px, w, h);
                        let hsh = hash_of(&bg.px[..]) ^ ((bg.w as u64) << 32 | bg.h as u64);
                        if hsh != last_bg {
                            last_bg = hsh;
                            shared.lock().unwrap_or_else(|e| e.into_inner()).bg = Some(bg);
                            post(WM_APP_BG);
                        }
                    }
                    if decode_now {
                        let (ox, oy) = if want_bg { (hole.left, hole.top) } else { (0, 0) };
                        let gray = crop_gray(&px, w, h, ox + 2, oy + 2, hole.right - hole.left - 4, hole.bottom - hole.top - 4);
                        if let Some((gray, gw, gh)) = gray {
                            let (mut gray, gw, gh) = fit(gray, gw, gh);
                            let found = decode_gray(&gray, gw, gh);
                            // the frame may show a secret QR code: wipe it
                            qr_reader_rs::wipe::bytes(&mut gray);
                            let mut found = found;
                            match found.first() {
                                None => {
                                    empty_streak += 1;
                                    if empty_streak >= FORGET_AFTER_EMPTY {
                                        last = None;
                                    }
                                }
                                Some(first) => {
                                    empty_streak = 0;
                                    let h = hash_of(first.text.as_str());
                                    if last != Some(h) {
                                        last = Some(h);
                                        let new = std::mem::take(&mut found);
                                        let stale = shared.lock().unwrap_or_else(|e| e.into_inner()).result.replace(new);
                                        for mut d in stale.into_iter().flatten() {
                                            qr_reader_rs::wipe::string(&mut d.text);
                                        }
                                        post(WM_APP_RESULT);
                                    }
                                }
                            }
                            // same code seen again (or handed over above): wipe what is left
                            for d in &mut found {
                                qr_reader_rs::wipe::string(&mut d.text);
                            }
                        }
                    }
                    qr_reader_rs::wipe::bytes(&mut px);
                }
                std::thread::sleep(TICK);
            }
        })
        .expect("spawn scanner thread")
}

/// The hole in screen coordinates.
fn hole_on_screen(win: RECT, hole: RECT) -> RECT {
    RECT { left: win.left + hole.left, top: win.top + hole.top, right: win.left + hole.right, bottom: win.top + hole.bottom }
}

/// One OCR pass over the screen inside the hole (2 px inset, like the QR decoder).
fn ocr_hole(r: RECT) -> Result<String, OcrError> {
    let (mut px, w, h) = unsafe { grab(r) }.ok_or(OcrError::Failed)?;
    let gray = crop_gray(&px, w, h, 2, 2, w as i32 - 4, h as i32 - 4);
    qr_reader_rs::wipe::bytes(&mut px);
    let (gray, gw, gh) = gray.ok_or(OcrError::Failed)?;
    // shrink only when the OCR engine requires it: small text needs every pixel
    let (mut gray, gw, gh) = if gw.max(gh) > ocr::max_dimension() { fit(gray, gw, gh) } else { (gray, gw, gh) };
    let r = ocr::recognize(&gray, gw, gh);
    qr_reader_rs::wipe::bytes(&mut gray);
    r
}

/// Crop a BGRA buffer to an 8-bit greyscale sub-image.
fn crop_gray(px: &[u8], w: usize, h: usize, x: i32, y: i32, cw: i32, ch: i32) -> Option<(Vec<u8>, usize, usize)> {
    let x0 = x.clamp(0, w as i32) as usize;
    let y0 = y.clamp(0, h as i32) as usize;
    let x1 = (x + cw).clamp(0, w as i32) as usize;
    let y1 = (y + ch).clamp(0, h as i32) as usize;
    if x1 <= x0 + 20 || y1 <= y0 + 20 {
        return None;
    }
    let (ow, oh) = (x1 - x0, y1 - y0);
    let mut out = Vec::with_capacity(ow * oh);
    for row in y0..y1 {
        let line = &px[(row * w + x0) * 4..(row * w + x1) * 4];
        let (pixels, _) = line.as_chunks::<4>();
        for p in pixels {
            out.push(((p[2] as u32 * 299 + p[1] as u32 * 587 + p[0] as u32 * 114) / 1000) as u8);
        }
    }
    Some((out, ow, oh))
}

/// Downscale by `BG_DOWNSCALE` (box average) then blur (3× box ≈ Gaussian).
pub fn make_background(px: &[u8], w: usize, h: usize) -> Background {
    let f = BG_DOWNSCALE;
    let sw = w.div_ceil(f).max(1);
    let sh = h.div_ceil(f).max(1);
    let mut small = vec![0f32; sw * sh * 3];
    for sy in 0..sh {
        for sx in 0..sw {
            let (mut b, mut g, mut r, mut n) = (0u32, 0u32, 0u32, 0u32);
            for y in sy * f..((sy + 1) * f).min(h) {
                for x in sx * f..((sx + 1) * f).min(w) {
                    let i = (y * w + x) * 4;
                    b += px[i] as u32;
                    g += px[i + 1] as u32;
                    r += px[i + 2] as u32;
                    n += 1;
                }
            }
            let n = n.max(1) as f32;
            let o = (sy * sw + sx) * 3;
            small[o] = b as f32 / n;
            small[o + 1] = g as f32 / n;
            small[o + 2] = r as f32 / n;
        }
    }
    for _ in 0..3 {
        box_blur(&mut small, sw, sh, 2);
    }
    let mut out = Vec::with_capacity(sw * sh * 4);
    let (pixels, _) = small.as_chunks::<3>();
    for p in pixels {
        out.extend_from_slice(&[p[0] as u8, p[1] as u8, p[2] as u8, 255]);
    }
    Background { px: out, w: sw as u32, h: sh as u32 }
}

fn box_blur(img: &mut [f32], w: usize, h: usize, r: usize) {
    let mut tmp = vec![0f32; img.len()];
    let pass = |src: &[f32], dst: &mut [f32], len: usize, lines: usize, idx: &dyn Fn(usize, usize) -> usize| {
        for line in 0..lines {
            for i in 0..len {
                let lo = i.saturating_sub(r);
                let hi = (i + r).min(len - 1);
                let n = (hi - lo + 1) as f32;
                for c in 0..3 {
                    let mut s = 0.0;
                    for k in lo..=hi {
                        s += src[idx(line, k) * 3 + c];
                    }
                    dst[idx(line, i) * 3 + c] = s / n;
                }
            }
        }
    };
    pass(img, &mut tmp, w, h, &|line, i| line * w + i);
    pass(&tmp, img, h, w, &|line, i| i * w + line);
}

/// Copy a screen rectangle into a BGRA buffer.
unsafe fn grab(r: RECT) -> Option<(Vec<u8>, usize, usize)> {
    let w = r.right - r.left;
    let h = r.bottom - r.top;
    if w < 21 || h < 21 || w > 16384 || h > 16384 {
        return None;
    }
    let screen = GetDC(None);
    if screen.is_invalid() {
        return None;
    }
    let mem = CreateCompatibleDC(Some(screen));
    let mut out = None;
    if !mem.is_invalid() {
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
        if let Ok(dib) = CreateDIBSection(Some(screen), &bmi, DIB_RGB_COLORS, &mut bits, None, 0) {
            let old = SelectObject(mem, HGDIOBJ(dib.0));
            if BitBlt(mem, 0, 0, w, h, Some(screen), r.left, r.top, SRCCOPY).is_ok() && !bits.is_null() {
                let (wu, hu) = (w as usize, h as usize);
                out = Some((std::slice::from_raw_parts(bits as *const u8, wu * hu * 4).to_vec(), wu, hu));
            }
            SelectObject(mem, old);
            let _ = DeleteObject(HGDIOBJ(dib.0));
        }
        let _ = DeleteDC(mem);
    }
    ReleaseDC(None, screen);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hole_is_offset_by_the_window() {
        let win = RECT { left: 100, top: 50, right: 500, bottom: 700 };
        let hole = RECT { left: 12, top: 40, right: 388, bottom: 390 };
        assert_eq!(hole_on_screen(win, hole), RECT { left: 112, top: 90, right: 488, bottom: 440 });
    }
}
