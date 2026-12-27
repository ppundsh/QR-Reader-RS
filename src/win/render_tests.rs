//! Draws the window with the real painting code into memory and writes PNG files: the README
//! previews and overviews of every state. The window itself stays excluded from screen capture.
//!
//! Run by name, with the output folder in `QR_RENDER_DIR`; without it they are skipped:
//! `cargo test --locked --bin qr-reader-rs -- --ignored render_previews`

use super::testing::TestApp;
use super::*;
use std::path::{Path, PathBuf};
use windows::Graphics::Imaging::{BitmapAlphaMode, BitmapEncoder, BitmapPixelFormat};
use windows::Storage::Streams::{DataReader, InMemoryRandomAccessStream};
use windows::Win32::Graphics::Direct2D::ID2D1DCRenderTarget;
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, DeleteDC, GdiFlush, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    DIB_RGB_COLORS, HBITMAP, HDC,
};

const SPOOFED: &str = "https://www.google.com@\u{430}pple.com/login";
const TOTP: &str = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example";

/// The output folder, or `None` (with a message) when it is not set.
fn output_dir() -> Option<PathBuf> {
    let dir = std::env::var_os("QR_RENDER_DIR").map(PathBuf::from);
    if dir.is_none() {
        eprintln!("skipped: QR_RENDER_DIR is not set");
    }
    dir
}

/// Opaque BGRA image.
#[derive(Clone)]
struct Image {
    w: usize,
    h: usize,
    px: Vec<u8>,
}

impl Image {
    fn from_fn(w: usize, h: usize, f: impl Fn(f32, f32) -> [f32; 3]) -> Image {
        let mut px = Vec::with_capacity(w * h * 4);
        for y in 0..h {
            for x in 0..w {
                let [r, g, b] = f((x as f32 + 0.5) / w as f32, (y as f32 + 0.5) / h as f32);
                px.extend([b as u8, g as u8, r as u8, 255]);
            }
        }
        Image { w, h, px }
    }

    fn get(&self, x: usize, y: usize) -> [u8; 4] {
        let i = (y * self.w + x) * 4;
        self.px[i..i + 4].try_into().unwrap()
    }

    /// Mix `c` into a pixel; `a` = 1 replaces it.
    fn mix(&mut self, x: usize, y: usize, c: [u8; 4], a: f32) {
        let i = (y * self.w + x) * 4;
        for (d, s) in self.px[i..i + 3].iter_mut().zip(c) {
            *d = (*d as f32 + (s as f32 - *d as f32) * a).round() as u8;
        }
    }

    fn crop(&self, x0: usize, y0: usize, w: usize, h: usize) -> Image {
        let px = (y0..y0 + h).flat_map(|y| self.px[(y * self.w + x0) * 4..(y * self.w + x0 + w) * 4].iter().copied());
        Image { w, h, px: px.collect() }
    }

    fn png(&self) -> windows::core::Result<Vec<u8>> {
        let stream = InMemoryRandomAccessStream::new()?;
        let enc = BitmapEncoder::CreateAsync(BitmapEncoder::PngEncoderId()?, &stream)?.get()?;
        enc.SetPixelData(BitmapPixelFormat::Bgra8, BitmapAlphaMode::Ignore, self.w as u32, self.h as u32, 96.0, 96.0, &self.px)?;
        enc.FlushAsync()?.get()?;
        let len = stream.Size()? as u32;
        let reader = DataReader::CreateDataReader(&stream.GetInputStreamAt(0)?)?;
        reader.LoadAsync(len)?.get()?;
        let mut out = vec![0u8; len as usize];
        reader.ReadBytes(&mut out)?;
        Ok(out)
    }

    fn save(&self, dir: &Path, name: &str) {
        std::fs::write(dir.join(name), self.png().expect("PNG")).expect("write PNG");
    }
}

/// A Direct2D render target that draws into memory.
struct Canvas {
    dc: HDC,
    dib: HBITMAP,
    bits: *const u8,
    w: usize,
    h: usize,
    rt: ID2D1DCRenderTarget,
}

impl Canvas {
    fn new(d2d: &ID2D1Factory, w: usize, h: usize, dpi: u32) -> Canvas {
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w as i32,
                biHeight: -(h as i32), // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
            pixelFormat: D2D1_PIXEL_FORMAT { format: DXGI_FORMAT_B8G8R8A8_UNORM, alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED },
            dpiX: dpi as f32,
            dpiY: dpi as f32,
            usage: D2D1_RENDER_TARGET_USAGE_NONE,
            minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
        };
        unsafe {
            let dc = CreateCompatibleDC(None);
            let mut bits = std::ptr::null_mut();
            let dib = CreateDIBSection(Some(dc), &bmi, DIB_RGB_COLORS, &mut bits, None, 0).expect("bitmap");
            SelectObject(dc, HGDIOBJ(dib.0));
            let rt = d2d.CreateDCRenderTarget(&props).expect("render target");
            rt.BindDC(dc, &RECT { left: 0, top: 0, right: w as i32, bottom: h as i32 }).expect("bind");
            rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE); // like the window
            Canvas { dc, dib, bits: bits as *const u8, w, h, rt }
        }
    }

    fn image(&self) -> Image {
        // SAFETY: `bits` points to the 32-bit DIB of `w * h` pixels created in `new`; it lives as
        // long as `self.dib`, and GdiFlush has finished all drawing before it is read.
        unsafe {
            let _ = GdiFlush();
            let px = std::slice::from_raw_parts(self.bits, self.w * self.h * 4).to_vec();
            Image { w: self.w, h: self.h, px }
        }
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        unsafe {
            let _ = DeleteDC(self.dc);
            let _ = DeleteObject(HGDIOBJ(self.dib.0));
        }
    }
}

/// Paint the window over `screen` with its top left corner at `x`, `y`; `prepare` runs after
/// a first paint, when the content height is known.
fn paint_over(screen: &Image, x: usize, y: usize, app: &mut App, prepare: impl Fn(&mut App)) -> Image {
    let (w, h) = app.client_px();
    let (w, h) = (w as usize, h as usize);
    let behind = screen.crop(x, y, w, h);
    app.bg_frame = Some(capture::make_background(&behind.px, w, h));
    let canvas = Canvas::new(&app.d2d, w, h, app.dpi);
    app.paint_to(&canvas.rt).expect("paint");
    prepare(app);
    app.paint_to(&canvas.rt).expect("paint");
    let window = canvas.image();

    let hole = app.hole_px();
    let radius = RADIUS * app.scale();
    let mut out = screen.clone();
    for py in 0..h {
        for px in 0..w {
            let (ix, iy) = (px as i32, py as i32);
            if !app.help && ix >= hole.left && ix < hole.right && iy >= hole.top && iy < hole.bottom {
                continue; // the hole shows the screen
            }
            // distance to the centre of the nearest corner arc
            let (fx, fy) = (px as f32 + 0.5, py as f32 + 0.5);
            let dx = (radius - fx).max(fx - (w as f32 - radius)).max(0.0);
            let dy = (radius - fy).max(fy - (h as f32 - radius)).max(0.0);
            let cover = (radius - dx.hypot(dy) + 0.5).clamp(0.0, 1.0);
            out.mix(x + px, y + py, window.get(px, py), cover);
        }
    }
    // the cached brushes and bitmap belong to this canvas
    app.help_cache = None;
    app.card_cache = None;
    app.bg_bitmap = None;
    out
}

/// Soft colour blobs.
fn wallpaper(w: usize, h: usize) -> Image {
    const BLOBS: [(f32, f32, f32, [f32; 3]); 8] = [
        (0.05, 0.14, 0.20, [212.0, 124.0, 98.0]),
        (0.50, 0.04, 0.24, [26.0, 70.0, 142.0]),
        (1.00, 0.27, 0.20, [102.0, 186.0, 180.0]),
        (0.10, 0.50, 0.20, [44.0, 84.0, 124.0]),
        (0.70, 0.55, 0.22, [44.0, 82.0, 112.0]),
        (0.00, 0.86, 0.15, [174.0, 162.0, 92.0]),
        (0.42, 1.00, 0.18, [62.0, 92.0, 84.0]),
        (0.98, 0.93, 0.20, [160.0, 112.0, 208.0]),
    ];
    Image::from_fn(w, h, |x, y| {
        let mut sum = [0.0f32; 3];
        let mut total = 0.0;
        for (bx, by, size, c) in BLOBS {
            let k = (-((x - bx).powi(2) + (y - by).powi(2)) / (2.0 * size * size)).exp() + 1e-6;
            total += k;
            for (s, v) in sum.iter_mut().zip(c) {
                *s += v * k;
            }
        }
        sum.map(|s| s / total)
    })
}

/// The wallpaper with a page that shows a QR code, seen through the hole.
/// `s` is the scale and `ox`, `oy` the window position in pixels.
fn login_page(app: &App, screen: &Image, s: f32, ox: f32, oy: f32) -> Image {
    let canvas = Canvas::new(&app.d2d, screen.w, screen.h, (96.0 * s) as u32);
    let rt: &ID2D1RenderTarget = &canvas.rt;
    let g = G { rt };
    let (x, y) = (ox / s, oy / s);
    let props = D2D1_BITMAP_PROPERTIES {
        pixelFormat: D2D1_PIXEL_FORMAT { format: DXGI_FORMAT_B8G8R8A8_UNORM, alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED },
        dpiX: 96.0 * s,
        dpiY: 96.0 * s,
    };
    let ink = theme::hex(0x1F1F28, 1.0);
    let line = |text: &str, top: f32, f: &IDWriteTextFormat, c: Rgba| {
        let r = R::new(x + 74.0, y + top, x + 350.0, y + top + 24.0);
        g.text(text, f, r, c, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    };
    let code = qrcode::QrCode::new(SPOOFED).expect("QR code");
    let n = code.width();
    let cell = (185.0 * s / n as f32).floor() / s; // whole pixels
    let side = cell * n as f32;
    let (qx, qy) = (x + 200.0 - side / 2.0, y + 215.0 - side / 2.0);
    unsafe {
        rt.BeginDraw();
        let size = D2D_SIZE_U { width: screen.w as u32, height: screen.h as u32 };
        let bmp = rt.CreateBitmap(size, Some(screen.px.as_ptr() as *const _), screen.w as u32 * 4, &props).expect("bitmap");
        rt.DrawBitmap(&bmp, None, 1.0, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, None);
        g.fill_rr(R::new(x + 50.0, y + 24.0, x + 350.0, y + 412.0), 0.0, theme::hex(0xFAFAFC, 1.0));
        line(app.lang.pick("會員登入", "Member Login"), 48.0, &app.fonts.body_bold, ink);
        line(app.lang.pick("掃描 QR Code 以繼續", "Scan the QR code to continue"), 72.0, &app.fonts.small, theme::hex(0x6A6A74, 1.0));
        for (i, c) in code.to_colors().into_iter().enumerate() {
            if c == qrcode::Color::Dark {
                let (cx, cy) = (qx + (i % n) as f32 * cell, qy + (i / n) as f32 * cell);
                g.fill_rr(R::new(cx, cy, cx + cell, cy + cell), 0.0, theme::hex(0, 1.0));
            }
        }
        rt.EndDraw(None, None).expect("page");
    }
    canvas.image()
}

/// The four images of the README.
#[test]
#[ignore]
fn render_previews() {
    let Some(dir) = output_dir() else { return };
    const DPI: u32 = 192;
    let (x, y) = (120usize, 60usize);
    let paper = wallpaper(1040, 1400);
    for (lang, suffix) in [(Lang::Zh, ""), (Lang::En, ".en")] {
        for help in [false, true] {
            let mut t = TestApp::new(DEFAULT_W, DEFAULT_H, DPI, lang, !help);
            let page = login_page(&t, &paper, 2.0, x as f32, y as f32);
            if help {
                t.help = true;
            } else {
                // what the scanner would read from the page
                let gray: Vec<u8> = page.px.as_chunks::<4>().0.iter().map(|p| p[1]).collect();
                let found = qr_reader_rs::decode::decode_gray(&gray, page.w, page.h);
                assert_eq!(found.first().map(|d| d.text.as_str()), Some(SPOOFED));
                t.show_text(&found[0].text);
            }
            let name = if help { "help" } else { "scan" };
            paint_over(&page, x, y, &mut t, |_| {}).save(&dir, &format!("preview-{name}{suffix}.png"));
        }
    }
}

type Setup = fn(&mut TestApp);
type State = (&'static str, Setup, fn(&mut App));

fn candidates(t: &mut TestApp) {
    let texts = vec![TOTP.to_string(), TOTP.replace("JBS", "J8S"), TOTP.replace("JBS", "JB5")];
    t.b64 = Some(B64View { texts, index: 0, complete: false, secret: true });
    t.show_candidate(true);
    t.next_candidate();
    t.secret_left = Some(21);
}

fn failed_copy(t: &mut TestApp) {
    t.show_text(SPOOFED);
    t.copy_finished(Err(windows::Win32::Foundation::E_FAIL.into()), false);
}

fn long_text(t: &mut TestApp) {
    let lines: Vec<String> = (1..=60).map(|n| format!("{n:02} 這是一段很長的內容 / a long line of decoded content")).collect();
    t.show_text(&lines.join("\n"));
}

const NOTHING: fn(&mut App) = |_| {};
const PAGE_DOWN: fn(&mut App) = |a| {
    a.scroll_by_key(ScrollStep::PageDown);
    a.scroll_by_key(ScrollStep::PageDown);
};

const STATES: [State; 9] = [
    ("empty", |_| {}, NOTHING),
    ("spoofed", |t| t.show_text(SPOOFED), NOTHING),
    (
        "secret",
        |t| {
            t.show_text(TOTP);
            t.secret_left = Some(27);
            t.hover = Hit::CopySecret;
        },
        NOTHING,
    ),
    ("candidates", candidates, NOTHING),
    ("binary", |t| t.binary = Some(vec![0; 1234]), NOTHING),
    ("copyfailed", failed_copy, NOTHING),
    ("scrolled", long_text, PAGE_DOWN),
    ("help", |t| t.help = true, NOTHING),
    ("helpscrolled", |t| t.help = true, PAGE_DOWN),
];

const EXTRA: [State; 6] = [
    ("noengine", |t| t.set_notice_alone(Notice::OcrNoEngine), NOTHING),
    ("limit", |t| t.set_notice_alone(Notice::NoBase64WithinLimit), NOTHING),
    (
        "hint",
        |t| {
            candidates(t);
            t.hover = Hit::Paste;
        },
        NOTHING,
    ),
    (
        "saved",
        |t| {
            t.binary = Some(vec![0; 1234]);
            t.end_save(save::SaveOutcome::Saved);
        },
        NOTHING,
    ),
    (
        "clipboard",
        |t| {
            t.show_text("http://example.com/path");
            t.clip = Some((u32::MAX, 30));
        },
        NOTHING,
    ),
    ("ocrbusy", |t| t.ocr_busy = true, NOTHING),
];

/// Draw `states` side by side, each over the same screen content; also save every one alone.
fn overview((dir, name): (&Path, &str), states: &[State], (w, h): (f32, f32), dpi: u32, lang: Lang, dark: bool, screen: &dyn Fn(usize, usize) -> Image) {
    let s = dpi as f32 / 96.0;
    let gap = (16.0 * s) as usize;
    let (cw, ch) = ((w * s).round() as usize + gap, (h * s).round() as usize + gap);
    let columns = states.len().min(5);
    let rows = states.len().div_ceil(columns);
    let mut sheet = Image::from_fn(cw * columns, ch * rows, |_, _| [128.0; 3]);
    for (i, (state, setup, prepare)) in states.iter().enumerate() {
        let mut t = TestApp::new(w, h, dpi, lang, dark);
        setup(&mut t);
        let img = paint_over(&screen(cw, ch), gap / 2, gap / 2, &mut t, prepare);
        t.clip = None;
        img.save(dir, &format!("{name}-{state}.png"));
        let (ox, oy) = (i % columns * cw, i / columns * ch);
        for y in 0..ch {
            for x in 0..cw {
                sheet.mix(ox + x, oy + y, img.get(x, y), 1.0);
            }
        }
    }
    sheet.save(dir, &format!("all-{name}.png"));
}

/// Every state in both themes at 100 %, 150 % and 200 %, and in the narrowest window.
#[test]
#[ignore]
fn render_states() {
    let Some(dir) = output_dir() else { return };
    let white = |w: usize, h: usize| Image::from_fn(w, h, |_, _| [255.0; 3]);
    let black = |w: usize, h: usize| Image::from_fn(w, h, |_, _| [0.0; 3]);
    let all: Vec<State> = STATES.into_iter().chain(EXTRA).collect();
    for dark in [true, false] {
        let theme = if dark { "dark" } else { "light" };
        // the least favourable screen content for this theme
        let worst: &dyn Fn(usize, usize) -> Image = if dark { &white } else { &black };
        for (percent, zh) in [(100, dark), (150, !dark), (200, dark)] {
            let (lang, code) = if zh { (Lang::Zh, "zh") } else { (Lang::En, "en") };
            let screen: &dyn Fn(usize, usize) -> Image = if percent == 150 { worst } else { &wallpaper };
            let name = format!("{theme}-{percent}-{code}");
            overview((&dir, &name), &STATES, (DEFAULT_W, DEFAULT_H), 96 * percent / 100, lang, dark, screen);
        }
        for (lang, code) in [(Lang::Zh, "zh"), (Lang::En, "en")] {
            overview((&dir, &format!("extra-{theme}-150-{code}")), &EXTRA, (DEFAULT_W, DEFAULT_H), 144, lang, dark, worst);
            overview((&dir, &format!("min-{theme}-150-{code}")), &all, (MIN_W, MIN_H), 144, lang, dark, worst);
        }
    }
}

/// Suspicious characters in a dangerous address, a caution and plain text.
const MARKED: &str = "http://\u{430}pple.com/\u{200b}x\u{200b}y some text that wraps in the card\u{202e} and goes on";

/// The window as `t` paints it to `canvas`.
fn paint_on(canvas: &Canvas, t: &mut TestApp) -> Vec<u8> {
    t.paint_to(&canvas.rt).expect("paint");
    canvas.image().px
}

/// Whatever changes between two paintings, the second one looks like that of a new window.
#[test]
fn a_repainted_card_looks_like_a_new_one() {
    type Change = (&'static str, fn(&mut TestApp));
    let resize = |t: &mut TestApp, w: i32, h: i32| unsafe {
        SetWindowPos(t.hwnd, None, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE).unwrap();
    };
    // every step keeps the changes of the steps before it
    let changes: [Change; 9] = [
        ("content", |t| t.show_text(MARKED)),
        ("same again", |_| {}),
        ("theme", |t| t.dark = false),
        ("language", |t| t.lang = Lang::En),
        ("scrolling", |t| t.scroll = 40.0),
        ("notice", |t| t.set_notice(Notice::CopyFailed)),
        ("other content", |t| {
            let texts = vec![MARKED.replace("some", "any"), MARKED.repeat(3)];
            t.b64 = Some(B64View { texts, index: 0, complete: true, secret: false });
            t.show_candidate(true);
        }),
        ("next candidate", |t| t.next_candidate()),
        ("cleared", |t| t.clear_result()),
    ];
    let mut sizes = [(400, 640, 96), (300, 640, 96), (600, 700, 96), (600, 700, 144)];
    let mut t = TestApp::new(400.0, 640.0, 96, Lang::Zh, true);
    let canvas = Canvas::new(&t.d2d, 600, 700, 96);
    let mut last = Vec::new();
    for (i, (name, change)) in changes.iter().enumerate() {
        change(&mut t);
        for (w, h, dpi) in sizes {
            resize(&mut t, w, h);
            t.set_dpi(dpi);
            unsafe { canvas.rt.SetDpi(dpi as f32, dpi as f32) };
            let shown = paint_on(&canvas, &mut t);

            let mut new = TestApp::new(400.0, 640.0, 96, Lang::Zh, true);
            changes[..=i].iter().for_each(|(_, c)| c(&mut new));
            resize(&mut new, w, h);
            new.set_dpi(dpi);
            let expected = paint_on(&canvas, &mut new);
            assert!(shown == expected, "{name} at {w}x{h}, {dpi} DPI");
            assert!(shown != last || *name == "same again", "{name} changes nothing");
            last = shown;
        }
        sizes.reverse(); // the next change is first painted at the size of the last painting
    }
    assert!(t.card_cache.is_none(), "content kept after clearing");
}

/// Brushes belong to one render target: another one needs a new layout.
#[test]
fn a_new_render_target_drops_the_layout() {
    let mut t = TestApp::new(400.0, 640.0, 96, Lang::Zh, true);
    let canvas = Canvas::new(&t.d2d, 400, 640, 96);
    t.show_text(MARKED);
    paint_on(&canvas, &mut t);
    assert!(t.card_cache.is_some());
    assert!(t.ensure_rt().is_some());
    assert!(t.card_cache.is_none());
}

/// 12 KB with 4000 separate hidden characters.
fn hostile() -> String {
    "a\u{ad}".repeat(4000)
}

#[test]
fn marks_are_limited_and_the_risk_stays() {
    let mut t = TestApp::new(400.0, 640.0, 96, Lang::Zh, true);
    let canvas = Canvas::new(&t.d2d, 400, 640, 96);
    t.show_text(&hostile());
    assert_eq!(t.current.as_ref().unwrap().highlights.len(), 4000);
    paint_on(&canvas, &mut t);
    let cache = t.card_cache.as_ref().unwrap();
    // a mark that continues on the next line has two boxes
    assert!((MAX_MARKS..=2 * MAX_MARKS).contains(&cache.marks.len()), "{}", cache.marks.len());
    assert!(cache.findings.is_some(), "the findings box is missing");
    assert_eq!(t.status_line().icon, Some((IC_WARN, status::Tone::Danger)));
}

/// Padding with hidden characters must not take the marks of a look-alike domain behind it.
#[test]
fn characters_that_look_harmless_are_marked_first() {
    for lang in [Lang::Zh, Lang::En] {
        let mut t = TestApp::new(400.0, 640.0, 96, lang, true);
        let canvas = Canvas::new(&t.d2d, 400, 640, 96);
        t.show_text(&format!("{} https://\u{430}pple.com/", "a\u{ad}".repeat(MAX_MARKS)));
        paint_on(&canvas, &mut t);
        let a = t.current.clone().unwrap();
        let (marked, left_out) = select_marks(&a.display, &a.highlights);
        assert_eq!((marked.len(), left_out), (MAX_MARKS, a.highlights.len() - MAX_MARKS));
        assert!(left_out > 0);
        assert!(marked.is_sorted() && marked.contains(a.highlights.last().unwrap()), "the domain is not marked");

        // the last box is the domain, on the last line of the content
        let cache = t.card_cache.as_ref().unwrap();
        let (_, height) = cache.content.as_ref().unwrap();
        assert!(cache.marks.last().unwrap().b > height - 20.0);
        let (with, _) = findings_text(&a.findings, left_out, lang);
        let (without, _) = findings_text(&a.findings, 0, lang);
        let notice = with.strip_prefix(&without).unwrap();
        assert!(notice.starts_with("\n…") && notice.contains(&left_out.to_string()), "{notice}");
        let plain = t.text_layout(&without, &t.fonts.small, cache.key.width - 16.0).unwrap().1;
        assert!(cache.findings.as_ref().unwrap().1 > plain, "the notice is not shown");
    }
}

#[test]
fn only_whole_markers_count_as_hidden_characters() {
    for (text, expected) in [
        ("⟦U+00AD⟧", true),
        ("⟦U+200B⟧⟦U+E0041⟧", true),
        ("⟦U+00AD⟧\u{430}", false),
        ("\u{430}⟦U+00AD⟧", false),
        ("⟦U+⟧", false),
        ("⟦U+00AD", false),
        ("⟦U+00\u{430}D⟧", false),
        ("⟦", false),
        ("", false),
    ] {
        assert_eq!(is_marker_text(&wide(text)), expected, "{text}");
    }
    // ranges outside the text do not panic
    let far: Vec<(u32, u32)> = (0..MAX_MARKS as u32 + 1).map(|i| (i * 2 + 5, u32::MAX)).collect();
    assert_eq!(select_marks("abc", &far).1, 1);
}

#[test]
fn the_list_of_findings_is_limited_and_says_so() {
    let finding = |i: usize| Finding { severity: if i < 3 { Severity::Danger } else { Severity::Warn }, text: format!("第{i}項") };
    for lang in [Lang::Zh, Lang::En] {
        let all: Vec<Finding> = (0..MAX_FINDINGS + 5).map(finding).collect();
        let (text, ranges) = findings_text(&all, 0, lang);
        assert_eq!((text.lines().count(), ranges.len()), (MAX_FINDINGS + 1, MAX_FINDINGS));
        assert!(text.starts_with("• 第0項\n• 第1項\n") && text.lines().last().unwrap().contains('5'), "{text}");
        // every range is its line
        let units = wide(&text);
        for (i, &(start, len, severity)) in ranges.iter().enumerate() {
            let line = String::from_utf16(&units[start as usize..(start + len) as usize]).unwrap();
            assert_eq!((line, severity), (format!("• {}\n", all[i].text), all[i].severity));
        }

        // up to the limit nothing is left out or added
        let (text, _) = findings_text(&all[..MAX_FINDINGS], 0, lang);
        assert!(text.ends_with(&format!("• {}", all[MAX_FINDINGS - 1].text)));
        assert_eq!(text.lines().count(), MAX_FINDINGS);
    }
}

/// Scrolling, hovering and the background repaint with the same layout.
#[test]
fn a_repaint_does_not_lay_out_again() {
    use windows::core::Interface;
    let mut t = TestApp::new(400.0, 640.0, 96, Lang::Zh, true);
    let canvas = Canvas::new(&t.d2d, 400, 640, 96);
    t.show_text(&hostile());
    let layouts = |t: &mut TestApp| {
        t.paint_to(&canvas.rt).unwrap();
        let c = t.card_cache.as_ref().unwrap();
        // kept alive by the caller: a freed address could be used again
        (c.findings.clone().unwrap().0, c.content.clone().unwrap().0)
    };
    let first = layouts(&mut t);
    let changes: [fn(&mut TestApp); 4] = [|t| t.scroll = 700.0, |t| t.hover = Hit::Copy, |t| t.bg_bitmap = None, |t| t.set_notice(Notice::Saved)];
    for change in changes {
        change(&mut t);
        let again = layouts(&mut t);
        assert_eq!((again.0.as_raw(), again.1.as_raw()), (first.0.as_raw(), first.1.as_raw()));
    }
}

/// Prints how long the hostile content takes; the target is 50 ms for a repaint in a release build.
/// Other programs distort it, so it decides nothing: `cargo test --release -- --ignored --nocapture repaint_time`.
#[test]
#[ignore]
fn repaint_time() {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};
    // processor time of this thread in milliseconds, in steps of about 16
    let cpu = || {
        let mut t = [FILETIME::default(); 4];
        let [created, ended, kernel, user] = &mut t;
        // SAFETY: the structures outlive the call.
        unsafe { GetThreadTimes(GetCurrentThread(), created, ended, kernel, user) }.unwrap();
        (t[2].dwLowDateTime as u64 + t[3].dwLowDateTime as u64) as f64 / 10_000.0
    };
    let mut t = TestApp::new(400.0, 640.0, 96, Lang::Zh, true);
    let canvas = Canvas::new(&t.d2d, 400, 640, 96);
    t.show_text(&hostile());
    let paint = |t: &mut TestApp| {
        let start = std::time::Instant::now();
        t.paint_to(&canvas.rt).unwrap();
        start.elapsed()
    };
    let first = paint(&mut t);
    let before = cpu();
    let mut times: Vec<_> = (0..50)
        .map(|i| {
            t.scroll = i as f32 * 100.0;
            paint(&mut t)
        })
        .collect();
    let cpu = (cpu() - before) / times.len() as f64;
    times.sort();
    println!("first {first:?}; repaint min {:?}, median {:?}, max {:?}, processor time {cpu:.1} ms", times[0], times[25], times[49]);
}
