//! Win32 + Direct2D front-end.
//!
//! The window is a borderless popup whose *window region* has a rectangular
//! hole in the middle: the hole is genuinely see-through and click-through.
//! The DWM acrylic backdrop ignores window regions (it frosted the hole), so
//! the frosted look is produced here instead: the scanner thread captures
//! the screen behind the window (we are excluded from capture), blurs a
//! downscaled copy, and it is drawn — clipped by the region — with Direct2D.

mod capture;
mod clipboard;
mod hardening;
mod ocr;
mod save;
mod sys;
mod theme;

use capture::{WM_APP_BG, WM_APP_OCR, WM_APP_RESULT};
use clipboard::Pasted;
use ocr::OcrError;
use qr_reader_rs::b64::{self, Outcome};
use qr_reader_rs::analysis::{analyze, Analysis, Severity};
use qr_reader_rs::i18n::Lang;
use qr_reader_rs::tr;
use windows::Win32::Globalization::GetUserDefaultUILanguage;
use std::sync::{Arc, Mutex};
use theme::{palette, Palette, Rgba};
use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{D2DERR_RECREATE_TARGET, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_RECT_F, D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    ID2D1Bitmap, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1RenderTarget, ID2D1SolidColorBrush,
    D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, D2D1_BITMAP_PROPERTIES,
    D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_DRAW_TEXT_OPTIONS_NONE,
    D2D1_FEATURE_LEVEL_DEFAULT, D2D1_HWND_RENDER_TARGET_PROPERTIES,
    D2D1_PRESENT_OPTIONS_NONE, D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_DEFAULT,
    D2D1_RENDER_TARGET_USAGE_NONE, D2D1_ROUNDED_RECT, D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE,
};
use windows::Win32::Graphics::DirectWrite::{
    IDWriteFactory, IDWriteTextFormat, IDWriteTextLayout,
    DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_WEIGHT, DWRITE_FONT_WEIGHT_NORMAL,
    DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_HIT_TEST_METRICS, DWRITE_MEASURING_MODE_NATURAL,
    DWRITE_PARAGRAPH_ALIGNMENT, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
    DWRITE_TEXT_ALIGNMENT, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING,
    DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_TEXT_RANGE, DWRITE_WORD_WRAPPING_EMERGENCY_BREAK,
    DWRITE_WORD_WRAPPING_NO_WRAP, DWRITE_WORD_WRAPPING_WRAP,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Gdi::{
    BeginPaint, ClientToScreen, CombineRgn, CreateRectRgn, CreateRoundRectRgn, DeleteObject, EndPaint,
    GetMonitorInfoW, InvalidateRect, MonitorFromPoint, ScreenToClient, SetWindowRgn,
    HGDIOBJ, MONITORINFO, MONITOR_DEFAULTTOPRIMARY, PAINTSTRUCT, RGN_DIFF,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::WM_MOUSELEAVE;
use windows::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_C, VK_CONTROL, VK_DELETE, VK_SHIFT,
    VK_ESCAPE, VK_F1,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows_numerics::Vector2;

// ---- layout constants (DIPs) ----
const TITLE_H: f32 = 40.0;
const MARGIN: f32 = 12.0;
const PANEL_H: f32 = 250.0;
const DEFAULT_W: f32 = 400.0;
const DEFAULT_H: f32 = 640.0;
const MIN_W: f32 = 220.0;
const MIN_H: f32 = 440.0;
const RADIUS: f32 = 8.0;

const CLEAR_SECONDS: u32 = 30;

/// Seconds left for a secret base64 candidate set: the first candidate starts a fresh
/// countdown; switching keeps the running one, so switching never keeps a secret longer.
fn secret_countdown(first: bool, left: Option<u32>) -> Option<u32> {
    if first { Some(CLEAR_SECONDS) } else { left.or(Some(CLEAR_SECONDS)) }
}

/// Index of the candidate after `index` out of `len`, wrapping around.
fn next_index(index: usize, len: usize) -> usize {
    if len == 0 { 0 } else { (index + 1) % len }
}

/// A save may start only when no save dialog is open and there is data to save.
fn may_begin_save(saving: bool, has_data: bool) -> bool {
    !saving && has_data
}
const TIMER_COUNTDOWN: usize = 1;

// ---- Segoe Fluent Icons / Segoe MDL2 Assets glyphs ----
const IC_QR: &str = "\u{ED14}";
const IC_HELP: &str = "\u{E897}";
const IC_PIN: &str = "\u{E718}";
const IC_PINNED: &str = "\u{E840}";
const IC_MIN: &str = "\u{E921}";
const IC_CLOSE: &str = "\u{E8BB}";
const IC_COPY: &str = "\u{E8C8}";
const IC_CHECK: &str = "\u{E73E}";
const IC_WARN: &str = "\u{E7BA}";
const IC_OK: &str = "\u{E930}";
const IC_KEY: &str = "\u{E8D7}";
const IC_CLEAR: &str = "\u{E74D}";
const IC_OCR: &str = "\u{E8FE}";
const IC_PASTE: &str = "\u{E77F}";
const IC_SAVE: &str = "\u{E74E}";
const IC_NEXT: &str = "\u{E76C}";

/// Posted by the save button; handled in `wndproc` outside any borrow of the App, because
/// the save dialog runs a modal message loop that re-enters the window procedure.
const WM_APP_SAVE: u32 = WM_APP + 10;

const HELP_LINES_ZH: &[&str] = &[
    "• 拖曳視窗，讓 QR Code 落在中間的透明框內，會自動辨識。",
    "• 複製圖示（Ctrl+C）複製全部；鑰匙圖示（Ctrl+Shift+C）只複製 secret= 到 & 之間的密鑰；垃圾桶（Delete）清除結果。",
    "• 剪貼簿 30 秒後自動清除（你若複製了別的內容則不會動它），不進入 Win+V 歷程與雲端剪貼簿。密鑰類內容顯示 30 秒後也會自動清除。",
    "• 網址含仿冒字元（例如西里爾字母 а 冒充英文 a）、@ 偽裝、危險協定、隱藏字元等，會以紅框標示並說明。",
    "• 掃描器圖示（OCR）辨識透明框內的 base64 文字並解碼；容易認錯的字元（如 0/O、1/l）會自動替換嘗試，有多種可能時用 › 切換。",
    "• 貼上圖示讀取剪貼簿文字一次，當作 base64 解碼。不是文字的結果不顯示，可用磁片圖示另存檔案（內容未經驗證）。",
    "• 完全離線：不連網、不開啟連結、不執行任何內容。",
    "• 說明開啟時掃描暫停，按 Esc、F1 或 ? 關閉後繼續。",
];

const HELP_LINES_EN: &[&str] = &[
    "• Move the window so the QR code shows through the transparent area in the middle; it is read automatically.",
    "• Copy icon (Ctrl+C) copies everything; key icon (Ctrl+Shift+C) copies only the secret between secret= and &; trash icon (Delete) clears the result.",
    "• The clipboard is wiped after 30 s (unless you copied something else meanwhile) and stays out of Win+V history and the cloud clipboard. Secrets also disappear from the screen after 30 s.",
    "• URLs with look-alike characters (e.g. Cyrillic а posing as Latin a), @ tricks, dangerous schemes or hidden characters get a red frame and an explanation.",
    "• Scanner icon (OCR) reads base64 text in the transparent area and decodes it; easily confused characters (e.g. 0/O, 1/l) are swapped automatically, and › switches between several readings.",
    "• Paste icon reads the clipboard text once and decodes it as base64. Results that are not text are not shown; the disk icon saves them to a file (content unverified).",
    "• Fully offline: no network access, nothing is opened or executed.",
    "• Scanning pauses while help is open; press Esc, F1 or ? to close it.",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hit {
    None,
    Help,
    Pin,
    Min,
    Close,
    Copy,
    CopySecret,
    Clear,
    Ocr,
    Paste,
    NextCandidate,
    Save,
    Card,
    CardScroll,
    HelpPanel,
    HelpScroll,
}

/// Geometry of a drawn scrollbar (DIPs), remembered for hit-testing/dragging.
#[derive(Clone, Copy)]
struct Scrollbar {
    /// Hit area (wider than what is drawn).
    track: R,
    thumb: R,
    /// Maximum scroll offset.
    max: f32,
}

impl Scrollbar {
    /// Scroll offset per DIP of thumb movement.
    fn ratio(&self) -> f32 {
        let free = (self.track.h() - self.thumb.h()).max(1.0);
        self.max / free
    }
}

/// An in-progress scrollbar drag.
#[derive(Clone, Copy)]
struct Drag {
    help: bool,
    y0: f32,
    scroll0: f32,
}

#[derive(Clone, Copy, Default, Debug)]
struct R {
    l: f32,
    t: f32,
    r: f32,
    b: f32,
}

impl R {
    const fn new(l: f32, t: f32, r: f32, b: f32) -> Self {
        R { l, t, r, b }
    }
    fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.l && x < self.r && y >= self.t && y < self.b
    }
    fn w(&self) -> f32 {
        self.r - self.l
    }
    fn h(&self) -> f32 {
        self.b - self.t
    }
    fn inset(&self, dx: f32, dy: f32) -> R {
        R::new(self.l + dx, self.t + dy, self.r - dx, self.b - dy)
    }
    fn d2d(&self) -> D2D_RECT_F {
        D2D_RECT_F { left: self.l, top: self.t, right: self.r, bottom: self.b }
    }
}

struct Layout {
    w: f32,
    h: f32,
    hole: R,
    ocr: R,
    paste: R,
    help: R,
    pin: R,
    min: R,
    close: R,
    status: R,
    copy: R,
    card: R,
    help_panel: R,
}

fn layout(w: f32, h: f32) -> Layout {
    // narrower caption buttons when the window is narrow
    let (bw, sw) = if w < 300.0 { (36.0, 30.0) } else { (46.0, 40.0) };
    let close = R::new(w - bw, 0.0, w, TITLE_H);
    let min = R::new(close.l - bw, 0.0, close.l, TITLE_H);
    let pin = R::new(min.l - sw, 0.0, min.l, TITLE_H);
    let help = R::new(pin.l - sw, 0.0, pin.l, TITLE_H);
    let paste = R::new(help.l - sw, 0.0, help.l, TITLE_H);
    let ocr = R::new(paste.l - sw, 0.0, paste.l, TITLE_H);
    let hole = R::new(MARGIN, TITLE_H, w - MARGIN, (h - PANEL_H).max(TITLE_H + 40.0));
    let status = R::new(MARGIN, hole.b + 10.0, w - MARGIN, hole.b + 42.0);
    let copy = R::new(status.r - 40.0, status.t, status.r, status.b);
    let card = R::new(MARGIN, status.b + 8.0, w - MARGIN, h - MARGIN);
    // while help is open the hole is closed and the panel uses the whole window
    let help_panel = R::new(MARGIN, TITLE_H + 4.0, w - MARGIN, h - MARGIN);
    Layout { w, h, hole, ocr, paste, help, pin, min, close, status, copy, card, help_panel }
}

/// The app icon (10..36) is drawn only when it does not collide with the title buttons.
fn show_app_icon(l: &Layout) -> bool {
    l.ocr.l >= 40.0
}

/// Status-row buttons right of the label, present only when usable. `extra` is the
/// next-candidate or save button of a base64 result.
#[derive(Clone, Copy, Default)]
struct StatusButtons {
    secret: Option<R>,
    clear: Option<R>,
    extra: Option<R>,
}

impl StatusButtons {
    /// Left edge of the leftmost button (or of the copy button).
    fn left(&self, l: &Layout) -> f32 {
        self.extra.or(self.clear).or(self.secret).map(|r| r.l).unwrap_or(l.copy.l)
    }
}

fn status_buttons(l: &Layout, has_result: bool, has_secret: bool, has_extra: bool) -> StatusButtons {
    if !has_result {
        return StatusButtons::default();
    }
    let step = 38.0;
    let mut x = l.copy.l;
    let mut next = || {
        x -= step;
        R::new(x, l.copy.t, x + step - 2.0, l.copy.b)
    };
    let secret = has_secret.then(&mut next);
    let clear = Some(next());
    let extra = has_extra.then(&mut next);
    StatusButtons { secret, clear, extra }
}

/// Text candidates of a decoded base64 input.
struct B64View {
    texts: Vec<String>,
    index: usize,
    complete: bool,
    /// Some candidate is a secret: one countdown covers all of them.
    secret: bool,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn color(c: Rgba) -> D2D1_COLOR_F {
    D2D1_COLOR_F { r: c.0, g: c.1, b: c.2, a: c.3 }
}

fn v2(x: f32, y: f32) -> Vector2 {
    Vector2 { X: x, Y: y }
}

fn lo(v: isize) -> i32 {
    (v & 0xFFFF) as u16 as i16 as i32
}

fn hi(v: isize) -> i32 {
    ((v >> 16) & 0xFFFF) as u16 as i16 as i32
}

struct Fonts {
    title: IDWriteTextFormat,
    body: IDWriteTextFormat,
    body_bold: IDWriteTextFormat,
    small: IDWriteTextFormat,
    mono: IDWriteTextFormat,
    icon: IDWriteTextFormat,
    icon_small: IDWriteTextFormat,
}

fn has_family(dw: &IDWriteFactory, name: &str) -> bool {
    unsafe {
        let mut coll = None;
        if dw.GetSystemFontCollection(&mut coll, false).is_err() {
            return false;
        }
        let Some(c) = coll else { return false };
        let mut idx = 0u32;
        let mut exists = windows::core::BOOL(0);
        c.FindFamilyName(&HSTRING::from(name), &mut idx, &mut exists).is_ok() && exists.as_bool()
    }
}

fn pick(dw: &IDWriteFactory, names: &[&str]) -> HSTRING {
    for n in names {
        if has_family(dw, n) {
            return HSTRING::from(*n);
        }
    }
    HSTRING::from(*names.last().unwrap())
}

fn make_fonts(dw: &IDWriteFactory) -> windows::core::Result<Fonts> {
    let ui = pick(dw, &["Segoe UI Variable Text", "Segoe UI"]);
    let mono = pick(dw, &["Cascadia Mono", "Consolas"]);
    let icons = pick(dw, &["Segoe Fluent Icons", "Segoe MDL2 Assets"]);
    let mk = |family: &HSTRING, size: f32, weight: DWRITE_FONT_WEIGHT| unsafe {
        dw.CreateTextFormat(
            family,
            None,
            weight,
            DWRITE_FONT_STYLE_NORMAL,
            DWRITE_FONT_STRETCH_NORMAL,
            size,
            w!("zh-TW"),
        )
    };
    Ok(Fonts {
        title: mk(&ui, 12.0, DWRITE_FONT_WEIGHT_NORMAL)?,
        body: mk(&ui, 14.0, DWRITE_FONT_WEIGHT_NORMAL)?,
        body_bold: mk(&ui, 14.0, DWRITE_FONT_WEIGHT_SEMI_BOLD)?,
        small: mk(&ui, 12.0, DWRITE_FONT_WEIGHT_NORMAL)?,
        mono: mk(&mono, 13.0, DWRITE_FONT_WEIGHT_NORMAL)?,
        icon: mk(&icons, 14.0, DWRITE_FONT_WEIGHT_NORMAL)?,
        icon_small: mk(&icons, 10.0, DWRITE_FONT_WEIGHT_NORMAL)?,
    })
}

/// Thin drawing helper around a render target.
struct G<'a> {
    rt: &'a ID2D1RenderTarget,
}

impl G<'_> {
    fn brush(&self, c: Rgba) -> Option<ID2D1SolidColorBrush> {
        unsafe { self.rt.CreateSolidColorBrush(&color(c), None).ok() }
    }
    fn fill_rr(&self, r: R, rad: f32, c: Rgba) {
        if let Some(b) = self.brush(c) {
            let rr = D2D1_ROUNDED_RECT { rect: r.d2d(), radiusX: rad, radiusY: rad };
            unsafe { self.rt.FillRoundedRectangle(&rr, &b) };
        }
    }
    fn stroke_rr(&self, r: R, rad: f32, c: Rgba, width: f32) {
        if let Some(b) = self.brush(c) {
            let rr = D2D1_ROUNDED_RECT { rect: r.d2d(), radiusX: rad, radiusY: rad };
            unsafe { self.rt.DrawRoundedRectangle(&rr, &b, width, None) };
        }
    }
    fn line(&self, x1: f32, y1: f32, x2: f32, y2: f32, c: Rgba, width: f32) {
        if let Some(b) = self.brush(c) {
            unsafe { self.rt.DrawLine(v2(x1, y1), v2(x2, y2), &b, width, None) };
        }
    }
    fn text(
        &self,
        s: &str,
        f: &IDWriteTextFormat,
        r: R,
        c: Rgba,
        h: DWRITE_TEXT_ALIGNMENT,
        v: DWRITE_PARAGRAPH_ALIGNMENT,
    ) {
        let Some(b) = self.brush(c) else { return };
        unsafe {
            let _ = f.SetTextAlignment(h);
            let _ = f.SetParagraphAlignment(v);
            let _ = f.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            self.rt.DrawText(
                &wide(s),
                f,
                &r.d2d(),
                &b,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }
    }
    fn icon(&self, glyph: &str, f: &IDWriteTextFormat, r: R, c: Rgba) {
        self.text(glyph, f, r, c, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    }
}

#[derive(Clone, Copy)]
enum St {
    H1,
    H2,
    Dim,
}

/// Help text with styled ranges (UTF-16 offsets for DirectWrite).
struct Doc {
    text: String,
    pos: u32,
    spans: Vec<(u32, u32, St)>,
}

impl Doc {
    fn push(&mut self, t: &str, st: Option<St>) {
        let len = t.encode_utf16().count() as u32;
        if let Some(st) = st {
            self.spans.push((self.pos, len, st));
        }
        self.text.push_str(t);
        self.pos += len;
    }
}

/// Copyright line of this program (GPL-3.0-or-later, full text in LICENSE).
const COPYRIGHT: &str = "Copyright (C) 2026 ppundsh";
const GPL_URL: &str = "https://www.gnu.org/licenses/gpl-3.0.html";
/// Notices of every component linked into the exe (generated by the build script).
const THIRD_PARTY_TEXT: &str = include_str!("../../THIRD-PARTY-LICENSES.txt");

/// Usage notes + project license + full component list (SBOM).
fn help_doc(lang: Lang) -> Doc {
    use qr_reader_rs::sbom::{components, Kind, SYSTEM};
    let mut d = Doc { text: String::new(), pos: 0, spans: Vec::new() };
    d.push(lang.pick("使用說明\n", "How to use\n"), Some(St::H1));
    for line in tr!(lang, HELP_LINES_ZH, HELP_LINES_EN) {
        d.push(line, None);
        d.push("\n", None);
    }
    // GPL-3.0 "Appropriate Legal Notices": copyright, no warranty, may convey, where the license is.
    d.push(lang.pick("\n授權\n", "\nLicense\n"), Some(St::H1));
    d.push(&format!("QR Reader RS {COPYRIGHT}\n"), None);
    d.push(
        &tr!(
            lang,
            format!(
                "本程式為自由軟體：你可以依自由軟體基金會發布的 GNU 通用公共授權條款第 3 版，或（由你選擇）任何更新的版本（GPL-3.0-or-later）再散布或修改本程式。\n\
                 本程式不提供任何擔保，亦不保證適售性或特定用途之適用性。\n\
                 授權全文：{GPL_URL}（亦隨附於每個發布版本的 LICENSE 檔）\n原始碼：{}\n",
                env!("CARGO_PKG_REPOSITORY")
            ),
            format!(
                "This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version (GPL-3.0-or-later).\n\
                 This program comes with ABSOLUTELY NO WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n\
                 Full license: {GPL_URL} (also shipped as LICENSE with every release)\nSource: {}\n",
                env!("CARGO_PKG_REPOSITORY")
            )
        ),
        Some(St::Dim),
    );
    d.push(lang.pick("\n\n元件清單（SBOM）\n", "\n\nComponents (SBOM)\n"), Some(St::H1));
    let comps = components();
    for (kind, title) in [
        (Kind::Runtime, lang.pick("執行檔內含的元件", "Linked into the executable")),
        (Kind::Build, lang.pick("僅編譯期使用（不在執行檔內）", "Build time only (not in the executable)")),
    ] {
        let list: Vec<_> = comps.iter().filter(|c| c.kind == kind).collect();
        d.push(&tr!(lang, format!("{title}（{}）\n", list.len()), format!("{title} ({})\n", list.len())), Some(St::H2));
        for c in list {
            d.push(&format!("{} {}", c.name, c.version), None);
            d.push(&format!("  {}\n", c.license), Some(St::Dim));
        }
        d.push("\n", None);
    }
    d.push(lang.pick("Windows 系統元件（隨作業系統提供）\n", "Windows components (part of the OS)\n"), Some(St::H2));
    for (name, zh, en) in SYSTEM {
        let why = lang.pick(zh, en);
        d.push(name, None);
        d.push(&format!("  {why}\n"), Some(St::Dim));
    }
    d.push(lang.pick("\n工具鏈\n", "\nToolchain\n"), Some(St::H2));
    d.push(concat!(env!("QR_RUSTC_VERSION"), "\n"), None);
    d.push(&format!("{} {}\n", lang.pick("目標", "Target"), env!("QR_TARGET")), Some(St::Dim));
    d.push(
        lang.pick(
            "\n機器可讀的完整 SBOM（CycloneDX 1.5）：原始碼根目錄的 sbom.cdx.json",
            "\nMachine-readable SBOM (CycloneDX 1.5): sbom.cdx.json in the source root",
        ),
        Some(St::Dim),
    );
    d.push(lang.pick("\n\n第三方授權全文\n", "\n\nThird-party license texts\n"), Some(St::H1));
    d.push(&THIRD_PARTY_TEXT.replace("\r\n", "\n"), Some(St::Dim));
    d
}

/// Laid-out help text; drawing effects reference brushes of the current render target.
struct HelpCache {
    width: f32,
    dark: bool,
    layout: IDWriteTextLayout,
    height: f32,
}

struct App {
    hwnd: HWND,
    d2d: ID2D1Factory,
    dw: IDWriteFactory,
    rt: Option<ID2D1HwndRenderTarget>,
    fonts: Fonts,
    dpi: u32,
    /// UI language, from the Windows display language.
    lang: Lang,
    dark: bool,
    /// Frosted background available (window excluded from capture).
    bg_enabled: bool,
    bg_frame: Option<capture::Background>,
    bg_bitmap: Option<ID2D1Bitmap>,
    hover: Hit,
    pressed: Hit,
    tracking: bool,
    current: Option<Analysis>,
    extra: usize,
    scroll: f32,
    content_h: f32,
    help_scroll: f32,
    help: bool,
    help_sb: Option<Scrollbar>,
    help_cache: Option<HelpCache>,
    card_sb: Option<Scrollbar>,
    drag: Option<Drag>,
    topmost: bool,
    /// (clipboard sequence number, seconds left)
    clip: Option<(u32, u32)>,
    /// Seconds until a secret result is wiped from the screen.
    secret_left: Option<u32>,
    shared: capture::Shared,
    worker: Option<std::thread::JoinHandle<()>>,
    /// Decoded base64 text candidates; `current` shows the selected one.
    b64: Option<B64View>,
    /// Decoded base64 that is not text (shown only as a size, saved on request).
    binary: Option<Vec<u8>>,
    /// One-line message in the status row (OCR / paste / save outcome).
    notice: Option<String>,
    ocr_busy: bool,
    /// The save dialog is open (its modal loop re-enters `wndproc`).
    saving: bool,
}

impl App {
    fn new(hwnd: HWND, bg_enabled: bool) -> windows::core::Result<Self> {
        let d2d: ID2D1Factory = sys::d2d1_create_factory()?;
        let dw: IDWriteFactory = sys::dwrite_create_factory()?;
        let fonts = make_fonts(&dw)?;
        let dark = theme::system_is_dark();
        let shared: capture::Shared =
            Arc::new(Mutex::new(capture::State { background: bg_enabled, ..Default::default() }));
        let worker = Some(capture::spawn(hwnd, shared.clone()));
        Ok(App {
            hwnd,
            d2d,
            dw,
            rt: None,
            fonts,
            dpi: unsafe { GetDpiForWindow(hwnd) }.max(96),
            lang: Lang::from_langid(unsafe { GetUserDefaultUILanguage() }),
            dark,
            bg_enabled,
            bg_frame: None,
            bg_bitmap: None,
            hover: Hit::None,
            pressed: Hit::None,
            tracking: false,
            current: None,
            extra: 0,
            scroll: 0.0,
            content_h: 0.0,
            help_scroll: 0.0,
            help: false,
            help_sb: None,
            help_cache: None,
            card_sb: None,
            drag: None,
            topmost: true,
            clip: None,
            secret_left: None,
            shared,
            worker,
            b64: None,
            binary: None,
            notice: None,
            ocr_busy: false,
            saving: false,
        })
    }

    fn scale(&self) -> f32 {
        self.dpi as f32 / 96.0
    }

    fn client_px(&self) -> (i32, i32) {
        let mut rc = RECT::default();
        unsafe {
            let _ = GetClientRect(self.hwnd, &mut rc);
        }
        (rc.right - rc.left, rc.bottom - rc.top)
    }

    fn layout(&self) -> Layout {
        let (w, h) = self.client_px();
        let s = self.scale();
        layout(w as f32 / s, h as f32 / s)
    }

    fn invalidate(&self) {
        unsafe {
            let _ = InvalidateRect(Some(self.hwnd), None, false);
        }
    }

    fn hole_px(&self) -> RECT {
        let l = self.layout();
        let s = self.scale();
        RECT {
            left: (l.hole.l * s).round() as i32,
            top: (l.hole.t * s).round() as i32,
            right: (l.hole.r * s).round() as i32,
            bottom: (l.hole.b * s).round() as i32,
        }
    }

    /// Cut the see-through hole out of the window region.
    fn update_region(&self) {
        let (w, h) = self.client_px();
        if w <= 0 || h <= 0 {
            return;
        }
        let hole = self.hole_px();
        let d = (RADIUS * self.scale() * 2.0).round() as i32;
        unsafe {
            let outer = CreateRoundRectRgn(0, 0, w + 1, h + 1, d, d);
            let inner = if self.help {
                CreateRectRgn(0, 0, 0, 0) // no hole while the help panel covers it
            } else {
                CreateRectRgn(hole.left, hole.top, hole.right, hole.bottom)
            };
            let dest = CreateRectRgn(0, 0, 0, 0);
            CombineRgn(Some(dest), Some(outer), Some(inner), RGN_DIFF);
            let _ = DeleteObject(HGDIOBJ(outer.0));
            let _ = DeleteObject(HGDIOBJ(inner.0));
            if SetWindowRgn(self.hwnd, Some(dest), true) == 0 {
                let _ = DeleteObject(HGDIOBJ(dest.0));
            }
        }
    }

    /// Tell the scanner where the window and the hole are on screen.
    fn update_scan(&self) {
        let hole = self.hole_px();
        let (w, h) = self.client_px();
        let mut origin = POINT { x: 0, y: 0 };
        let active = unsafe {
            let _ = ClientToScreen(self.hwnd, &mut origin);
            !IsIconic(self.hwnd).as_bool() && w > 0 && h > 0 && !self.help
        };
        let mut s = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        s.window = RECT { left: origin.x, top: origin.y, right: origin.x + w, bottom: origin.y + h };
        s.hole = hole;
        s.active = active;
    }

    fn hit(&self, x: f32, y: f32) -> Hit {
        let l = self.layout();
        for (h, r) in [
            (Hit::Ocr, l.ocr),
            (Hit::Paste, l.paste),
            (Hit::Help, l.help),
            (Hit::Pin, l.pin),
            (Hit::Min, l.min),
            (Hit::Close, l.close),
        ] {
            if r.contains(x, y) {
                return h;
            }
        }
        if self.help {
            if self.help_sb.is_some_and(|sb| sb.track.contains(x, y)) {
                return Hit::HelpScroll;
            }
            return if l.help_panel.contains(x, y) { Hit::HelpPanel } else { Hit::None };
        }
        if l.copy.contains(x, y) {
            return Hit::Copy;
        }
        let b = self.status_buttons(&l);
        if b.secret.is_some_and(|r| r.contains(x, y)) {
            return Hit::CopySecret;
        }
        if b.clear.is_some_and(|r| r.contains(x, y)) {
            return Hit::Clear;
        }
        if b.extra.is_some_and(|r| r.contains(x, y)) {
            return if self.binary.is_some() { Hit::Save } else { Hit::NextCandidate };
        }
        if self.current.is_some() && self.card_sb.is_some_and(|sb| sb.track.contains(x, y)) {
            return Hit::CardScroll;
        }
        if l.card.contains(x, y) && self.current.is_some() {
            return Hit::Card;
        }
        Hit::None
    }

    fn status_buttons(&self, l: &Layout) -> StatusButtons {
        let has_secret = self.current.as_ref().is_some_and(|a| a.secret.is_some());
        let has_extra = self.binary.is_some() || self.b64.as_ref().is_some_and(|v| v.texts.len() > 1);
        status_buttons(l, self.has_result(), has_secret, has_extra)
    }

    fn has_result(&self) -> bool {
        self.current.is_some() || self.binary.is_some()
    }

    fn nc_hit_test(&self, lp: LPARAM) -> LRESULT {
        let mut pt = POINT { x: lo(lp.0), y: hi(lp.0) };
        unsafe {
            let _ = ScreenToClient(self.hwnd, &mut pt);
        }
        let (w, h) = self.client_px();
        let s = self.scale();
        let hit = self.hit(pt.x as f32 / s, pt.y as f32 / s);
        if matches!(hit, Hit::Ocr | Hit::Paste | Hit::Help | Hit::Pin | Hit::Min | Hit::Close) && pt.y > 2 {
            return LRESULT(HTCLIENT as isize);
        }
        let b = (6.0 * s) as i32;
        let (left, right, top, bottom) = (pt.x < b, pt.x >= w - b, pt.y < b, pt.y >= h - b);
        let code = match (top, bottom, left, right) {
            (true, _, true, _) => HTTOPLEFT,
            (true, _, _, true) => HTTOPRIGHT,
            (_, true, true, _) => HTBOTTOMLEFT,
            (_, true, _, true) => HTBOTTOMRIGHT,
            (true, ..) => HTTOP,
            (_, true, ..) => HTBOTTOM,
            (_, _, true, _) => HTLEFT,
            (_, _, _, true) => HTRIGHT,
            _ if hit == Hit::None => HTCAPTION,
            _ => HTCLIENT,
        };
        LRESULT(code as isize)
    }

    fn dip(&self, lp: LPARAM) -> (f32, f32) {
        let s = self.scale();
        (lo(lp.0) as f32 / s, hi(lp.0) as f32 / s)
    }

    fn click(&mut self, h: Hit) {
        unsafe {
            match h {
                Hit::Close => {
                    // Never destroy synchronously here: WM_NCDESTROY frees `self`
                    // while this method is still running. Close via the queue.
                    let _ = PostMessageW(Some(self.hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
                }
                Hit::Min => {
                    let _ = ShowWindow(self.hwnd, SW_MINIMIZE);
                }
                Hit::Pin => {
                    self.topmost = !self.topmost;
                    let after = if self.topmost { HWND_TOPMOST } else { HWND_NOTOPMOST };
                    let _ = SetWindowPos(self.hwnd, Some(after), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                }
                Hit::Help => self.set_help(!self.help),
                Hit::Copy => self.copy(false),
                Hit::CopySecret => self.copy(true),
                Hit::Clear => self.clear_result(),
                Hit::Ocr => self.start_ocr(),
                Hit::Paste => self.paste(),
                Hit::NextCandidate => self.next_candidate(),
                Hit::Save => {
                    let _ = PostMessageW(Some(self.hwnd), WM_APP_SAVE, WPARAM(0), LPARAM(0));
                }
                _ => {}
            }
        }
        self.invalidate();
    }

    fn set_help(&mut self, on: bool) {
        self.help = on;
        self.help_scroll = 0.0;
        self.update_region();
        self.update_scan();
        self.invalidate();
    }

    fn start_timer(&self) {
        unsafe {
            SetTimer(Some(self.hwnd), TIMER_COUNTDOWN, 1000, None);
        }
    }

    /// Copy everything, or only the `secret=` value.
    fn copy(&mut self, secret_only: bool) {
        let Some(a) = &self.current else { return };
        let text = if secret_only {
            match &a.secret {
                Some(s) => s.as_str(),
                None => return,
            }
        } else {
            a.copy_text.as_str()
        };
        let is_secret = a.is_secret;
        if let Ok(seq) = clipboard::set_text(self.hwnd, text) {
            self.clip = Some((seq, CLEAR_SECONDS));
            if is_secret {
                // keep screen and clipboard in step: both go away together
                self.secret_left = Some(CLEAR_SECONDS);
            }
            self.start_timer();
        }
        self.invalidate();
    }

    /// Remove the result from the screen and from memory; also wipe the
    /// clipboard if it still holds what we copied.
    fn clear_result(&mut self) {
        if let Some((seq, _)) = self.clip.take() {
            clipboard::clear_if_ours(self.hwnd, seq);
        }
        if let Some(mut a) = self.current.take() {
            a.scrub();
        }
        self.drop_b64();
        self.notice = None;
        self.secret_left = None;
        self.extra = 0;
        self.scroll = 0.0;
        self.content_h = 0.0;
        unsafe {
            let _ = KillTimer(Some(self.hwnd), TIMER_COUNTDOWN);
        }
        self.invalidate();
    }

    fn tick(&mut self) {
        if let Some((seq, left)) = self.clip {
            let still_ours = unsafe { windows::Win32::System::DataExchange::GetClipboardSequenceNumber() } == seq;
            if !still_ours {
                // user copied something else – leave it alone
                self.clip = None;
            } else if left <= 1 {
                clipboard::clear_if_ours(self.hwnd, seq);
                self.clip = None;
            } else {
                self.clip = Some((seq, left - 1));
            }
        }
        if let Some(left) = self.secret_left {
            if left <= 1 {
                self.clear_result();
            } else {
                self.secret_left = Some(left - 1);
            }
        }
        if self.clip.is_none() && self.secret_left.is_none() {
            unsafe {
                let _ = KillTimer(Some(self.hwnd), TIMER_COUNTDOWN);
            }
        }
        self.invalidate();
    }

    fn take_result(&mut self) {
        let found = self.shared.lock().unwrap_or_else(|e| e.into_inner()).result.take();
        if let Some(found) = found {
            if let Some(first) = found.first() {
                self.drop_b64();
                self.notice = None;
                let a = analyze(&first.text, first.invalid_utf8, self.lang);
                self.present(a);
                self.extra = found.len() - 1;
            }
            for mut d in found {
                qr_reader_rs::analysis::scrub(&mut d.text);
            }
        }
    }

    /// Show `a` as the current result (replacing and wiping the previous one).
    fn present(&mut self, a: Analysis) {
        if let Some(mut old) = self.current.take() {
            old.scrub();
        }
        self.secret_left = a.is_secret.then_some(CLEAR_SECONDS);
        if a.is_secret {
            self.start_timer();
        }
        self.current = Some(a);
        self.extra = 0;
        self.scroll = 0.0;
        self.invalidate();
    }

    /// Wipe decoded base64 candidates and binary data.
    fn drop_b64(&mut self) {
        if let Some(mut v) = self.b64.take() {
            for t in &mut v.texts {
                qr_reader_rs::wipe::string(t);
            }
        }
        if let Some(mut b) = self.binary.take() {
            qr_reader_rs::wipe::bytes(&mut b);
        }
    }

    fn set_notice(&mut self, zh: &str, en: &str) {
        self.notice = Some(self.lang.pick(zh, en).to_string());
        self.invalidate();
    }

    /// Ask the scanner thread for one OCR pass over the hole.
    fn start_ocr(&mut self) {
        if self.help {
            self.set_help(false);
        }
        if self.ocr_busy {
            return;
        }
        self.clear_result();
        self.ocr_busy = true;
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).ocr_request = true;
        self.invalidate();
    }

    fn take_ocr(&mut self) {
        let Some(r) = self.shared.lock().unwrap_or_else(|e| e.into_inner()).ocr_result.take() else { return };
        self.ocr_busy = false;
        match r {
            Ok(o) => self.show_outcome(o),
            Err(OcrError::NoEngine) => self.set_notice_alone(
                "沒有可用的 OCR 語言套件（Windows 設定 › 語言 › 新增英文並安裝「光學字元辨識」）",
                "No OCR language pack (Windows Settings › Language › add English with optical character recognition)",
            ),
            Err(OcrError::Failed) => self.set_notice_alone("OCR 失敗，請再試一次", "OCR failed, please try again"),
        }
    }

    /// Read the clipboard text once and decode it as base64.
    fn paste(&mut self) {
        if self.help {
            self.set_help(false);
        }
        // a running OCR request would replace whatever is pasted now
        if self.ocr_busy {
            return;
        }
        // read before clearing: clearing wipes the clipboard if it still holds our copy
        match clipboard::read_text(self.hwnd, b64::MAX_INPUT) {
            Ok(Pasted::Text(mut t)) => {
                // exact decoding only: clipboard text has no OCR misreads
                let o = b64::classify(&t, false);
                qr_reader_rs::wipe::string(&mut t);
                self.show_outcome(o);
            }
            Ok(Pasted::Empty) => self.set_notice_alone("剪貼簿沒有文字", "No text on the clipboard"),
            Ok(Pasted::TooLong) => self.set_notice_alone("剪貼簿文字太長（上限 16 KB）", "Clipboard text too long (16 KB max)"),
            Err(_) => self.set_notice_alone("無法讀取剪貼簿", "Cannot read the clipboard"),
        }
    }

    /// Clear the current result and show only `zh`/`en` in the status row.
    fn set_notice_alone(&mut self, zh: &str, en: &str) {
        self.clear_result();
        self.set_notice(zh, en);
    }

    /// Show a decoded base64 outcome in place of the current result.
    fn show_outcome(&mut self, o: Outcome) {
        self.clear_result();
        match o {
            Outcome::Texts { texts, complete } => {
                let secret = texts.iter().any(|t| {
                    let mut a = analyze(t, false, self.lang);
                    let s = a.is_secret;
                    a.scrub();
                    s
                });
                self.b64 = Some(B64View { texts, index: 0, complete, secret });
                self.show_candidate(true);
            }
            Outcome::Binary(b) => self.binary = Some(b),
            Outcome::Invalid { complete: true } => self.set_notice("不是有效的 base64", "Not valid base64"),
            Outcome::Invalid { complete: false } => {
                self.set_notice("找不到有效的 base64（已達嘗試上限）", "No valid base64 found (attempt limit reached)")
            }
            Outcome::TooLong => self.set_notice("文字太長（上限 16 KB）", "Text too long (16 KB max)"),
        }
        self.invalidate();
    }

    /// Show the selected candidate. A secret candidate set has one countdown, started by
    /// the first candidate and not restarted by switching.
    fn show_candidate(&mut self, first: bool) {
        let left = self.secret_left;
        let Some(v) = &self.b64 else { return };
        let secret = v.secret;
        let mut a = analyze(&v.texts[v.index], false, self.lang);
        a.kind = format!("Base64 · {}", a.kind);
        self.present(a);
        if secret {
            self.secret_left = secret_countdown(first, left);
            self.start_timer();
        }
    }

    fn next_candidate(&mut self) {
        if let Some(v) = &mut self.b64 {
            v.index = next_index(v.index, v.texts.len());
        }
        self.show_candidate(false);
    }

    /// Start a save: a copy of the binary data (wiped by the caller) and the dialog title.
    fn begin_save(&mut self) -> Option<(Vec<u8>, &'static str)> {
        if !may_begin_save(self.saving, self.binary.is_some()) {
            return None;
        }
        let data = self.binary.clone()?;
        self.saving = true;
        Some((data, self.lang.pick("另存解碼資料（內容未經驗證）", "Save decoded data (unverified)")))
    }

    fn end_save(&mut self, outcome: save::SaveOutcome) {
        self.saving = false;
        match outcome {
            save::SaveOutcome::Saved => self.set_notice("已儲存", "Saved"),
            save::SaveOutcome::Cancelled => {}
            save::SaveOutcome::DialogFailed => self.set_notice("無法開啟儲存對話框", "Cannot open the save dialog"),
            save::SaveOutcome::WriteFailed => self.set_notice("儲存失敗", "Saving failed"),
        }
    }

    fn take_background(&mut self) {
        let bg = self.shared.lock().unwrap_or_else(|e| e.into_inner()).bg.take();
        if bg.is_some() {
            self.bg_frame = bg;
            self.bg_bitmap = None;
            self.invalidate();
        }
    }

    /// Upload the latest blurred frame to a D2D bitmap (once per frame).
    fn background_bitmap(&mut self, rt: &ID2D1RenderTarget) -> Option<ID2D1Bitmap> {
        if !self.bg_enabled {
            return None;
        }
        if self.bg_bitmap.is_none() {
            let f = self.bg_frame.as_ref()?;
            let props = D2D1_BITMAP_PROPERTIES {
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: 96.0,
                dpiY: 96.0,
            };
            let size = D2D_SIZE_U { width: f.w, height: f.h };
            self.bg_bitmap =
                unsafe { rt.CreateBitmap(size, Some(f.px.as_ptr() as *const _), f.w * 4, &props) }.ok();
        }
        self.bg_bitmap.clone()
    }

    fn shutdown(&mut self) {
        if let Some((seq, _)) = self.clip.take() {
            clipboard::clear_if_ours(self.hwnd, seq);
        }
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).quit = true;
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
        // drop decoded content from memory as soon as possible
        if let Some(mut a) = self.current.take() {
            a.scrub();
        }
        self.drop_b64();
        if let Some(Ok(mut o)) = self.shared.lock().unwrap_or_else(|e| e.into_inner()).ocr_result.take() {
            o.wipe();
        }
    }

    fn ensure_rt(&mut self) -> Option<ID2D1HwndRenderTarget> {
        if self.rt.is_none() {
            let (w, h) = self.client_px();
            let props = D2D1_RENDER_TARGET_PROPERTIES {
                r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: 0.0,
                dpiY: 0.0,
                usage: D2D1_RENDER_TARGET_USAGE_NONE,
                minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
            };
            let hp = D2D1_HWND_RENDER_TARGET_PROPERTIES {
                hwnd: self.hwnd,
                pixelSize: D2D_SIZE_U { width: w.max(1) as u32, height: h.max(1) as u32 },
                presentOptions: D2D1_PRESENT_OPTIONS_NONE,
            };
            let rt = unsafe { self.d2d.CreateHwndRenderTarget(&props, &hp) }.ok()?;
            unsafe {
                rt.SetDpi(self.dpi as f32, self.dpi as f32);
                // ClearType needs an opaque background; we draw on a translucent one.
                rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
            }
            self.rt = Some(rt);
            self.help_cache = None; // its brushes belonged to the old render target
        }
        self.rt.clone()
    }

    fn text_layout(&self, s: &str, f: &IDWriteTextFormat, width: f32) -> Option<(IDWriteTextLayout, f32)> {
        unsafe {
            let _ = f.SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
            let _ = f.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
            let _ = f.SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
            let mut w = wide(s);
            let tl = self.dw.CreateTextLayout(&w, f, width.max(10.0), 100_000.0);
            qr_reader_rs::wipe::units(&mut w);
            let tl = tl.ok()?;
            let _ = tl.SetWordWrapping(DWRITE_WORD_WRAPPING_EMERGENCY_BREAK);
            let mut m = Default::default();
            tl.GetMetrics(&mut m).ok()?;
            Some((tl, m.height))
        }
    }

    fn paint(&mut self) {
        let Some(hrt) = self.ensure_rt() else { return };
        let rt: &ID2D1RenderTarget = &hrt;
        let g = G { rt };
        let p = palette(self.dark);
        let l = self.layout();

        unsafe {
            rt.BeginDraw();
            rt.Clear(Some(&D2D1_COLOR_F { r: 0.0, g: 0.0, b: 0.0, a: 0.0 }));
        }

        // Window body. The hole is outside the window region, so nothing drawn
        // there is ever shown. Frosted look = blurred capture of what is behind + tint.
        g.fill_rr(R::new(0.0, 0.0, l.w, l.h), 0.0, p.base);
        if let Some(bmp) = self.background_bitmap(rt) {
            unsafe {
                rt.DrawBitmap(
                    &bmp,
                    Some(&R::new(0.0, 0.0, l.w, l.h).d2d()),
                    1.0,
                    D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
                    None,
                );
            }
        }
        g.fill_rr(R::new(0.0, 0.0, l.w, l.h), 0.0, p.tint);
        g.stroke_rr(R::new(0.5, 0.5, l.w - 0.5, l.h - 0.5), RADIUS, p.border, 1.0);

        if !self.help {
            self.paint_hole(&g, &p, &l);
        }
        self.paint_title(&g, &p, &l);
        if self.help {
            self.paint_help(&g, &p, &l);
        } else {
            self.paint_status(&g, &p, &l);
            self.paint_card(&g, &p, &l);
        }

        let end = unsafe { rt.EndDraw(None, None) };
        if let Err(e) = end {
            if e.code() == D2DERR_RECREATE_TARGET {
                self.rt = None;
                self.bg_bitmap = None;
                self.invalidate();
            }
        }
    }

    fn paint_hole(&self, g: &G, p: &Palette, l: &Layout) {
        let h = l.hole;
        g.stroke_rr(h.inset(-0.5, -0.5), 0.0, p.border, 1.0);
        let c = match self.current.as_ref().and_then(|a| a.level()) {
            Some(Severity::Danger) => p.danger,
            Some(Severity::Warn) => p.warn,
            None => p.accent,
        };
        let lw = 3.0;
        let o = lw / 2.0 + 0.5;
        let len = (h.w().min(h.h()) * 0.12).clamp(14.0, 28.0);
        let (x0, y0, x1, y1) = (h.l - o, h.t - o, h.r + o, h.b + o);
        for (x, y, dx, dy) in [(x0, y0, 1.0, 1.0), (x1, y0, -1.0, 1.0), (x0, y1, 1.0, -1.0), (x1, y1, -1.0, -1.0)] {
            g.line(x - dx * lw / 2.0, y, x + dx * len, y, c, lw);
            g.line(x, y, x, y + dy * len, c, lw);
        }
    }

    fn paint_title(&self, g: &G, p: &Palette, l: &Layout) {
        if show_app_icon(l) {
            g.icon(IC_QR, &self.fonts.icon, R::new(10.0, 0.0, 36.0, TITLE_H), p.text);
        }
        let title = if l.ocr.l - 40.0 >= 84.0 { "QR Reader RS" } else { "" };
        g.text(
            title,
            &self.fonts.title,
            R::new(40.0, 0.0, l.ocr.l, TITLE_H),
            p.text,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
        );
        let pin_glyph = if self.topmost { IC_PINNED } else { IC_PIN };
        for (hit, r, glyph) in [
            (Hit::Ocr, l.ocr, IC_OCR),
            (Hit::Paste, l.paste, IC_PASTE),
            (Hit::Help, l.help, IC_HELP),
            (Hit::Pin, l.pin, pin_glyph),
            (Hit::Min, l.min, IC_MIN),
            (Hit::Close, l.close, IC_CLOSE),
        ] {
            let hovered = self.hover == hit;
            let pressed = self.pressed == hit && hovered;
            let active = (hit == Hit::Help && self.help) || (hit == Hit::Pin && self.topmost) || (hit == Hit::Ocr && self.ocr_busy);
            if hit == Hit::Close && hovered {
                // only the top-right corner is rounded
                g.fill_rr(r, 0.0, p.close_hover);
            } else if pressed {
                g.fill_rr(r.inset(0.0, 0.0), 0.0, p.press);
            } else if hovered {
                g.fill_rr(r.inset(0.0, 0.0), 0.0, p.hover);
            }
            let ic = if hit == Hit::Close && hovered {
                theme::hex(0xFFFFFF, 1.0)
            } else if active {
                p.accent
            } else {
                p.text
            };
            g.icon(glyph, &self.fonts.icon_small, r, ic);
        }
    }

    fn paint_status(&self, g: &G, p: &Palette, l: &Layout) {
        let s = l.status;
        let buttons = self.status_buttons(l);
        let mut right_edge = buttons.left(l) - 6.0;

        // countdown
        let roomy = right_edge - s.l - 28.0 >= 200.0;
        let countdown = match (self.secret_left, self.clip) {
            (Some(n), _) if roomy => Some((tr!(self.lang, format!("{n} 秒後清除"), format!("clears in {n} s")), 90.0)),
            (None, Some((_, n))) if roomy => {
                Some((tr!(self.lang, format!("{n} 秒後清除剪貼簿"), format!("clipboard clears in {n} s")), 130.0))
            }
            (Some(n), _) | (None, Some((_, n))) => Some((format!("{n}s"), 30.0)),
            _ => None,
        };
        if let Some((txt, tw)) = countdown {
            let r = R::new((right_edge - tw).max(s.l), s.t, right_edge, s.b);
            g.text(&txt, &self.fonts.small, r, p.text2, DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
            right_edge = r.l - 6.0;
        }

        // left: state (or a hint for the hovered button)
        let hint = match self.hover {
            Hit::Copy if self.current.is_some() => Some(self.lang.pick("複製全部內容", "Copy everything")),
            Hit::CopySecret => Some(self.lang.pick("只複製 secret= 的密鑰", "Copy only the secret= value")),
            Hit::Clear => Some(self.lang.pick("清除結果", "Clear result")),
            Hit::Ocr => Some(self.lang.pick("OCR：辨識透明框內的 base64", "OCR: read base64 in the clear area")),
            Hit::Paste => Some(self.lang.pick("貼上：解碼剪貼簿裡的 base64", "Paste: decode base64 from the clipboard")),
            Hit::NextCandidate => Some(self.lang.pick("下一個可能的解讀", "Next possible reading")),
            Hit::Save => Some(self.lang.pick("另存檔案（內容未經驗證）", "Save to a file (unverified)")),
            _ => None,
        };
        let candidates = match &self.b64 {
            Some(v) if v.texts.len() > 1 || !v.complete => {
                let more = if v.complete { "" } else { "+" };
                tr!(self.lang, format!(" · 候選 {}/{}{more}", v.index + 1, v.texts.len()), format!(" · reading {}/{}{more}", v.index + 1, v.texts.len()))
            }
            _ => String::new(),
        };
        let (glyph, gc, label) = match &self.current {
            _ if hint.is_some() => ("", p.text2, hint.unwrap_or_default().to_string()),
            _ if self.ocr_busy => (IC_OCR, p.accent, self.lang.pick("OCR 辨識中…", "Reading text…").to_string()),
            _ if self.notice.is_some() => (IC_WARN, p.text2, self.notice.clone().unwrap_or_default()),
            None if self.binary.is_some() => {
                let n = self.binary.as_ref().map_or(0, |b| b.len());
                (IC_WARN, p.warn, tr!(self.lang, format!("二進位 {n} bytes · 未經驗證"), format!("binary {n} bytes · unverified")))
            }
            None => (IC_QR, p.accent, self.lang.pick("掃描中…", "Scanning…").to_string()),
            Some(a) => {
                let more = if self.extra > 0 {
                    tr!(self.lang, format!(" · 畫面中另有 {} 個", self.extra), format!(" · {} more in view", self.extra))
                } else {
                    candidates
                };
                match a.level() {
                    Some(Severity::Danger) => {
                        (IC_WARN, p.danger, format!("{} · {}{more}", a.kind, self.lang.pick("有風險", "risky")))
                    }
                    Some(Severity::Warn) => (IC_WARN, p.warn, format!("{} · {}{more}", a.kind, self.lang.pick("請留意", "caution"))),
                    None => (IC_OK, p.ok, format!("{}{more}", a.kind)),
                }
            }
        };
        g.icon(glyph, &self.fonts.icon, R::new(s.l, s.t, s.l + 22.0, s.b), gc);
        g.text(
            &label,
            &self.fonts.body,
            R::new(s.l + 28.0, s.t, right_edge, s.b),
            p.text,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
        );

        // secret / clear / next-or-save buttons
        let (extra_hit, extra_glyph) = if self.binary.is_some() { (Hit::Save, IC_SAVE) } else { (Hit::NextCandidate, IC_NEXT) };
        for (hit, r, glyph) in [
            (Hit::CopySecret, buttons.secret, IC_KEY),
            (Hit::Clear, buttons.clear, IC_CLEAR),
            (extra_hit, buttons.extra, extra_glyph),
        ] {
            let Some(r) = r else { continue };
            let r = r.inset(2.0, 0.0);
            if self.hover == hit {
                g.fill_rr(r, 4.0, if self.pressed == hit { p.press } else { p.hover });
            }
            let c = if matches!(hit, Hit::CopySecret | Hit::Save) { p.accent } else { p.text };
            g.icon(glyph, &self.fonts.icon, r, c);
        }

        // copy button
        let enabled = self.current.is_some();
        let c = l.copy.inset(2.0, 0.0);
        if enabled && self.hover == Hit::Copy {
            g.fill_rr(c, 4.0, if self.pressed == Hit::Copy { p.press } else { p.hover });
        }
        let just_copied = matches!(self.clip, Some((_, left)) if left > CLEAR_SECONDS - 2);
        let (glyph, ic) = if just_copied {
            (IC_CHECK, p.ok)
        } else if enabled {
            (IC_COPY, p.text)
        } else {
            (IC_COPY, Rgba(p.text2.0, p.text2.1, p.text2.2, p.text2.3 * 0.45))
        };
        g.icon(glyph, &self.fonts.icon, c, ic);
    }

    fn paint_card(&mut self, g: &G, p: &Palette, l: &Layout) {
        let card = l.card;
        if card.h() < 20.0 {
            return;
        }
        let level = self.current.as_ref().and_then(|a| a.level());
        g.fill_rr(card, 6.0, p.card);
        match level {
            Some(Severity::Danger) => g.stroke_rr(card.inset(1.0, 1.0), 6.0, p.danger, 2.0),
            Some(Severity::Warn) => g.stroke_rr(card.inset(0.75, 0.75), 6.0, p.warn, 1.5),
            None => g.stroke_rr(card.inset(0.5, 0.5), 6.0, p.card_border, 1.0),
        }

        let inner = card.inset(12.0, 10.0);
        // Borrow the result by taking it out (no copy of the decoded content);
        // it is put back at the end of this function.
        let Some(a) = self.current.take() else {
            let msg = if self.binary.is_some() {
                self.lang.pick(
                    "解碼結果不是文字，不會顯示。\n可按磁片圖示另存檔案；內容未經驗證，請勿直接執行。",
                    "The decoded data is not text and is not shown.\nThe disk icon saves it to a file; the content is unverified, do not run it.",
                )
            } else {
                self.lang.pick(
                    "將 QR Code 對準上方透明區域\n或用 OCR／貼上 解碼 base64",
                    "Point the clear area above at a QR code\nor decode base64 with OCR / Paste",
                )
            };
            g.text(
                msg,
                &self.fonts.body,
                inner,
                p.text2,
                DWRITE_TEXT_ALIGNMENT_CENTER,
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            );
            self.content_h = 0.0;
            self.card_sb = None;
            return;
        };

        unsafe {
            g.rt.PushAxisAlignedClip(&card.inset(2.0, 2.0).d2d(), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        }
        let width = inner.w() - 6.0;
        let mut y = inner.t - self.scroll;

        // --- findings box ---
        if let Some(level) = level {
            let (fg, bg, head) = if level == Severity::Danger {
                (p.danger, p.danger_bg, self.lang.pick("偵測到可疑內容", "Suspicious content"))
            } else {
                (p.warn, p.warn_bg, self.lang.pick("請留意", "Caution"))
            };
            let mut txt = String::new();
            let mut ranges = Vec::new();
            for f in &a.findings {
                let start = txt.encode_utf16().count() as u32;
                txt.push_str("• ");
                txt.push_str(&f.text);
                txt.push('\n');
                ranges.push((start, txt.encode_utf16().count() as u32 - start, f.severity));
            }
            let trimmed = txt.trim_end().len();
            txt.truncate(trimmed);
            let head_h = 22.0;
            if let Some((tl, h)) = self.text_layout(&txt, &self.fonts.small, width - 16.0) {
                let fg_b = g.brush(fg);
                let warn_b = g.brush(p.warn);
                unsafe {
                    for (s, n, sev) in ranges {
                        let r = DWRITE_TEXT_RANGE { startPosition: s, length: n };
                        let b = if sev == Severity::Danger { &fg_b } else { &warn_b };
                        if let Some(b) = b {
                            let _ = tl.SetDrawingEffect(b, r);
                        }
                    }
                }
                let boxr = R::new(inner.l - 4.0, y - 2.0, inner.l + width + 4.0, y + head_h + h + 8.0);
                g.fill_rr(boxr, 4.0, bg);
                g.icon(IC_WARN, &self.fonts.icon_small, R::new(inner.l, y, inner.l + 16.0, y + head_h), fg);
                g.text(
                    head,
                    &self.fonts.body_bold,
                    R::new(inner.l + 20.0, y, inner.l + width, y + head_h),
                    fg,
                    DWRITE_TEXT_ALIGNMENT_LEADING,
                    DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                );
                if let Some(b) = g.brush(p.text) {
                    unsafe { g.rt.DrawTextLayout(v2(inner.l + 8.0, y + head_h), &tl, &b, D2D1_DRAW_TEXT_OPTIONS_NONE) };
                }
                y = boxr.b + 10.0;
            }
            qr_reader_rs::wipe::string(&mut txt);
        }

        // --- decoded content (rendered safely) ---
        let mut shown = a.display.clone(); // wiped below
        if a.truncated {
            shown.push_str(self.lang.pick("\n…（內容過長，已截斷顯示）", "\n… (too long, truncated)"));
        }
        if let Some((tl, h)) = self.text_layout(&shown, &self.fonts.mono, width) {
            if !a.highlights.is_empty() {
                let red = g.brush(p.danger);
                let red_bg = g.brush(p.danger_bg);
                unsafe {
                    for &(s, n) in &a.highlights {
                        let r = DWRITE_TEXT_RANGE { startPosition: s, length: n };
                        if let Some(b) = &red {
                            let _ = tl.SetDrawingEffect(b, r);
                        }
                        let _ = tl.SetUnderline(true, r);
                        let _ = tl.SetFontWeight(DWRITE_FONT_WEIGHT_SEMI_BOLD, r);
                    }
                    // tinted background behind every suspicious character
                    if let Some(bgb) = &red_bg {
                        for &(s, n) in &a.highlights {
                            let mut count = 0u32;
                            let _ = tl.HitTestTextRange(s, n, inner.l, y, None, &mut count);
                            if count == 0 {
                                continue;
                            }
                            let mut m = vec![DWRITE_HIT_TEST_METRICS::default(); count as usize];
                            if tl.HitTestTextRange(s, n, inner.l, y, Some(&mut m), &mut count).is_ok() {
                                for hm in m.iter().take(count as usize) {
                                    let rr = D2D1_ROUNDED_RECT {
                                        rect: D2D_RECT_F {
                                            left: hm.left - 1.0,
                                            top: hm.top,
                                            right: hm.left + hm.width + 1.0,
                                            bottom: hm.top + hm.height,
                                        },
                                        radiusX: 2.0,
                                        radiusY: 2.0,
                                    };
                                    g.rt.FillRoundedRectangle(&rr, bgb);
                                }
                            }
                        }
                    }
                }
            }
            if let Some(b) = g.brush(p.text) {
                unsafe { g.rt.DrawTextLayout(v2(inner.l, y), &tl, &b, D2D1_DRAW_TEXT_OPTIONS_NONE) };
            }
            y += h;
        }
        qr_reader_rs::wipe::string(&mut shown);
        if a.removed_on_copy > 0 {
            y += 6.0;
            g.text(
                &tr!(
                    self.lang,
                    format!("複製時會移除 {} 個不可見字元", a.removed_on_copy),
                    format!("{} invisible characters are removed when copying", a.removed_on_copy)
                ),
                &self.fonts.small,
                R::new(inner.l, y, inner.r, y + 18.0),
                p.text2,
                DWRITE_TEXT_ALIGNMENT_LEADING,
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            );
            y += 18.0;
        }
        self.content_h = y + self.scroll - inner.t;

        // scrollbar
        let view = inner.h();
        self.card_sb = None;
        if self.content_h > view + 1.0 {
            let track = card.inset(3.0, 8.0);
            let active = matches!(self.hover, Hit::CardScroll) || self.drag.is_some_and(|d| !d.help);
            self.card_sb = Some(self.paint_scrollbar(g, p, card.r - 3.0, track.t, track.b, view, self.content_h, self.scroll, active));
        }
        unsafe { g.rt.PopAxisAlignedClip() };
        self.current = Some(a);
    }

    /// Win11-style overlay scrollbar: thin at rest, wider with a track when
    /// hovered or dragged. Returns the geometry for hit-testing.
    #[allow(clippy::too_many_arguments)]
    fn paint_scrollbar(&self, g: &G, p: &Palette, right: f32, top: f32, bottom: f32, view: f32, content: f32, scroll: f32, active: bool) -> Scrollbar {
        let track_h = bottom - top;
        let th = (view / content * track_h).max(24.0).min(track_h);
        let max = (content - view).max(0.0);
        let ty = top + if max > 0.0 { scroll / max * (track_h - th) } else { 0.0 };
        let w = if active { 6.0 } else { 3.0 };
        if active {
            g.fill_rr(R::new(right - w - 1.0, top, right + 1.0, bottom), 3.0, p.hover);
        }
        g.fill_rr(R::new(right - w, ty, right, ty + th), w / 2.0, p.text2);
        Scrollbar { track: R::new(right - 12.0, top, right + 2.0, bottom), thumb: R::new(right - 12.0, ty, right + 2.0, ty + th), max }
    }

    fn paint_help(&mut self, g: &G, p: &Palette, l: &Layout) {
        let r = l.help_panel;
        g.fill_rr(r, 6.0, p.help_bg);
        g.stroke_rr(r.inset(0.5, 0.5), 6.0, p.card_border, 1.0);
        let inner = r.inset(14.0, 10.0);
        let head = R::new(inner.l, inner.t, inner.r, inner.t + 26.0);

        g.icon(IC_HELP, &self.fonts.icon, R::new(head.l, head.t, head.l + 18.0, head.b), p.accent);
        g.text(self.lang.pick("說明與元件清單", "Help & components"), &self.fonts.body_bold, R::new(head.l + 24.0, head.t, head.r - 50.0, head.b), p.text,
            DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        g.text(concat!("v", env!("CARGO_PKG_VERSION")), &self.fonts.small, head, p.text2,
            DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        g.line(inner.l, head.b + 4.0, inner.r, head.b + 4.0, p.card_border, 1.0);

        // body (scrollable)
        let body_r = R::new(r.l + 1.0, head.b + 6.0, r.r - 1.0, r.b - 4.0);
        unsafe {
            g.rt.PushAxisAlignedClip(&body_r.d2d(), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        }
        let view = body_r.h() - 8.0;
        let width = inner.w() - 6.0;
        // The help text includes ~90 KB of license texts: lay it out once per
        // width/theme/render target and reuse it.
        let fresh = matches!(&self.help_cache, Some(c) if (c.width - width).abs() < 0.5 && c.dark == self.dark);
        if !fresh {
            self.help_cache = None;
            let doc = help_doc(self.lang);
            if let Some((tl, _)) = self.text_layout(&doc.text, &self.fonts.small, width) {
                let accent = g.brush(p.accent);
                let dim = g.brush(p.text2);
                unsafe {
                    for &(start, len, st) in &doc.spans {
                        let range = DWRITE_TEXT_RANGE { startPosition: start, length: len };
                        match st {
                            St::H1 => {
                                let _ = tl.SetFontSize(15.0, range);
                                let _ = tl.SetFontWeight(DWRITE_FONT_WEIGHT_SEMI_BOLD, range);
                            }
                            St::H2 => {
                                let _ = tl.SetFontWeight(DWRITE_FONT_WEIGHT_SEMI_BOLD, range);
                                if let Some(b) = &accent {
                                    let _ = tl.SetDrawingEffect(b, range);
                                }
                            }
                            St::Dim => {
                                if let Some(b) = &dim {
                                    let _ = tl.SetDrawingEffect(b, range);
                                }
                            }
                        }
                    }
                }
                let mut m = Default::default();
                let height = unsafe { tl.GetMetrics(&mut m) }.map(|_| m.height).unwrap_or(0.0);
                self.help_cache = Some(HelpCache { width, dark: self.dark, layout: tl, height });
            }
        }
        if let Some((tl, h)) = self.help_cache.as_ref().map(|c| (c.layout.clone(), c.height)) {
            self.help_scroll = self.help_scroll.clamp(0.0, (h - view).max(0.0));
            if let Some(b) = g.brush(p.text) {
                unsafe {
                    g.rt.DrawTextLayout(v2(inner.l, body_r.t + 6.0 - self.help_scroll), &tl, &b, D2D1_DRAW_TEXT_OPTIONS_NONE)
                };
            }
            self.help_sb = None;
            if h > view + 1.0 {
                let track = body_r.inset(3.0, 4.0);
                let active = matches!(self.hover, Hit::HelpScroll) || self.drag.is_some_and(|d| d.help);
                self.help_sb = Some(self.paint_scrollbar(g, p, r.r - 3.0, track.t, track.b, view, h, self.help_scroll, active));
            }
        }
        unsafe { g.rt.PopAxisAlignedClip() };
    }

    fn clamp_scroll(&mut self) {
        let view = self.layout().card.inset(12.0, 10.0).h();
        let max = (self.content_h - view).max(0.0);
        self.scroll = self.scroll.clamp(0.0, max);
    }

    fn on_dpi_changed(&mut self, dpi: u32, suggested: &RECT) {
        self.dpi = dpi.max(96);
        if let Some(rt) = &self.rt {
            unsafe { rt.SetDpi(self.dpi as f32, self.dpi as f32) };
        }
        unsafe {
            let _ = SetWindowPos(
                self.hwnd,
                None,
                suggested.left,
                suggested.top,
                suggested.right - suggested.left,
                suggested.bottom - suggested.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }

    fn handle(&mut self, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        let hwnd = self.hwnd;
        unsafe {
            match msg {
                WM_PAINT => {
                    let mut ps = PAINTSTRUCT::default();
                    BeginPaint(hwnd, &mut ps);
                    self.paint();
                    let _ = EndPaint(hwnd, &ps);
                    LRESULT(0)
                }
                WM_ERASEBKGND => LRESULT(1),
                WM_SIZE => {
                    let (w, h) = (lo(lp.0) as u16 as u32, hi(lp.0) as u16 as u32);
                    if let Some(rt) = &self.rt {
                        if rt.Resize(&D2D_SIZE_U { width: w.max(1), height: h.max(1) }).is_err() {
                            self.rt = None;
                        }
                    }
                    self.update_region();
                    self.update_scan();
                    self.clamp_scroll();
                    self.invalidate();
                    LRESULT(0)
                }
                WM_MOVE => {
                    self.update_scan();
                    DefWindowProcW(hwnd, msg, wp, lp)
                }
                WM_GETMINMAXINFO => {
                    let mmi = lp.0 as *mut MINMAXINFO;
                    if !mmi.is_null() {
                        let s = self.scale();
                        (*mmi).ptMinTrackSize = POINT { x: (MIN_W * s) as i32, y: (MIN_H * s) as i32 };
                    }
                    LRESULT(0)
                }
                WM_DPICHANGED => {
                    let r = *(lp.0 as *const RECT);
                    self.on_dpi_changed((wp.0 & 0xFFFF) as u32, &r);
                    LRESULT(0)
                }
                WM_NCHITTEST => self.nc_hit_test(lp),
                WM_MOUSEMOVE => {
                    let (x, y) = self.dip(lp);
                    if let Some(d) = self.drag {
                        let sb = if d.help { self.help_sb } else { self.card_sb };
                        if let Some(sb) = sb {
                            let v = (d.scroll0 + (y - d.y0) * sb.ratio()).clamp(0.0, sb.max);
                            if d.help {
                                self.help_scroll = v;
                            } else {
                                self.scroll = v;
                            }
                            self.invalidate();
                        }
                        return LRESULT(0);
                    }
                    let h = self.hit(x, y);
                    if h != self.hover {
                        self.hover = h;
                        self.invalidate();
                    }
                    if !self.tracking {
                        let mut t = TRACKMOUSEEVENT {
                            cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                            dwFlags: TME_LEAVE,
                            hwndTrack: hwnd,
                            dwHoverTime: 0,
                        };
                        self.tracking = TrackMouseEvent(&mut t).is_ok();
                    }
                    LRESULT(0)
                }
                WM_CAPTURECHANGED => {
                    self.drag = None;
                    LRESULT(0)
                }
                WM_MOUSELEAVE => {
                    self.tracking = false;
                    self.hover = Hit::None;
                    self.invalidate();
                    LRESULT(0)
                }
                WM_NCMOUSEMOVE => {
                    if self.hover != Hit::None {
                        self.hover = Hit::None;
                        self.invalidate();
                    }
                    DefWindowProcW(hwnd, msg, wp, lp)
                }
                WM_LBUTTONDOWN => {
                    let (x, y) = self.dip(lp);
                    self.pressed = self.hit(x, y);
                    if matches!(self.pressed, Hit::HelpScroll | Hit::CardScroll) {
                        let help = self.pressed == Hit::HelpScroll;
                        let sb = if help { self.help_sb } else { self.card_sb };
                        if let Some(sb) = sb {
                            let cur = if help { self.help_scroll } else { self.scroll };
                            // click on the track (not the thumb): jump so the thumb centres there
                            let start = if sb.thumb.contains(sb.thumb.l + 0.1, y) {
                                cur
                            } else {
                                ((y - sb.track.t - sb.thumb.h() / 2.0) * sb.ratio()).clamp(0.0, sb.max)
                            };
                            if help {
                                self.help_scroll = start;
                            } else {
                                self.scroll = start;
                            }
                            self.drag = Some(Drag { help, y0: y, scroll0: start });
                        }
                    }
                    SetCapture(hwnd);
                    self.invalidate();
                    LRESULT(0)
                }
                WM_LBUTTONUP => {
                    // take the drag first: ReleaseCapture sends WM_CAPTURECHANGED synchronously
                    let was_drag = self.drag.take().is_some();
                    let _ = ReleaseCapture();
                    if was_drag {
                        self.pressed = Hit::None;
                        let (x, y) = self.dip(lp);
                        self.hover = self.hit(x, y);
                        self.invalidate();
                        return LRESULT(0);
                    }
                    let (x, y) = self.dip(lp);
                    let h = self.hit(x, y);
                    let pressed = std::mem::replace(&mut self.pressed, Hit::None);
                    if h == pressed && h != Hit::None {
                        self.click(h);
                    }
                    self.invalidate();
                    LRESULT(0)
                }
                WM_MOUSEWHEEL => {
                    let delta = hi(wp.0 as isize) as f32 / 120.0;
                    if self.help {
                        self.help_scroll = (self.help_scroll - delta * 40.0).max(0.0);
                    } else {
                        self.scroll -= delta * 48.0;
                        self.clamp_scroll();
                    }
                    self.invalidate();
                    LRESULT(0)
                }
                WM_KEYDOWN => {
                    let vk = wp.0 as u16;
                    let ctrl = GetKeyState(VK_CONTROL.0 as i32) < 0;
                    if vk == VK_ESCAPE.0 && self.help {
                        self.set_help(false);
                    } else if vk == VK_F1.0 {
                        self.set_help(!self.help);
                    } else if vk == VK_C.0 && ctrl {
                        let shift = GetKeyState(VK_SHIFT.0 as i32) < 0;
                        self.copy(shift);
                    } else if vk == VK_DELETE.0 && self.has_result() {
                        self.clear_result();
                    }
                    LRESULT(0)
                }
                WM_TIMER => {
                    if wp.0 == TIMER_COUNTDOWN {
                        self.tick();
                    }
                    LRESULT(0)
                }
                WM_APP_RESULT => {
                    self.take_result();
                    LRESULT(0)
                }
                WM_APP_BG => {
                    self.take_background();
                    LRESULT(0)
                }
                WM_APP_OCR => {
                    self.take_ocr();
                    LRESULT(0)
                }
                WM_SETTINGCHANGE => {
                    if lp.0 != 0 {
                        let s = PCWSTR(lp.0 as *const u16).to_string().unwrap_or_default();
                        if s == "ImmersiveColorSet" {
                            self.dark = theme::system_is_dark();
                            self.invalidate();
                        }
                    }
                    DefWindowProcW(hwnd, msg, wp, lp)
                }
                WM_ENDSESSION => {
                    if wp.0 != 0 {
                        self.shutdown();
                    }
                    LRESULT(0)
                }
                WM_DESTROY => {
                    self.shutdown();
                    PostQuitMessage(0);
                    LRESULT(0)
                }
                _ => DefWindowProcW(hwnd, msg, wp, lp),
            }
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        // Client area = whole window (we draw our own title bar).
        WM_NCCALCSIZE if wp.0 != 0 => return LRESULT(0),
        // Stop DefWindowProc from painting a classic frame on (de)activation.
        WM_NCACTIVATE => return DefWindowProcW(hwnd, msg, wp, LPARAM(-1)),
        _ => {}
    }
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
    // Destroy outside any borrow of the App: WM_NCDESTROY frees it. Not while the save
    // dialog is open: the App must outlive the dialog's modal loop.
    if msg == WM_CLOSE {
        if !ptr.is_null() && (*ptr).saving {
            return LRESULT(0);
        }
        let _ = DestroyWindow(hwnd);
        return LRESULT(0);
    }
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    if msg == WM_APP_SAVE {
        // No `&mut App` is held while the dialog runs: messages it dispatches re-enter here.
        let Some((mut data, title)) = (*ptr).begin_save() else { return LRESULT(0) };
        let outcome = save::save_bytes(hwnd, title, &data);
        qr_reader_rs::wipe::bytes(&mut data);
        // still valid: WM_CLOSE is refused while `saving`
        (*ptr).end_save(outcome);
        return LRESULT(0);
    }
    if msg == WM_NCDESTROY {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        drop(Box::from_raw(ptr));
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    (*ptr).handle(msg, wp, lp)
}

/// Application icon (resource id 1 in app.rc) at the system size.
unsafe fn load_icon(
    hinst: windows::Win32::Foundation::HINSTANCE,
    cx: SYSTEM_METRICS_INDEX,
    cy: SYSTEM_METRICS_INDEX,
) -> HICON {
    LoadImageW(
        Some(hinst),
        // MAKEINTRESOURCE(1)
        #[allow(clippy::manual_dangling_ptr)]
        PCWSTR(1usize as *const u16),
        IMAGE_ICON,
        GetSystemMetrics(cx),
        GetSystemMetrics(cy),
        LR_DEFAULTCOLOR,
    )
    .map(|h| HICON(h.0))
    .unwrap_or_default()
}

pub fn run() {
    hardening::apply();
    unsafe {
        // the save dialog (IFileSaveDialog) needs a single-threaded apartment
        let _ = windows::Win32::System::Com::CoInitializeEx(None, windows::Win32::System::Com::COINIT_APARTMENTTHREADED);
        let Ok(hinst) = GetModuleHandleW(None) else { return };
        let class = w!("SbonQrReaderWindow");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            hInstance: hinst.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hIcon: load_icon(hinst.into(), SM_CXICON, SM_CYICON),
            hIconSm: load_icon(hinst.into(), SM_CXSMICON, SM_CYSMICON),
            lpszClassName: class,
            ..Default::default()
        };
        if RegisterClassExW(&wc) == 0 {
            return;
        }

        // Centre on the monitor under the cursor.
        let s = GetDpiForSystem().max(96) as f32 / 96.0;
        let (w, h) = ((DEFAULT_W * s) as i32, (DEFAULT_H * s) as i32);
        let mut cur = POINT::default();
        let _ = GetCursorPos(&mut cur);
        let mon = MonitorFromPoint(cur, MONITOR_DEFAULTTOPRIMARY);
        let mut mi = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
        let (x, y) = if GetMonitorInfoW(mon, &mut mi).as_bool() {
            let wa = mi.rcWork;
            (wa.left + (wa.right - wa.left - w) / 2, wa.top + (wa.bottom - wa.top - h) / 2)
        } else {
            (100, 100)
        };

        let Ok(hwnd) = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_APPWINDOW,
            class,
            w!("QR Reader RS"),
            WS_POPUP | WS_THICKFRAME | WS_SYSMENU | WS_MINIMIZEBOX,
            x,
            y,
            w,
            h,
            None,
            None,
            Some(hinst.into()),
            None,
        ) else {
            return;
        };

        // Keep decoded secrets out of screenshots / screen recordings / remote viewers.
        // This also lets us capture what is *behind* the window for the frosted look
        // (Windows 10 2004+); without it we fall back to a solid background.
        let excluded = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE).is_ok();

        let app = match App::new(hwnd, excluded) {
            Ok(a) => a,
            Err(_) => {
                let _ = DestroyWindow(hwnd);
                return;
            }
        };
        let app_ptr = Box::into_raw(Box::new(app));
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
        // Re-run WM_NCCALCSIZE now that our handler is in place, then size for the real DPI.
        let dpi = GetDpiForWindow(hwnd).max(96) as f32 / 96.0;
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            (DEFAULT_W * dpi) as i32,
            (DEFAULT_H * dpi) as i32,
            SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOZORDER,
        );
        let _ = ShowWindow(hwnd, SW_SHOW);
        (*app_ptr).update_region();
        (*app_ptr).update_scan();
        (*app_ptr).invalidate();

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_buttons_are_contiguous_and_inside() {
        for w in [MIN_W, 260.0, 299.0, 300.0, DEFAULT_W, 900.0] {
            let l = layout(w, DEFAULT_H);
            let row = [l.ocr, l.paste, l.help, l.pin, l.min, l.close];
            for pair in row.windows(2) {
                assert_eq!(pair[0].r, pair[1].l, "w={w}");
            }
            assert_eq!(l.close.r, w);
            assert!(l.ocr.l > 0.0, "w={w}: ocr starts at {}", l.ocr.l);
        }
    }

    #[test]
    fn app_icon_and_title_only_when_there_is_room() {
        assert!(!show_app_icon(&layout(MIN_W, DEFAULT_H)));
        assert!(show_app_icon(&layout(DEFAULT_W, DEFAULT_H)));
        // the icon never overlaps the first button when shown
        for w in [MIN_W, 260.0, 300.0, DEFAULT_W] {
            let l = layout(w, DEFAULT_H);
            if show_app_icon(&l) {
                assert!(l.ocr.l >= 36.0, "w={w}");
            }
        }
    }

    #[test]
    fn status_buttons_without_result() {
        let l = layout(DEFAULT_W, DEFAULT_H);
        let b = status_buttons(&l, false, true, true);
        assert!(b.secret.is_none() && b.clear.is_none() && b.extra.is_none());
    }

    #[test]
    fn status_buttons_order_right_to_left() {
        let l = layout(DEFAULT_W, DEFAULT_H);
        let b = status_buttons(&l, true, true, true);
        let (secret, clear, extra) = (b.secret.unwrap(), b.clear.unwrap(), b.extra.unwrap());
        assert!(secret.r <= l.copy.l);
        assert!(clear.r <= secret.l);
        assert!(extra.r <= clear.l);
        assert!(extra.l >= l.status.l);
        let b = status_buttons(&l, true, false, false);
        assert!(b.secret.is_none() && b.extra.is_none());
        assert!(b.clear.unwrap().r <= l.copy.l);
    }

    #[test]
    fn status_buttons_fit_the_narrowest_window() {
        let l = layout(MIN_W, MIN_H);
        let b = status_buttons(&l, true, true, true);
        assert!(b.extra.unwrap().l >= l.status.l);
    }
}

#[cfg(test)]
mod state_tests {
    use super::*;

    #[test]
    fn first_candidate_starts_a_fresh_countdown() {
        assert_eq!(secret_countdown(true, None), Some(CLEAR_SECONDS));
        assert_eq!(secret_countdown(true, Some(3)), Some(CLEAR_SECONDS));
    }

    #[test]
    fn switching_candidates_keeps_the_running_countdown() {
        assert_eq!(secret_countdown(false, Some(7)), Some(7));
        assert_eq!(secret_countdown(false, Some(1)), Some(1));
        // no countdown left (e.g. cleared by copying): start one, never leave a secret untimed
        assert_eq!(secret_countdown(false, None), Some(CLEAR_SECONDS));
    }

    #[test]
    fn repeated_switching_never_extends_the_countdown() {
        let mut left = secret_countdown(true, None);
        for _ in 0..100 {
            left = left.map(|s| s - 1).filter(|&s| s > 0);
            let next = secret_countdown(false, left);
            if left.is_some() {
                assert_eq!(next, left);
            }
            left = next;
        }
    }

    #[test]
    fn candidate_index_cycles() {
        assert_eq!(next_index(0, 3), 1);
        assert_eq!(next_index(1, 3), 2);
        assert_eq!(next_index(2, 3), 0);
        assert_eq!(next_index(0, 1), 0);
        // no candidates: stay at 0 instead of dividing by zero
        assert_eq!(next_index(0, 0), 0);
        assert_eq!(next_index(5, 0), 0);
    }

    #[test]
    fn save_starts_only_when_idle_with_data() {
        assert!(may_begin_save(false, true));
        // dialog already open: its modal loop must not start a second one
        assert!(!may_begin_save(true, true));
        assert!(!may_begin_save(false, false));
        assert!(!may_begin_save(true, false));
    }
}
