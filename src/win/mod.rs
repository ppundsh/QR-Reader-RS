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
mod status;
mod sys;
#[cfg(test)]
mod render_tests;
#[cfg(test)]
mod testing;
mod theme;

use capture::{WM_APP_BG, WM_APP_OCR, WM_APP_RESULT};
use clipboard::{Clear, Pasted};
use ocr::OcrError;
use status::{status_line, Candidates, Notice, Shown, StatusInput, StatusLine, Tone};
use qr_reader_rs::b64::{self, Outcome};
use qr_reader_rs::analysis::{analyze, Analysis, Finding, Severity};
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
    DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_HIT_TEST_METRICS, DWRITE_LINE_SPACING_METHOD_UNIFORM, DWRITE_MEASURING_MODE_NATURAL,
    DWRITE_PARAGRAPH_ALIGNMENT, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
    DWRITE_TEXT_ALIGNMENT, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING,
    DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_TEXT_RANGE, DWRITE_WORD_WRAPPING_EMERGENCY_BREAK,
    DWRITE_WORD_WRAPPING_NO_WRAP, DWRITE_WORD_WRAPPING_WHOLE_WORD, DWRITE_WORD_WRAPPING_WRAP,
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
    GetKeyState, ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VIRTUAL_KEY, VK_C, VK_CONTROL, VK_DELETE, VK_SHIFT,
    VK_DOWN, VK_ESCAPE, VK_F1, VK_MENU, VK_N, VK_NEXT, VK_PRIOR, VK_R, VK_S, VK_T, VK_UP, VK_V,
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
/// Height of the status row.
const STATUS_H: f32 = 32.0;
/// Height of the notice strip and its distance from the card.
const NOTICE_H: f32 = 20.0;
const NOTICE_GAP: f32 = 4.0;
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

/// State of the copied text after an attempt to clear the clipboard: forgotten, or kept with no
/// seconds left when another program holds the clipboard, so that the next tick tries again.
fn after_clear(seq: u32, result: Clear) -> Option<(u32, u32)> {
    match result {
        Clear::Cleared | Clear::NotOurs => None,
        Clear::Busy => Some((seq, 0)),
    }
}

/// Progress of a paste. The clipboard is read only after a press of the button or key, once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Paste {
    Idle,
    /// `WM_APP_PASTE` is in the queue; further presses add nothing.
    Queued,
    /// The clipboard is being read.
    Reading,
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
/// Posted by the paste button. Another program may have to produce the clipboard text first;
/// messages sent to this window meanwhile re-enter the window procedure.
const WM_APP_PASTE: u32 = WM_APP + 11;
/// Posted by the minimise button: minimising sends WM_SIZE before it returns.
const WM_APP_MINIMIZE: u32 = WM_APP + 12;

const HELP_LINES_ZH: &[&str] = &[
    "• 拖曳視窗，讓 QR Code 落在中間的透明框內，會自動辨識。",
    "• 複製圖示（Ctrl+C）複製全部；鑰匙圖示（Ctrl+Shift+C）只複製 secret= 到 & 之間的密鑰；垃圾桶（Delete）清除結果。",
    "• 剪貼簿 30 秒後自動清除（你若複製了別的內容則不會動它），不進入 Win+V 歷程與雲端剪貼簿。密鑰類內容顯示 30 秒後也會自動清除。",
    "• 網址含仿冒字元（例如西里爾字母 а 冒充英文 a）、@ 偽裝、危險協定、隱藏字元等，會以紅框標示並說明。",
    "• 掃描器圖示（OCR，Ctrl+R）辨識透明框內的 base64 文字並解碼；容易認錯的字元（如 0/O、1/l）會自動替換嘗試，有多種可能時用 ›（Ctrl+N）切換。",
    "• 貼上圖示（Ctrl+V）讀取剪貼簿文字一次，當作 base64 解碼。不是文字的結果不顯示，可用磁片圖示（Ctrl+S）另存檔案（內容未經驗證）。",
    "• 圖釘圖示（Ctrl+T）切換視窗是否維持在最上層。",
    "• ↑／↓ 捲動一行，PageUp／PageDown 捲動一頁；說明開啟時捲動說明，否則捲動結果。",
    "• 完全離線：不連網、不開啟連結、不執行任何內容。",
    "• 說明開啟時掃描暫停，按 Esc、F1 或 ? 關閉後繼續。",
];

const HELP_LINES_EN: &[&str] = &[
    "• Move the window so the QR code shows through the transparent area in the middle; it is read automatically.",
    "• Copy icon (Ctrl+C) copies everything; key icon (Ctrl+Shift+C) copies only the secret between secret= and &; trash icon (Delete) clears the result.",
    "• The clipboard is wiped after 30 s (unless you copied something else meanwhile) and stays out of Win+V history and the cloud clipboard. Secrets also disappear from the screen after 30 s.",
    "• URLs with look-alike characters (e.g. Cyrillic а posing as Latin a), @ tricks, dangerous schemes or hidden characters get a red frame and an explanation.",
    "• Scanner icon (OCR, Ctrl+R) reads base64 text in the transparent area and decodes it; easily confused characters (e.g. 0/O, 1/l) are swapped automatically, and › (Ctrl+N) switches between several readings.",
    "• Paste icon (Ctrl+V) reads the clipboard text once and decodes it as base64. Results that are not text are not shown; the disk icon (Ctrl+S) saves them to a file (content unverified).",
    "• Pin icon (Ctrl+T) toggles whether the window stays on top.",
    "• ↑ / ↓ scroll one line, PageUp / PageDown one page: the help while it is open, otherwise the result.",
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

/// A key press with its modifiers.
#[derive(Clone, Copy, Default)]
struct KeyPress {
    vk: u16,
    ctrl: bool,
    shift: bool,
    alt: bool,
    /// Auto-repeat of a key that is being held down.
    repeat: bool,
}

/// The state that decides whether a key has an effect.
#[derive(Clone, Copy, Default)]
struct KeyContext {
    help: bool,
    has_result: bool,
    /// The next-candidate or save button, when the result has one.
    extra: Option<Hit>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ScrollStep {
    LineUp,
    LineDown,
    PageUp,
    PageDown,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum KeyAction {
    /// Same as clicking this button.
    Click(Hit),
    Scroll(ScrollStep),
}

/// What a key press does, or `None` when it has no effect in this state.
fn key_action(k: KeyPress, c: KeyContext) -> Option<KeyAction> {
    let vk = VIRTUAL_KEY(k.vk);
    match vk {
        VK_ESCAPE => return c.help.then_some(KeyAction::Click(Hit::Help)),
        VK_F1 => return Some(KeyAction::Click(Hit::Help)),
        VK_DELETE => return c.has_result.then_some(KeyAction::Click(Hit::Clear)),
        VK_C if k.ctrl => return Some(KeyAction::Click(if k.shift { Hit::CopySecret } else { Hit::Copy })),
        _ => {}
    }
    // AltGr reports Ctrl and Alt together, so a character typed with it is not a shortcut
    if k.shift || k.alt {
        return None;
    }
    if !k.ctrl {
        let step = match vk {
            VK_UP => ScrollStep::LineUp,
            VK_DOWN => ScrollStep::LineDown,
            VK_PRIOR => ScrollStep::PageUp,
            VK_NEXT => ScrollStep::PageDown,
            _ => return None,
        };
        return Some(KeyAction::Scroll(step));
    }
    let hit = match vk {
        VK_R => Hit::Ocr,
        VK_V => Hit::Paste,
        VK_T => Hit::Pin,
        VK_N => Hit::NextCandidate,
        VK_S => Hit::Save,
        _ => return None,
    };
    // the next-candidate and save buttons are in the status row, which help covers
    let usable = match hit {
        Hit::NextCandidate | Hit::Save => !c.help && c.extra == Some(hit),
        _ => true,
    };
    let repeats = hit == Hit::NextCandidate;
    (usable && (repeats || !k.repeat)).then_some(KeyAction::Click(hit))
}

/// Whether a `WM_KEYDOWN` repeats a key that was already down (bit 30 of `lParam`).
fn is_key_repeat(lp: LPARAM) -> bool {
    lp.0 & (1 << 30) != 0
}

/// The key that does the same as this button.
fn button_key(h: Hit) -> Option<&'static str> {
    Some(match h {
        Hit::Copy => "Ctrl+C",
        Hit::CopySecret => "Ctrl+Shift+C",
        Hit::Clear => "Delete",
        Hit::Ocr => "Ctrl+R",
        Hit::Paste => "Ctrl+V",
        Hit::NextCandidate => "Ctrl+N",
        Hit::Save => "Ctrl+S",
        Hit::Pin => "Ctrl+T",
        Hit::Help => "F1",
        _ => return None,
    })
}

/// Status-row hint for a hovered button: what it does and its key, or only the key where
/// the window is too narrow for both. Empty when `h` is not a button.
fn button_hint(h: Hit, lang: Lang) -> Vec<String> {
    let action = match h {
        Hit::Copy => lang.pick("複製全部", "Copy all"),
        Hit::CopySecret => lang.pick("只複製密鑰", "Copy secret only"),
        Hit::Clear => lang.pick("清除結果", "Clear result"),
        Hit::Ocr => lang.pick("OCR 辨識 base64", "Read base64 by OCR"),
        Hit::Paste => lang.pick("貼上並解碼 base64", "Paste and decode base64"),
        Hit::NextCandidate => lang.pick("下一個候選", "Next reading"),
        Hit::Save => lang.pick("另存檔案，內容未經驗證", "Save to file, unverified"),
        Hit::Pin => lang.pick("切換釘選", "Toggle pin"),
        Hit::Help => lang.pick("說明", "Help"),
        Hit::Min => lang.pick("最小化", "Minimize"),
        Hit::Close => lang.pick("關閉", "Close"),
        _ => return Vec::new(),
    };
    match button_key(h) {
        Some(key) => vec![tr!(lang, format!("{action}（{key}）"), format!("{action} ({key})")), key.to_string()],
        None => vec![action.to_string()],
    }
}

/// Height of one text line (DIPs), the distance of a line scroll.
const LINE_H: f32 = 16.0;

/// Scroll offset after `step`, for `content` seen through a view `view` high.
/// The offset stays as it is while the content height is unknown (not laid out yet).
fn scrolled(pos: f32, step: ScrollStep, view: f32, content: Option<f32>) -> f32 {
    let Some(content) = content else { return pos };
    let max = content - view;
    if max <= 1.0 {
        return 0.0; // no scrollbar either
    }
    let page = (view - LINE_H).max(LINE_H);
    let delta = match step {
        ScrollStep::LineUp => -LINE_H,
        ScrollStep::LineDown => LINE_H,
        ScrollStep::PageUp => -page,
        ScrollStep::PageDown => page,
    };
    (pos + delta).clamp(0.0, max)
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
    /// Strip below the card, present only while there is a notice.
    notice: Option<R>,
    help_panel: R,
}

/// Narrow windows use narrower buttons.
fn is_narrow(w: f32) -> bool {
    w < 300.0
}

fn layout(w: f32, h: f32) -> Layout {
    // narrower caption buttons when the window is narrow
    let (bw, sw) = if is_narrow(w) { (36.0, 30.0) } else { (46.0, 40.0) };
    let close = R::new(w - bw, 0.0, w, TITLE_H);
    let min = R::new(close.l - bw, 0.0, close.l, TITLE_H);
    let pin = R::new(min.l - sw, 0.0, min.l, TITLE_H);
    let help = R::new(pin.l - sw, 0.0, pin.l, TITLE_H);
    let paste = R::new(help.l - sw, 0.0, help.l, TITLE_H);
    let ocr = R::new(paste.l - sw, 0.0, paste.l, TITLE_H);
    let hole = R::new(MARGIN, TITLE_H, w - MARGIN, (h - PANEL_H).max(TITLE_H + 40.0));
    let status = R::new(MARGIN, hole.b + 10.0, w - MARGIN, hole.b + 10.0 + STATUS_H);
    let copy = R::new(status.r - if is_narrow(w) { 30.0 } else { 40.0 }, status.t, status.r, status.b);
    let card = R::new(MARGIN, status.b + 8.0, w - MARGIN, h - MARGIN);
    // while help is open the hole is closed and the panel uses the whole window
    let help_panel = R::new(MARGIN, TITLE_H + 4.0, w - MARGIN, h - MARGIN);
    Layout { w, h, hole, ocr, paste, help, pin, min, close, status, copy, card, notice: None, help_panel }
}

/// Make room for a notice: a strip at the bottom of the card area.
fn with_notice(mut l: Layout) -> Layout {
    let strip = R::new(l.card.l, l.card.b - NOTICE_H, l.card.r, l.card.b);
    l.card.b = strip.t - NOTICE_GAP;
    l.notice = Some(strip);
    l
}

/// Text area of the notice strip, right of its icon.
fn notice_text(strip: R) -> R {
    R::new(strip.l + 28.0, strip.t, strip.r, strip.b)
}

fn tone_color(t: Tone, p: &Palette) -> Rgba {
    match t {
        Tone::Accent => p.accent,
        Tone::Ok => p.ok,
        Tone::Warn => p.warn,
        Tone::Danger => p.danger,
    }
}

fn help_title(window_w: f32, lang: Lang) -> &'static str {
    if is_narrow(window_w) { lang.pick("說明", "Help") } else { lang.pick("說明與元件清單", "Help & components") }
}

/// Between the help icon and the version.
fn help_title_area(head: R) -> R {
    R::new(head.l + 24.0, head.t, head.r - 50.0, head.b)
}

/// Heading row of the help panel.
fn help_head(panel: R) -> R {
    let inner = panel.inset(14.0, 10.0);
    R::new(inner.l, inner.t, inner.r, inner.t + 26.0)
}

/// Scrollable part of the help panel, below its heading.
fn help_body(panel: R) -> R {
    R::new(panel.l + 1.0, panel.t + 42.0, panel.r - 1.0, panel.b - 4.0)
}

/// Height of the help text visible at once.
fn help_view(panel: R) -> f32 {
    help_body(panel).h() - 8.0
}

/// Height of the result visible at once.
fn card_view(card: R) -> f32 {
    card.inset(12.0, 10.0).h()
}

/// The app icon (10..36) is drawn only when it does not collide with the title buttons.
fn show_app_icon(l: &Layout) -> bool {
    l.ocr.l >= 40.0
}

const TITLE: &str = "QR Reader RS";

fn show_title(l: &Layout) -> bool {
    l.ocr.l - 40.0 >= 84.0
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

/// Width of the countdown without words ("30s").
const COUNTDOWN_SHORT: f32 = 30.0;

/// Countdown text and the width reserved for it.
fn countdown(secret: Option<u32>, clip: Option<u32>, long: bool, lang: Lang) -> Option<(String, f32)> {
    match (secret, clip) {
        (Some(n), _) if long => Some((tr!(lang, format!("{n} 秒後清除"), format!("clears in {n} s")), 90.0)),
        (None, Some(n)) if long => Some((tr!(lang, format!("{n} 秒後清除剪貼簿"), format!("clipboard clears in {n} s")), 130.0)),
        (Some(n), _) | (None, Some(n)) => Some((format!("{n}s"), COUNTDOWN_SHORT)),
        _ => None,
    }
}

/// Parts of the status row left of the buttons.
struct StatusAreas {
    icon: Option<R>,
    /// `None` when there is no room for text.
    label: Option<R>,
    countdown: Option<R>,
}

/// Width of the status icon.
const STATUS_ICON_W: f32 = 22.0;

fn status_areas(l: &Layout, buttons: &StatusButtons, countdown_w: Option<f32>, has_icon: bool) -> StatusAreas {
    let s = l.status;
    let gap = 6.0;
    let mut right = buttons.left(l) - gap;
    let countdown = countdown_w.map(|w| R::new(right - w, s.t, right, s.b));
    if let Some(c) = countdown {
        right = c.l - gap;
    }
    let icon = has_icon.then(|| R::new(s.l, s.t, s.l + STATUS_ICON_W, s.b));
    let left = icon.map_or(s.l, |i| i.r + gap);
    let label = (left < right).then(|| R::new(left, s.t, right, s.b));
    StatusAreas { icon, label, countdown }
}

/// `text` as two lines: divided at a separator, the last one first, or wrapped anywhere.
fn two_line_forms(text: &str) -> Vec<String> {
    let sep = " · ";
    let divided = text.rmatch_indices(sep).map(|(i, _)| format!("{}\n{}", &text[..i], &text[i + sep.len()..]));
    divided.chain(std::iter::once(text.to_string())).collect()
}

fn status_buttons(l: &Layout, has_result: bool, has_secret: bool, has_extra: bool) -> StatusButtons {
    if !has_result {
        return StatusButtons::default();
    }
    let step = if is_narrow(l.w) { 30.0 } else { 38.0 };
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

fn wipe_decoded(found: &mut [qr_reader_rs::decode::Decoded]) {
    for d in found {
        qr_reader_rs::wipe::string(&mut d.text);
    }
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

fn layout_height(tl: &IDWriteTextLayout) -> Option<f32> {
    let mut m = Default::default();
    // SAFETY: `m` outlives the call that fills it.
    unsafe { tl.GetMetrics(&mut m) }.ok()?;
    Some(m.height)
}

/// Where a range of text is, relative to the layout; one box per line it covers.
fn range_boxes(tl: &IDWriteTextLayout, start: u32, len: u32) -> Vec<R> {
    let mut m = vec![DWRITE_HIT_TEST_METRICS::default(); 4];
    let mut count = 0u32;
    // SAFETY: the slice carries its own length; `count` outlives the calls.
    let mut result = unsafe { tl.HitTestTextRange(start, len, 0.0, 0.0, Some(&mut m), &mut count) };
    if count as usize > m.len() {
        m.resize(count as usize, Default::default());
        result = unsafe { tl.HitTestTextRange(start, len, 0.0, 0.0, Some(&mut m), &mut count) };
    }
    if result.is_err() {
        return Vec::new();
    }
    m.truncate(count as usize);
    m.iter().map(|h| R::new(h.left, h.top, h.left + h.width, h.top + h.height)).collect()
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
                 授權全文：{GPL_URL}（亦收錄於每個發布版本的原始碼壓縮檔）\n原始碼：{}\n",
                env!("CARGO_PKG_REPOSITORY")
            ),
            format!(
                "This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version (GPL-3.0-or-later).\n\
                 This program comes with ABSOLUTELY NO WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n\
                 Full license: {GPL_URL} (also included in the source archive of every release)\nSource: {}\n",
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

/// Most suspicious ranges marked in the content, and most findings listed. Ordinary content has
/// far fewer; without a limit, laying out hostile content takes seconds.
const MAX_MARKS: usize = 1000;
const MAX_FINDINGS: usize = 20;

/// Whether `units` is nothing but `⟦U+…⟧` markers, which stand for hidden characters.
fn is_marker_text(units: &[u16]) -> bool {
    const START: [u16; 3] = [0x27E6, b'U' as u16, b'+' as u16];
    const END: u16 = 0x27E7;
    let mut rest = units;
    while let Some(code) = rest.strip_prefix(&START) {
        let digits = code.iter().take_while(|&&u| u8::try_from(u).is_ok_and(|b| b.is_ascii_hexdigit())).count();
        if digits == 0 || code.get(digits) != Some(&END) {
            return false;
        }
        rest = &code[digits + 1..];
    }
    rest.is_empty() && !units.is_empty()
}

/// The ranges to mark, in the order of the text, and how many are left out. Hidden characters
/// give way first: their markers show them anyway, a look-alike letter is only seen when marked.
fn select_marks(display: &str, highlights: &[(u32, u32)]) -> (Vec<(u32, u32)>, usize) {
    let left_out = highlights.len().saturating_sub(MAX_MARKS);
    if left_out == 0 {
        return (highlights.to_vec(), 0);
    }
    let mut units = wide(display);
    let hidden = |&(start, len): &(u32, u32)| {
        let start = start as usize;
        units.get(start..start.saturating_add(len as usize)).is_some_and(is_marker_text)
    };
    let (last, mut marks): (Vec<_>, Vec<_>) = highlights.iter().copied().partition(hidden);
    marks.extend(last);
    marks.truncate(MAX_MARKS);
    marks.sort_unstable();
    qr_reader_rs::wipe::units(&mut units);
    (marks, left_out)
}

/// The list of findings and the UTF-16 range of each. The most severe come first, so what is
/// left out is never worse than what is listed. `unmarked`: see `select_marks`.
fn findings_text(findings: &[Finding], unmarked: usize, lang: Lang) -> (String, Vec<(u32, u32, Severity)>) {
    let mut text = String::new();
    let mut ranges = Vec::new();
    let mut start = 0;
    for f in findings.iter().take(MAX_FINDINGS) {
        let line = text.len();
        text.push_str("• ");
        text.push_str(&f.text);
        text.push('\n');
        let len = text[line..].encode_utf16().count() as u32;
        ranges.push((start, len, f.severity));
        start += len;
    }
    if let Some(more) = findings.len().checked_sub(MAX_FINDINGS).filter(|&n| n > 0) {
        text.push_str(&tr!(lang, format!("…另有 {more} 項未列出\n"), format!("… {more} more not listed\n")));
    }
    if unmarked > 0 {
        text.push_str(&tr!(lang, format!("…另有 {unmarked} 處未標示"), format!("… {unmarked} more not marked")));
    }
    text.truncate(text.trim_end().len());
    (text, ranges)
}

/// What the layout of a result depends on, apart from the result itself.
#[derive(Clone, Copy, PartialEq)]
struct CardKey {
    width: f32,
    dpi: u32,
    dark: bool,
    lang: Lang,
}

/// Laid-out result; drawing effects reference brushes of the current render target.
/// Independent of the scroll position. Dropped together with the result.
struct CardCache {
    key: CardKey,
    /// Text of the findings box and its height.
    findings: Option<(IDWriteTextLayout, f32)>,
    /// Decoded content and its height.
    content: Option<(IDWriteTextLayout, f32)>,
    /// Backgrounds of suspicious characters, relative to the content.
    marks: Vec<R>,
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
    card_cache: Option<CardCache>,
    card_sb: Option<Scrollbar>,
    drag: Option<Drag>,
    topmost: bool,
    /// (clipboard sequence number, seconds left); 0 seconds: clearing failed and is tried again
    clip: Option<(u32, u32)>,
    /// Seconds until a secret result is wiped from the screen.
    secret_left: Option<u32>,
    shared: capture::Shared,
    worker: Option<std::thread::JoinHandle<()>>,
    /// Decoded base64 text candidates; `current` shows the selected one.
    b64: Option<B64View>,
    /// Decoded base64 that is not text (shown only as a size, saved on request).
    binary: Option<Vec<u8>>,
    /// Outcome of the last copy / OCR / paste / save action, if it needs a message.
    notice: Option<Notice>,
    ocr_busy: bool,
    /// The save dialog is open (its modal loop re-enters `wndproc`).
    saving: bool,
    paste: Paste,
    /// `TIMER_COUNTDOWN` is running.
    timer_on: bool,
    /// `with_app` is running: the App must not be freed.
    handling: bool,
}

impl App {
    fn new(hwnd: HWND, bg_enabled: bool) -> windows::core::Result<Self> {
        let shared: capture::Shared =
            Arc::new(Mutex::new(capture::State { background: bg_enabled, ..Default::default() }));
        let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
        let lang = Lang::from_langid(unsafe { GetUserDefaultUILanguage() });
        let mut app = Self::assemble(hwnd, dpi, lang, theme::system_is_dark(), bg_enabled, shared.clone())?;
        app.worker = Some(capture::spawn(hwnd, shared));
        Ok(app)
    }

    fn assemble(
        hwnd: HWND,
        dpi: u32,
        lang: Lang,
        dark: bool,
        bg_enabled: bool,
        shared: capture::Shared,
    ) -> windows::core::Result<Self> {
        let d2d: ID2D1Factory = sys::d2d1_create_factory()?;
        let dw: IDWriteFactory = sys::dwrite_create_factory()?;
        let fonts = make_fonts(&dw)?;
        Ok(App {
            hwnd,
            d2d,
            dw,
            rt: None,
            fonts,
            dpi,
            lang,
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
            card_cache: None,
            card_sb: None,
            drag: None,
            topmost: true,
            clip: None,
            secret_left: None,
            shared,
            worker: None,
            b64: None,
            binary: None,
            notice: None,
            ocr_busy: false,
            saving: false,
            paste: Paste::Idle,
            timer_on: false,
            handling: false,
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
        let l = layout(w as f32 / s, h as f32 / s);
        if self.notice.is_some() { with_notice(l) } else { l }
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
        status_buttons(l, self.has_result(), has_secret, self.extra_button().is_some())
    }

    /// The save or next-candidate button of a base64 result, when it has one.
    fn extra_button(&self) -> Option<Hit> {
        if self.binary.is_some() {
            Some(Hit::Save)
        } else {
            self.b64.as_ref().is_some_and(|v| v.texts.len() > 1).then_some(Hit::NextCandidate)
        }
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
                    let _ = PostMessageW(Some(self.hwnd), WM_APP_MINIMIZE, WPARAM(0), LPARAM(0));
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
                Hit::Paste => self.request_paste(),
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

    /// Whether the window must stay: something on the call stack still uses the App.
    fn in_use(&self) -> bool {
        self.handling || self.saving || self.paste == Paste::Reading
    }

    /// A running timer is left alone: starting it again would put off its next tick.
    fn start_timer(&mut self) {
        if !self.timer_on {
            self.timer_on = unsafe { SetTimer(Some(self.hwnd), TIMER_COUNTDOWN, 1000, None) } != 0;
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
        let copied = clipboard::set_text(self.hwnd, text);
        self.copy_finished(copied, is_secret);
    }

    /// Start the countdown of copied text, or tell that nothing was copied.
    fn copy_finished(&mut self, copied: windows::core::Result<u32>, is_secret: bool) {
        match copied {
            Ok(seq) => {
                self.clip = Some((seq, CLEAR_SECONDS));
                if is_secret {
                    // keep screen and clipboard in step: both go away together
                    self.secret_left = Some(CLEAR_SECONDS);
                }
                self.start_timer();
                self.drop_notice();
            }
            Err(_) => self.set_notice(Notice::CopyFailed),
        }
        self.invalidate();
    }

    /// Wipe the clipboard if it still holds what we copied. If another program holds it open
    /// for longer than `limit`, `tick` tries again.
    fn clear_clipboard(&mut self, limit: std::time::Duration) {
        if let Some((seq, _)) = self.clip {
            self.clip = after_clear(seq, clipboard::clear_if_ours(self.hwnd, seq, limit));
        }
    }

    /// The timer runs while there is something to count down or a clipboard to clear.
    fn stop_timer_when_idle(&mut self) {
        if self.clip.is_none() && self.secret_left.is_none() {
            self.timer_on = false;
            unsafe {
                let _ = KillTimer(Some(self.hwnd), TIMER_COUNTDOWN);
            }
        }
    }

    /// Remove the result from the screen and from memory; also wipe the
    /// clipboard if it still holds what we copied.
    fn clear_result(&mut self) {
        self.clear_clipboard(clipboard::OPEN_LIMIT);
        self.card_cache = None;
        if let Some(mut a) = self.current.take() {
            a.scrub();
        }
        self.drop_b64();
        self.notice = None;
        self.secret_left = None;
        self.extra = 0;
        self.scroll = 0.0;
        self.content_h = 0.0;
        self.stop_timer_when_idle();
        self.invalidate();
    }

    fn tick(&mut self) {
        if let Some((seq, left)) = self.clip {
            if !clipboard::is_ours(self.hwnd, seq) {
                // user copied something else – leave it alone
                self.clip = None;
            } else if left <= 1 {
                self.clear_clipboard(clipboard::OPEN_LIMIT);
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
        self.stop_timer_when_idle();
        self.invalidate();
    }

    fn take_result(&mut self) {
        let found = self.shared.lock().unwrap_or_else(|e| e.into_inner()).result.take();
        if let Some(mut found) = found {
            if let Some(first) = found.first() {
                self.drop_b64();
                self.notice = None;
                let a = analyze(&first.text, first.invalid_utf8, self.lang);
                self.present(a);
                self.extra = found.len() - 1;
            }
            wipe_decoded(&mut found);
        }
    }

    /// Show `a` as the current result (replacing and wiping the previous one).
    fn present(&mut self, a: Analysis) {
        self.card_cache = None;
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
        self.content_h = 0.0; // unknown until painted: do not scroll by the old height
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

    fn set_notice(&mut self, n: Notice) {
        self.notice = Some(n);
        self.invalidate();
    }

    /// Remove the notice; the card grows back, so its scroll range gets shorter.
    fn drop_notice(&mut self) {
        if self.notice.take().is_some() {
            self.clamp_scroll();
            self.invalidate();
        }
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
            Err(OcrError::NoEngine) => self.set_notice_alone(Notice::OcrNoEngine),
            Err(OcrError::Failed) => self.set_notice_alone(Notice::OcrFailed),
        }
    }

    /// Ask `wndproc` to read the clipboard (see `WM_APP_PASTE`).
    fn request_paste(&mut self) {
        if self.help {
            self.set_help(false);
        }
        // a running OCR request would replace whatever is pasted now
        if self.ocr_busy || self.paste != Paste::Idle {
            return;
        }
        if unsafe { PostMessageW(Some(self.hwnd), WM_APP_PASTE, WPARAM(0), LPARAM(0)) }.is_ok() {
            self.paste = Paste::Queued;
        }
    }

    /// Whether to read the clipboard now. Only for a paste that was asked for in this window:
    /// other programs can post messages too.
    fn begin_paste(&mut self) -> bool {
        if self.paste != Paste::Queued {
            return false;
        }
        self.paste = if self.ocr_busy { Paste::Idle } else { Paste::Reading };
        self.paste == Paste::Reading
    }

    /// Decode the clipboard text as base64.
    fn end_paste(&mut self, read: windows::core::Result<Pasted>) {
        self.paste = Paste::Idle;
        // read before clearing: clearing wipes the clipboard if it still holds our copy
        match read {
            Ok(Pasted::Text(mut t)) => {
                // exact decoding only: clipboard text has no OCR misreads
                let o = b64::classify(&t, false);
                qr_reader_rs::wipe::string(&mut t);
                self.show_outcome(o);
            }
            Ok(Pasted::Empty) => self.set_notice_alone(Notice::ClipboardEmpty),
            Ok(Pasted::TooLong) => self.set_notice_alone(Notice::ClipboardTooLong),
            Err(_) => self.set_notice_alone(Notice::ClipboardUnreadable),
        }
    }

    /// Clear the current result and show `n`.
    fn set_notice_alone(&mut self, n: Notice) {
        self.clear_result();
        self.set_notice(n);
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
            Outcome::Invalid { complete: true } => self.set_notice(Notice::NotBase64),
            Outcome::Invalid { complete: false } => self.set_notice(Notice::NoBase64WithinLimit),
            Outcome::TooLong => self.set_notice(Notice::TextTooLong),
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
        self.drop_notice(); // it was about the previous candidate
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
            save::SaveOutcome::Saved => self.set_notice(Notice::Saved),
            save::SaveOutcome::Cancelled => {}
            save::SaveOutcome::DialogFailed => self.set_notice(Notice::SaveDialogFailed),
            save::SaveOutcome::WriteFailed => self.set_notice(Notice::SaveFailed),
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
        // first: the scanner ends while the clipboard is being cleared
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).quit = true;
        self.clear_clipboard(clipboard::EXIT_LIMIT); // when the session ends; WM_CLOSE has done it already
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
        // drop decoded content from memory as soon as possible
        self.card_cache = None;
        if let Some(mut a) = self.current.take() {
            a.scrub();
        }
        self.drop_b64();
        // results that the scanner has handed over but this thread has not taken
        let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut found) = shared.result.take() {
            wipe_decoded(&mut found);
        }
        if let Some(Ok(mut o)) = shared.ocr_result.take() {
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
            // their brushes belonged to the old render target
            self.help_cache = None;
            self.card_cache = None;
        }
        self.rt.clone()
    }

    fn text_layout(&self, s: &str, f: &IDWriteTextFormat, width: f32) -> Option<(IDWriteTextLayout, f32)> {
        let tl = self.new_layout(s, f, width)?;
        let h = layout_height(&tl)?;
        Some((tl, h))
    }

    /// A text layout that has not been measured yet: styles set now cost no second layout pass.
    fn new_layout(&self, s: &str, f: &IDWriteTextFormat, width: f32) -> Option<IDWriteTextLayout> {
        unsafe {
            let _ = f.SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
            let _ = f.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
            let _ = f.SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
            let mut w = wide(s);
            let tl = self.dw.CreateTextLayout(&w, f, width.max(10.0), 100_000.0);
            qr_reader_rs::wipe::units(&mut w);
            let tl = tl.ok()?;
            let _ = tl.SetWordWrapping(DWRITE_WORD_WRAPPING_EMERGENCY_BREAK);
            Some(tl)
        }
    }

    /// Lay out the result `a` for the card.
    fn lay_out_card(&self, g: &G, p: &Palette, a: &Analysis, key: CardKey) -> CardCache {
        let (marked, unmarked) = select_marks(&a.display, &a.highlights);
        let mut findings = None;
        if !a.findings.is_empty() {
            let (mut txt, ranges) = findings_text(&a.findings, unmarked, self.lang);
            findings = self.text_layout(&txt, &self.fonts.small, key.width - 16.0);
            qr_reader_rs::wipe::string(&mut txt);
            if let Some((tl, _)) = &findings {
                let (danger, warn) = (g.brush(p.danger), g.brush(p.warn));
                for (s, n, severity) in ranges {
                    let r = DWRITE_TEXT_RANGE { startPosition: s, length: n };
                    if let Some(b) = if severity == Severity::Danger { &danger } else { &warn } {
                        let _ = unsafe { tl.SetDrawingEffect(b, r) };
                    }
                }
            }
        }

        let mut shown = a.display.clone();
        if a.truncated {
            shown.push_str(self.lang.pick("\n…（內容過長，已截斷顯示）", "\n… (too long, truncated)"));
        }
        let content = self.new_layout(&shown, &self.fonts.mono, key.width);
        qr_reader_rs::wipe::string(&mut shown);
        let mut marks = Vec::new();
        if let Some(tl) = &content {
            let red = g.brush(p.danger);
            for &(s, n) in &marked {
                let r = DWRITE_TEXT_RANGE { startPosition: s, length: n };
                unsafe {
                    if let Some(b) = &red {
                        let _ = tl.SetDrawingEffect(b, r);
                    }
                    let _ = tl.SetUnderline(true, r);
                    let _ = tl.SetFontWeight(DWRITE_FONT_WEIGHT_SEMI_BOLD, r);
                }
            }
            for &(s, n) in &marked {
                marks.extend(range_boxes(tl, s, n));
            }
        }
        let content = content.and_then(|tl| layout_height(&tl).map(|h| (tl, h)));
        CardCache { key, findings, content, marks }
    }

    /// The first of `texts` that fits the status row without being cut, and its index:
    /// on one line, or on two lines of small text.
    fn fit_label(&self, texts: &[String], width: f32) -> Option<(IDWriteTextLayout, usize)> {
        texts.iter().enumerate().find_map(|(i, t)| {
            let one = std::iter::once((t.clone(), &self.fonts.body, 1));
            let two = two_line_forms(t).into_iter().map(|t| (t, &self.fonts.small, 2));
            let layout = one.chain(two).find_map(|(t, font, lines)| self.label_layout(&t, font, lines, width))?;
            Some((layout, i))
        })
    }

    /// Lay out `text` in the status row, or `None` when it needs more than `lines` lines.
    fn label_layout(&self, text: &str, font: &IDWriteTextFormat, lines: u32, width: f32) -> Option<IDWriteTextLayout> {
        // word joiners: a key name such as Ctrl+Shift+C stays on one line
        let text = text.replace('+', "\u{2060}+\u{2060}");
        // SAFETY: plain calls on live DirectWrite objects of this thread; the text is copied by
        // CreateTextLayout and `m` outlives the call that fills it.
        unsafe {
            let tl = self.dw.CreateTextLayout(&wide(&text), font, width, STATUS_H).ok()?;
            tl.SetWordWrapping(DWRITE_WORD_WRAPPING_WHOLE_WORD).ok()?;
            tl.SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING).ok()?;
            tl.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER).ok()?;
            if lines == 2 {
                // fallback fonts for Chinese have taller lines: keep both inside the row
                tl.SetLineSpacing(DWRITE_LINE_SPACING_METHOD_UNIFORM, STATUS_H / 2.0, STATUS_H / 2.0 * 0.8).ok()?;
            }
            let mut m = Default::default();
            tl.GetMetrics(&mut m).ok()?;
            (m.lineCount <= lines && m.width <= width).then_some(tl)
        }
    }

    /// Place the parts of the status row, with the countdown text if one is shown.
    /// The countdown is written out only where the full label still fits beside it.
    fn arrange_status(&self, l: &Layout, buttons: &StatusButtons, line: &StatusLine) -> (StatusAreas, Option<String>) {
        let has_icon = line.icon.is_some();
        // no seconds left: clearing is being retried, there is nothing to count down
        let clip = self.clip.map(|(_, n)| n).filter(|&n| n > 0);
        for long in [true, false] {
            let Some((text, w)) = countdown(self.secret_left, clip, long, self.lang) else { break };
            let areas = status_areas(l, buttons, Some(w), has_icon);
            let fits = areas.label.is_some_and(|r| self.fit_label(&line.texts[..1], r.w()).is_some());
            // a hint may take the place of the countdown while a button is hovered, a label may not
            if fits || (!long && has_icon) {
                return (areas, Some(text));
            }
        }
        (status_areas(l, buttons, None, has_icon), None)
    }

    /// Text of the card while it shows no result.
    fn card_message(&self) -> &'static str {
        if self.binary.is_some() {
            return self.lang.pick(
                "解碼結果不是文字，不會顯示。\n可按磁片圖示另存檔案；內容未經驗證，請勿直接執行。",
                "The decoded data is not text and is not shown.\nThe disk icon saves it to a file; the content is unverified, do not run it.",
            );
        }
        self.notice.and_then(|n| n.detail(self.lang)).unwrap_or(self.lang.pick(
            "將 QR Code 對準上方透明區域\n或用 OCR／貼上 解碼 base64",
            "Point the clear area above at a QR code\nor decode base64 with OCR / Paste",
        ))
    }

    fn paint(&mut self) {
        let Some(hrt) = self.ensure_rt() else { return };
        if let Err(e) = self.paint_to(&hrt) {
            if e.code() == D2DERR_RECREATE_TARGET {
                self.rt = None;
                self.bg_bitmap = None;
                self.invalidate();
            }
        }
    }

    /// Draw the whole window to `rt`.
    fn paint_to(&mut self, rt: &ID2D1RenderTarget) -> windows::core::Result<()> {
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
            self.paint_notice(&g, &p, &l);
        }

        unsafe { rt.EndDraw(None, None) }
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
        let title = if show_title(l) { TITLE } else { "" };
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

    fn status_line(&self) -> StatusLine {
        let hint = match self.hover {
            Hit::Copy if self.current.is_none() => Vec::new(),
            h => button_hint(h, self.lang),
        };
        let shown = match (&self.current, &self.binary) {
            (Some(a), _) => Shown::Text { kind: &a.kind, level: a.level() },
            (None, Some(b)) => Shown::Binary(b.len()),
            (None, None) => Shown::Nothing,
        };
        let candidates = self.b64.as_ref().filter(|v| v.texts.len() > 1 || !v.complete).map(|v| Candidates {
            index: v.index,
            count: v.texts.len(),
            complete: v.complete,
        });
        status_line(&StatusInput { hint: &hint, ocr_busy: self.ocr_busy, shown, candidates, more: self.extra }, self.lang)
    }

    fn paint_notice(&self, g: &G, p: &Palette, l: &Layout) {
        let (Some(n), Some(r)) = (self.notice, l.notice) else { return };
        let (glyph, c) = if n.is_success() { (IC_OK, p.ok) } else { (IC_WARN, p.text2) };
        g.icon(glyph, &self.fonts.icon, R::new(r.l, r.t, r.l + 22.0, r.b), c);
        g.text(
            n.text(self.lang),
            &self.fonts.small,
            notice_text(r),
            p.text,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
        );
    }

    fn paint_status(&self, g: &G, p: &Palette, l: &Layout) {
        let buttons = self.status_buttons(l);
        let line = self.status_line();

        let (areas, countdown) = self.arrange_status(l, &buttons, &line);
        if let (Some(txt), Some(r)) = (&countdown, areas.countdown) {
            g.text(txt, &self.fonts.small, r, p.text2, DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        }

        // left: state (or a hint for the hovered button)
        if let (Some((glyph, tone)), Some(r)) = (line.icon, areas.icon) {
            g.icon(glyph, &self.fonts.icon, r, tone_color(tone, p));
        }
        if let Some(r) = areas.label {
            if let (Some((tl, _)), Some(b)) = (self.fit_label(&line.texts, r.w()), g.brush(p.text)) {
                unsafe { g.rt.DrawTextLayout(v2(r.l, r.t), &tl, &b, D2D1_DRAW_TEXT_OPTIONS_NONE) };
            }
        }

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
            if let (Some((tl, _)), Some(b)) = (self.text_layout(self.card_message(), &self.fonts.body, inner.w()), g.brush(p.text2)) {
                unsafe {
                    let _ = tl.SetMaxHeight(inner.h());
                    let _ = tl.SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
                    let _ = tl.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
                    g.rt.DrawTextLayout(v2(inner.l, inner.t), &tl, &b, D2D1_DRAW_TEXT_OPTIONS_CLIP);
                }
            }
            self.content_h = 0.0;
            self.card_sb = None;
            return;
        };

        unsafe {
            g.rt.PushAxisAlignedClip(&card.inset(2.0, 2.0).d2d(), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        }
        let width = inner.w() - 6.0;
        let mut y = inner.t - self.scroll;

        let key = CardKey { width, dpi: self.dpi, dark: self.dark, lang: self.lang };
        // taken out like the result, and put back below
        let cache = match self.card_cache.take() {
            Some(c) if c.key == key => c,
            _ => self.lay_out_card(g, p, &a, key),
        };

        // --- findings box ---
        if let Some(level) = level {
            let (fg, bg, head) = if level == Severity::Danger {
                (p.danger, p.danger_bg, self.lang.pick("偵測到可疑內容", "Suspicious content"))
            } else {
                (p.warn, p.warn_bg, self.lang.pick("請留意", "Caution"))
            };
            let head_h = 22.0;
            if let Some((tl, h)) = &cache.findings {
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
                    unsafe { g.rt.DrawTextLayout(v2(inner.l + 8.0, y + head_h), tl, &b, D2D1_DRAW_TEXT_OPTIONS_NONE) };
                }
                y = boxr.b + 10.0;
            }
        }

        // --- decoded content (rendered safely) ---
        if let Some((tl, h)) = &cache.content {
            // tinted background behind every suspicious character in view
            if let Some(b) = g.brush(p.danger_bg) {
                for m in &cache.marks {
                    let r = R::new(inner.l + m.l - 1.0, y + m.t, inner.l + m.r + 1.0, y + m.b);
                    if r.b >= card.t && r.t <= card.b {
                        let rr = D2D1_ROUNDED_RECT { rect: r.d2d(), radiusX: 2.0, radiusY: 2.0 };
                        unsafe { g.rt.FillRoundedRectangle(&rr, &b) };
                    }
                }
            }
            if let Some(b) = g.brush(p.text) {
                unsafe { g.rt.DrawTextLayout(v2(inner.l, y), tl, &b, D2D1_DRAW_TEXT_OPTIONS_NONE) };
            }
            y += h;
        }
        self.card_cache = Some(cache);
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
        let head = help_head(r);

        g.icon(IC_HELP, &self.fonts.icon, R::new(head.l, head.t, head.l + 18.0, head.b), p.accent);
        g.text(help_title(l.w, self.lang), &self.fonts.body_bold, help_title_area(head), p.text,
            DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        g.text(concat!("v", env!("CARGO_PKG_VERSION")), &self.fonts.small, head, p.text2,
            DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        g.line(inner.l, head.b + 4.0, inner.r, head.b + 4.0, p.card_border, 1.0);

        // body (scrollable)
        let body_r = help_body(r);
        unsafe {
            g.rt.PushAxisAlignedClip(&body_r.d2d(), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        }
        let view = help_view(r);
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
        let view = card_view(self.layout().card);
        let max = (self.content_h - view).max(0.0);
        self.scroll = self.scroll.clamp(0.0, max);
    }

    /// Scroll the help panel while it is open, otherwise the result card.
    fn scroll_by_key(&mut self, step: ScrollStep) {
        let l = self.layout();
        if self.help {
            let content = self.help_cache.as_ref().map(|c| c.height);
            self.help_scroll = scrolled(self.help_scroll, step, help_view(l.help_panel), content);
        } else {
            self.scroll = scrolled(self.scroll, step, card_view(l.card), Some(self.content_h));
        }
        self.invalidate();
    }

    fn key_down(&mut self, k: KeyPress) {
        let c = KeyContext { help: self.help, has_result: self.has_result(), extra: self.extra_button() };
        match key_action(k, c) {
            Some(KeyAction::Click(h)) => self.click(h),
            Some(KeyAction::Scroll(step)) => self.scroll_by_key(step),
            None => {}
        }
    }

    /// The caller then moves the window to the suggested rectangle.
    fn set_dpi(&mut self, dpi: u32) {
        self.dpi = dpi.max(96);
        if let Some(rt) = &self.rt {
            unsafe { rt.SetDpi(self.dpi as f32, self.dpi as f32) };
        }
    }

    /// Handle a message. `None`: the default window procedure has to run as well; `wndproc`
    /// calls it afterwards, because it can send further messages or run a modal loop (moving
    /// and sizing) and must not do so while the App is borrowed.
    fn handle(&mut self, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
        let hwnd = self.hwnd;
        unsafe {
            let result = match msg {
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
                    return None;
                }
                WM_GETMINMAXINFO => {
                    let mmi = lp.0 as *mut MINMAXINFO;
                    if !mmi.is_null() {
                        let s = self.scale();
                        (*mmi).ptMinTrackSize = POINT { x: (MIN_W * s) as i32, y: (MIN_H * s) as i32 };
                    }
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
                        return Some(LRESULT(0));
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
                    return None;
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
                        return Some(LRESULT(0));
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
                    let down = |vk: VIRTUAL_KEY| GetKeyState(vk.0 as i32) < 0;
                    self.key_down(KeyPress {
                        vk: wp.0 as u16,
                        ctrl: down(VK_CONTROL),
                        shift: down(VK_SHIFT),
                        alt: down(VK_MENU),
                        repeat: is_key_repeat(lp),
                    });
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
                    return None;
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
                _ => return None,
            };
            Some(result)
        }
    }
}

/// Use the App for a message. WM_CLOSE is refused until `f` returns, because the messages that
/// arrive meanwhile re-enter `wndproc`.
unsafe fn with_app<T>(app: *mut App, f: impl FnOnce(&mut App) -> T) -> T {
    let outer = std::mem::replace(&mut (*app).handling, true);
    let result = f(&mut *app);
    (*app).handling = outer;
    result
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
    // Destroy outside any borrow of the App: WM_NCDESTROY frees it. Not while it is in use
    // further up the call stack: by the modal loop of the save dialog, or by a clipboard call
    // that waits for another program and lets messages in.
    if msg == WM_CLOSE {
        if !ptr.is_null() {
            if (*ptr).in_use() {
                return LRESULT(0);
            }
            // before WM_DESTROY, when the window no longer counts as the clipboard owner
            with_app(ptr, |app| app.clear_clipboard(clipboard::EXIT_LIMIT));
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
    if msg == WM_APP_PASTE {
        // No `&mut App` is held while the clipboard is read, as for the save dialog.
        if (*ptr).begin_paste() {
            let read = clipboard::read_text(hwnd, b64::MAX_INPUT);
            // still valid: WM_CLOSE is refused while reading
            with_app(ptr, |app| app.end_paste(read));
        }
        return LRESULT(0);
    }
    if msg == WM_APP_MINIMIZE {
        let _ = ShowWindow(hwnd, SW_MINIMIZE);
        return LRESULT(0);
    }
    if msg == WM_DPICHANGED {
        let r = *(lp.0 as *const RECT);
        (*ptr).set_dpi((wp.0 & 0xFFFF) as u32);
        // sends WM_SIZE before it returns
        let _ = SetWindowPos(hwnd, None, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
        return LRESULT(0);
    }
    if msg == WM_NCDESTROY {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        drop(Box::from_raw(ptr));
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    #[cfg(test)]
    window_tests::note_nested((*ptr).handling, msg);
    with_app(ptr, |app| app.handle(msg, wp, lp)).unwrap_or_else(|| DefWindowProcW(hwnd, msg, wp, lp))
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

#[cfg(test)]
mod key_tests {
    use super::*;
    use windows::Win32::UI::Input::KeyboardAndMouse::VK_A;

    const CTRL_KEYS: [(VIRTUAL_KEY, Hit); 5] =
        [(VK_R, Hit::Ocr), (VK_V, Hit::Paste), (VK_N, Hit::NextCandidate), (VK_S, Hit::Save), (VK_T, Hit::Pin)];
    const SCROLL_KEYS: [(VIRTUAL_KEY, ScrollStep); 4] = [
        (VK_UP, ScrollStep::LineUp),
        (VK_DOWN, ScrollStep::LineDown),
        (VK_PRIOR, ScrollStep::PageUp),
        (VK_NEXT, ScrollStep::PageDown),
    ];

    const ALL_BUTTONS: [Hit; 11] = [
        Hit::Ocr,
        Hit::Paste,
        Hit::Help,
        Hit::Pin,
        Hit::Min,
        Hit::Close,
        Hit::Copy,
        Hit::CopySecret,
        Hit::Clear,
        Hit::NextCandidate,
        Hit::Save,
    ];

    fn key(vk: VIRTUAL_KEY) -> KeyPress {
        KeyPress { vk: vk.0, ..Default::default() }
    }

    fn ctrl(vk: VIRTUAL_KEY) -> KeyPress {
        KeyPress { ctrl: true, ..key(vk) }
    }

    /// A state in which the button `h` can be clicked.
    fn usable(h: Hit) -> KeyContext {
        let extra = matches!(h, Hit::NextCandidate | Hit::Save).then_some(h);
        KeyContext { help: false, has_result: extra.is_some(), extra }
    }

    #[test]
    fn ctrl_keys_click_their_buttons() {
        for (vk, hit) in CTRL_KEYS {
            assert_eq!(key_action(ctrl(vk), usable(hit)), Some(KeyAction::Click(hit)), "{hit:?}");
        }
    }

    #[test]
    fn next_and_save_need_their_button() {
        for (vk, other) in [(VK_N, Some(Hit::Save)), (VK_N, None), (VK_S, Some(Hit::NextCandidate)), (VK_S, None)] {
            let c = KeyContext { help: false, has_result: true, extra: other };
            assert_eq!(key_action(ctrl(vk), c), None, "{vk:?} {other:?}");
        }
    }

    #[test]
    fn help_leaves_only_the_title_buttons_usable() {
        for (vk, hit) in CTRL_KEYS {
            let c = KeyContext { help: true, ..usable(hit) };
            // the status row is hidden while help is open, the title bar is not
            let expected = matches!(hit, Hit::Ocr | Hit::Paste | Hit::Pin).then_some(KeyAction::Click(hit));
            assert_eq!(key_action(ctrl(vk), c), expected, "{hit:?}");
        }
    }

    #[test]
    fn ctrl_keys_need_exactly_ctrl() {
        for (vk, hit) in CTRL_KEYS {
            let c = usable(hit);
            assert_eq!(key_action(key(vk), c), None, "{hit:?} without Ctrl");
            assert_eq!(key_action(KeyPress { shift: true, ..ctrl(vk) }, c), None, "{hit:?} with Shift");
            // AltGr reports Ctrl and Alt together
            assert_eq!(key_action(KeyPress { alt: true, ..ctrl(vk) }, c), None, "{hit:?} with Alt");
        }
    }

    #[test]
    fn holding_a_key_repeats_only_next_and_scrolling() {
        for (vk, hit) in CTRL_KEYS {
            let expected = (hit == Hit::NextCandidate).then_some(KeyAction::Click(hit));
            assert_eq!(key_action(KeyPress { repeat: true, ..ctrl(vk) }, usable(hit)), expected, "{hit:?}");
        }
        for (vk, step) in SCROLL_KEYS {
            let k = KeyPress { repeat: true, ..key(vk) };
            assert_eq!(key_action(k, KeyContext::default()), Some(KeyAction::Scroll(step)));
        }
    }

    #[test]
    fn scroll_keys_work_without_modifiers() {
        for (vk, step) in SCROLL_KEYS {
            for help in [false, true] {
                let c = KeyContext { help, ..Default::default() };
                assert_eq!(key_action(key(vk), c), Some(KeyAction::Scroll(step)), "{step:?}");
                assert_eq!(key_action(ctrl(vk), c), None, "{step:?} with Ctrl");
                assert_eq!(key_action(KeyPress { shift: true, ..key(vk) }, c), None, "{step:?} with Shift");
                assert_eq!(key_action(KeyPress { alt: true, ..key(vk) }, c), None, "{step:?} with Alt");
            }
        }
    }

    /// The keys that existed before: same conditions, extra modifiers and repeats included.
    #[test]
    fn earlier_keys_are_unchanged() {
        for bits in 0..64u32 {
            let on = |b: u32| bits & (1 << b) != 0;
            let with = |vk: VIRTUAL_KEY| KeyPress { vk: vk.0, ctrl: on(0), shift: on(1), alt: on(2), repeat: on(3) };
            let c = KeyContext { help: on(4), has_result: on(5), extra: None };
            let click = |yes: bool, h: Hit| yes.then_some(KeyAction::Click(h));
            assert_eq!(key_action(with(VK_ESCAPE), c), click(c.help, Hit::Help), "Esc {bits:06b}");
            assert_eq!(key_action(with(VK_F1), c), click(true, Hit::Help), "F1 {bits:06b}");
            assert_eq!(key_action(with(VK_DELETE), c), click(c.has_result, Hit::Clear), "Delete {bits:06b}");
            let copy = if on(1) { Hit::CopySecret } else { Hit::Copy };
            assert_eq!(key_action(with(VK_C), c), click(on(0), copy), "C {bits:06b}");
        }
    }

    #[test]
    fn bit_30_marks_a_repeat() {
        // repeat count 1, scan code of R; then the same with the previous-state bit
        assert!(!is_key_repeat(LPARAM(0x0013_0001)));
        assert!(is_key_repeat(LPARAM(0x4013_0001)));
        // the neighbouring bits (context code, transition state) do not count
        assert!(!is_key_repeat(LPARAM(0xA013_0001)));
    }

    #[test]
    fn hints_and_help_name_the_keys_in_both_languages() {
        let keys = [
            (Hit::Copy, "Ctrl+C"),
            (Hit::CopySecret, "Ctrl+Shift+C"),
            (Hit::Clear, "Delete"),
            (Hit::Help, "F1"),
            (Hit::Ocr, "Ctrl+R"),
            (Hit::Paste, "Ctrl+V"),
            (Hit::NextCandidate, "Ctrl+N"),
            (Hit::Save, "Ctrl+S"),
            (Hit::Pin, "Ctrl+T"),
        ];
        for (lang, help) in [(Lang::Zh, HELP_LINES_ZH), (Lang::En, HELP_LINES_EN)] {
            let help = help.concat();
            for (hit, name) in keys {
                assert!(button_hint(hit, lang).iter().all(|t| t.contains(name)) && button_hint(hit, lang).len() == 2, "hint {name}");
                assert!(help.contains(name), "help {name}");
            }
            for name in ["↑", "↓", "PageUp", "PageDown"] {
                assert!(help.contains(name), "help {name}");
            }
        }
        assert_eq!(HELP_LINES_ZH.len(), HELP_LINES_EN.len());
    }

    /// Every icon-only button explains itself.
    #[test]
    fn every_button_has_a_hint_in_both_languages() {
        for hit in ALL_BUTTONS {
            let (zh, en) = (button_hint(hit, Lang::Zh), button_hint(hit, Lang::En));
            assert!(!zh.is_empty() && !en.is_empty() && zh[0] != en[0], "{hit:?}");
        }
    }

    /// Measured with the real fonts, for every set of result buttons with and without a countdown.
    #[test]
    fn hints_are_never_cut() {
        for lang in [Lang::Zh, Lang::En] {
            for w in [MIN_W, 299.0, 300.0, DEFAULT_W] {
                let mut t = super::testing::TestApp::new(w, DEFAULT_H, 96, lang, true);
                if !t.has_ui_font() {
                    return;
                }
                let l = t.layout();
                for state in 0..12u32 {
                    let buttons = status_buttons(&l, true, state & 1 != 0, state & 2 != 0);
                    (t.secret_left, t.clip) = [(None, None), (Some(30), None), (None, Some((u32::MAX, 30)))][state as usize / 4];
                    for hit in ALL_BUTTONS {
                        let texts = button_hint(hit, lang);
                        let line = StatusLine { icon: None, texts: texts.clone() };
                        let (areas, countdown) = t.arrange_status(&l, &buttons, &line);
                        let room = areas.label.unwrap().w();
                        let fit = t.fit_label(&texts, room).map(|(_, i)| i);
                        // only the narrowest window is too small for the action and its key
                        assert!(fit == Some(0) || (w == MIN_W && fit.is_some()), "w={w} {state}: {texts:?} in {room}");
                        // and only a window narrower than the default hides the countdown for a hint
                        assert!(w < DEFAULT_W || countdown.is_some() == (state >= 4), "w={w} {state}: {texts:?}");
                    }
                }
                t.clip = None;
            }
        }
    }

    #[test]
    fn other_keys_do_nothing() {
        let c = KeyContext { help: false, has_result: true, extra: Some(Hit::Save) };
        assert_eq!(key_action(key(VK_A), c), None);
        assert_eq!(key_action(ctrl(VK_A), c), None);
    }
}

#[cfg(test)]
mod scroll_tests {
    use super::*;

    const STEPS: [ScrollStep; 4] = [ScrollStep::LineUp, ScrollStep::LineDown, ScrollStep::PageUp, ScrollStep::PageDown];

    #[test]
    fn a_line_moves_by_one_line() {
        assert_eq!(scrolled(100.0, ScrollStep::LineDown, 200.0, Some(1000.0)), 100.0 + LINE_H);
        assert_eq!(scrolled(100.0, ScrollStep::LineUp, 200.0, Some(1000.0)), 100.0 - LINE_H);
    }

    #[test]
    fn a_page_keeps_one_line_in_view() {
        assert_eq!(scrolled(300.0, ScrollStep::PageDown, 200.0, Some(1000.0)), 500.0 - LINE_H);
        assert_eq!(scrolled(300.0, ScrollStep::PageUp, 200.0, Some(1000.0)), 100.0 + LINE_H);
    }

    #[test]
    fn a_page_in_a_tiny_view_still_moves_in_its_direction() {
        for view in [0.0, 5.0, LINE_H] {
            assert_eq!(scrolled(100.0, ScrollStep::PageDown, view, Some(1000.0)), 100.0 + LINE_H, "view={view}");
            assert_eq!(scrolled(100.0, ScrollStep::PageUp, view, Some(1000.0)), 100.0 - LINE_H, "view={view}");
        }
    }

    #[test]
    fn scrolling_stops_at_both_ends() {
        for (up, down) in [(ScrollStep::LineUp, ScrollStep::LineDown), (ScrollStep::PageUp, ScrollStep::PageDown)] {
            assert_eq!(scrolled(5.0, up, 200.0, Some(1000.0)), 0.0);
            assert_eq!(scrolled(0.0, up, 200.0, Some(1000.0)), 0.0);
            assert_eq!(scrolled(795.0, down, 200.0, Some(1000.0)), 800.0);
            assert_eq!(scrolled(800.0, down, 200.0, Some(1000.0)), 800.0);
        }
    }

    #[test]
    fn content_that_fits_does_not_scroll() {
        // a scrollbar is drawn only when the content is more than 1 DIP higher than the view
        for content in [0.0, 100.0, 200.0, 201.0] {
            for step in STEPS {
                assert_eq!(scrolled(0.0, step, 200.0, Some(content)), 0.0, "{step:?} content={content}");
            }
        }
    }

    #[test]
    fn unknown_content_height_keeps_the_position() {
        for step in STEPS {
            assert_eq!(scrolled(100.0, step, 200.0, None), 100.0, "{step:?}");
        }
    }

    #[test]
    fn a_position_beyond_the_end_returns_to_the_range() {
        for step in STEPS {
            assert!((0.0..=100.0).contains(&scrolled(5000.0, step, 200.0, Some(300.0))), "{step:?}");
            assert_eq!(scrolled(5000.0, step, 200.0, Some(100.0)), 0.0, "{step:?}");
        }
    }
}

#[cfg(test)]
mod notice_tests {
    use super::testing::TestApp;
    use super::*;
    use windows::Win32::Foundation::E_FAIL;

    const RISKY: &str = "https://www.google.com@example.com/login";
    const TOTP: &str = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP";

    fn app() -> TestApp {
        TestApp::new(DEFAULT_W, DEFAULT_H, 96, Lang::Zh, true)
    }

    fn failed() -> windows::core::Result<u32> {
        Err(E_FAIL.into())
    }

    #[test]
    fn a_failed_copy_keeps_the_risk_label() {
        let mut t = app();
        t.show_text(RISKY);
        let before = t.status_line();
        assert_eq!(before.icon, Some((IC_WARN, Tone::Danger)));
        t.copy_finished(failed(), false);
        assert_eq!(t.notice, Some(Notice::CopyFailed));
        assert_eq!(t.status_line(), before);
    }

    #[test]
    fn a_failed_copy_starts_no_clipboard_countdown() {
        let mut t = app();
        t.show_text(TOTP);
        t.secret_left = Some(7);
        t.copy_finished(failed(), true);
        // nothing was copied: the secret still disappears on time
        assert_eq!((t.clip, t.secret_left), (None, Some(7)));
    }

    #[test]
    fn a_save_notice_keeps_the_label_of_a_newer_qr_result() {
        for outcome in [save::SaveOutcome::Saved, save::SaveOutcome::WriteFailed, save::SaveOutcome::DialogFailed] {
            let mut t = app();
            t.binary = Some(vec![0, 1, 2]);
            assert!(t.begin_save().is_some());
            // a QR code is read while the dialog is open
            t.drop_b64();
            t.show_text(RISKY);
            let before = t.status_line();
            t.end_save(outcome);
            assert!(t.notice.is_some());
            assert_eq!(t.status_line(), before);
        }
    }

    #[test]
    fn a_save_notice_keeps_the_unverified_label() {
        let mut t = app();
        t.binary = Some(vec![0, 1, 2]);
        let before = t.status_line();
        t.end_save(save::SaveOutcome::Saved);
        assert_eq!(t.notice, Some(Notice::Saved));
        assert_eq!(t.status_line(), before);
        assert!(before.texts[0].contains("未經驗證"));
    }

    #[test]
    fn a_notice_ends_with_the_next_copy_result_or_clear() {
        let with_notice = || {
            let mut t = app();
            t.show_text(RISKY);
            t.copy_finished(failed(), false);
            assert!(t.notice.is_some());
            t
        };
        let mut t = with_notice();
        t.copy_finished(Ok(u32::MAX), false);
        assert!(t.notice.is_none(), "after a successful copy");
        t.clip = None; // not ours: never touch the real clipboard

        let mut t = with_notice();
        t.clear_result();
        assert!(t.notice.is_none(), "after clearing");

        let mut t = with_notice();
        let found = qr_reader_rs::decode::Decoded { text: "hello".into(), invalid_utf8: false };
        t.shared.lock().unwrap().result = Some(vec![found]);
        t.take_result();
        assert!(t.notice.is_none(), "after a new QR result");

        let mut t = app();
        t.b64 = Some(B64View { texts: vec!["a".into(), "b".into()], index: 0, complete: true, secret: false });
        t.show_candidate(true);
        t.copy_finished(failed(), false);
        t.next_candidate();
        assert!(t.notice.is_none(), "after switching the candidate");
    }

    #[test]
    fn closing_takes_and_wipes_a_result_that_was_not_shown() {
        let decoded = |s: &str| qr_reader_rs::decode::Decoded { text: s.into(), invalid_utf8: false };
        let mut t = app();
        t.shared.lock().unwrap().result = Some(vec![decoded(TOTP), decoded("b")]);
        t.shutdown();
        assert!(t.shared.lock().unwrap().result.is_none());

        let mut found = vec![decoded(TOTP), decoded("b")];
        let at = found[0].text.as_ptr();
        wipe_decoded(&mut found);
        assert!(found.iter().all(|d| d.text.is_empty()));
        // SAFETY: the string keeps its allocation, whose first bytes were written before.
        assert_eq!(unsafe { std::slice::from_raw_parts(at, TOTP.len()) }, vec![0; TOTP.len()]);
    }

    #[test]
    fn the_notice_strip_takes_its_space_from_the_card() {
        for (w, h) in [(MIN_W, MIN_H), (DEFAULT_W, DEFAULT_H), (900.0, 900.0)] {
            let mut t = TestApp::new(w, h, 96, Lang::En, false);
            t.show_text(RISKY);
            let plain = t.layout();
            assert!(plain.notice.is_none());
            t.copy_finished(failed(), false);
            let l = t.layout();
            let n = l.notice.expect("notice strip");
            assert!(l.card.b <= n.t && n.b <= plain.card.b, "{w}x{h}");
            assert!(l.card.h() >= 140.0, "{w}x{h}: card {}", l.card.h());
            assert_eq!((l.card.t, l.status.t), (plain.card.t, plain.status.t));
        }
    }

    #[test]
    fn the_scroll_position_stays_in_range_when_the_strip_goes_away() {
        let mut t = app();
        t.show_text(RISKY);
        t.copy_finished(failed(), false);
        t.content_h = 1000.0;
        t.scroll = 1000.0 - card_view(t.layout().card);
        t.copy_finished(Ok(u32::MAX), false);
        t.clip = None;
        assert_eq!(t.scroll, 1000.0 - card_view(t.layout().card));
    }
}

#[cfg(test)]
mod layout_tests {
    use super::testing::TestApp;
    use super::*;

    const WIDTHS: [f32; 9] = [MIN_W, 240.0, 260.0, 299.0, 300.0, 340.0, DEFAULT_W, 600.0, 900.0];
    const RISKY: &str = "https://www.google.com@example.com/login";

    fn apart(name: &str, areas: &[R]) {
        for pair in areas.windows(2) {
            assert!(pair[0].l < pair[0].r && pair[0].r <= pair[1].l, "{name}: {:?} {:?}", pair[0], pair[1]);
        }
    }

    #[test]
    fn nothing_overlaps_in_the_status_row_at_any_width() {
        for w in WIDTHS {
            for state in 0..16u32 {
                let on = |b: u32| state & (1 << b) != 0;
                let l = layout(w, MIN_H);
                let b = status_buttons(&l, true, on(0), on(1));
                let countdown = on(2).then_some(COUNTDOWN_SHORT);
                let a = status_areas(&l, &b, countdown, on(3));
                let mut row = Vec::new();
                row.extend(a.icon);
                row.extend(a.label);
                row.extend(a.countdown);
                row.extend(b.extra);
                row.extend(b.clear);
                row.extend(b.secret);
                row.push(l.copy);
                apart(&format!("w={w} state={state:04b}"), &row);
                assert!(row[0].l >= l.status.l && l.copy.r <= l.status.r, "w={w}");
                assert_eq!(a.icon.is_some(), on(3), "w={w}: the icon states the risk and never goes away");
                assert_eq!(a.countdown.is_some(), on(2), "w={w}: the countdown never goes away");
                for r in [b.secret, b.clear, b.extra].into_iter().flatten() {
                    assert!(r.w() >= 28.0, "w={w}: button {}", r.w());
                }
            }
        }
    }

    #[test]
    fn the_rows_are_stacked_without_overlap() {
        for (w, h) in [(MIN_W, MIN_H), (DEFAULT_W, DEFAULT_H), (900.0, 1200.0)] {
            let l = with_notice(layout(w, h));
            assert!(TITLE_H <= l.hole.t && l.hole.b < l.status.t && l.status.b < l.card.t);
            assert!(l.card.b < l.notice.unwrap().t && l.notice.unwrap().b <= h);
        }
    }

    /// Content of every kind the analysis names, plus URI schemes at the longest shown length
    /// (20 characters), harmless and dangerous.
    const CONTENTS: [&str; 16] = [
        RISKY,
        "http://example.com",
        "mailto:a@example.com",
        "tel:123",
        "sms:123",
        "geo:1,2",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP",
        "WIFI:S:Home;T:WPA;P:x;;",
        "BEGIN:VCARD\nFN:A\nEND:VCARD",
        "BEGIN:VCALENDAR\nEND:VCALENDAR",
        "\\\\server\\share",
        "ok",
        "javascript:alert(1)",
        "abcdefghijklmnopqrst:x",
        "mmmmmmmmmmmmmmmmmmmmmmmm:x",
        "ms-mmmmmmmmmmmmmmmmmmmmm:x",
    ];

    /// The labels of `CONTENTS` and of binary data, each with its risk word; candidate numbers
    /// at their longest.
    fn labels(lang: Lang) -> Vec<(StatusLine, Option<&'static str>)> {
        let line = |shown: Shown<'_>, candidates, more| status_line(&StatusInput { hint: &[], ocr_busy: false, shown, candidates, more }, lang);
        let candidates = Some(Candidates { index: 63, count: 64, complete: false });
        let mut out = vec![(line(Shown::Binary(b64::MAX_INPUT), None, 0), Some(lang.pick("未經驗證", "unverified")))];
        for text in CONTENTS {
            let a = analyze(text, false, lang);
            let risk = a.level().map(|l| match l {
                Severity::Danger => lang.pick("有風險", "risky"),
                Severity::Warn => lang.pick("請留意", "caution"),
            });
            for (kind, candidates, more) in
                [(a.kind.clone(), None, 0), (a.kind.clone(), None, 12), (format!("Base64 · {}", a.kind), candidates, 0)]
            {
                out.push((line(Shown::Text { kind: &kind, level: a.level() }, candidates, more), risk));
            }
        }
        out
    }

    /// At the default width, with any set of buttons and any countdown: the full label fits,
    /// except for long URI schemes, which give way to a shorter label that keeps the risk word.
    #[test]
    fn labels_at_the_default_width_are_full_or_keep_the_risk() {
        for lang in [Lang::Zh, Lang::En] {
            let mut t = TestApp::new(DEFAULT_W, DEFAULT_H, 96, lang, true);
            if !t.has_ui_font() {
                return;
            }
            let l = t.layout();
            for state in 0..12u32 {
                let b = status_buttons(&l, true, state & 1 != 0, state & 2 != 0);
                (t.secret_left, t.clip) = [(None, None), (Some(30), None), (None, Some((u32::MAX, 30)))][state as usize / 4];
                for (line, risk) in labels(lang) {
                    let (areas, countdown) = t.arrange_status(&l, &b, &line);
                    let width = areas.label.unwrap().w();
                    assert_eq!(countdown.is_some(), state >= 4);
                    let full = &line.texts[0];
                    let Some((_, i)) = t.fit_label(&line.texts, width) else {
                        panic!("{state}: no label for {full} in {width}");
                    };
                    assert!(i == 0 || full.contains("URI"), "{state}: {full} in {width}");
                    assert!(risk.is_none_or(|r| line.texts[i].contains(r)), "{state}: {}", line.texts[i]);
                }
            }
            t.clip = None;
        }
    }

    #[test]
    fn a_label_without_room_gets_shorter_instead_of_cut() {
        let t = TestApp::new(MIN_W, MIN_H, 96, Lang::Zh, true);
        if !t.has_ui_font() {
            return;
        }
        let texts = |s: &[&str]| s.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        let long = "很長的文字".repeat(20);
        let (_, short) = t.fit_label(&texts(&[&long, "有風險"]), 60.0).unwrap();
        assert_eq!(short, 1);
        assert!(t.fit_label(&texts(&[&long]), 60.0).is_none());
        assert!(t.fit_label(&texts(&["有風險"]), 5.0).is_none());
        // a word is not split to make it fit
        assert!(t.fit_label(&texts(&["unverified"]), 40.0).is_none());
    }

    #[test]
    fn two_lines_divide_at_a_separator_first() {
        assert_eq!(two_line_forms("a · b · c"), ["a · b\nc", "a\nb · c", "a · b · c"]);
        assert_eq!(two_line_forms("a b"), ["a b"]);
    }

    #[test]
    fn a_key_name_is_not_divided() {
        let t = TestApp::new(MIN_W, MIN_H, 96, Lang::En, true);
        if !t.has_ui_font() {
            return;
        }
        let key = "Ctrl+Shift+C".to_string();
        let (_, w) = t.measure(&key, &t.fonts.small);
        assert!(t.fit_label(std::slice::from_ref(&key), w + 1.0).is_some());
        assert!(t.fit_label(&[key], w - 5.0).is_none());
    }

    #[test]
    fn countdown_texts_fit_their_width() {
        for lang in [Lang::Zh, Lang::En] {
            let t = TestApp::new(DEFAULT_W, DEFAULT_H, 96, lang, true);
            if !t.has_ui_font() {
                return;
            }
            for (secret, clip) in [(Some(30), None), (None, Some(30)), (Some(28), Some(28))] {
                for long in [false, true] {
                    let (text, width) = countdown(secret, clip, long, lang).unwrap();
                    let (_, w) = t.measure(&text, &t.fonts.small);
                    assert!(w <= width, "{text}: {w} > {width}");
                }
            }
        }
        assert!(countdown(None, None, true, Lang::En).is_none());
    }

    #[test]
    fn title_and_notices_fit_the_narrowest_window() {
        for lang in [Lang::Zh, Lang::En] {
            let t = TestApp::new(MIN_W, MIN_H, 96, lang, true);
            if !t.has_ui_font() {
                return;
            }
            let room = notice_text(with_notice(layout(MIN_W, MIN_H)).notice.unwrap()).w();
            for n in Notice::ALL {
                let (_, w) = t.measure(n.text(lang), &t.fonts.small);
                assert!(w <= room, "{}: {w} > {room}", n.text(lang));
            }
            for w in WIDTHS {
                let l = layout(w, MIN_H);
                let help = help_title_area(help_head(l.help_panel)).w();
                assert!(t.measure(help_title(w, lang), &t.fonts.body_bold).1 <= help, "w={w}: help title");
                if show_title(&l) {
                    assert!(t.measure(TITLE, &t.fonts.title).1 <= l.ocr.l - 40.0, "w={w}");
                }
            }
        }
    }

    /// The license is not a separate download: the help names the archive that holds it.
    #[test]
    fn help_says_where_the_license_file_is() {
        for (lang, place) in [
            (Lang::Zh, "授權全文：https://www.gnu.org/licenses/gpl-3.0.html（亦收錄於每個發布版本的原始碼壓縮檔）\n"),
            (Lang::En, "Full license: https://www.gnu.org/licenses/gpl-3.0.html (also included in the source archive of every release)\n"),
        ] {
            assert!(help_doc(lang).text.contains(place), "{place}");
        }
    }

    /// The empty card explains what to do; its text wraps and fits even the narrowest card.
    #[test]
    fn card_messages_fit_the_narrowest_card() {
        for lang in [Lang::Zh, Lang::En] {
            let mut t = TestApp::new(MIN_W, MIN_H, 96, lang, true);
            if !t.has_ui_font() {
                return;
            }
            let mut check = |notice: Option<Notice>, binary: Option<Vec<u8>>| {
                (t.notice, t.binary) = (notice, binary);
                let inner = t.layout().card.inset(12.0, 10.0);
                let (_, h) = t.text_layout(t.card_message(), &t.fonts.body, inner.w()).unwrap();
                assert!(h <= inner.h(), "{}: {h} > {}", t.card_message(), inner.h());
            };
            check(None, Some(vec![0]));
            check(Some(Notice::SaveDialogFailed), Some(vec![0]));
            check(None, None);
            for n in Notice::ALL {
                check(Some(n), None);
            }
        }
    }
}

/// The window procedure and the clipboard together, on a window station of its own.
#[cfg(test)]
mod window_tests {
    use super::testing::station::{self, pump, Live};
    use super::*;
    use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering::SeqCst};
    use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows::Win32::System::Ole::CF_UNICODETEXT;

    /// The window that `other_program` sends WM_CLOSE to while it is asked for its data.
    static TARGET: AtomicIsize = AtomicIsize::new(0);
    static RENDERED: AtomicUsize = AtomicUsize::new(0);
    static EMPTIED: AtomicUsize = AtomicUsize::new(0);

    fn close_target() {
        let target = HWND(TARGET.load(SeqCst) as *mut _);
        // SAFETY: plain call; the receiver may be gone.
        unsafe { SendMessageW(target, WM_CLOSE, None, None) };
    }

    unsafe extern "system" fn other_program(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        match msg {
            WM_RENDERFORMAT => {
                close_target();
                clipboard::render_for_test("SGVsbG8=");
                RENDERED.fetch_add(1, SeqCst);
                LRESULT(0)
            }
            WM_DESTROYCLIPBOARD => {
                close_target();
                EMPTIED.fetch_add(1, SeqCst);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }

    /// Put text on the clipboard that is only produced when somebody reads it.
    fn offer_delayed_text(target: HWND) {
        let (ready, offered) = std::sync::mpsc::channel();
        station::spawn(move || unsafe {
            let class = w!("qr-reader-rs-other");
            let wc = WNDCLASSW { lpfnWndProc: Some(other_program), lpszClassName: class, ..Default::default() };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), class, None, WS_POPUP, 0, 0, 1, 1, None, None, None, None).unwrap();
            OpenClipboard(Some(hwnd)).unwrap();
            EmptyClipboard().unwrap();
            let _ = SetClipboardData(CF_UNICODETEXT.0 as u32, None);
            CloseClipboard().unwrap();
            ready.send(()).unwrap();
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                DispatchMessageW(&msg);
            }
        });
        offered.recv().unwrap();
        TARGET.store(target.0 as isize, SeqCst);
    }

    thread_local! {
        static NESTED: std::cell::RefCell<Vec<u32>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Called by `wndproc` for every message that arrives while the App handles another one.
    pub(super) fn note_nested(nested: bool, msg: u32) {
        if nested {
            NESTED.with_borrow_mut(|n| n.push(msg));
        }
    }

    fn take_nested() -> Vec<u32> {
        NESTED.take()
    }

    fn send(live: &Live, msg: u32, wp: usize, lp: isize) {
        // SAFETY: the messages used here carry no pointers, or pointers that outlive the call.
        unsafe { SendMessageW(live.0, msg, Some(WPARAM(wp)), Some(LPARAM(lp))) };
    }

    /// Click through the window procedure, like a mouse (96 DPI).
    fn press(live: &Live, button: fn(&Layout) -> R) {
        let r = live.with(|a| button(&a.layout()));
        let at = (((r.t + r.b) / 2.0) as isize) << 16 | ((r.l + r.r) / 2.0) as isize;
        send(live, WM_LBUTTONDOWN, 0, at);
        send(live, WM_LBUTTONUP, 0, at);
    }

    /// Press Ctrl and a key; only the key state of this thread is changed.
    fn press_ctrl(live: &Live, vk: VIRTUAL_KEY) {
        let mut keys = [0u8; 256];
        keys[VK_CONTROL.0 as usize] = 0x80;
        // SAFETY: the array has the required 256 entries.
        unsafe { windows::Win32::UI::Input::KeyboardAndMouse::SetKeyboardState(&keys) }.unwrap();
        send(live, WM_KEYDOWN, vk.0 as usize, 0);
    }

    fn pasted(live: &Live) -> Option<Vec<String>> {
        live.with(|a| a.b64.as_ref().map(|v| v.texts.clone()))
    }

    fn clipboard_text(live: &Live) -> Pasted {
        clipboard::read_text(live.0, 1000).unwrap()
    }

    const PRESS_PASTE: [fn(&Live); 2] = [|l| press(l, |l| l.paste), |l| press_ctrl(l, VK_V)];

    /// A program that is asked for the clipboard text can send messages to this window before
    /// it answers. Closing the window then would free the App that is being used.
    #[test]
    fn the_window_cannot_be_closed_while_the_clipboard_is_read() {
        station::run(concat!(module_path!(), "::the_window_cannot_be_closed_while_the_clipboard_is_read"), || {
            for paste in PRESS_PASTE {
                RENDERED.store(0, SeqCst);
                let live = Live::new();
                offer_delayed_text(live.0);
                paste(&live);
                assert_eq!(RENDERED.load(SeqCst), 0, "read while the App was borrowed");
                pump();
                assert_eq!(RENDERED.load(SeqCst), 1);
                assert!(live.exists());
                assert_eq!(pasted(&live), Some(vec!["Hello".to_string()]));
                assert!(!live.with(|a| a.in_use()));
                send(&live, WM_CLOSE, 0, 0);
                assert!(!live.exists());
            }
        });
    }

    /// Emptying the clipboard for a copy waits for its previous owner in the same way.
    #[test]
    fn the_window_cannot_be_closed_while_text_is_copied() {
        station::run(concat!(module_path!(), "::the_window_cannot_be_closed_while_text_is_copied"), || {
            let live = Live::new();
            live.with(|a| a.present(analyze("text", false, Lang::Zh)));
            offer_delayed_text(live.0);
            press(&live, |l| l.copy);
            assert_eq!(EMPTIED.load(SeqCst), 1);
            assert!(live.exists());
            assert_eq!(clipboard_text(&live), Pasted::Text("text".into()));
            send(&live, WM_CLOSE, 0, 0);
            assert!(!live.exists());
        });
    }

    #[test]
    fn every_press_reads_the_clipboard_at_most_once() {
        station::run(concat!(module_path!(), "::every_press_reads_the_clipboard_at_most_once"), || {
            let live = Live::new();
            let other = station::plain_window();
            clipboard::set_text(other, "SGVsbG8=").unwrap();

            // another program can post the message, but it cannot start a paste
            unsafe { PostMessageW(Some(live.0), WM_APP_PASTE, WPARAM(0), LPARAM(0)) }.unwrap();
            pump();
            assert_eq!(pasted(&live), None);

            for paste in PRESS_PASTE {
                (0..5).for_each(|_| paste(&live));
                let mut msg = MSG::default();
                let mut queued = 0;
                while unsafe { PeekMessageW(&mut msg, None, WM_APP_PASTE, WM_APP_PASTE, PM_REMOVE) }.as_bool() {
                    queued += 1;
                    unsafe { DispatchMessageW(&msg) };
                }
                assert_eq!(queued, 1);
                assert_eq!(pasted(&live), Some(vec!["Hello".to_string()]));
                live.with(|a| a.clear_result());
            }
        });
    }

    #[test]
    fn a_paste_gives_way_to_a_running_ocr() {
        station::run(concat!(module_path!(), "::a_paste_gives_way_to_a_running_ocr"), || {
            let live = Live::new();
            clipboard::set_text(station::plain_window(), "SGVsbG8=").unwrap();
            press_ctrl(&live, VK_V);
            press_ctrl(&live, VK_R);
            pump();
            assert_eq!(pasted(&live), None);
            assert_eq!(live.with(|a| (a.ocr_busy, a.paste)), (true, Paste::Idle));
        });
    }

    /// WM_SIZE uses the App: it must not arrive while the App handles the click.
    #[test]
    fn minimizing_does_not_re_enter_the_app() {
        station::run(concat!(module_path!(), "::minimizing_does_not_re_enter_the_app"), || {
            let live = Live::new();
            take_nested();
            press(&live, |l| l.min);
            assert!(!unsafe { IsIconic(live.0) }.as_bool());
            pump();
            assert!(unsafe { IsIconic(live.0) }.as_bool());
            assert!(!take_nested().contains(&WM_SIZE));
        });
    }

    #[test]
    fn a_new_dpi_does_not_re_enter_the_app() {
        station::run(concat!(module_path!(), "::a_new_dpi_does_not_re_enter_the_app"), || {
            let live = Live::new();
            take_nested();
            // Windows limits a window to the screen plus its frame, so the size has to fit a small
            // screen (1024x768) and still be above the minimum window at 144 DPI (330x660).
            let suggested = RECT { left: 0, top: 0, right: 600, bottom: 700 };
            assert_ne!(live.with(|a| a.client_px()), (600, 700), "the message would not resize the window");
            send(&live, WM_DPICHANGED, 144 << 16 | 144, &suggested as *const RECT as isize);
            assert_eq!(live.with(|a| (a.dpi, a.client_px())), (144, (600, 700)));
            assert!(!take_nested().contains(&WM_SIZE));
        });
    }

    /// A window that shows "text" and has copied it.
    fn copied() -> Live {
        let live = Live::new();
        live.with(|a| a.present(analyze("text", false, Lang::Zh)));
        press(&live, |l| l.copy);
        assert_eq!(live.with(|a| a.clip.map(|c| c.1)), Some(CLEAR_SECONDS));
        live
    }

    #[test]
    fn a_busy_clipboard_is_cleared_later() {
        station::run(concat!(module_path!(), "::a_busy_clipboard_is_cleared_later"), || {
            // by the clear button, and when the countdown ends
            for by_countdown in [false, true] {
                let live = copied();
                let release = station::occupy();
                let left = || live.with(|a| a.clip.map(|c| c.1));
                if by_countdown {
                    live.with(|a| a.clip.as_mut().unwrap().1 = 1);
                    station::pump_until("the countdown ends", || left() != Some(1));
                } else {
                    live.with(|a| a.clear_result());
                }
                assert_eq!(left(), Some(0));
                let line = live.with(|a| a.status_line());
                let shown = live.with(|a| a.arrange_status(&a.layout(), &StatusButtons::default(), &line).1);
                assert_eq!(shown, None, "a countdown is shown");
                live.with(|a| a.tick());
                assert_eq!(left(), Some(0), "given up");
                drop(release);
                station::pump_until("the timer clears the clipboard", || left().is_none());
                assert_eq!(clipboard_text(&live), Pasted::Empty);
                live.send(WM_CLOSE);
            }
        });
    }

    /// Holding Ctrl+N switches the candidate many times a second.
    #[test]
    fn switching_candidates_does_not_hold_back_the_timer() {
        station::run(concat!(module_path!(), "::switching_candidates_does_not_hold_back_the_timer"), || {
            let live = Live::new();
            live.with(|a| {
                let texts = vec!["otpauth://totp/a?secret=JBSWY3DP".to_string(), "otpauth://totp/a?secret=J8SWY3DP".to_string()];
                a.b64 = Some(B64View { texts, index: 0, complete: true, secret: true });
                a.show_candidate(true);
            });
            station::pump_until("a tick while Ctrl+N is held", || {
                press_ctrl(&live, VK_N);
                live.with(|a| a.secret_left) != Some(CLEAR_SECONDS)
            });
            // the timer starts again after it was stopped
            live.with(|a| a.clear_result());
            live.with(|a| a.present(analyze("otpauth://totp/a?secret=JBSWY3DP", false, Lang::Zh)));
            station::pump_until("a tick of the new countdown", || live.with(|a| a.secret_left) != Some(CLEAR_SECONDS));
        });
    }

    #[test]
    fn every_way_to_close_the_window_works() {
        station::run(concat!(module_path!(), "::every_way_to_close_the_window_works"), || {
            type Way = (&'static str, fn(&Live));
            let ways: [Way; 3] = [
                ("close button", |l| press(l, |l| l.close)),
                ("SC_CLOSE", |l| send(l, WM_SYSCOMMAND, SC_CLOSE as usize, 0)),
                ("Alt+F4", |l| {
                    use windows::Win32::UI::Input::KeyboardAndMouse::{SetActiveWindow, VK_F4};
                    // Windows closes the active window; the result is the window that was active before
                    let _ = unsafe { SetActiveWindow(l.0) };
                    send(l, WM_SYSKEYDOWN, VK_F4.0 as usize, 1 << 29); // bit 29: Alt is down
                }),
            ];
            for (name, close) in ways {
                let live = copied();
                close(&live);
                pump();
                assert!(!live.exists(), "{name}");
                assert_eq!(clipboard::read_text(HWND::default(), 100).unwrap(), Pasted::Empty, "{name}");
            }
        });
    }

    /// Clearing our own content sends a message to this window: the App counts as in use then.
    #[test]
    fn the_app_is_in_use_while_closing_and_pasting_clear_the_clipboard() {
        station::run(concat!(module_path!(), "::the_app_is_in_use_while_closing_and_pasting_clear_the_clipboard"), || {
            let live = copied();
            take_nested();
            live.with(|a| a.click(Hit::Paste));
            pump();
            assert_eq!(live.with(|a| a.clip), None);
            assert!(take_nested().contains(&WM_DESTROYCLIPBOARD), "paste");

            let live = copied();
            take_nested();
            send(&live, WM_CLOSE, 0, 0);
            assert!(!live.exists());
            assert!(take_nested().contains(&WM_DESTROYCLIPBOARD), "close");
        });
    }

    /// When the session ends there is no WM_CLOSE.
    #[test]
    fn the_end_of_the_session_clears_the_clipboard() {
        station::run(concat!(module_path!(), "::the_end_of_the_session_clears_the_clipboard"), || {
            let live = Live::new();
            live.with(|a| a.present(analyze("text", false, Lang::Zh)));
            press(&live, |l| l.copy);
            send(&live, WM_ENDSESSION, 1, 0);
            assert_eq!(clipboard_text(&live), Pasted::Empty);
            assert!(live.with(|a| a.current.is_none()));
        });
    }

    #[test]
    fn a_retry_leaves_newer_content_alone() {
        station::run(concat!(module_path!(), "::a_retry_leaves_newer_content_alone"), || {
            let live = Live::new();
            live.with(|a| a.present(analyze("text", false, Lang::Zh)));
            press(&live, |l| l.copy);
            let release = station::occupy();
            live.with(|a| a.clear_result());
            drop(release);
            clipboard::set_text(station::plain_window(), "theirs").unwrap();
            live.with(|a| a.tick());
            assert_eq!(live.with(|a| a.clip), None);
            assert_eq!(clipboard_text(&live), Pasted::Text("theirs".into()));
        });
    }

    #[test]
    fn closing_waits_a_moment_for_a_busy_clipboard() {
        station::run(concat!(module_path!(), "::closing_waits_a_moment_for_a_busy_clipboard"), || {
            let live = std::cell::RefCell::new(None);
            station::briefly_occupied(
                clipboard::EXIT_LIMIT,
                || *live.borrow_mut() = Some(copied()),
                || live.borrow().as_ref().unwrap().send(WM_CLOSE),
            );
            assert!(!live.borrow().as_ref().unwrap().exists());
            let text = || clipboard::read_text(HWND::default(), 100).unwrap();
            assert_eq!(text(), Pasted::Empty);

            // not for ever: the window closes although the clipboard is never released
            let live = copied();
            let release = station::occupy();
            live.send(WM_CLOSE);
            assert!(!live.exists());
            drop(release);
            assert_eq!(text(), Pasted::Text("text".into()));
        });
    }
}
