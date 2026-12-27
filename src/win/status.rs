//! What the status row and the notice strip say. Pure functions: no window, no drawing.

use super::{IC_OCR, IC_OK, IC_QR, IC_WARN};
use qr_reader_rs::analysis::Severity;
use qr_reader_rs::i18n::Lang;
use qr_reader_rs::tr;

/// Outcome of an action. Shown in its own strip below the card, never in the status row,
/// so it cannot replace the risk label of a result.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Notice {
    CopyFailed,
    Saved,
    SaveDialogFailed,
    SaveFailed,
    OcrNoEngine,
    OcrFailed,
    ClipboardEmpty,
    ClipboardTooLong,
    ClipboardUnreadable,
    NotBase64,
    NoBase64WithinLimit,
    TextTooLong,
}

impl Notice {
    #[cfg(test)]
    pub const ALL: [Notice; 12] = [
        Notice::CopyFailed,
        Notice::Saved,
        Notice::SaveDialogFailed,
        Notice::SaveFailed,
        Notice::OcrNoEngine,
        Notice::OcrFailed,
        Notice::ClipboardEmpty,
        Notice::ClipboardTooLong,
        Notice::ClipboardUnreadable,
        Notice::NotBase64,
        Notice::NoBase64WithinLimit,
        Notice::TextTooLong,
    ];

    pub fn text(self, lang: Lang) -> &'static str {
        match self {
            Notice::CopyFailed => lang.pick("無法寫入剪貼簿", "Cannot write to clipboard"),
            Notice::Saved => lang.pick("已儲存檔案", "File saved"),
            Notice::SaveDialogFailed => lang.pick("無法開啟儲存對話框", "Cannot open save dialog"),
            Notice::SaveFailed => lang.pick("檔案儲存失敗", "Saving the file failed"),
            Notice::OcrNoEngine => lang.pick("沒有可用的 OCR 語言套件", "No OCR language pack"),
            Notice::OcrFailed => lang.pick("OCR 失敗，請再試一次", "OCR failed, try again"),
            Notice::ClipboardEmpty => lang.pick("剪貼簿沒有文字", "No text on the clipboard"),
            Notice::ClipboardTooLong => lang.pick("剪貼簿文字超過 16 KB", "Clipboard text over 16 KB"),
            Notice::ClipboardUnreadable => lang.pick("無法讀取剪貼簿", "Cannot read the clipboard"),
            Notice::NotBase64 => lang.pick("不是有效的 base64", "Not valid base64"),
            Notice::NoBase64WithinLimit => lang.pick("找不到有效的 base64", "No valid base64 found"),
            Notice::TextTooLong => lang.pick("文字超過 16 KB", "Text over 16 KB"),
        }
    }

    /// More about the notice, shown in the empty card.
    pub fn detail(self, lang: Lang) -> Option<&'static str> {
        match self {
            Notice::OcrNoEngine => Some(lang.pick(
                "請在「Windows 設定 › 語言」新增英文，並安裝「光學字元辨識」。",
                "In Windows Settings › Language, add English with optical character recognition.",
            )),
            Notice::NoBase64WithinLimit => Some(lang.pick(
                "已達嘗試上限，部分字元組合未嘗試。",
                "The attempt limit was reached; some character combinations were not tried.",
            )),
            _ => None,
        }
    }

    pub fn is_success(self) -> bool {
        self == Notice::Saved
    }
}

/// Colour of the status icon.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Accent,
    Ok,
    Warn,
    Danger,
}

/// What the card shows.
#[derive(Clone, Copy)]
pub enum Shown<'a> {
    Nothing,
    /// Decoded data that is not text, with its size.
    Binary(usize),
    Text { kind: &'a str, level: Option<Severity> },
}

/// Position among the readings of a base64 input.
#[derive(Clone, Copy)]
pub struct Candidates {
    pub index: usize,
    pub count: usize,
    pub complete: bool,
}

#[derive(Clone, Copy)]
pub struct StatusInput<'a> {
    /// Hint of the hovered button, from the fullest to the shortest wording.
    pub hint: &'a [String],
    pub ocr_busy: bool,
    pub shown: Shown<'a>,
    pub candidates: Option<Candidates>,
    /// Further QR codes in view.
    pub more: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StatusLine {
    /// No icon next to a hint.
    pub icon: Option<(&'static str, Tone)>,
    /// The same message from the fullest to the shortest wording.
    pub texts: Vec<String>,
}

pub fn status_line(s: &StatusInput, lang: Lang) -> StatusLine {
    let line = |glyph, tone, texts| StatusLine { icon: Some((glyph, tone)), texts };
    // OCR clears the previous result, but a QR code may still be read while it runs
    if s.ocr_busy && matches!(s.shown, Shown::Nothing) {
        return line(IC_OCR, Tone::Accent, vec![lang.pick("OCR 辨識中…", "Reading text…").into()]);
    }
    if !s.hint.is_empty() {
        return StatusLine { icon: None, texts: s.hint.to_vec() };
    }
    match s.shown {
        Shown::Nothing => line(IC_QR, Tone::Accent, vec![lang.pick("掃描中…", "Scanning…").into()]),
        Shown::Binary(n) => {
            let unverified = lang.pick("未經驗證", "unverified");
            let kind = lang.pick("二進位", "binary");
            line(
                IC_WARN,
                Tone::Warn,
                vec![format!("{kind} {n} bytes · {unverified}"), format!("{kind} · {unverified}"), unverified.into()],
            )
        }
        Shown::Text { kind, level } => {
            let more = if s.more > 0 {
                Some(tr!(lang, format!("畫面中另有 {} 個", s.more), format!("{} more in view", s.more)))
            } else {
                s.candidates.map(|c| {
                    let plus = if c.complete { "" } else { "+" };
                    format!("{} {}/{}{plus}", lang.pick("候選", "reading"), c.index + 1, c.count)
                })
            };
            let (glyph, tone, risk) = match level {
                Some(Severity::Danger) => (IC_WARN, Tone::Danger, Some(lang.pick("有風險", "risky"))),
                Some(Severity::Warn) => (IC_WARN, Tone::Warn, Some(lang.pick("請留意", "caution"))),
                None => (IC_OK, Tone::Ok, None),
            };
            let join = |parts: &[Option<&str>]| parts.iter().flatten().copied().collect::<Vec<_>>().join(" · ");
            let more = more.as_deref();
            // "URI (scheme:)" can be long: without the scheme it still names the kind
            let short = kind.split(['（', '(']).next().map(str::trim_end);
            let mut texts = vec![join(&[Some(kind), risk, more]), join(&[short, risk, more]), join(&[risk, more]), join(&[risk])];
            texts.retain(|t| !t.is_empty());
            texts.dedup();
            line(glyph, tone, texts)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(level: Option<Severity>) -> StatusInput<'static> {
        StatusInput { hint: &[], ocr_busy: false, shown: Shown::Text { kind: "KIND", level }, candidates: None, more: 0 }
    }

    #[test]
    fn a_result_names_kind_risk_and_position() {
        let c = Candidates { index: 1, count: 3, complete: false };
        for (lang, risky, caution, position) in
            [(Lang::Zh, "有風險", "請留意", "候選 2/3+"), (Lang::En, "risky", "caution", "reading 2/3+")]
        {
            let danger = status_line(&StatusInput { candidates: Some(c), ..text(Some(Severity::Danger)) }, lang);
            assert_eq!(danger.icon, Some((IC_WARN, Tone::Danger)));
            assert_eq!(danger.texts[0], format!("KIND · {risky} · {position}"));
            // every shorter wording still states the risk
            assert!(danger.texts.iter().all(|t| t.contains(risky)), "{:?}", danger.texts);
            let warn = status_line(&text(Some(Severity::Warn)), lang);
            assert_eq!(warn.icon, Some((IC_WARN, Tone::Warn)));
            assert_eq!(warn.texts[0], format!("KIND · {caution}"));
        }
        let ok = status_line(&text(None), Lang::En);
        assert_eq!(ok, StatusLine { icon: Some((IC_OK, Tone::Ok)), texts: vec!["KIND".into()] });
        let more = status_line(&StatusInput { more: 2, candidates: Some(c), ..text(None) }, Lang::En);
        assert_eq!(more.texts[0], "KIND · 2 more in view");
    }

    #[test]
    fn a_long_uri_scheme_gives_way_to_the_kind() {
        for (lang, kind) in [(Lang::Zh, "URI（scheme:）"), (Lang::En, "URI (scheme:)")] {
            let shown = Shown::Text { kind, level: None };
            assert_eq!(status_line(&StatusInput { shown, ..text(None) }, lang).texts, [kind, "URI"]);
        }
    }

    #[test]
    fn binary_data_is_always_called_unverified() {
        for (lang, word) in [(Lang::Zh, "未經驗證"), (Lang::En, "unverified")] {
            let s = status_line(&StatusInput { shown: Shown::Binary(12), ..text(None) }, lang);
            assert_eq!(s.icon, Some((IC_WARN, Tone::Warn)));
            assert!(s.texts[0].contains("12"));
            assert!(s.texts.iter().all(|t| t.contains(word)), "{:?}", s.texts);
        }
    }

    #[test]
    fn a_running_ocr_does_not_hide_a_risky_result() {
        let busy = StatusInput { ocr_busy: true, ..text(Some(Severity::Danger)) };
        assert_eq!(status_line(&busy, Lang::En).icon, Some((IC_WARN, Tone::Danger)));
        // without a result the progress is shown even while the OCR button is hovered
        let idle = StatusInput { shown: Shown::Nothing, hint: &["hint".into()], ..busy };
        assert_eq!(status_line(&idle, Lang::En).texts, ["Reading text…"]);
    }

    #[test]
    fn a_hint_replaces_the_label_while_hovering() {
        let hint = ["hint".to_string(), "key".to_string()];
        let s = StatusInput { hint: &hint, ..text(None) };
        assert_eq!(status_line(&s, Lang::En), StatusLine { icon: None, texts: hint.to_vec() });
    }
}
