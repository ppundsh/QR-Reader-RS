//! Look-alike ("confusable") characters that are commonly used to spoof
//! ASCII domain names, e.g. Cyrillic `а` (U+0430) instead of Latin `a`.

use crate::i18n::Lang;
use unicode_normalization::UnicodeNormalization;

/// Explicit table of the most abused look-alikes (Cyrillic, Greek, Armenian,
/// IPA / Latin small capitals, Roman numerals, punctuation that browsers or
/// IDNA treat like ASCII separators).
const TABLE: &[(char, char)] = &[
    // Cyrillic lowercase
    ('\u{0430}', 'a'), ('\u{0435}', 'e'), ('\u{043E}', 'o'), ('\u{0440}', 'p'),
    ('\u{0441}', 'c'), ('\u{0443}', 'y'), ('\u{0445}', 'x'), ('\u{0455}', 's'),
    ('\u{0456}', 'i'), ('\u{0458}', 'j'), ('\u{0501}', 'd'), ('\u{051B}', 'q'),
    ('\u{051D}', 'w'), ('\u{04BB}', 'h'), ('\u{04CF}', 'l'), ('\u{0457}', 'i'),
    ('\u{0454}', 'e'), ('\u{044C}', 'b'), ('\u{0475}', 'v'), ('\u{0491}', 'r'),
    ('\u{043A}', 'k'), ('\u{043C}', 'm'), ('\u{043D}', 'h'), ('\u{0442}', 't'),
    ('\u{0433}', 'r'), ('\u{0432}', 'b'), ('\u{0461}', 'w'),
    // Cyrillic uppercase
    ('\u{0410}', 'A'), ('\u{0412}', 'B'), ('\u{0415}', 'E'), ('\u{041A}', 'K'),
    ('\u{041C}', 'M'), ('\u{041D}', 'H'), ('\u{041E}', 'O'), ('\u{0420}', 'P'),
    ('\u{0421}', 'C'), ('\u{0422}', 'T'), ('\u{0425}', 'X'), ('\u{0423}', 'Y'),
    ('\u{0405}', 'S'), ('\u{0406}', 'I'), ('\u{0408}', 'J'), ('\u{051A}', 'Q'),
    ('\u{051C}', 'W'), ('\u{04C0}', 'I'),
    // Greek
    ('\u{03B1}', 'a'), ('\u{03BF}', 'o'), ('\u{03C1}', 'p'), ('\u{03BD}', 'v'),
    ('\u{03C5}', 'u'), ('\u{03B9}', 'i'), ('\u{03BA}', 'k'), ('\u{03C7}', 'x'),
    ('\u{03F2}', 'c'), ('\u{03F3}', 'j'), ('\u{03B5}', 'e'), ('\u{03C4}', 't'),
    ('\u{03C9}', 'w'), ('\u{03B7}', 'n'),
    ('\u{0391}', 'A'), ('\u{0392}', 'B'), ('\u{0395}', 'E'), ('\u{0396}', 'Z'),
    ('\u{0397}', 'H'), ('\u{0399}', 'I'), ('\u{039A}', 'K'), ('\u{039C}', 'M'),
    ('\u{039D}', 'N'), ('\u{039F}', 'O'), ('\u{03A1}', 'P'), ('\u{03A4}', 'T'),
    ('\u{03A5}', 'Y'), ('\u{03A7}', 'X'),
    // Armenian
    ('\u{0585}', 'o'), ('\u{057D}', 'u'), ('\u{0570}', 'h'), ('\u{0578}', 'n'),
    ('\u{0581}', 'g'), ('\u{0566}', 'q'), ('\u{0561}', 'w'),
    // Latin letters that do not decompose to ASCII
    ('\u{0131}', 'i'), ('\u{0237}', 'j'), ('\u{0251}', 'a'), ('\u{0261}', 'g'),
    ('\u{0269}', 'i'), ('\u{026A}', 'I'), ('\u{0280}', 'R'), ('\u{028F}', 'Y'),
    ('\u{1D00}', 'A'), ('\u{1D04}', 'C'), ('\u{1D05}', 'D'), ('\u{1D07}', 'E'),
    ('\u{1D0B}', 'K'), ('\u{1D0D}', 'M'), ('\u{1D0F}', 'O'), ('\u{1D18}', 'P'),
    ('\u{1D1B}', 'T'), ('\u{1D1C}', 'U'), ('\u{1D20}', 'v'), ('\u{1D21}', 'w'),
    ('\u{1D22}', 'z'), ('\u{A731}', 's'), ('\u{0142}', 'l'), ('\u{0111}', 'd'),
    ('\u{00F8}', 'o'), ('\u{0127}', 'h'), ('\u{0180}', 'b'), ('\u{01A5}', 'p'),
    ('\u{0188}', 'c'), ('\u{0256}', 'd'), ('\u{0260}', 'g'), ('\u{01B4}', 'y'),
    ('\u{0255}', 'c'), ('\u{0283}', 'f'), ('\u{0292}', 'z'),
    // Digits look-alikes
    ('\u{01C0}', 'l'), ('\u{05C0}', 'l'), ('\u{0660}', '0'), ('\u{06F0}', '0'),
    // Separators that IDNA / browsers map to '.' or that look like '/', ':'
    ('\u{3002}', '.'), ('\u{FF0E}', '.'), ('\u{FF61}', '.'), ('\u{2024}', '.'),
    ('\u{2215}', '/'), ('\u{2044}', '/'), ('\u{FF0F}', '/'), ('\u{29F8}', '/'),
    ('\u{2571}', '/'), ('\u{FF1A}', ':'), ('\u{0589}', ':'), ('\u{2236}', ':'),
    ('\u{A789}', ':'), ('\u{FF20}', '@'), ('\u{2010}', '-'), ('\u{2011}', '-'),
    ('\u{2012}', '-'), ('\u{2013}', '-'), ('\u{2212}', '-'), ('\u{FE63}', '-'),
];

/// Returns the ASCII character that `c` imitates, if any.
pub fn lookalike(c: char) -> Option<char> {
    if c.is_ascii() {
        return None;
    }
    if let Some(&(_, a)) = TABLE.iter().find(|(k, _)| *k == c) {
        return Some(a);
    }
    // Accented Latin (é → e), full-width (ａ → a), ligature-free compatibility
    // forms (ℓ → l, ⅰ → i): decompose and keep the single ASCII base char.
    let mut ascii = std::iter::once(c).nfkd().filter(|ch| ch.is_ascii_graphic());
    let first = ascii.next()?;
    if ascii.next().is_none() {
        Some(first)
    } else {
        None
    }
}

/// Human readable name of the writing system of `c`.
pub fn script_name(c: char, lang: Lang) -> &'static str {
    let (zh, en) = match c as u32 {
        0x0000..=0x007F => ("英文/ASCII", "ASCII"),
        0x0080..=0x024F | 0x1E00..=0x1EFF | 0x2C60..=0x2C7F | 0xA720..=0xA7FF => ("拉丁擴充字母", "Latin (extended)"),
        0x0250..=0x02AF | 0x1D00..=0x1DBF => ("拉丁音標字母", "Latin (phonetic)"),
        0x0370..=0x03FF | 0x1F00..=0x1FFF => ("希臘字母", "Greek"),
        0x0400..=0x052F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => ("西里爾字母", "Cyrillic"),
        0x0530..=0x058F => ("亞美尼亞字母", "Armenian"),
        0x0590..=0x05FF => ("希伯來字母", "Hebrew"),
        0x0600..=0x06FF => ("阿拉伯字母", "Arabic"),
        0x13A0..=0x13FF => ("切羅基字母", "Cherokee"),
        0x2000..=0x206F => ("標點/格式字元", "punctuation/format"),
        0x2100..=0x218F => ("類字母符號", "letterlike symbol"),
        0x2200..=0x22FF => ("數學符號", "math symbol"),
        0x3000..=0x303F => ("中日韓標點", "CJK punctuation"),
        0x3040..=0x30FF => ("日文假名", "Japanese kana"),
        0x4E00..=0x9FFF | 0x3400..=0x4DBF => ("中日韓漢字", "CJK ideograph"),
        0xAC00..=0xD7AF => ("韓文", "Hangul"),
        0xFF00..=0xFFEF => ("全形字元", "full-width form"),
        0x1D400..=0x1D7FF => ("數學字母符號", "math alphanumeric"),
        _ => ("其他文字", "other script"),
    };
    lang.pick(zh, en)
}

/// Coarse script bucket used to detect mixed-script labels.
pub fn script_bucket(c: char) -> u8 {
    let u = c as u32;
    match u {
        _ if c.is_ascii_alphabetic() => 1,
        0x00C0..=0x024F | 0x1E00..=0x1EFF => 1,
        0x0250..=0x02AF | 0x1D00..=0x1DBF => 1,
        0x0370..=0x03FF | 0x1F00..=0x1FFF => 2,
        0x0400..=0x052F => 3,
        0x0530..=0x058F => 4,
        0x3040..=0x30FF | 0x4E00..=0x9FFF | 0x3400..=0x4DBF => 5,
        0xAC00..=0xD7AF => 6,
        0xFF00..=0xFFEF => 7,
        _ => 0, // digits, hyphen, other – ignored
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic() {
        assert_eq!(lookalike('\u{0430}'), Some('a'));
        assert_eq!(lookalike('é'), Some('e'));
        assert_eq!(lookalike('ｇ'), Some('g'));
        assert_eq!(lookalike('ℓ'), Some('l'));
        assert_eq!(lookalike('。'), Some('.'));
        assert_eq!(lookalike('a'), None);
        assert_eq!(lookalike('中'), None);
        assert_eq!(script_name('\u{0430}', Lang::Zh), "西里爾字母");
        assert_eq!(script_name('\u{0430}', Lang::En), "Cyrillic");
    }
}
