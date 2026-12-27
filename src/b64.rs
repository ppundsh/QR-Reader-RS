//! Base64 (RFC 4648, standard alphabet) for text read by OCR or pasted from the clipboard.
//! Strict and canonical, so that OCR misreads are rejected rather than silently decoded.

use crate::wipe::{Wipe, Wiped};

/// Longest raw input accepted (bytes, before whitespace is removed).
pub const MAX_INPUT: usize = 16 * 1024;

/// Remove all whitespace. `None` when `raw` is longer than `MAX_INPUT` bytes.
pub fn normalize(raw: &str) -> Option<String> {
    if raw.len() > MAX_INPUT {
        return None;
    }
    // sized up front: no reallocation leaves partial copies of the input behind
    let mut out = String::with_capacity(raw.len());
    out.extend(raw.chars().filter(|c| !c.is_whitespace()));
    Some(out)
}

/// 6-bit value of a standard-alphabet character.
fn value(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a') as u32 + 26),
        b'0'..=b'9' => Some((b - b'0') as u32 + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode canonical standard base64. Padding may be omitted; if present it must be correct.
/// `None` for empty input, characters outside the alphabet, a bad length or padding,
/// or non-zero trailing bits.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let data = s.trim_end_matches('=').as_bytes();
    let pad = bytes.len() - data.len();
    if data.is_empty() || pad > 2 {
        return None;
    }
    // padding, if any, must complete the last quantum exactly
    if pad > 0 && !bytes.len().is_multiple_of(4) {
        return None;
    }
    if data.len() % 4 == 1 {
        return None;
    }
    // wiped when a later character turns out to be wrong
    let mut out = Wiped(Vec::with_capacity(data.len() / 4 * 3 + 2));
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        acc = (acc << 6) | value(b)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // canonical form: the spare bits of the last character are zero
    if acc != 0 {
        return None;
    }
    Some(out.take())
}

/// Characters OCR confuses with each other. A character's alternatives are the union of
/// every group it belongs to (e.g. `l` → `1 I i /`).
pub const CONFUSION_GROUPS: &[&str] = &["0Oo", "1lIi", "5Ss", "8B", "2Zz", "6G", "9gq", "+t", "/lI"];
/// Most candidate strings tried for one input (the original included).
pub const MAX_CANDIDATES: usize = 4096;
/// Most time spent trying candidates for one input.
pub const TIME_LIMIT: std::time::Duration = std::time::Duration::from_secs(1);

/// Characters `c` may have been misread from, in `CONFUSION_GROUPS` order, without `c`.
pub fn alternatives(c: u8) -> Vec<u8> {
    let mut out = Vec::new();
    for g in CONFUSION_GROUPS.iter().map(|g| g.as_bytes()).filter(|g| g.contains(&c)) {
        for &a in g {
            if a != c && !out.contains(&a) {
                out.push(a);
            }
        }
    }
    out
}

/// Outcome of `for_each_candidate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Walk {
    /// Candidate strings visited (the original included).
    pub visited: usize,
    /// Every candidate was visited (no limit was hit).
    pub complete: bool,
}

/// Visit `s` and then every variant with confusable characters swapped: first all variants
/// with 1 substitution, then 2, and so on. Each variant is visited once. Stops after `max`
/// visits or once `deadline` has passed; the original is always visited. Only ASCII
/// characters are substituted, so every visited string is valid UTF-8.
pub fn for_each_candidate(s: &str, max: usize, deadline: std::time::Instant, mut visit: impl FnMut(&str)) -> Walk {
    let orig = s.as_bytes();
    let mut guard = Wiped(orig.to_vec());
    let buf = &mut guard.0;
    // (position, alternatives) of every confusable character
    let slots: Vec<(usize, Vec<u8>)> = orig
        .iter()
        .enumerate()
        .filter_map(|(i, &b)| {
            let a = alternatives(b);
            (!a.is_empty()).then_some((i, a))
        })
        .collect();
    visit(s);
    let mut visited = 1;
    let n = slots.len();
    for k in 1..=n {
        // positions to substitute: combinations of k slots, in lexicographic order
        let mut comb: Vec<usize> = (0..k).collect();
        'combinations: loop {
            // which alternative each chosen slot takes; the last slot varies fastest
            let mut digit = vec![0usize; k];
            'digits: loop {
                if visited >= max || std::time::Instant::now() >= deadline {
                    return Walk { visited, complete: false };
                }
                for (&c, &d) in comb.iter().zip(&digit) {
                    let (pos, alts) = &slots[c];
                    buf[*pos] = alts[d];
                }
                // only ASCII bytes were replaced by ASCII bytes, so this is always Ok
                if let Ok(t) = std::str::from_utf8(buf) {
                    visit(t);
                }
                visited += 1;
                for &c in &comb {
                    let pos = slots[c].0;
                    buf[pos] = orig[pos];
                }
                let mut j = k;
                loop {
                    if j == 0 {
                        break 'digits;
                    }
                    j -= 1;
                    digit[j] += 1;
                    if digit[j] < slots[comb[j]].1.len() {
                        break;
                    }
                    digit[j] = 0;
                }
            }
            let mut i = k;
            loop {
                if i == 0 {
                    break 'combinations;
                }
                i -= 1;
                if comb[i] < n - k + i {
                    comb[i] += 1;
                    for t in i + 1..k {
                        comb[t] = comb[t - 1] + 1;
                    }
                    break;
                }
            }
        }
    }
    Walk { visited, complete: true }
}

/// Most distinct texts kept for one input (bounds memory for crafted input).
pub const MAX_TEXTS: usize = 64;

/// What a piece of base64 decodes to.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Readable text: one or more distinct candidates, the fewest substitutions first.
    Texts { texts: Vec<String>, complete: bool },
    /// No candidate is text, but the input itself decodes to these bytes (unverified).
    Binary(Vec<u8>),
    /// Nothing decodes. `complete` is false when a limit stopped the search early.
    Invalid { complete: bool },
    /// Input longer than `MAX_INPUT`.
    TooLong,
}

impl Outcome {
    /// Overwrite decoded content with zeros and empty it.
    pub fn wipe(&mut self) {
        match self {
            Outcome::Texts { texts, .. } => texts.iter_mut().for_each(crate::wipe::string),
            Outcome::Binary(b) => b.wipe(),
            Outcome::Invalid { .. } | Outcome::TooLong => {}
        }
    }
}

/// Decoded bytes count as text: valid UTF-8 without control characters other than
/// line breaks and tabs.
pub fn is_text(bytes: &[u8]) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(s) => !s.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')),
        Err(_) => false,
    }
}

/// Decode `raw` (whitespace ignored). With `correct`, OCR confusables are swapped in too
/// (`for_each_candidate`, limited by `MAX_CANDIDATES` and `TIME_LIMIT`); without it only
/// the exact input is decoded.
pub fn classify(raw: &str, correct: bool) -> Outcome {
    let Some(s) = normalize(raw).map(Wiped) else {
        return Outcome::TooLong;
    };
    let mut texts: Vec<String> = Vec::new();
    let mut dropped = false;
    let max = if correct { MAX_CANDIDATES } else { 1 };
    let walk = for_each_candidate(&s, max, std::time::Instant::now() + TIME_LIMIT, |c| {
        let Some(mut b) = decode(c) else { return };
        if is_text(&b) && texts.len() < MAX_TEXTS {
            if let Ok(t) = String::from_utf8(b) {
                // canonical base64 makes candidates decode to distinct bytes; keep the check cheap anyway
                let t = Wiped(t);
                if !texts.contains(&t) {
                    texts.push(t.take());
                }
            }
        } else {
            dropped |= is_text(&b);
            b.wipe();
        }
    });
    let complete = !dropped && (walk.complete || !correct);
    if !texts.is_empty() {
        Outcome::Texts { texts, complete }
    } else if let Some(b) = decode(&s) {
        Outcome::Binary(b)
    } else {
        Outcome::Invalid { complete }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4648 §10 test vectors
    const VECTORS: &[(&str, &str)] = &[
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn rfc4648_vectors() {
        for (plain, enc) in VECTORS {
            assert_eq!(decode(enc).as_deref(), Some(plain.as_bytes()), "{enc}");
        }
    }

    #[test]
    fn padding_may_be_omitted() {
        for (plain, enc) in VECTORS {
            let bare = enc.trim_end_matches('=');
            assert_eq!(decode(bare).as_deref(), Some(plain.as_bytes()), "{bare}");
        }
    }

    #[test]
    fn full_alphabet_and_binary() {
        assert_eq!(decode("+/8=").as_deref(), Some(&[0xfb, 0xff][..]));
        assert_eq!(decode("AAEC/w").as_deref(), Some(&[0x00, 0x01, 0x02, 0xff][..]));
    }

    #[test]
    fn wrong_padding_rejected() {
        for bad in ["Zg=", "Zg===", "Zm8==", "Zm9v=", "Z===", "====", "Zg==Zg==", "Z=g=", "=Zm9"] {
            assert_eq!(decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn bad_length_rejected() {
        for bad in ["Z", "Zm9vY", "Zm9vYmFyZ"] {
            assert_eq!(decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn non_canonical_trailing_bits_rejected() {
        // "Zg" is canonical for "f"; "Zh" encodes the same byte with non-zero spare bits
        assert_eq!(decode("Zh=="), None);
        assert_eq!(decode("Zh"), None);
        assert_eq!(decode("Zm9="), None);
    }

    #[test]
    fn foreign_characters_rejected() {
        for bad in ["", "Zm9v-", "Zm_v", "Zm 9v", "Zm9v\n", "Zm9ｖ", "Zm9v\0"] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn normalize_strips_all_whitespace() {
        assert_eq!(normalize(" Zm9v\r\nYmFy\t ").as_deref(), Some("Zm9vYmFy"));
        assert_eq!(normalize("Zm9v\u{3000}YmFy\u{a0}").as_deref(), Some("Zm9vYmFy"));
        assert_eq!(normalize("").as_deref(), Some(""));
    }

    #[test]
    fn normalize_enforces_input_limit() {
        assert!(normalize(&"A".repeat(MAX_INPUT)).is_some());
        assert_eq!(normalize(&"A".repeat(MAX_INPUT + 1)), None);
        // the limit counts whitespace too, so huge blank input is rejected cheaply
        assert_eq!(normalize(&" ".repeat(MAX_INPUT + 1)), None);
    }

    #[test]
    fn adversarial_inputs_do_not_panic() {
        let long = "A".repeat(MAX_INPUT);
        let inputs = [
            long.as_str(),
            "=",
            "==",
            "A=",
            "AA=A",
            "\u{10ffff}\u{10ffff}",
            "🙂🙂🙂🙂",
            "Zm9v\u{200b}",
        ];
        for s in inputs {
            let _ = decode(s);
            let _ = normalize(s);
        }
        assert_eq!(decode(&long).map(|v| v.len()), Some(MAX_INPUT / 4 * 3));
    }
}

#[cfg(test)]
mod candidate_tests {
    use super::*;
    use std::collections::HashSet;
    use std::time::{Duration, Instant};

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn collect(s: &str, max: usize) -> (Vec<String>, Walk) {
        let mut v = Vec::new();
        let w = for_each_candidate(s, max, far(), |c| v.push(c.to_string()));
        (v, w)
    }

    #[test]
    fn alternatives_are_the_union_of_groups() {
        assert_eq!(alternatives(b'l'), b"1Ii/".to_vec());
        assert_eq!(alternatives(b'I'), b"1li/".to_vec());
        assert_eq!(alternatives(b'/'), b"lI".to_vec());
        assert_eq!(alternatives(b'o'), b"0O".to_vec());
        assert_eq!(alternatives(b'+'), b"t".to_vec());
        assert_eq!(alternatives(b't'), b"+".to_vec());
        assert_eq!(alternatives(b'B'), b"8".to_vec());
        assert!(alternatives(b'A').is_empty());
        assert!(alternatives(b'=').is_empty());
        assert!(alternatives(0xff).is_empty());
    }

    #[test]
    fn groups_are_symmetric() {
        for c in 0..=255u8 {
            for a in alternatives(c) {
                assert!(alternatives(a).contains(&c), "{} -> {}", c as char, a as char);
            }
        }
    }

    #[test]
    fn nothing_confusable_visits_only_the_original() {
        let (v, w) = collect("AAAA", MAX_CANDIDATES);
        assert_eq!(v, ["AAAA"]);
        assert_eq!(w, Walk { visited: 1, complete: true });
    }

    #[test]
    fn fewest_substitutions_first() {
        let (v, w) = collect("oS", MAX_CANDIDATES);
        assert_eq!(v, ["oS", "0S", "OS", "o5", "os", "05", "0s", "O5", "Os"]);
        assert_eq!(w, Walk { visited: 9, complete: true });
    }

    #[test]
    fn count_is_the_product_and_unique() {
        // A Z l o : (1) * (3) * (5) * (3) = 45 variants
        let (v, w) = collect("AZlo", MAX_CANDIDATES);
        assert_eq!(v.len(), 45);
        assert!(w.complete);
        assert_eq!(v.iter().collect::<HashSet<_>>().len(), v.len());
        assert_eq!(v[0], "AZlo");
        assert!(v.iter().all(|c| c.len() == 4 && c.starts_with('A')));
    }

    #[test]
    fn max_limit_stops_the_walk() {
        let (v, w) = collect(&"l".repeat(16), 100);
        assert_eq!(v.len(), 100);
        assert_eq!(w, Walk { visited: 100, complete: false });
        // the limit exactly reached by a complete walk still counts as complete
        let (_, w) = collect("oS", 9);
        assert_eq!(w, Walk { visited: 9, complete: true });
    }

    #[test]
    fn past_deadline_still_visits_the_original() {
        let mut v = Vec::new();
        let w = for_each_candidate("lo", MAX_CANDIDATES, Instant::now() - Duration::from_millis(1), |c| v.push(c.to_string()));
        assert_eq!(v, ["lo"]);
        assert_eq!(w, Walk { visited: 1, complete: false });
    }

    #[test]
    fn non_ascii_is_kept_and_output_stays_utf8() {
        let (v, w) = collect("ｌo🙂", MAX_CANDIDATES);
        assert_eq!(v, ["ｌo🙂", "ｌ0🙂", "ｌO🙂"]);
        assert!(w.complete);
    }

    #[test]
    fn empty_input() {
        let (v, w) = collect("", MAX_CANDIDATES);
        assert_eq!(v, [""]);
        assert_eq!(w, Walk { visited: 1, complete: true });
    }

    #[test]
    fn adversarial_all_confusable_input_is_bounded() {
        let start = Instant::now();
        for s in ["l".repeat(MAX_INPUT), "0Oo1lIi5Ss8B2Zz6G9gq+t/".repeat(MAX_INPUT / 23), "=".repeat(MAX_INPUT)] {
            let mut n = 0usize;
            let w = for_each_candidate(&s, MAX_CANDIDATES, Instant::now() + TIME_LIMIT, |c| {
                assert_eq!(c.len(), s.len());
                n += 1;
            });
            assert_eq!(w.visited, n);
            assert!(n <= MAX_CANDIDATES);
        }
        assert!(start.elapsed() < Duration::from_secs(5), "took {:?}", start.elapsed());
    }
}

#[cfg(test)]
mod classify_tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn texts(o: Outcome) -> Vec<String> {
        match o {
            Outcome::Texts { texts, .. } => texts,
            other => panic!("expected texts, got {other:?}"),
        }
    }

    #[test]
    fn text_rule() {
        assert!(is_text(b"hello"));
        assert!(is_text("中文 ✓\r\n\tok".as_bytes()));
        assert!(!is_text(b"\x00abc"));
        assert!(!is_text(b"a\x1bb"));
        assert!(!is_text(b"a\x7fb"));
        assert!(!is_text("a\u{85}b".as_bytes())); // C1 control
        assert!(!is_text(&[0xff, 0xfe]));
        assert!(!is_text(&[0xe4, 0xb8])); // truncated UTF-8
    }

    #[test]
    fn exact_text() {
        // "Hello, world" with whitespace and line breaks as OCR returns it
        assert_eq!(texts(classify("SGVsbG8s\r\nIHdvcmxk", false)), ["Hello, world"]);
        match classify("SGVsbG8sIHdvcmxk", true) {
            Outcome::Texts { texts, complete } => {
                assert_eq!(texts[0], "Hello, world");
                assert!(complete);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn misread_is_corrected() {
        // "b2s=" is "ok"; OCR read it as "bZs=" (2 -> Z), which is not canonical base64
        assert_eq!(classify("bZs=", false), Outcome::Invalid { complete: true }.or_binary("bZs="));
        let t = texts(classify("bZs=", true));
        assert!(t.contains(&"ok".to_string()), "{t:?}");
    }

    #[test]
    fn exact_input_wins_when_it_is_text() {
        let t = texts(classify("b2s=", true));
        assert_eq!(t[0], "ok");
    }

    #[test]
    fn several_texts_are_all_offered_and_unique() {
        let t = texts(classify("b2s=", true));
        assert!(t.len() > 1, "{t:?}");
        let mut u = t.clone();
        u.sort();
        u.dedup();
        assert_eq!(u.len(), t.len());
        assert!(t.len() <= MAX_TEXTS);
    }

    #[test]
    fn binary_when_no_candidate_is_text() {
        // 0xff 0x00 0xfe : "/wD+" contains confusables (/, +) but no variant is text
        assert_eq!(classify("/wD+", false), Outcome::Binary(vec![0xff, 0x00, 0xfe]));
        assert_eq!(classify("/wD+", true), Outcome::Binary(vec![0xff, 0x00, 0xfe]));
    }

    #[test]
    fn invalid_input() {
        assert_eq!(classify("", true), Outcome::Invalid { complete: true });
        assert_eq!(classify("not base64!", true), Outcome::Invalid { complete: true });
        assert_eq!(classify("Z", true), Outcome::Invalid { complete: true });
    }

    #[test]
    fn too_long_input() {
        assert_eq!(classify(&"A".repeat(MAX_INPUT + 1), true), Outcome::TooLong);
    }

    #[test]
    fn adversarial_inputs_are_bounded() {
        let start = Instant::now();
        let inputs = [
            "l".repeat(MAX_INPUT),
            "b2s".repeat(MAX_INPUT / 3),
            "0Oo1lIi5Ss8B2Zz6G9gq+t/".repeat(MAX_INPUT / 23),
            "=".repeat(MAX_INPUT),
            "🙂".repeat(MAX_INPUT / 4),
        ];
        for s in &inputs {
            if let Outcome::Texts { texts, .. } = classify(s, true) {
                assert!(texts.len() <= MAX_TEXTS);
            }
        }
        // each input may use up to TIME_LIMIT; allow slack for slow debug builds
        assert!(start.elapsed() < TIME_LIMIT * inputs.len() as u32 + Duration::from_secs(5), "took {:?}", start.elapsed());
    }

    impl Outcome {
        /// Test helper: what an uncorrected misread is expected to be (binary or invalid).
        fn or_binary(self, s: &str) -> Outcome {
            match decode(s) {
                Some(b) if !is_text(&b) => Outcome::Binary(b),
                _ => self,
            }
        }
    }
}

#[cfg(test)]
mod wipe_tests {
    use super::*;

    #[test]
    fn outcome_wipe_empties_decoded_data() {
        let mut t = Outcome::Texts { texts: vec!["secret".into(), "other".into()], complete: true };
        t.wipe();
        assert_eq!(t, Outcome::Texts { texts: vec![String::new(), String::new()], complete: true });
        let mut b = Outcome::Binary(vec![1, 2, 3]);
        b.wipe();
        assert_eq!(b, Outcome::Binary(vec![]));
        let mut i = Outcome::Invalid { complete: false };
        i.wipe();
        assert_eq!(i, Outcome::Invalid { complete: false });
    }

    #[test]
    fn no_copy_of_the_content_is_freed_unwiped() {
        use crate::wipe::probe::{leaks, MARK};
        // MARK itself is base64, "dzFwZW00cms" decodes to MARK, "dzFwZW00cmv/" to MARK + 0xff
        for s in ["dzFwZW00cms", "dzFwZW00cms*", "dzFwZW00cmt", "dzFwZW00cmv/", "dzFwZW00cmsA", MARK, " w1pe m4rk ", "w1pem4rk*", "w1pem4rkl0"] {
            for correct in [false, true] {
                assert_eq!(leaks(|| classify(s, correct).wipe()).1, 0, "{s:?} {correct}");
            }
            let ((), n) = leaks(|| {
                if let Some(mut b) = decode(s) {
                    crate::wipe::bytes(&mut b);
                }
            });
            assert_eq!(n, 0, "{s:?}");
        }
    }
}
