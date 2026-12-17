//! Base64 (RFC 4648, standard alphabet) for text read by OCR or pasted from the clipboard.
//! Strict and canonical, so that OCR misreads are rejected rather than silently decoded.

/// Longest raw input accepted (bytes, before whitespace is removed).
pub const MAX_INPUT: usize = 16 * 1024;

/// Remove all whitespace. `None` when `raw` is longer than `MAX_INPUT` bytes.
pub fn normalize(raw: &str) -> Option<String> {
    if raw.len() > MAX_INPUT {
        return None;
    }
    Some(raw.chars().filter(|c| !c.is_whitespace()).collect())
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
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 2);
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
    Some(out)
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
    let mut buf = orig.to_vec();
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
                if let Ok(t) = std::str::from_utf8(&buf) {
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
