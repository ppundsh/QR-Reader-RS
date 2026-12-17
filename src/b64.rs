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
