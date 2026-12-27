//! RFC 3492 Punycode decoder (only decoding is needed: we show what an
//! `xn--` label really looks like).

use crate::wipe::Wiped;

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;
const MAX_LEN: usize = 256;

fn adapt(mut delta: u32, num_points: u32, first: bool) -> u32 {
    delta /= if first { DAMP } else { 2 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
}

/// Decode the part after `xn--`. Returns `None` for malformed input.
pub fn decode(input: &str) -> Option<String> {
    if input.len() > MAX_LEN {
        return None;
    }
    let (basic, ext) = match input.rfind('-') {
        Some(i) => (&input[..i], &input[i + 1..]),
        None => ("", input),
    };
    if !basic.is_ascii() || !ext.is_ascii() {
        return None;
    }
    // every character takes at least one byte of `input`: the buffer never grows
    let mut out = Wiped(Vec::with_capacity(input.len()));
    out.extend(basic.chars());
    let mut n = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut it = ext.bytes().peekable();
    while it.peek().is_some() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k = BASE;
        loop {
            let c = it.next()?;
            let digit = match c {
                b'a'..=b'z' => c - b'a',
                b'A'..=b'Z' => c - b'A',
                b'0'..=b'9' => c - b'0' + 26,
                _ => return None,
            } as u32;
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let len = out.len() as u32 + 1;
        bias = adapt(i - old_i, len, old_i == 0);
        n = n.checked_add(i / len)?;
        i %= len;
        let ch = char::from_u32(n)?;
        if ch.is_ascii() {
            // basic code points must not be encoded
            return None;
        }
        out.insert(i as usize, ch);
        i += 1;
        if out.len() > MAX_LEN {
            return None;
        }
    }
    let mut text = String::with_capacity(out.iter().map(|c| c.len_utf8()).sum());
    text.extend(out.iter());
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn known_vectors() {
        assert_eq!(decode("pple-43d").as_deref(), Some("\u{430}pple"));
        assert_eq!(decode("mnchen-3ya").as_deref(), Some("münchen"));
        assert_eq!(decode("wgv71a119e").as_deref(), Some("日本語"));
        assert_eq!(decode("!!").as_deref(), None);
        assert_eq!(decode("abc-").as_deref(), Some("abc"));
    }

    #[test]
    fn no_copy_of_the_label_is_freed_unwiped() {
        use crate::wipe::{probe::{leaks, MARK}, string};
        for input in [format!("{MARK}-"), format!("{MARK}-43d"), format!("{MARK}-43d43d43d43d"), format!("{MARK}-!"), format!("{MARK}-999999999")] {
            let ((), n) = leaks(|| {
                if let Some(mut s) = decode(&input) {
                    string(&mut s);
                }
            });
            assert_eq!(n, 0, "{input:?}");
        }
    }
}
