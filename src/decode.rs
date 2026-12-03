//! QR decoding of a greyscale frame (pure Rust, offline).

use std::panic::{catch_unwind, AssertUnwindSafe};

/// Hard cap on payload bytes accepted from a code (QR v40 holds < 3 KB).
pub const MAX_PAYLOAD: usize = 8 * 1024;
/// Frames larger than this (longest side) are box-downscaled first.
pub const MAX_SIDE: usize = 1400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub text: String,
    pub invalid_utf8: bool,
}

/// Downscale by 2 (box filter) until the longest side fits `MAX_SIDE`.
pub fn fit(mut gray: Vec<u8>, mut w: usize, mut h: usize) -> (Vec<u8>, usize, usize) {
    while w.max(h) > MAX_SIDE && w >= 4 && h >= 4 {
        let (nw, nh) = (w / 2, h / 2);
        let mut out = vec![0u8; nw * nh];
        for y in 0..nh {
            for x in 0..nw {
                let i = 2 * y * w + 2 * x;
                let s = gray[i] as u32 + gray[i + 1] as u32 + gray[i + w] as u32 + gray[i + w + 1] as u32;
                out[y * nw + x] = (s / 4) as u8;
            }
        }
        gray = out;
        w = nw;
        h = nh;
    }
    (gray, w, h)
}

fn decode_once(gray: &[u8], w: usize, h: usize, invert: bool) -> Vec<Decoded> {
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
        let v = gray[y * w + x];
        if invert { 255 - v } else { v }
    });
    let mut out = Vec::new();
    for grid in img.detect_grids() {
        let mut buf: Vec<u8> = Vec::new();
        if grid.decode_to(&mut buf).is_err() || buf.is_empty() {
            crate::wipe::bytes(&mut buf); // may hold a partial decode
            continue;
        }
        buf.truncate(MAX_PAYLOAD);
        let (mut text, invalid_utf8) = match String::from_utf8(buf) {
            Ok(s) => (s, false),
            Err(e) => {
                let mut raw = e.into_bytes();
                let lossy = String::from_utf8_lossy(&raw).into_owned();
                crate::wipe::bytes(&mut raw);
                (lossy, true)
            }
        };
        if out.iter().any(|d: &Decoded| d.text == text) {
            crate::wipe::string(&mut text);
        } else {
            out.push(Decoded { text, invalid_utf8 });
        }
    }
    out
}

/// Decode all QR codes in a greyscale image (normal, then inverted colours).
/// A panic inside the decoder (hostile image) is contained and yields nothing.
pub fn decode_gray(gray: &[u8], w: usize, h: usize) -> Vec<Decoded> {
    if w < 21 || h < 21 || gray.len() < w * h {
        return Vec::new();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let r = decode_once(gray, w, h, false);
        if r.is_empty() { decode_once(gray, w, h, true) } else { r }
    }))
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(text: &str, invert: bool) -> (Vec<u8>, usize, usize) {
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let n = code.width();
        let scale = 6;
        let quiet = 4;
        let size = (n + 2 * quiet) * scale;
        let mut img = vec![255u8; size * size];
        for y in 0..n {
            for x in 0..n {
                if code[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            img[((y + quiet) * scale + dy) * size + (x + quiet) * scale + dx] = 0;
                        }
                    }
                }
            }
        }
        if invert {
            img.iter_mut().for_each(|v| *v = 255 - *v);
        }
        (img, size, size)
    }

    #[test]
    fn roundtrip_and_inverted() {
        let s = "https://\u{0430}pple.com/登入?x=1";
        let (g, w, h) = render(s, false);
        assert_eq!(decode_gray(&g, w, h)[0].text, s);
        let (g, w, h) = render(s, true);
        assert_eq!(decode_gray(&g, w, h)[0].text, s);
    }

    #[test]
    fn noise_and_tiny_inputs_do_not_panic() {
        let mut seed = 12345u32;
        let noise: Vec<u8> = (0..800 * 600)
            .map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                (seed >> 24) as u8
            })
            .collect();
        assert!(decode_gray(&noise, 800, 600).is_empty());
        assert!(decode_gray(&[0; 10], 5, 2).is_empty());
    }

    #[test]
    fn downscale() {
        let (g, w, h) = fit(vec![128; 3000 * 2000], 3000, 2000);
        assert!(w <= MAX_SIDE && h <= MAX_SIDE && g.len() == w * h);
    }
}
