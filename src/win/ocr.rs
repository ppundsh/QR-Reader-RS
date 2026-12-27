//! One-shot offline text recognition with Windows.Media.Ocr (no network).
//! Must run on a thread that has joined the multithreaded apartment.

use windows::core::HSTRING;
use windows::Globalization::Language;
use windows::Graphics::Imaging::{BitmapPixelFormat, SoftwareBitmap};
use windows::Media::Ocr::OcrEngine;
use windows::Storage::Streams::DataWriter;

#[derive(Debug)]
pub enum OcrError {
    /// No OCR language pack for en-US or the user's languages.
    NoEngine,
    /// The image was rejected or recognition failed.
    Failed,
}

/// 8-bit greyscale to opaque BGRA.
pub fn gray_to_bgra(gray: &[u8]) -> Vec<u8> {
    gray.iter().flat_map(|&g| [g, g, g, 255]).collect()
}

/// UTF-16 to a `String` allocated once; unpaired surrogates become U+FFFD.
fn text_of(units: &[u16]) -> String {
    // a UTF-16 unit is at most 3 bytes of UTF-8: growing would leave unwiped copies behind
    let mut out = String::with_capacity(3 * units.len());
    out.extend(char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
    out
}

/// en-US first (base64 is Latin), then the user's profile languages.
fn engine() -> Option<OcrEngine> {
    if let Ok(en) = Language::CreateLanguage(&HSTRING::from("en-US")) {
        if OcrEngine::IsLanguageSupported(&en).unwrap_or(false) {
            if let Ok(e) = OcrEngine::TryCreateFromLanguage(&en) {
                return Some(e);
            }
        }
    }
    OcrEngine::TryCreateFromUserProfileLanguages().ok()
}

/// Largest image side the OCR engine accepts.
pub fn max_dimension() -> usize {
    OcrEngine::MaxImageDimension().map(|m| m as usize).unwrap_or(qr_reader_rs::decode::MAX_SIDE)
}

/// Recognise the text in a greyscale image (`w * h` bytes).
pub fn recognize(gray: &[u8], w: usize, h: usize) -> Result<String, OcrError> {
    // validate here: SoftwareBitmap must never read past the buffer
    if w == 0 || h == 0 || w.checked_mul(h) != Some(gray.len()) {
        return Err(OcrError::Failed);
    }
    let max = max_dimension();
    if w > max || h > max {
        return Err(OcrError::Failed);
    }
    let engine = engine().ok_or(OcrError::NoEngine)?;
    let mut bgra = gray_to_bgra(gray);
    let result = (|| -> windows::core::Result<String> {
        let writer = DataWriter::new()?;
        writer.WriteBytes(&bgra)?;
        let buffer = writer.DetachBuffer()?;
        let bitmap = SoftwareBitmap::CreateCopyFromBuffer(&buffer, BitmapPixelFormat::Bgra8, w as i32, h as i32)?;
        let text = engine.RecognizeAsync(&bitmap)?.get()?.Text()?;
        bitmap.Close()?;
        Ok(text_of(&text))
    })();
    qr_reader_rs::wipe::bytes(&mut bgra);
    result.map_err(|_| OcrError::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gray_becomes_opaque_bgra() {
        assert_eq!(gray_to_bgra(&[0, 128, 255]), [0, 0, 0, 255, 128, 128, 128, 255, 255, 255, 255, 255]);
        assert!(gray_to_bgra(&[]).is_empty());
    }

    #[test]
    fn buffers_are_allocated_once() {
        let gray = vec![7u8; 1001];
        assert_eq!(gray_to_bgra(&gray).capacity(), 4 * gray.len());
        for s in ["", "Zm9v", "辨識文字 é", "😀"] {
            let units: Vec<u16> = s.encode_utf16().collect();
            let text = text_of(&units);
            assert_eq!(text, s);
            assert_eq!(text.capacity(), 3 * units.len());
        }
        assert_eq!(text_of(&[0x41, 0xd800]), "A\u{fffd}");
    }

    #[test]
    fn mismatched_size_is_an_error_not_a_panic() {
        // 2x2 image announced, 3 bytes given
        assert!(recognize(&[0, 0, 0], 2, 2).is_err());
        assert!(recognize(&[], 0, 0).is_err());
    }

    /// Render `text` black on white with GDI and return it as greyscale.
    fn render(text: &str) -> (Vec<u8>, usize, usize) {
        use windows::Win32::Graphics::Gdi::*;
        let (w, h) = (900usize, 90usize);
        unsafe {
            let dc = CreateCompatibleDC(None);
            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w as i32,
                    biHeight: -(h as i32),
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut bits = std::ptr::null_mut();
            let bmp = CreateDIBSection(Some(dc), &bmi, DIB_RGB_COLORS, &mut bits, None, 0).unwrap();
            let old = SelectObject(dc, bmp.into());
            std::ptr::write_bytes(bits as *mut u8, 0xff, w * h * 4);
            let font = CreateFontW(40, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, 0, windows::core::w!("Consolas"));
            let oldf = SelectObject(dc, font.into());
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, windows::Win32::Foundation::COLORREF(0));
            let wide: Vec<u16> = text.encode_utf16().collect();
            let _ = TextOutW(dc, 20, 20, &wide);
            let px = std::slice::from_raw_parts(bits as *const u8, w * h * 4);
            let gray = px.as_chunks::<4>().0.iter().map(|p| p[1]).collect();
            SelectObject(dc, oldf);
            SelectObject(dc, old);
            let _ = DeleteObject(font.into());
            let _ = DeleteObject(bmp.into());
            let _ = DeleteDC(dc);
            (gray, w, h)
        }
    }

    /// Real OCR on this machine, under the same process hardening as the app.
    /// Needs an OCR language pack: `cargo test -- --ignored ocr_reads_rendered_base64`.
    #[test]
    #[ignore]
    fn ocr_reads_rendered_base64() {
        use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
        super::super::hardening::apply();
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap() };
        let (gray, w, h) = render("SGVsbG8gV29ybGQh");
        let text = recognize(&gray, w, h).expect("OCR");
        eprintln!("OCR text: {text:?}");
        match qr_reader_rs::b64::classify(&text, true) {
            qr_reader_rs::b64::Outcome::Texts { texts, .. } => assert!(texts.contains(&"Hello World!".to_string()), "{texts:?}"),
            other => panic!("{other:?} from {text:?}"),
        }
    }
}
