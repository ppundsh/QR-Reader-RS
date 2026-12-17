//! Clipboard with: no Win+V history, no cloud sync, no clipboard monitors,
//! and a wipe that only fires if our content is still there.

use windows::core::{Error, Result, HSTRING};
use windows::Win32::Foundation::{GlobalFree, E_FAIL, HANDLE, HGLOBAL, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, IsClipboardFormatAvailable,
    OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Ole::CF_UNICODETEXT;

struct Open;
impl Drop for Open {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

fn open(hwnd: HWND) -> Result<Open> {
    for _ in 0..10 {
        if unsafe { OpenClipboard(Some(hwnd)) }.is_ok() {
            return Ok(Open);
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    Err(Error::from(E_FAIL))
}

unsafe fn global_from(bytes: &[u8]) -> Result<HGLOBAL> {
    let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1))?;
    let p = GlobalLock(h) as *mut u8;
    if p.is_null() {
        let _ = GlobalFree(Some(h));
        return Err(Error::from(E_FAIL));
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
    let _ = GlobalUnlock(h);
    Ok(h)
}

unsafe fn put(format: u32, bytes: &[u8]) -> Result<()> {
    let h = global_from(bytes)?;
    if let Err(e) = SetClipboardData(format, Some(HANDLE(h.0))) {
        let _ = GlobalFree(Some(h));
        return Err(e);
    }
    Ok(()) // ownership moved to the system
}

/// Put `text` on the clipboard. Returns the clipboard sequence number
/// identifying our content.
pub fn set_text(hwnd: HWND, text: &str) -> Result<u32> {
    let mut wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let result: Result<()> = (|| unsafe {
        let _guard = open(hwnd)?;
        EmptyClipboard()?;
        let bytes = std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2);
        put(CF_UNICODETEXT.0 as u32, bytes)?;
        // Windows 10 1809+: keep it out of clipboard history / cloud clipboard,
        // and ask clipboard monitors to ignore it.
        let zero = 0u32.to_ne_bytes();
        for name in ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard", "ExcludeClipboardContentFromMonitorProcessing"] {
            let fmt = RegisterClipboardFormatW(&HSTRING::from(name));
            if fmt != 0 {
                let _ = put(fmt, &zero);
            }
        }
        Ok(())
    })();
    // scrub our temporary copy
    for v in wide.iter_mut() {
        unsafe { std::ptr::write_volatile(v, 0) };
    }
    result?;
    Ok(unsafe { GetClipboardSequenceNumber() })
}

/// Empty the clipboard only if it still holds what we put there.
pub fn clear_if_ours(hwnd: HWND, seq: u32) -> bool {
    unsafe {
        if GetClipboardSequenceNumber() != seq {
            return false;
        }
        let Ok(_guard) = open(hwnd) else { return false };
        if GetClipboardSequenceNumber() != seq {
            return false;
        }
        EmptyClipboard().is_ok()
    }
}

/// Result of reading the clipboard.
#[derive(Debug, PartialEq, Eq)]
pub enum Pasted {
    Text(String),
    /// No text on the clipboard.
    Empty,
    /// Text longer than the limit; not copied out of the clipboard.
    TooLong,
}

/// Text from NUL-terminated UTF-16 clipboard data. Text longer than `max_bytes` (as UTF-8)
/// is rejected; unpaired surrogates become U+FFFD.
pub fn text_from_units(units: &[u16], max_bytes: usize) -> Pasted {
    let len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    if len == 0 {
        return Pasted::Empty;
    }
    // every UTF-16 unit is at least one UTF-8 byte: reject before converting
    if len > max_bytes {
        return Pasted::TooLong;
    }
    let mut text = String::from_utf16_lossy(&units[..len]);
    if text.len() > max_bytes {
        qr_reader_rs::wipe::string(&mut text);
        return Pasted::TooLong;
    }
    Pasted::Text(text)
}

/// Read the clipboard text once (CF_UNICODETEXT), at most `max_bytes` of UTF-8.
pub fn read_text(hwnd: HWND, max_bytes: usize) -> Result<Pasted> {
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT.0 as u32).is_err() {
            return Ok(Pasted::Empty);
        }
        let _guard = open(hwnd)?;
        let Ok(h) = GetClipboardData(CF_UNICODETEXT.0 as u32) else { return Ok(Pasted::Empty) };
        let g = HGLOBAL(h.0);
        let p = GlobalLock(g) as *const u16;
        if p.is_null() {
            return Ok(Pasted::Empty);
        }
        // look at no more than the limit (+1 to detect overflow) and the allocation size
        let avail = GlobalSize(g) / 2;
        let n = avail.min(max_bytes + 1);
        let mut copy = std::slice::from_raw_parts(p, n).to_vec();
        let _ = GlobalUnlock(g);
        let out = text_from_units(&copy, max_bytes);
        qr_reader_rs::wipe::units(&mut copy);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[test]
    fn text_up_to_nul() {
        assert_eq!(text_from_units(&units("Zm9v"), 100), Pasted::Text("Zm9v".into()));
        let mut u = units("ab");
        u.extend(units("cd")); // data after the first NUL is ignored
        assert_eq!(text_from_units(&u, 100), Pasted::Text("ab".into()));
        // no terminator at all: the whole buffer
        assert_eq!(text_from_units(&[0x41, 0x42], 100), Pasted::Text("AB".into()));
    }

    #[test]
    fn empty() {
        assert_eq!(text_from_units(&[], 100), Pasted::Empty);
        assert_eq!(text_from_units(&[0], 100), Pasted::Empty);
    }

    #[test]
    fn limit_counts_utf8_bytes() {
        assert_eq!(text_from_units(&units("abcd"), 4), Pasted::Text("abcd".into()));
        assert_eq!(text_from_units(&units("abcde"), 4), Pasted::TooLong);
        // 2 CJK characters are 6 UTF-8 bytes
        assert_eq!(text_from_units(&units("中文"), 5), Pasted::TooLong);
        assert_eq!(text_from_units(&units("中文"), 6), Pasted::Text("中文".into()));
    }

    #[test]
    fn huge_input_is_rejected_without_converting() {
        let big = vec![0x41u16; 10_000_000];
        assert_eq!(text_from_units(&big, 16 * 1024), Pasted::TooLong);
    }

    #[test]
    fn unpaired_surrogate_is_replaced() {
        assert_eq!(text_from_units(&[0x41, 0xd800, 0x42, 0], 100), Pasted::Text("A\u{fffd}B".into()));
    }

    /// Overwrites the real clipboard: run by hand with `cargo test -- --ignored clipboard_round_trip`.
    #[test]
    #[ignore]
    fn clipboard_round_trip() {
        let hwnd = HWND(std::ptr::null_mut());
        set_text(hwnd, "SGVsbG8=").unwrap();
        assert_eq!(read_text(hwnd, 100).unwrap(), Pasted::Text("SGVsbG8=".into()));
        assert_eq!(read_text(hwnd, 3).unwrap(), Pasted::TooLong);
        unsafe {
            let _g = open(hwnd).unwrap();
            EmptyClipboard().unwrap();
        }
        assert_eq!(read_text(hwnd, 100).unwrap(), Pasted::Empty);
    }
}
