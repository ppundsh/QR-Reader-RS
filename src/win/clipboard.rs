//! Clipboard with: no Win+V history, no cloud sync, no clipboard monitors,
//! and a wipe that only fires if our content is still there.

use std::time::{Duration, Instant};
use windows::core::{Error, Result, HSTRING};
use windows::Win32::Foundation::{GlobalFree, E_FAIL, HANDLE, HGLOBAL, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardOwner, GetClipboardSequenceNumber, IsClipboardFormatAvailable,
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

/// How long to wait for a clipboard that another program holds open.
pub const OPEN_LIMIT: Duration = Duration::from_millis(150);
/// The same when the program ends and cannot try again later.
pub const EXIT_LIMIT: Duration = Duration::from_secs(1);

fn open(hwnd: HWND, limit: Duration) -> Result<Open> {
    let start = Instant::now();
    loop {
        if unsafe { OpenClipboard(Some(hwnd)) }.is_ok() {
            return Ok(Open);
        }
        if start.elapsed() >= limit {
            return Err(Error::from(E_FAIL));
        }
        std::thread::sleep(Duration::from_millis(15));
    }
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
    if format == 0 {
        return Err(Error::from(E_FAIL));
    }
    let h = global_from(bytes)?;
    if let Err(e) = SetClipboardData(format, Some(HANDLE(h.0))) {
        let _ = GlobalFree(Some(h));
        return Err(e);
    }
    Ok(()) // ownership moved to the system
}

/// Formats for Windows 10 1809+ that keep the content out of clipboard history and the cloud
/// clipboard, and ask clipboard monitors to ignore it. 0 when a format cannot be registered.
fn markers() -> [u32; 3] {
    ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard", "ExcludeClipboardContentFromMonitorProcessing"]
        .map(|name| unsafe { RegisterClipboardFormatW(&HSTRING::from(name)) })
}

/// Put `text` on the clipboard. Returns the clipboard sequence number
/// identifying our content (together with the owner, see `is_ours`).
pub fn set_text(hwnd: HWND, text: &str) -> Result<u32> {
    set_with_markers(hwnd, text, &markers())
}

/// All or nothing: text that could reach the history or the cloud does not stay on the clipboard.
fn set_with_markers(hwnd: HWND, text: &str, markers: &[u32]) -> Result<u32> {
    let mut wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let result: Result<()> = (|| unsafe {
        let _guard = open(hwnd, OPEN_LIMIT)?;
        EmptyClipboard()?;
        let bytes = std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2);
        let zero = 0u32.to_ne_bytes();
        let written = put(CF_UNICODETEXT.0 as u32, bytes).and_then(|_| markers.iter().try_for_each(|&f| put(f, &zero)));
        if written.is_err() {
            let _ = EmptyClipboard();
        }
        written
    })();
    // scrub our temporary copy
    for v in wide.iter_mut() {
        unsafe { std::ptr::write_volatile(v, 0) };
    }
    result?;
    Ok(unsafe { GetClipboardSequenceNumber() })
}

/// Whether the clipboard still holds what `hwnd` put there. The number alone is not enough:
/// it is read after the clipboard was closed, when another program may already have written.
pub fn is_ours(hwnd: HWND, seq: u32) -> bool {
    unsafe { GetClipboardSequenceNumber() == seq && GetClipboardOwner().is_ok_and(|owner| owner == hwnd) }
}

/// Result of clearing the clipboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clear {
    Cleared,
    /// Something else is on the clipboard; it was left alone.
    NotOurs,
    /// Another program holds the clipboard: our content is still there.
    Busy,
}

/// Empty the clipboard only if it still holds what we put there.
pub fn clear_if_ours(hwnd: HWND, seq: u32, limit: Duration) -> Clear {
    if !is_ours(hwnd, seq) {
        return Clear::NotOurs;
    }
    let Ok(_guard) = open(hwnd, limit) else { return Clear::Busy };
    if !is_ours(hwnd, seq) {
        return Clear::NotOurs;
    }
    match unsafe { EmptyClipboard() } {
        Ok(()) => Clear::Cleared,
        Err(_) => Clear::Busy,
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
        let _guard = open(hwnd, OPEN_LIMIT)?;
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
            let _g = open(hwnd, OPEN_LIMIT).unwrap();
            EmptyClipboard().unwrap();
        }
        assert_eq!(read_text(hwnd, 100).unwrap(), Pasted::Empty);
    }
}

/// Answer WM_RENDERFORMAT for text, as another program would.
#[cfg(test)]
pub fn render_for_test(text: &str) {
    let units: Vec<u8> = text.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_ne_bytes).collect();
    // fails when the reader has gone away meanwhile
    let _ = unsafe { put(CF_UNICODETEXT.0 as u32, &units) };
}

/// With a real clipboard, on a window station of its own.
#[cfg(test)]
mod station_tests {
    use super::super::testing::station;
    use super::*;

    #[test]
    fn clearing_tells_cleared_replaced_and_busy_apart() {
        station::run(concat!(module_path!(), "::clearing_tells_cleared_replaced_and_busy_apart"), || {
            let (ours, other) = (station::plain_window(), station::plain_window());
            let seq = set_text(ours, "secret").unwrap();
            assert!(is_ours(ours, seq));

            let release = station::occupy();
            assert_eq!(clear_if_ours(ours, seq, OPEN_LIMIT), Clear::Busy);
            assert!(is_ours(ours, seq));
            drop(release);
            assert_eq!(clear_if_ours(ours, seq, EXIT_LIMIT), Clear::Cleared);
            assert_eq!(read_text(ours, 100).unwrap(), Pasted::Empty);

            let seq = set_text(ours, "secret").unwrap();
            set_text(other, "theirs").unwrap();
            assert!(!is_ours(ours, seq));
            assert_eq!(clear_if_ours(ours, seq, OPEN_LIMIT), Clear::NotOurs);
            assert_eq!(read_text(ours, 100).unwrap(), Pasted::Text("theirs".into()));
        });
    }

    /// Another program writes between our closing of the clipboard and reading the number.
    #[test]
    fn a_sequence_number_of_someone_else_does_not_clear_their_content() {
        station::run(concat!(module_path!(), "::a_sequence_number_of_someone_else_does_not_clear_their_content"), || {
            let (ours, other) = (station::plain_window(), station::plain_window());
            set_text(ours, "secret").unwrap();
            let theirs = set_text(other, "theirs").unwrap();
            assert!(!is_ours(ours, theirs));
            assert_eq!(clear_if_ours(ours, theirs, OPEN_LIMIT), Clear::NotOurs);
            assert_eq!(read_text(ours, 100).unwrap(), Pasted::Text("theirs".into()));
        });
    }

    #[test]
    fn a_longer_limit_outlasts_a_short_occupation() {
        station::run(concat!(module_path!(), "::a_longer_limit_outlasts_a_short_occupation"), || {
            let ours = station::plain_window();
            // the clipboard is held for a third of EXIT_LIMIT: too long for OPEN_LIMIT
            assert!(EXIT_LIMIT / 3 > OPEN_LIMIT * 2);
            let mut result = Clear::NotOurs;
            let seq = std::cell::Cell::new(0);
            station::briefly_occupied(
                EXIT_LIMIT,
                || seq.set(set_text(ours, "secret").unwrap()),
                || result = clear_if_ours(ours, seq.get(), EXIT_LIMIT),
            );
            assert_eq!(result, Clear::Cleared);

            // and it is a limit: the call returns although the clipboard is never released
            let seq = set_text(ours, "secret").unwrap();
            let _release = station::occupy();
            assert_eq!(clear_if_ours(ours, seq, EXIT_LIMIT), Clear::Busy);
        });
    }

    #[test]
    fn a_failed_marker_leaves_nothing_on_the_clipboard() {
        station::run(concat!(module_path!(), "::a_failed_marker_leaves_nothing_on_the_clipboard"), || {
            let ours = station::plain_window();
            // what RegisterClipboardFormatW returns when it fails
            const FAILED: u32 = 0;
            let good = markers();
            assert!(good.iter().all(|&f| f != FAILED));
            for failing in 0..good.len() {
                let mut formats = good;
                formats[failing] = FAILED;
                assert!(set_with_markers(ours, "secret", &formats).is_err(), "{failing}");
                assert_eq!(read_text(ours, 100).unwrap(), Pasted::Empty, "{failing}");
            }
            set_with_markers(ours, "secret", &good).unwrap();
            for f in good {
                assert!(unsafe { IsClipboardFormatAvailable(f) }.is_ok());
            }
        });
    }
}
