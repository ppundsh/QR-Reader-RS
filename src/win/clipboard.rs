//! Clipboard with: no Win+V history, no cloud sync, no clipboard monitors,
//! and a wipe that only fires if our content is still there.

use windows::core::{Error, Result, HSTRING};
use windows::Win32::Foundation::{GlobalFree, E_FAIL, HANDLE, HGLOBAL, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW,
    SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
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

