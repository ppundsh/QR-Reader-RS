//! "Save as" for decoded binary data. The path always comes from the system dialog;
//! no default file name or extension is suggested. Must run on an STA thread (the UI).

use std::path::PathBuf;
use windows::core::{Error, HSTRING, HRESULT};
use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
use windows::Win32::System::Com::{CoCreateInstance, CoTaskMemFree, CLSCTX_INPROC_SERVER};
use windows::Win32::UI::Shell::{
    FileSaveDialog, IFileSaveDialog, FOS_FORCEFILESYSTEM, FOS_NOREADONLYRETURN, FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST,
    SIGDN_FILESYSPATH,
};

/// What happened to a save request.
#[derive(Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    Saved,
    Cancelled,
    DialogFailed,
    WriteFailed,
}

/// Ask for a path with the system dialog and write `data` there.
pub fn save_bytes(hwnd: HWND, title: &str, data: &[u8]) -> SaveOutcome {
    match ask_path(hwnd, title) {
        Ok(Some(path)) => write_to(&path, data),
        Ok(None) => SaveOutcome::Cancelled,
        Err(_) => SaveOutcome::DialogFailed,
    }
}

fn write_to(path: &std::path::Path, data: &[u8]) -> SaveOutcome {
    match std::fs::write(path, data) {
        Ok(()) => SaveOutcome::Saved,
        Err(_) => SaveOutcome::WriteFailed,
    }
}

/// The dialog was closed without choosing a file.
pub fn is_cancel(e: &Error) -> bool {
    e.code() == HRESULT::from_win32(ERROR_CANCELLED.0)
}

/// Ask where to save. `Ok(None)` when the user cancels.
pub fn ask_path(hwnd: HWND, title: &str) -> windows::core::Result<Option<PathBuf>> {
    unsafe {
        let d: IFileSaveDialog = CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)?;
        let opts = d.GetOptions()?;
        d.SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT | FOS_NOREADONLYRETURN | FOS_PATHMUSTEXIST)?;
        d.SetTitle(&HSTRING::from(title))?;
        if let Err(e) = d.Show(Some(hwnd)) {
            return if is_cancel(&e) { Ok(None) } else { Err(e) };
        }
        let p = d.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let path = p.to_string();
        CoTaskMemFree(Some(p.0 as *const _));
        Ok(Some(PathBuf::from(path.map_err(|_| Error::from(windows::Win32::Foundation::E_FAIL))?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_to_reports_success_and_failure() {
        let dir = std::env::temp_dir().join(format!("qr-reader-rs-save-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("out.bin");
        assert_eq!(write_to(&file, &[0, 1, 0xff]), SaveOutcome::Saved);
        assert_eq!(std::fs::read(&file).unwrap(), [0, 1, 0xff]);
        // a directory cannot be written as a file
        assert_eq!(write_to(&dir, &[1]), SaveOutcome::WriteFailed);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cancel_is_recognised() {
        assert!(is_cancel(&Error::from(HRESULT::from_win32(ERROR_CANCELLED.0))));
        assert!(!is_cancel(&Error::from(windows::Win32::Foundation::E_ACCESSDENIED)));
    }
}
