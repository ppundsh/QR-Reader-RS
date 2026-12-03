//! Process-level hardening applied before any window or DLL work.

use std::ffi::c_void;
use windows::core::w;
use windows::Win32::System::LibraryLoader::{SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows::Win32::System::Memory::{HeapEnableTerminationOnCorruption, HeapSetInformation};
use windows::Win32::System::Threading::{
    ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, SetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
};
use windows::Win32::UI::HiDpi::{SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};

unsafe fn policy(p: PROCESS_MITIGATION_POLICY, flags: u32) {
    // All policies used here are a single 32-bit flags union.
    let f = flags;
    let _ = SetProcessMitigationPolicy(p, &f as *const u32 as *const c_void, std::mem::size_of::<u32>());
}

pub fn apply() {
    unsafe {
        let _ = HeapSetInformation(None, HeapEnableTerminationOnCorruption, None, 0);
        // Only load DLLs from System32; drop the current directory from the search path.
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        let _ = SetDllDirectoryW(w!(""));
        // NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images
        policy(ProcessImageLoadPolicy, 0b111);
        // Block legacy extension points (AppInit_DLLs, Winsock LSPs, global hooks …)
        policy(ProcessExtensionPointDisablePolicy, 0b1);
        // Fallback when the manifest is not embedded (e.g. GNU toolchain)
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}
