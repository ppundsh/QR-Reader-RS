//! The non-KnownDLL entry points we need, loaded explicitly from
//! System32 so a planted d2d1.dll / dwrite.dll next to the exe
//! can never be picked up (works for both MSVC and GNU toolchains).

use std::ffi::c_void;
use windows::core::{s, w, Interface, Error, Result, GUID, HRESULT, PCSTR, PCWSTR};
use windows::Win32::Foundation::E_NOTIMPL;
use windows::Win32::Graphics::Direct2D::{ID2D1Factory, D2D1_FACTORY_TYPE, D2D1_FACTORY_TYPE_SINGLE_THREADED};
use windows::Win32::Graphics::DirectWrite::{IDWriteFactory, DWRITE_FACTORY_TYPE, DWRITE_FACTORY_TYPE_SHARED};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};

unsafe fn proc_addr(dll: PCWSTR, name: PCSTR) -> Result<unsafe extern "system" fn() -> isize> {
    let module = LoadLibraryExW(dll, None, LOAD_LIBRARY_SEARCH_SYSTEM32)?;
    GetProcAddress(module, name).ok_or_else(|| Error::from(E_NOTIMPL))
}

pub fn d2d1_create_factory() -> Result<ID2D1Factory> {
    type F = unsafe extern "system" fn(D2D1_FACTORY_TYPE, *const GUID, *const c_void, *mut *mut c_void) -> HRESULT;
    unsafe {
        let f: F = std::mem::transmute(proc_addr(w!("d2d1.dll"), s!("D2D1CreateFactory"))?);
        let mut out = std::ptr::null_mut();
        f(D2D1_FACTORY_TYPE_SINGLE_THREADED, &ID2D1Factory::IID, std::ptr::null(), &mut out).ok()?;
        Ok(ID2D1Factory::from_raw(out))
    }
}

pub fn dwrite_create_factory() -> Result<IDWriteFactory> {
    type F = unsafe extern "system" fn(DWRITE_FACTORY_TYPE, *const GUID, *mut *mut c_void) -> HRESULT;
    unsafe {
        let f: F = std::mem::transmute(proc_addr(w!("dwrite.dll"), s!("DWriteCreateFactory"))?);
        let mut out = std::ptr::null_mut();
        f(DWRITE_FACTORY_TYPE_SHARED, &IDWriteFactory::IID, &mut out).ok()?;
        Ok(IDWriteFactory::from_raw(out))
    }
}
