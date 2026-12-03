//! Best-effort wiping of buffers that held decoded content.
//!
//! Plain `fill(0)` right before a buffer is freed is a dead store the
//! optimiser may remove; volatile writes plus a compiler fence are not.

use std::sync::atomic::{compiler_fence, Ordering};

pub fn bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, exclusive reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn units(buf: &mut [u16]) {
    for u in buf.iter_mut() {
        // SAFETY: `u` is a valid, exclusive reference.
        unsafe { std::ptr::write_volatile(u, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Wipe a `String` in place and empty it (NUL bytes keep it valid UTF-8).
pub fn string(s: &mut String) {
    // SAFETY: only NUL bytes are written, which is valid UTF-8.
    bytes(unsafe { s.as_mut_vec() });
    s.clear();
}

#[cfg(test)]
mod tests {
    #[test]
    fn wipes() {
        let mut s = String::from("JBSWY3DPEHPK3PXP");
        super::string(&mut s);
        assert!(s.is_empty());
        let mut v = vec![1u16, 2, 3];
        super::units(&mut v);
        assert_eq!(v, [0, 0, 0]);
    }
}
