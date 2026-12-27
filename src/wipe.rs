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

/// Wipe a `String` in place and empty it.
pub fn string(s: &mut String) {
    s.wipe();
}

/// A growable buffer that can be overwritten with zeros and emptied.
pub trait Wipe {
    fn wipe(&mut self);
}

impl Wipe for Vec<u8> {
    fn wipe(&mut self) {
        bytes(self);
        self.clear();
        // truncated content is still in the spare capacity
        for b in self.spare_capacity_mut() {
            // SAFETY: `b` is a valid, exclusive reference.
            unsafe { std::ptr::write_volatile(b, std::mem::MaybeUninit::new(0)) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Wipe for String {
    fn wipe(&mut self) {
        // SAFETY: the vector is empty afterwards, which is valid UTF-8.
        unsafe { self.as_mut_vec() }.wipe();
    }
}

impl Wipe for Vec<char> {
    fn wipe(&mut self) {
        for c in self.iter_mut() {
            // SAFETY: `c` is a valid, exclusive reference.
            unsafe { std::ptr::write_volatile(c, '\0') };
        }
        compiler_fence(Ordering::SeqCst);
        self.clear();
    }
}

impl Wipe for Vec<String> {
    fn wipe(&mut self) {
        self.iter_mut().for_each(Wipe::wipe);
        self.clear();
    }
}

/// Content that is wiped when dropped, on every path out of a function. A buffer that has
/// to grow leaves its old block behind unwiped, so give it its full capacity up front.
pub struct Wiped<T: Wipe>(pub T);

impl<T: Wipe + Default> Wiped<T> {
    /// Hand the content over to the caller, who wipes it.
    pub fn take(mut self) -> T {
        std::mem::take(&mut self.0)
    }
}

impl<T: Wipe> Drop for Wiped<T> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl<T: Wipe> std::ops::Deref for Wiped<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Wipe> std::ops::DerefMut for Wiped<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl std::fmt::Display for Wiped<String> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Freed memory must not hold decoded content: the test allocator looks for `MARK` in
/// (in any case) in every block the current thread frees (or reallocates) while `leaks` runs.
#[cfg(test)]
pub mod probe {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    /// Put this into the content under test.
    pub const MARK: &str = "w1pem4rk";

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static WANTED: Cell<&'static str> = const { Cell::new(MARK) };
        static LEAKS: Cell<usize> = const { Cell::new(0) };
    }

    struct Probe;

    fn inspect(p: *const u8, len: usize) {
        if !ARMED.try_with(Cell::get).unwrap_or(false) {
            return;
        }
        let mark = WANTED.try_with(Cell::get).unwrap_or(MARK).as_bytes();
        // SAFETY: `p..p + len` is the block being freed; read as raw memory, test only.
        let byte = |i: usize| unsafe { p.add(i).read_volatile() };
        // as text and as an array of `char`
        for step in [1, 4] {
            let size = mark.len() * step;
            if (0..(len + 1).saturating_sub(size)).any(|i| mark.iter().enumerate().all(|(k, m)| byte(i + k * step).eq_ignore_ascii_case(m))) {
                let _ = LEAKS.try_with(|n| n.set(n.get() + 1));
                return;
            }
        }
    }

    // SAFETY: every block comes from and goes back to the system allocator with its layout.
    unsafe impl GlobalAlloc for Probe {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            // zeroed, so that a block never shows what an earlier one left behind
            unsafe { System.alloc_zeroed(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            inspect(p, l.size());
            unsafe { System.dealloc(p, l) }
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            // always move: growing in place would show old heap contents in the new part
            unsafe {
                let q = self.alloc(Layout::from_size_align_unchecked(n, l.align()));
                if !q.is_null() {
                    p.copy_to_nonoverlapping(q, l.size().min(n));
                    self.dealloc(p, l);
                }
                q
            }
        }
    }

    #[global_allocator]
    static PROBE: Probe = Probe;

    /// Run `f` and count the freed blocks that still held `MARK`.
    pub fn leaks<T>(f: impl FnOnce() -> T) -> (T, usize) {
        leaks_of(MARK, f)
    }

    /// The same for another ASCII text.
    pub fn leaks_of<T>(mark: &'static str, f: impl FnOnce() -> T) -> (T, usize) {
        WANTED.set(mark);
        LEAKS.set(0);
        ARMED.set(true);
        let r = f();
        ARMED.set(false);
        (r, LEAKS.get())
    }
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

    #[test]
    fn probe_sees_freed_and_moved_content() {
        use super::probe::{leaks, MARK};
        assert_eq!(leaks(|| drop(MARK.to_string())).1, 1);
        assert_eq!(leaks(|| { let mut s = MARK.to_string(); s.reserve(1000); super::string(&mut s); }).1, 1);
        assert_eq!(leaks(|| drop(MARK.to_uppercase())).1, 1);
        assert_eq!(leaks(|| { let mut s = MARK.to_string(); super::string(&mut s); }).1, 0);
        assert_eq!(leaks(|| drop(MARK.chars().collect::<Vec<char>>())).1, 1);
        // cut off, but still in the buffer
        assert_eq!(leaks(|| { let mut s = MARK.to_string(); s.clear(); super::string(&mut s); }).1, 0);
    }

    #[test]
    fn wiped_values_are_wiped_on_drop_unless_taken() {
        use super::{probe::{leaks, MARK}, Wiped};
        assert_eq!(leaks(|| drop(Wiped(MARK.to_string()))).1, 0);
        assert_eq!(leaks(|| drop(Wiped(MARK.as_bytes().to_vec()))).1, 0);
        let (s, n) = leaks(|| Wiped(MARK.to_string()).take());
        assert_eq!((s.as_str(), n), (MARK, 0));
    }
}
