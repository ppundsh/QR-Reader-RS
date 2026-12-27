//! Test support: an `App` on a message-only window that is never shown, without the scanner thread.

use super::*;

pub(super) struct TestApp(pub(super) App);

impl TestApp {
    /// `w` x `h` DIPs at `dpi`.
    pub fn new(w: f32, h: f32, dpi: u32, lang: Lang, dark: bool) -> TestApp {
        let s = dpi as f32 / 96.0;
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                None,
                WS_POPUP,
                0,
                0,
                (w * s).round() as i32,
                (h * s).round() as i32,
                Some(HWND_MESSAGE),
                None,
                None,
                None,
            )
        }
        .expect("message-only window");
        let app = App::assemble(hwnd, dpi, lang, dark, true, capture::Shared::default()).expect("app");
        TestApp(app)
    }

    /// Whether the interface font is installed. Measured widths mean nothing without it,
    /// so tests that depend on them stop early.
    pub fn has_ui_font(&self) -> bool {
        let found = has_family(&self.0.dw, "Segoe UI") || has_family(&self.0.dw, "Segoe UI Variable Text");
        if !found {
            eprintln!("skipped: Segoe UI is not installed");
        }
        found
    }

    /// Lines and width of `text` when nothing wraps it.
    pub fn measure(&self, text: &str, font: &IDWriteTextFormat) -> (u32, f32) {
        unsafe {
            let tl = self.0.dw.CreateTextLayout(&wide(text), font, 10_000.0, 100.0).unwrap();
            let mut m = Default::default();
            tl.GetMetrics(&mut m).unwrap();
            (m.lineCount, m.width)
        }
    }

    pub fn show_text(&mut self, text: &str) {
        let a = analyze(text, false, self.0.lang);
        self.0.present(a);
    }
}

impl std::ops::Deref for TestApp {
    type Target = App;
    fn deref(&self) -> &App {
        &self.0
    }
}

impl std::ops::DerefMut for TestApp {
    fn deref_mut(&mut self) -> &mut App {
        &mut self.0
    }
}

impl Drop for TestApp {
    fn drop(&mut self) {
        unsafe {
            let _ = DestroyWindow(self.0.hwnd);
        }
    }
}

/// Tests that need the clipboard or a live window. They run in a child process on a window
/// station of its own, which has its own clipboard and is never on screen, so the desktop and
/// the clipboard of the user are not touched.
pub(super) mod station {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows::Win32::System::DataExchange::{CloseClipboard, CountClipboardFormats, EmptyClipboard, OpenClipboard};

    // not among the enabled features of the `windows` crate
    #[link(name = "user32")]
    extern "system" {
        fn CreateWindowStationW(name: *const u16, flags: u32, access: u32, security: *const c_void) -> isize;
        fn SetProcessWindowStation(station: isize) -> i32;
        fn GetUserObjectInformationW(object: isize, index: i32, info: *mut u16, bytes: u32, needed: *mut u32) -> i32;
        fn CreateDesktopW(name: *const u16, device: *const u16, mode: *const c_void, flags: u32, access: u32, security: *const c_void) -> isize;
        fn SetThreadDesktop(desktop: isize) -> i32;
    }

    const CHILD: &str = "QR_TEST_STATION";
    pub const DONE: &str = "station test finished";
    pub const REFUSED: &str = "the system refused a window station";
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(60);

    static DESKTOP: AtomicIsize = AtomicIsize::new(0);

    #[derive(Debug, PartialEq, Eq)]
    pub enum Outcome {
        Ran,
        /// Not tested, see `outcome`.
        Skipped,
        Failed,
    }

    /// Judge a child process by its exit status and output. A refused window station fails the
    /// test, except on a hosted build machine: a release must not fail there for that reason, and
    /// the full check has run on a real machine before. Every other problem fails everywhere.
    pub fn outcome(success: bool, text: &str, ci: bool) -> Outcome {
        if success && text.contains(DONE) {
            Outcome::Ran
        } else if success && ci && text.contains(REFUSED) {
            Outcome::Skipped
        } else {
            Outcome::Failed
        }
    }

    /// Leave the interactive window station. `false` when the system refuses to create another
    /// one; panics on any other problem.
    fn enter() -> bool {
        const WINSTA_ALL_ACCESS: u32 = 0x37F;
        const GENERIC_ALL: u32 = 0x1000_0000;
        const UOI_NAME: i32 = 2;
        // SAFETY: plain calls; the names are NUL-terminated or null, `name` is as long as stated,
        // and the handles stay open until the process ends.
        unsafe {
            // Without a name the system uses the one of the logon session, never WinSta0.
            let station = CreateWindowStationW(std::ptr::null(), 0, WINSTA_ALL_ACCESS, std::ptr::null());
            if station == 0 {
                println!("CreateWindowStationW: {}", windows::core::Error::from_win32());
                return false;
            }
            let mut name = [0u16; 64];
            assert_ne!(GetUserObjectInformationW(station, UOI_NAME, name.as_mut_ptr(), 128, std::ptr::null_mut()), 0, "station name");
            let interactive = String::from_utf16_lossy(&name).to_ascii_lowercase().starts_with("winsta0");
            assert!(!interactive, "this is the window station of the user");
            assert_ne!(SetProcessWindowStation(station), 0, "SetProcessWindowStation");
            let desktop = HSTRING::from(format!("qr-reader-rs-test-{}", std::process::id()));
            let desktop = CreateDesktopW(desktop.as_ptr(), std::ptr::null(), std::ptr::null(), 0, GENERIC_ALL, std::ptr::null());
            assert_ne!(desktop, 0, "CreateDesktopW");
            DESKTOP.store(desktop, Ordering::SeqCst);
            assert_ne!(SetThreadDesktop(desktop), 0, "SetThreadDesktop");
            // The station may outlive a test that failed: remove what it left.
            OpenClipboard(None).expect("open the clipboard of the station");
            let _ = EmptyClipboard();
            let _ = CloseClipboard();
            assert_eq!(CountClipboardFormats(), 0);
            true
        }
    }

    /// Run `body` as described above. `test` is the full path of the calling test.
    pub fn run(test: &str, body: fn()) {
        if std::env::var_os(CHILD).is_some() {
            // every process of the logon session gets the same station: one test at a time
            let lock = std::fs::File::create(std::env::temp_dir().join("qr-reader-rs-station-test.lock")).expect("lock file");
            lock.lock().expect("lock");
            std::thread::spawn(|| {
                std::thread::sleep(LIMIT);
                eprintln!("station test timed out");
                std::process::exit(3);
            });
            if enter() {
                body();
                println!("{DONE}");
            } else {
                println!("{REFUSED}");
            }
            return;
        }
        let test = test.split_once("::").expect("path with the crate name").1;
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .expect("run the test executable");
        let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
        let ci = std::env::var_os("CI").is_some_and(|v| !v.is_empty());
        match outcome(out.status.success(), &text, ci) {
            Outcome::Ran => {}
            Outcome::Skipped => {
                // written directly: the test harness hides what eprintln! writes in a passing test
                use std::io::Write;
                let _ = writeln!(std::io::stderr(), "NOT TESTED: {test}: {REFUSED}");
            }
            Outcome::Failed => panic!("{:?}\n{text}", out.status),
        }
    }

    /// A thread on the same desktop as the test.
    pub fn spawn<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> std::thread::JoinHandle<T> {
        std::thread::spawn(move || {
            // SAFETY: the desktop handle stays open and this thread has no windows yet.
            assert_ne!(unsafe { SetThreadDesktop(DESKTOP.load(Ordering::SeqCst)) }, 0);
            f()
        })
    }

    /// A hidden window of class `STATIC`.
    pub fn plain_window() -> HWND {
        // SAFETY: plain call with constant arguments.
        unsafe { CreateWindowExW(WINDOW_EX_STYLE(0), w!("STATIC"), None, WS_POPUP, 0, 0, 10, 10, None, None, None, None) }.expect("window")
    }

    /// A hidden window with the real window procedure and its `App`.
    pub struct Live(pub HWND);

    impl Live {
        pub fn new() -> Live {
            let class = w!("qr-reader-rs-test");
            // SAFETY: the class name is static; the App is freed by WM_NCDESTROY in `wndproc`.
            unsafe {
                let wc = WNDCLASSW { lpfnWndProc: Some(wndproc), lpszClassName: class, ..Default::default() };
                RegisterClassW(&wc); // fails when a test needs a second window: the class exists
                let style = WS_POPUP | WS_THICKFRAME | WS_SYSMENU | WS_MINIMIZEBOX;
                let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), class, None, style, 0, 0, 400, 640, None, None, None, None).expect("window");
                let app = App::assemble(hwnd, 96, Lang::Zh, true, false, capture::Shared::default()).expect("app");
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(Box::new(app)) as isize);
                Live(hwnd)
            }
        }

        pub fn exists(&self) -> bool {
            // SAFETY: plain call; any handle value is allowed.
            unsafe { IsWindow(Some(self.0)) }.as_bool()
        }

        /// Use the App as `wndproc` does while it handles a message.
        pub fn with<T>(&self, f: impl FnOnce(&mut App) -> T) -> T {
            assert!(self.exists());
            // SAFETY: the window exists, so its App does, and `f` does not outlive the borrow.
            unsafe { f(&mut *(GetWindowLongPtrW(self.0, GWLP_USERDATA) as *mut App)) }
        }

        pub fn send(&self, msg: u32) {
            // SAFETY: only used with messages without parameters.
            unsafe { SendMessageW(self.0, msg, None, None) };
        }
    }

    /// Handle all messages in the queue of this thread.
    pub fn pump() {
        let mut msg = MSG::default();
        // SAFETY: `msg` outlives the calls.
        unsafe {
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                DispatchMessageW(&msg);
            }
        }
    }

    /// Handle messages until `done`. The time limit only ends a test that would never finish.
    pub fn pump_until(what: &str, mut done: impl FnMut() -> bool) {
        let start = std::time::Instant::now();
        while !done() {
            assert!(start.elapsed() < LIMIT / 2, "never happened: {what}");
            pump();
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// The clipboard is held open by another thread. Dropping this waits until it is closed, so
    /// what follows does not depend on how fast that thread runs.
    pub struct Occupied {
        release: Option<std::sync::mpsc::Sender<()>>,
        holder: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Occupied {
        fn drop(&mut self) {
            drop(self.release.take());
            let closed = self.holder.take().unwrap().join();
            assert!(closed.is_ok() || std::thread::panicking(), "the clipboard was not closed");
        }
    }

    /// Hold the clipboard open like another program, until the result is dropped.
    pub fn occupy() -> Occupied {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (ready, opened) = std::sync::mpsc::channel();
        // SAFETY: plain calls; the thread that opens the clipboard closes it.
        let holder = spawn(move || unsafe {
            OpenClipboard(None).unwrap();
            ready.send(()).unwrap();
            let _ = released.recv();
            CloseClipboard().unwrap();
        });
        opened.recv().unwrap();
        Occupied { release: Some(release), holder: Some(holder) }
    }

    /// Hold the clipboard for a short time while `f` runs. `f` runs again when this machine was
    /// too busy to release the clipboard well before `limit`, which would decide the result.
    pub fn briefly_occupied(limit: std::time::Duration, mut prepare: impl FnMut(), mut f: impl FnMut()) {
        for _ in 0..10 {
            prepare();
            let start = std::time::Instant::now();
            let release = occupy();
            let holder = std::thread::spawn(move || {
                std::thread::sleep(limit / 3);
                drop(release);
                start.elapsed()
            });
            f();
            if holder.join().unwrap() < limit * 2 / 3 {
                return;
            }
        }
        panic!("this machine is too busy to measure {limit:?}");
    }
}

#[cfg(test)]
mod station_outcome_tests {
    use super::station::{outcome, Outcome, DONE, REFUSED};

    #[test]
    fn a_refused_station_is_skipped_only_on_ci() {
        assert_eq!(outcome(true, DONE, false), Outcome::Ran);
        assert_eq!(outcome(true, DONE, true), Outcome::Ran);
        assert_eq!(outcome(true, REFUSED, true), Outcome::Skipped);
        assert_eq!(outcome(true, REFUSED, false), Outcome::Failed);
    }

    #[test]
    fn every_other_problem_fails_everywhere() {
        for ci in [false, true] {
            for (success, text) in [(false, ""), (false, DONE), (false, REFUSED), (true, ""), (true, "running 0 tests")] {
                assert_eq!(outcome(success, text, ci), Outcome::Failed, "{success} {text:?} {ci}");
            }
        }
    }
}
