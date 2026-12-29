//! Operating-system session lock and suspend/sleep watcher.
//!
//! Emits [`OsLockEvent`] notifications on a non-blocking channel and wakes the `egui` loop so
//! open vaults lock immediately when the user locks the desktop (`Win+L`, screen lock) or puts
//! the machine to sleep (suspend / lid close).

use std::sync::Arc;
use std::sync::mpsc;

/// Power or desktop-session event that should lock open vaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OsLockEvent {
    /// Desktop session was locked or disconnected (e.g. `Win+L`, screensaver lock).
    SessionLocked,
    /// System is entering suspend / sleep / hibernate (e.g. lid close).
    SystemSuspend,
}

/// Active OS event watcher. Stops its background listener cleanly on [`Drop`].
pub(super) struct OsLockWatcher {
    rx: mpsc::Receiver<OsLockEvent>,
    _guard: Option<WatcherGuard>,
}

impl OsLockWatcher {
    /// Starts the platform watcher and invokes `wake` whenever an event arrives.
    pub(super) fn start(wake: impl Fn() + Send + Sync + 'static) -> Option<Self> {
        let (tx, rx) = mpsc::channel();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        let guard = start_platform(tx, wake)?;
        Some(Self {
            rx,
            _guard: Some(guard),
        })
    }

    /// Test helper: builds a watcher backed by an injectable channel without OS hooks.
    #[cfg(test)]
    pub(super) fn from_receiver(rx: mpsc::Receiver<OsLockEvent>) -> Self {
        Self { rx, _guard: None }
    }

    /// Drains all queued OS lock events without blocking the UI thread.
    pub(super) fn drain(&self) -> Vec<OsLockEvent> {
        let mut events = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            events.push(ev);
        }
        events
    }
}

// ---------------------------------------------------------------------------
// Portable `dbus-monitor` signal parser (used on Linux, unit-tested everywhere)
// ---------------------------------------------------------------------------

/// Stateful line parser for `dbus-monitor` output (`login1` + `ScreenSaver` signals).
#[derive(Debug, Default)]
#[allow(dead_code)]
struct DbusSignalParser {
    pending: Option<PendingDbusSignal>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum PendingDbusSignal {
    PrepareForSleep,
    ScreenSaverActiveChanged,
}

#[allow(dead_code)]
impl DbusSignalParser {
    fn feed_line(&mut self, raw_line: &str) -> Option<OsLockEvent> {
        let line = raw_line.trim();
        if line.starts_with("signal ") {
            self.pending = None;
            if line.contains("interface=org.freedesktop.login1.Manager")
                && line.contains("member=PrepareForSleep")
            {
                self.pending = Some(PendingDbusSignal::PrepareForSleep);
            } else if line.contains("interface=org.freedesktop.login1.Session")
                && line.contains("member=Lock")
            {
                return Some(OsLockEvent::SessionLocked);
            } else if line.contains("member=ActiveChanged")
                && (line.contains("ScreenSaver") || line.contains("screensaver"))
            {
                self.pending = Some(PendingDbusSignal::ScreenSaverActiveChanged);
            }
            return None;
        }

        if let Some(pending) = self.pending.take()
            && line == "boolean true"
        {
            return Some(match pending {
                PendingDbusSignal::PrepareForSleep => OsLockEvent::SystemSuspend,
                PendingDbusSignal::ScreenSaverActiveChanged => OsLockEvent::SessionLocked,
            });
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Windows implementation: hidden HWND_MESSAGE window + WTS + WM_POWERBROADCAST
// ---------------------------------------------------------------------------

#[cfg(windows)]
struct WatcherGuard {
    hwnd: isize,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl Drop for WatcherGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};
        if self.hwnd != 0 {
            // SAFETY: posting WM_CLOSE to our own message-only window is thread-safe.
            unsafe {
                let _ = PostMessageW(self.hwnd as _, WM_CLOSE, 0, 0);
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(windows)]
struct WinCallbackState {
    tx: mpsc::Sender<OsLockEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

#[cfg(windows)]
fn start_platform(
    tx: mpsc::Sender<OsLockEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> Option<WatcherGuard> {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::RemoteDesktop::{
        NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWLP_USERDATA,
        GetMessageW, GetWindowLongPtrW, HWND_MESSAGE, MSG, PBT_APMSUSPEND, PostQuitMessage,
        RegisterClassW, SetWindowLongPtrW, TranslateMessage, WM_CLOSE, WM_DESTROY, WM_NCDESTROY,
        WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_CONSOLE_DISCONNECT,
        WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
    };

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_WTSSESSION_CHANGE => {
                let code = wparam as u32;
                if code == WTS_SESSION_LOCK
                    || code == WTS_CONSOLE_DISCONNECT
                    || code == WTS_REMOTE_DISCONNECT
                {
                    // SAFETY: pointer was stored by `SetWindowLongPtrW` from `Box::into_raw`.
                    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) }
                        as *const WinCallbackState;
                    if !ptr.is_null() {
                        let state = unsafe { &*ptr };
                        let _ = state.tx.send(OsLockEvent::SessionLocked);
                        (state.wake)();
                    }
                }
                0
            }
            WM_POWERBROADCAST => {
                if wparam as u32 == PBT_APMSUSPEND {
                    // SAFETY: pointer was stored by `SetWindowLongPtrW` from `Box::into_raw`.
                    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) }
                        as *const WinCallbackState;
                    if !ptr.is_null() {
                        let state = unsafe { &*ptr };
                        let _ = state.tx.send(OsLockEvent::SystemSuspend);
                        (state.wake)();
                    }
                }
                1
            }
            WM_CLOSE => {
                // SAFETY: destroys our own message-only window.
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                // SAFETY: balances WTSRegisterSessionNotification on the same thread.
                unsafe {
                    let _ = WTSUnRegisterSessionNotification(hwnd);
                    PostQuitMessage(0);
                }
                0
            }
            WM_NCDESTROY => {
                // SAFETY: reclaims the Box allocated when creating the window.
                let ptr =
                    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *mut WinCallbackState;
                if !ptr.is_null() {
                    unsafe {
                        drop(Box::from_raw(ptr));
                    }
                }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    let (ready_tx, ready_rx) = mpsc::channel::<Option<isize>>();
    let thread = std::thread::Builder::new()
        .name("rustpass-os-lock".to_string())
        .spawn(move || {
            let class_name: Vec<u16> = "RustPassOsLockWatcher\0".encode_utf16().collect();
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: std::ptr::null_mut(),
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: class_name.as_ptr(),
            };
            // SAFETY: class_name is NUL-terminated; duplicate registration is harmless.
            unsafe {
                RegisterClassW(&wc);
            }
            // SAFETY: creates a message-only window owned by this thread.
            let hwnd = unsafe {
                CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                )
            };
            if hwnd.is_null() {
                let _ = ready_tx.send(None);
                return;
            }
            let state_ptr = Box::into_raw(Box::new(WinCallbackState { tx, wake }));
            // SAFETY: stores owned state pointer, reclaimed in WM_NCDESTROY.
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
                let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
            }
            let _ = ready_tx.send(Some(hwnd as isize));

            let mut msg: MSG = unsafe { std::mem::zeroed() };
            // SAFETY: standard Win32 message loop for this thread's window.
            unsafe {
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        })
        .ok()?;

    let hwnd = ready_rx.recv().ok().flatten()?;
    Some(WatcherGuard {
        hwnd,
        thread: Some(thread),
    })
}

// ---------------------------------------------------------------------------
// Linux implementation: D-Bus monitor for login1 (PrepareForSleep/Lock) & ScreenSaver
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
struct WatcherGuard {
    children: Vec<std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>>>,
}

#[cfg(target_os = "linux")]
impl Drop for WatcherGuard {
    fn drop(&mut self) {
        for slot in &self.children {
            if let Ok(mut guard) = slot.lock()
                && let Some(ref mut child) = *guard
            {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn start_platform(
    tx: mpsc::Sender<OsLockEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> Option<WatcherGuard> {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    let specs: &[(&str, &[&str])] = &[
        (
            "--system",
            &[
                "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'",
                "type='signal',interface='org.freedesktop.login1.Session',member='Lock'",
            ],
        ),
        (
            "--session",
            &[
                "type='signal',interface='org.freedesktop.ScreenSaver',member='ActiveChanged'",
                "type='signal',interface='org.gnome.ScreenSaver',member='ActiveChanged'",
                "type='signal',interface='org.cinnamon.ScreenSaver',member='ActiveChanged'",
                "type='signal',interface='org.mate.ScreenSaver',member='ActiveChanged'",
            ],
        ),
    ];

    let mut children = Vec::new();
    for (bus_flag, rules) in specs {
        let mut cmd = Command::new("dbus-monitor");
        cmd.arg(bus_flag)
            .args(*rules)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let Ok(mut child) = cmd.spawn() else {
            continue;
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            continue;
        };
        let slot = Arc::new(Mutex::new(Some(child)));
        children.push(Arc::clone(&slot));
        let tx = tx.clone();
        let wake = Arc::clone(&wake);
        let _ = std::thread::Builder::new()
            .name(format!(
                "rustpass-dbus-{}",
                bus_flag.trim_start_matches('-')
            ))
            .spawn(move || {
                let mut parser = DbusSignalParser::default();
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    if let Some(event) = parser.feed_line(&line) {
                        if tx.send(event).is_err() {
                            break;
                        }
                        wake();
                    }
                }
                if let Ok(mut guard) = slot.lock()
                    && let Some(ref mut c) = *guard
                {
                    let _ = c.wait();
                }
            });
    }

    if children.is_empty() {
        return None;
    }
    Some(WatcherGuard { children })
}

// ---------------------------------------------------------------------------
// macOS session lock and system sleep
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos::{WatcherGuard, start_platform};

// Fallback for unsupported targets.

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
struct WatcherGuard;

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn start_platform(
    _tx: mpsc::Sender<OsLockEvent>,
    _wake: Arc<dyn Fn() + Send + Sync>,
) -> Option<WatcherGuard> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dbus_parser_recognizes_sleep_lock_and_screensaver_signals() {
        let mut p = DbusSignalParser::default();

        // PrepareForSleep(true) -> SystemSuspend; PrepareForSleep(false) -> ignored
        assert_eq!(
            p.feed_line(
                "signal time=1.0 sender=:1.3 -> destination=(null destination) serial=42 path=/org/freedesktop/login1; interface=org.freedesktop.login1.Manager; member=PrepareForSleep"
            ),
            None
        );
        assert_eq!(
            p.feed_line("   boolean true"),
            Some(OsLockEvent::SystemSuspend)
        );
        assert_eq!(
            p.feed_line(
                "signal time=2.0 sender=:1.3 -> path=/org/freedesktop/login1; interface=org.freedesktop.login1.Manager; member=PrepareForSleep"
            ),
            None
        );
        assert_eq!(p.feed_line("   boolean false"), None);

        // login1.Session::Lock -> immediate SessionLocked
        assert_eq!(
            p.feed_line(
                "signal time=3.0 sender=:1.3 -> path=/org/freedesktop/login1/session/_32; interface=org.freedesktop.login1.Session; member=Lock"
            ),
            Some(OsLockEvent::SessionLocked)
        );

        // ScreenSaver ActiveChanged(true) -> SessionLocked; ActiveChanged(false) -> ignored
        assert_eq!(
            p.feed_line(
                "signal time=4.0 sender=:1.99 -> path=/org/gnome/ScreenSaver; interface=org.gnome.ScreenSaver; member=ActiveChanged"
            ),
            None
        );
        assert_eq!(
            p.feed_line("   boolean true"),
            Some(OsLockEvent::SessionLocked)
        );
        assert_eq!(
            p.feed_line(
                "signal time=5.0 sender=:1.99 -> path=/org/freedesktop/ScreenSaver; interface=org.freedesktop.ScreenSaver; member=ActiveChanged"
            ),
            None
        );
        assert_eq!(p.feed_line("   boolean false"), None);
    }

    #[test]
    fn os_lock_events_respect_settings_and_save_dirty_vaults() {
        use crate::app::{RustPassApp, VaultSession};
        use crate::cli::GuiCliArgs;
        use crate::crypto::kdf::MasterCredentials;
        use crate::i18n::{Language, texts};
        use crate::model::{Argon2Variant, Database, Entry, KdfConfig};
        use eframe::egui;

        let ctx = egui::Context::default();
        let path = std::env::temp_dir().join(format!(
            "rustpass_os_lock_test_{}_{}.kdbx",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let creds = MasterCredentials::with_password("OsLockMaster#2026!");
        let mut db = Database::new("OsLockVault");
        db.kdf = KdfConfig::Argon2 {
            variant: Argon2Variant::Argon2id,
            memory_bytes: 1024 * 1024,
            iterations: 2,
            parallelism: 1,
            version: 0x13,
            salt: [4u8; 32],
        };
        let fp = db.save_atomic_with_fingerprint(&path, &creds).unwrap();

        let (tx, rx) = mpsc::channel();
        let mut app = RustPassApp::new_for_test(&ctx, GuiCliArgs::default());
        app.settings.language = Language::English;
        app.os_lock_watcher = Some(OsLockWatcher::from_receiver(rx));
        app.sessions
            .push(VaultSession::from_unlocked_with_fingerprint(
                Some(path.clone()),
                creds.clone(),
                db,
                Some(fp),
            ));

        // Disabled setting ignores the event.
        app.settings.lock_on_session_lock = false;
        tx.send(OsLockEvent::SessionLocked).unwrap();
        app.poll_os_lock_events();
        assert!(app.active_session().unwrap().db.is_some());

        // Enabled setting locks immediately on SessionLocked.
        app.settings.lock_on_session_lock = true;
        tx.send(OsLockEvent::SessionLocked).unwrap();
        app.poll_os_lock_events();
        assert!(app.active_session().unwrap().db.is_none());
        assert_eq!(
            app.status_message,
            texts(Language::English).st_os_locked_session
        );

        // Re-open, dirty the vault, then trigger SystemSuspend -> saves atomically and locks.
        let (reopened, fp2) = Database::open_with_fingerprint(&path, &creds).unwrap();
        {
            let sess = app.active_session_mut().unwrap();
            sess.db = Some(reopened);
            sess.credentials = creds.clone();
            sess.disk_fingerprint = Some(fp2);
            sess.db
                .as_mut()
                .unwrap()
                .root
                .entries
                .push(Entry::new("SavedBeforeSleep"));
            sess.mark_dirty();
        }
        app.settings.lock_on_suspend = false;
        tx.send(OsLockEvent::SystemSuspend).unwrap();
        app.poll_os_lock_events();
        assert!(app.active_session().unwrap().db.is_some());

        app.settings.lock_on_suspend = true;
        tx.send(OsLockEvent::SystemSuspend).unwrap();
        app.poll_os_lock_events();
        assert!(app.active_session().unwrap().db.is_none());
        assert_eq!(
            app.status_message,
            texts(Language::English).st_os_locked_suspend
        );

        let disk = Database::open(&path, &creds).unwrap();
        assert!(disk.resolve_entry("SavedBeforeSleep").is_ok());

        let _ = std::fs::remove_file(&path);
    }

    #[cfg(windows)]
    #[test]
    fn windows_watcher_starts_and_shuts_down_cleanly() {
        let watcher = OsLockWatcher::start(|| {});
        assert!(watcher.is_some(), "Win32 message-only watcher should start");
        drop(watcher);
    }
}
