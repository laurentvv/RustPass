//! System-wide Global Auto-Type hotkey watcher and foreground window title capture.
//!
//! - **Windows**: registers `Ctrl+Alt+A` via `RegisterHotKey` on a hidden `HWND_MESSAGE` thread
//!   and immediately captures `(HWND, window_title)` before RustPass touches focus.
//! - **Linux / macOS**: clean stub (Wayland forbids arbitrary global hotkeys by design; macOS
//!   Carbon/Accessibility bridge is tracked in Issue #80).

use std::sync::Arc;
use std::sync::mpsc;

/// Event emitted when the user presses the Global Auto-Type shortcut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalAutoTypeTrigger {
    /// Title of the foreground window at the moment the shortcut was pressed.
    pub window_title: String,
    /// Platform window handle (Windows `HWND` as `isize`) used to restore focus after a picker modal.
    pub target_window: Option<isize>,
}

/// Active global hotkey watcher. Unregisters its hotkey cleanly on [`Drop`].
pub struct GlobalHotkeyWatcher {
    rx: mpsc::Receiver<GlobalAutoTypeTrigger>,
    _guard: Option<HotkeyGuard>,
}

impl GlobalHotkeyWatcher {
    /// Starts the platform global hotkey listener (`Ctrl+Alt+A` on Windows) and calls `wake` on
    /// every trigger.
    pub fn start(wake: impl Fn() + Send + Sync + 'static) -> Option<Self> {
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
    pub fn from_receiver(rx: mpsc::Receiver<GlobalAutoTypeTrigger>) -> Self {
        Self { rx, _guard: None }
    }

    /// Drains all queued triggers without blocking the UI thread.
    #[must_use]
    pub fn drain(&self) -> Vec<GlobalAutoTypeTrigger> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }
}

/// Restores OS focus to `target_window` (captured before a picker modal opened) before typing.
pub fn restore_window_focus(target_window: Option<isize>) -> bool {
    #[cfg(windows)]
    {
        let Some(raw) = target_window.filter(|&h| h != 0) else {
            return false;
        };
        use std::time::{Duration, Instant};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetForegroundWindow, SetForegroundWindow,
        };
        let hwnd = raw as _;
        // SAFETY: `hwnd` was obtained from GetForegroundWindow; stale handles safely return 0.
        unsafe {
            let _ = SetForegroundWindow(hwnd);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if unsafe { GetForegroundWindow() } == hwnd {
                std::thread::sleep(Duration::from_millis(80));
                return true;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = target_window;
        false
    }
}

// ---------------------------------------------------------------------------
// Windows implementation: hidden HWND_MESSAGE + RegisterHotKey (Ctrl+Alt+A)
// ---------------------------------------------------------------------------

#[cfg(windows)]
struct HotkeyGuard {
    hwnd: isize,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl Drop for HotkeyGuard {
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
struct WinHotkeyState {
    tx: mpsc::Sender<GlobalAutoTypeTrigger>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

#[cfg(windows)]
fn start_platform(
    tx: mpsc::Sender<GlobalAutoTypeTrigger>,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> Option<HotkeyGuard> {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, RegisterHotKey, UnregisterHotKey,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWLP_USERDATA,
        GetForegroundWindow, GetMessageW, GetWindowLongPtrW, GetWindowTextW,
        GetWindowThreadProcessId, HWND_MESSAGE, MSG, PostQuitMessage, RegisterClassW,
        SetWindowLongPtrW, TranslateMessage, WM_CLOSE, WM_DESTROY, WM_HOTKEY, WM_NCDESTROY,
        WNDCLASSW,
    };

    const HOTKEY_ID: i32 = 1;
    const VK_A: u32 = 0x41;

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_HOTKEY => {
                if wparam as i32 == HOTKEY_ID {
                    let ptr =
                        unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const WinHotkeyState;
                    if !ptr.is_null() {
                        let fg = unsafe { GetForegroundWindow() };
                        let mut pid = 0u32;
                        unsafe {
                            GetWindowThreadProcessId(fg, &raw mut pid);
                        }
                        if !fg.is_null() && pid != std::process::id() {
                            let mut buf = [0u16; 512];
                            let len =
                                unsafe { GetWindowTextW(fg, buf.as_mut_ptr(), buf.len() as i32) };
                            let title =
                                String::from_utf16_lossy(&buf[..usize::try_from(len).unwrap_or(0)]);
                            let state = unsafe { &*ptr };
                            let _ = state.tx.send(GlobalAutoTypeTrigger {
                                window_title: title,
                                target_window: Some(fg as isize),
                            });
                            (state.wake)();
                        }
                    }
                }
                0
            }
            WM_CLOSE => {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                unsafe {
                    let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
                    PostQuitMessage(0);
                }
                0
            }
            WM_NCDESTROY => {
                let ptr =
                    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *mut WinHotkeyState;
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
        .name("rustpass-global-autotype".to_string())
        .spawn(move || {
            let class_name: Vec<u16> = "RustPassGlobalAutoType\0".encode_utf16().collect();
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
            unsafe {
                RegisterClassW(&wc);
            }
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
            let state_ptr = Box::into_raw(Box::new(WinHotkeyState { tx, wake }));
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
            }
            let registered = unsafe {
                RegisterHotKey(hwnd, HOTKEY_ID, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_A)
            } != 0;
            if !registered {
                eprintln!(
                    "warning: could not register Global Auto-Type hotkey Ctrl+Alt+A (already in use by another application)"
                );
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                let _ = ready_tx.send(None);
                return;
            }
            let _ = ready_tx.send(Some(hwnd as isize));

            let mut msg: MSG = unsafe { std::mem::zeroed() };
            unsafe {
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        })
        .ok()?;

    let hwnd = ready_rx.recv().ok().flatten()?;
    Some(HotkeyGuard {
        hwnd,
        thread: Some(thread),
    })
}

#[cfg(not(windows))]
struct HotkeyGuard;

#[cfg(not(windows))]
fn start_platform(
    _tx: mpsc::Sender<GlobalAutoTypeTrigger>,
    _wake: Arc<dyn Fn() + Send + Sync>,
) -> Option<HotkeyGuard> {
    None
}
