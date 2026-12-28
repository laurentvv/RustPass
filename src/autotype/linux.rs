//! Linux Auto-Type keystroke injection backend supporting X11 (`xdotool`) and Wayland (`wtype`).
//!
//! Security: secret text (passwords, TOTP codes) is **never** passed in `argv` (which would leak
//! via `/proc/*/cmdline` and `ps`); it is always piped over `stdin` (`xdotool -` / `wtype -`).

use crate::autotype::{AutoTypeAction, VirtualSpecialKey};
use crate::error::{Result, RustPassError};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxBackend {
    WaylandWtype,
    X11Xdotool,
}

/// Pure-Rust PATH lookup without shelling out to external `which`.
fn tool_exists(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(name);
        std::fs::metadata(&candidate)
            .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    })
}

fn detect_backend() -> Result<LinuxBackend> {
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());

    // Prefer X11 `xdotool` when DISPLAY is present alongside WAYLAND_DISPLAY (XWayland), unless
    // only Wayland is available or `xdotool` is absent.
    if x11 && !wayland && tool_exists("xdotool") {
        return Ok(LinuxBackend::X11Xdotool);
    }
    if wayland && tool_exists("wtype") {
        return Ok(LinuxBackend::WaylandWtype);
    }
    if x11 && tool_exists("xdotool") {
        return Ok(LinuxBackend::X11Xdotool);
    }
    if wayland {
        return Err(RustPassError::UnsupportedFeature(
            "Wayland Auto-Type requires `wtype` (or XWayland with `xdotool`) on PATH".to_string(),
        ));
    }
    Err(RustPassError::UnsupportedFeature(
        "Linux Auto-Type requires `xdotool` (X11) or `wtype` (Wayland) on PATH".to_string(),
    ))
}

fn run_tool(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| RustPassError::UnsupportedFeature(format!("{program} failed: {e}")))?;
    if !status.success() {
        return Err(RustPassError::UnsupportedFeature(format!(
            "{program} exited with status {status}"
        )));
    }
    Ok(())
}

fn run_tool_with_stdin(program: &str, args: &[&str], input: &[u8]) -> Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| RustPassError::UnsupportedFeature(format!("{program} failed: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input).map_err(|e| {
            RustPassError::UnsupportedFeature(format!("{program} stdin failed: {e}"))
        })?;
    }
    let status = child
        .wait()
        .map_err(|e| RustPassError::UnsupportedFeature(format!("{program} wait failed: {e}")))?;
    if !status.success() {
        return Err(RustPassError::UnsupportedFeature(format!(
            "{program} exited with status {status}"
        )));
    }
    Ok(())
}

fn x11_active_window() -> Option<String> {
    let out = Command::new("xdotool")
        .arg("getactivewindow")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!id.is_empty()).then_some(id)
}

/// Injects `actions` on Linux via `wtype` (Wayland) or `xdotool` (X11).
pub(super) fn execute_autotype_linux(
    actions: &[AutoTypeAction],
    switch_previous_window: bool,
) -> Result<()> {
    let backend = detect_backend()?;

    if switch_previous_window {
        match backend {
            LinuxBackend::X11Xdotool => {
                let before = x11_active_window();
                run_tool("xdotool", &["key", "--clearmodifiers", "alt+Tab"])?;
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut switched = false;
                while Instant::now() < deadline {
                    if let Some(curr) = x11_active_window()
                        && before.as_deref() != Some(curr.as_str())
                    {
                        switched = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                if !switched {
                    return Err(RustPassError::UnsupportedFeature(
                        "X11 did not switch to another window: nothing was typed".to_string(),
                    ));
                }
                thread::sleep(Duration::from_millis(100));
            }
            LinuxBackend::WaylandWtype => {
                run_tool("wtype", &["-M", "alt", "-k", "Tab", "-m", "alt"])?;
                thread::sleep(Duration::from_millis(300));
            }
        }
    }

    for action in actions {
        match action {
            AutoTypeAction::DelayMs(ms) => thread::sleep(Duration::from_millis(*ms)),
            AutoTypeAction::VirtualKey(vk) => {
                let key_name = match vk {
                    VirtualSpecialKey::Tab => "Tab",
                    VirtualSpecialKey::Enter => "Return",
                    VirtualSpecialKey::Space => "space",
                    VirtualSpecialKey::Backspace => "BackSpace",
                    VirtualSpecialKey::Escape => "Escape",
                };
                match backend {
                    LinuxBackend::X11Xdotool => {
                        run_tool("xdotool", &["key", "--clearmodifiers", key_name])?;
                    }
                    LinuxBackend::WaylandWtype => {
                        run_tool("wtype", &["-k", key_name])?;
                    }
                }
                thread::sleep(Duration::from_millis(25));
            }
            AutoTypeAction::ClearField => {
                match backend {
                    LinuxBackend::X11Xdotool => {
                        run_tool("xdotool", &["key", "--clearmodifiers", "ctrl+a", "Delete"])?;
                    }
                    LinuxBackend::WaylandWtype => {
                        run_tool(
                            "wtype",
                            &["-M", "ctrl", "-k", "a", "-m", "ctrl", "-k", "Delete"],
                        )?;
                    }
                }
                thread::sleep(Duration::from_millis(25));
            }
            AutoTypeAction::Text(secret) => match backend {
                LinuxBackend::X11Xdotool => {
                    // Pass text via stdin (`--file -`) so secrets never appear in `/proc/*/cmdline`.
                    run_tool_with_stdin(
                        "xdotool",
                        &["type", "--clearmodifiers", "--delay", "10", "--file", "-"],
                        secret.as_bytes(),
                    )?;
                }
                LinuxBackend::WaylandWtype => {
                    // `wtype -` reads UTF-8 text from stdin so secrets never appear in argv.
                    run_tool_with_stdin("wtype", &["-d", "10", "-"], secret.as_bytes())?;
                }
            },
        }
    }
    Ok(())
}
